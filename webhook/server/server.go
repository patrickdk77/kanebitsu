package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/webhook/internal/tang"
)

const (
	NonceTTL       = 2 * time.Minute
	DefaultHold    = 10 * time.Minute
	notifyTimeout  = time.Minute
	notifyWorkers  = 4
	notifyQueue    = 64
	nonceRandom    = 16
	nonceLen       = nonceRandom + 8 + sha256.Size
	maxPending     = 1000
	maxPendingNode = 10
	recordMaxAge   = 30 * time.Second
	maxRecBody     = 64 << 10
	maxApproveBody = 1 << 20
	maxInputs      = 32
	maxInputBytes  = 64 << 10
)

type RecordVerifier interface {
	VerifyChain(bootstrap api.SignerSet, chain []api.SignedRecord, gen api.GenerationStore) (*api.Record, error)
	VerifySignature(key api.SignerKey, namespace string, msg, sig []byte) error
}

type ChainSource interface {
	Chains(ctx context.Context) ([][]api.SignedRecord, error)
}

type Options struct {
	Keys              *KeyStore
	Chain             ChainSource
	Cluster           string
	Bootstrap         api.SignerSet
	Generation        GenerationStore
	Records           RecordVerifier
	Attestation       api.AttestationVerifier
	AutoApprove       bool
	RequireAttest     bool
	Hold              time.Duration
	Notify            []string
	RequireClientCert bool
	AdminNames        []string
	ClientCertAll     bool
	ClientNames       []string
	Logger            *slog.Logger
}

type Server struct {
	opts Options
	log  *slog.Logger
	now  func() time.Time

	nonceKey []byte
	notifyQ  chan api.PendingUnlock

	mu      sync.Mutex
	used    map[string]time.Time
	pending map[string]*pending

	refreshMu  sync.Mutex
	recMu      sync.Mutex
	record     *api.Record
	recordAt   time.Time
	refreshes  uint64
	refreshErr error

	onPending func(api.PendingUnlock)
	onNotify  func(id string, err error)
}

type pending struct {
	info     api.PendingUnlock
	decision chan string
	body     []byte
	expires  time.Time
	signers  map[string]api.SignerKey
	inputs   map[string]api.SealedInput
}

func New(opts Options) (*Server, error) {
	switch {
	case opts.Keys == nil:
		return nil, errors.New("server: no key store")
	case opts.Chain == nil:
		return nil, errors.New("server: no chain source")
	case opts.Cluster == "":
		return nil, errors.New("server: no cluster")
	case opts.Records == nil:
		return nil, errors.New("server: no record verifier")
	case opts.Generation == nil:
		return nil, errors.New("server: no generation store")
	case opts.Attestation == nil:
		return nil, errors.New("server: no attestation verifier")
	}
	if opts.Hold <= 0 {
		opts.Hold = DefaultHold
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	key := make([]byte, sha256.Size)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	s := &Server{
		opts:     opts,
		log:      log,
		now:      time.Now,
		nonceKey: key,
		used:     map[string]time.Time{},
		pending:  map[string]*pending{},
	}
	if len(opts.Notify) > 0 {
		s.notifyQ = make(chan api.PendingUnlock, notifyQueue)
		for range notifyWorkers {
			go func() {
				for info := range s.notifyQ {
					s.notify(info)
				}
			}()
		}
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /adv", s.handleAdv)
	mux.HandleFunc("GET /adv/{$}", s.handleAdv)
	mux.HandleFunc("GET /adv/{kid}", s.handleAdv)
	mux.HandleFunc("POST /rec/{kid}", s.handleRec)
	mux.HandleFunc("POST "+api.WebhookPathChallenge, s.handleChallenge)
	mux.HandleFunc("GET "+api.WebhookPathKEM, s.handleKEM)
	mux.Handle("GET "+api.WebhookPathPending, s.admin(s.handlePending))
	mux.Handle("POST "+api.WebhookPathApprove, s.admin(s.handleApprove))
	return collapseSlashes(s.clients(mux))
}

// Tang matches paths with "^/+adv" and clevis joins "$url/adv", so a url
// ending in a slash must not turn into a redirect.
func collapseSlashes(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "//") {
			u := *r.URL
			for strings.Contains(u.Path, "//") {
				u.Path = strings.ReplaceAll(u.Path, "//", "/")
			}
			u.RawPath = ""
			r2 := *r
			r2.URL = &u
			r = &r2
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) admin(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opts.RequireClientCert && !s.clientAllowed(w, r, s.opts.AdminNames) {
			return
		}
		h(w, r)
	})
}

func (s *Server) clients(h http.Handler) http.Handler {
	if !s.opts.ClientCertAll {
		return h
	}
	names := append(slices.Clone(s.opts.ClientNames), s.opts.AdminNames...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.clientAllowed(w, r, names) {
			h.ServeHTTP(w, r)
		}
	})
}

func (s *Server) clientAllowed(w http.ResponseWriter, r *http.Request, names []string) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return false
	}
	if cn := r.TLS.VerifiedChains[0][0].Subject.CommonName; !slices.Contains(names, cn) {
		s.log.Warn("client certificate refused", "remote", r.RemoteAddr, "cn", cn, "path", r.URL.Path)
		http.Error(w, fmt.Sprintf("client certificate %q is not allowed here", cn), http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) handleAdv(w http.ResponseWriter, r *http.Request) {
	adv := s.opts.Keys.DefaultAdvertisement()
	if kid := r.PathValue("kid"); kid != "" {
		var err error
		if adv, err = s.opts.Keys.Advertisement(kid); err != nil {
			s.log.Error("sign advertisement", "kid", kid, "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if adv == nil {
			http.NotFound(w, r)
			return
		}
	}
	w.Header().Set("Content-Type", tang.ContentTypeJWS)
	if _, err := w.Write(adv); err != nil {
		s.log.Warn("write advertisement", "remote", r.RemoteAddr, "err", err)
	}
}

func (s *Server) handleKEM(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", tang.ContentTypeJWK)
	if _, err := w.Write(s.opts.Keys.KEMPublic()); err != nil {
		s.log.Warn("write ML-KEM key", "remote", r.RemoteAddr, "err", err)
	}
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	nonce := make([]byte, nonceRandom+8, nonceLen)
	if _, err := rand.Read(nonce[:nonceRandom]); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	exp := s.now().Add(NonceTTL)
	binary.BigEndian.PutUint64(nonce[nonceRandom:], uint64(exp.UnixNano()))
	if err := writeJSON(w, api.ChallengeResponse{Nonce: append(nonce, s.nonceMAC(nonce)...), Expires: exp}); err != nil {
		s.log.Warn("write challenge", "remote", r.RemoteAddr, "err", err)
	}
}

func (s *Server) nonceMAC(b []byte) []byte {
	m := hmac.New(sha256.New, s.nonceKey)
	m.Write(b)
	return m.Sum(nil)
}

func (s *Server) checkNonce(nonce []byte) (time.Time, bool) {
	if len(nonce) != nonceLen || !hmac.Equal(nonce[nonceRandom+8:], s.nonceMAC(nonce[:nonceRandom+8])) {
		return time.Time{}, false
	}
	ns := binary.BigEndian.Uint64(nonce[nonceRandom:])
	if ns > math.MaxInt64 {
		return time.Time{}, false
	}
	exp := time.Unix(0, int64(ns))
	if !s.now().Before(exp) {
		return time.Time{}, false
	}
	s.mu.Lock()
	_, used := s.used[string(nonce)]
	s.mu.Unlock()
	return exp, !used
}

func (s *Server) markNonce(nonce []byte, exp time.Time) bool {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.used {
		if !now.Before(e) {
			delete(s.used, k)
		}
	}
	if _, ok := s.used[string(nonce)]; ok {
		return false
	}
	s.used[string(nonce)] = exp
	return true
}

type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func errStatus(status int, format string, args ...any) error {
	return &httpError{status: status, msg: fmt.Sprintf(format, args...)}
}

func writeError(w http.ResponseWriter, err error) {
	var he *httpError
	if errors.As(err, &he) {
		http.Error(w, he.msg, he.status)
		return
	}
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func (s *Server) handleRec(w http.ResponseWriter, r *http.Request) {
	kid := r.PathValue("kid")
	priv := s.opts.Keys.exchangeKey(kid)
	if priv == nil {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRecBody+1))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	if len(body) > maxRecBody {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	reqPub, err := parseRecoveryRequest(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var kemDK *mlkem.DecapsulationKey768
	var kemCT []byte
	if h := r.Header.Get(api.WebhookHeaderKEM); h != "" {
		var thp string
		if thp, kemCT, err = tang.ParseKEMHeader(h); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if kemDK = s.opts.Keys.kemKey(thp); kemDK == nil {
			http.Error(w, "unknown kem key "+thp, http.StatusNotFound)
			return
		}
	}
	info, err := s.checkRequest(r, body)
	if err != nil {
		s.log.Warn("recovery refused", "remote", r.RemoteAddr, "node", info.Context.Node, "key", info.Context.KeyID, "slot", info.Context.SlotID, "err", err)
		writeError(w, err)
		return
	}
	info.RequestHash = tang.RequestHash(r.Header.Get(api.WebhookHeaderUnlock), body)
	var inputs []api.SealedInput
	if !s.opts.AutoApprove {
		if inputs, err = s.hold(r.Context(), info); err != nil {
			writeError(w, err)
			return
		}
	}
	resp, err := tang.Exchange(priv, reqPub)
	if err != nil {
		http.Error(w, "exchange failed", http.StatusBadRequest)
		return
	}
	out, err := tang.PublicJWK(resp, tang.AlgExchange, tang.OpDeriveKey)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if kemDK != nil {
		shared, err := kemDK.Decapsulate(kemCT)
		if err != nil {
			http.Error(w, "kem decapsulation failed", http.StatusBadRequest)
			return
		}
		w.Header().Set(api.WebhookHeaderKEM, base64.RawURLEncoding.EncodeToString(shared))
	}
	if len(inputs) > 0 {
		h, err := tang.FormatInputsHeader(inputs)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set(api.WebhookHeaderInputs, h)
	}
	s.log.Info("recovery answered", "remote", r.RemoteAddr, "kid", kid, "node", info.Context.Node, "key", info.Context.KeyID, "slot", info.Context.SlotID, "attested", info.Attested, "hybrid", kemDK != nil, "inputs", len(inputs))
	w.Header().Set("Content-Type", tang.ContentTypeJWK)
	if _, err := w.Write(out); err != nil {
		s.log.Warn("write recovery response", "remote", r.RemoteAddr, "err", err)
	}
}

func parseRecoveryRequest(body []byte) (*ecdsa.PublicKey, error) {
	k, err := tang.ParseKey(body)
	if err != nil {
		return nil, fmt.Errorf("request key: %w", err)
	}
	if !k.JWK.IsPublic() {
		return nil, errors.New("request key holds private key material")
	}
	if a := k.JWK.Algorithm; a != "" && a != tang.AlgExchange {
		return nil, fmt.Errorf("request key algorithm %q is not %s", a, tang.AlgExchange)
	}
	if len(k.KeyOps) > 0 && !k.HasOp(tang.OpDeriveKey) {
		return nil, errors.New("request key does not allow deriveKey")
	}
	pub, err := k.Public()
	if err != nil {
		return nil, fmt.Errorf("request key: %w", err)
	}
	return pub, nil
}

func (s *Server) checkRequest(r *http.Request, body []byte) (api.PendingUnlock, error) {
	info := api.PendingUnlock{Received: s.now().UTC(), Remote: r.RemoteAddr}
	nonceH := r.Header.Get(api.WebhookHeaderNonce)
	unlockH := r.Header.Get(api.WebhookHeaderUnlock)
	attH := r.Header.Get(api.WebhookHeaderAttest)
	if nonceH == "" && unlockH == "" && attH == "" {
		if s.opts.RequireAttest {
			return info, errStatus(http.StatusForbidden, "attestation required")
		}
		return info, nil
	}
	if nonceH == "" || unlockH == "" || attH == "" {
		return info, errStatus(http.StatusBadRequest, "kanebitsu requests need the %s, %s and %s headers", api.WebhookHeaderNonce, api.WebhookHeaderUnlock, api.WebhookHeaderAttest)
	}
	nonce, err := base64.StdEncoding.DecodeString(nonceH)
	if err != nil {
		return info, errStatus(http.StatusBadRequest, "bad %s header", api.WebhookHeaderNonce)
	}
	var uc api.UnlockContext
	if err = decodeHeaderJSON(unlockH, &uc); err != nil {
		return info, errStatus(http.StatusBadRequest, "bad %s header", api.WebhookHeaderUnlock)
	}
	var att api.Attestation
	if err = decodeHeaderJSON(attH, &att); err != nil {
		return info, errStatus(http.StatusBadRequest, "bad %s header", api.WebhookHeaderAttest)
	}
	info.Context = uc
	exp, ok := s.checkNonce(nonce)
	if !ok {
		return info, errStatus(http.StatusForbidden, "unknown, used or expired nonce")
	}
	digest := sha256.New()
	digest.Write(nonce)
	digest.Write([]byte(unlockH))
	digest.Write(body)
	sum := digest.Sum(nil)
	rec, fresh := s.cachedRecord()
	if fresh {
		err = s.checkAttestation(rec, uc, att, sum)
	}
	if !fresh || err != nil {
		if rec, err = s.Refresh(r.Context()); err != nil {
			return info, errStatus(http.StatusServiceUnavailable, "no verified record: %v", err)
		}
		err = s.checkAttestation(rec, uc, att, sum)
	}
	if err != nil {
		return info, err
	}
	if !s.markNonce(nonce, exp) {
		return info, errStatus(http.StatusForbidden, "unknown, used or expired nonce")
	}
	info.Attested = true
	return info, nil
}

func (s *Server) checkAttestation(rec *api.Record, uc api.UnlockContext, att api.Attestation, digest []byte) error {
	if uc.Cluster != rec.Cluster {
		return errStatus(http.StatusForbidden, "cluster %q is not %q", uc.Cluster, rec.Cluster)
	}
	if att.Node != uc.Node {
		return errStatus(http.StatusForbidden, "attestation node %q does not match unlock node %q", att.Node, uc.Node)
	}
	var node *api.NodeInfo
	for i := range rec.Nodes {
		if rec.Nodes[i].Name == uc.Node {
			node = &rec.Nodes[i]
			break
		}
	}
	if node == nil {
		return errStatus(http.StatusForbidden, "node %q is not in the record", uc.Node)
	}
	if err := s.opts.Attestation.Verify(att, digest, *node); err != nil {
		return errStatus(http.StatusForbidden, "attestation: %v", err)
	}
	return nil
}

func decodeHeaderJSON(h string, v any) error {
	b, err := base64.StdEncoding.DecodeString(h)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (s *Server) hold(ctx context.Context, info api.PendingUnlock) ([]api.SealedInput, error) {
	id, err := newID()
	if err != nil {
		return nil, err
	}
	info.ID = id
	p := &pending{info: info, decision: make(chan string, 1), signers: map[string]api.SignerKey{}}
	s.mu.Lock()
	if err := s.pendingRoom(info); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.pending[id] = p
	s.mu.Unlock()
	s.log.Info("recovery pending", "id", id, "remote", info.Remote, "cluster", info.Context.Cluster, "node", info.Context.Node, "key", info.Context.KeyID, "slot", info.Context.SlotID, "attested", info.Attested)
	if s.notifyQ != nil {
		select {
		case s.notifyQ <- info:
		default:
			s.log.Warn("notify queue full, notify command not run", "id", id, "attested", info.Attested)
		}
	}
	if s.onPending != nil {
		s.onPending(info)
	}
	t := time.NewTimer(s.opts.Hold)
	defer t.Stop()
	var d string
	select {
	case d = <-p.decision:
	case <-t.C:
		if s.take(id) {
			s.log.Info("recovery expired", "id", id)
			return nil, errStatus(http.StatusServiceUnavailable, "no decision before the hold time ran out")
		}
		d = <-p.decision
	case <-ctx.Done():
		if s.take(id) {
			s.log.Info("recovery abandoned by client", "id", id)
			return nil, errStatus(http.StatusServiceUnavailable, "request canceled")
		}
		d = <-p.decision
	}
	if d != api.DecisionApprove {
		return nil, errStatus(http.StatusForbidden, "unlock denied")
	}
	return p.relayInputs(), nil
}

func (s *Server) pendingRoom(info api.PendingUnlock) error {
	unattested, node := 0, 0
	for _, p := range s.pending {
		switch {
		case !p.info.Attested:
			unattested++
		case p.info.Context.Node == info.Context.Node:
			node++
		}
	}
	switch {
	case len(s.pending) >= maxPending:
		return errStatus(http.StatusServiceUnavailable, "too many pending requests")
	case !info.Attested && unattested >= maxPending/2:
		return errStatus(http.StatusServiceUnavailable, "too many unattested pending requests")
	case info.Attested && node >= maxPendingNode:
		return errStatus(http.StatusServiceUnavailable, "too many pending requests for node %q", info.Context.Node)
	}
	return nil
}

func (s *Server) take(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pending[id]; !ok {
		return false
	}
	delete(s.pending, id)
	return true
}

func newID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) handlePending(w http.ResponseWriter, r *http.Request) {
	s.recMu.Lock()
	rec := s.record
	s.recMu.Unlock()
	var trust api.SignerSet
	if rec != nil {
		trust = rec.Signers
	}
	now := s.now()
	s.mu.Lock()
	out := make([]api.PendingUnlock, 0, len(s.pending))
	for _, p := range s.pending {
		out = append(out, p.view(trust, now))
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Received.Before(out[j].Received) })
	if err := writeJSON(w, out); err != nil {
		s.log.Warn("write pending list", "remote", r.RemoteAddr, "err", err)
	}
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	var sa api.SignedApproval
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxApproveBody))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		http.Error(w, fmt.Sprintf("approval larger than %d bytes", tooBig.Limit), http.StatusRequestEntityTooLarge)
		return
	}
	if err == nil {
		err = json.Unmarshal(b, &sa)
	}
	if err != nil {
		http.Error(w, "bad approval: "+err.Error(), http.StatusBadRequest)
		return
	}
	appr, err := decodeApproval(sa.Body)
	if err != nil {
		http.Error(w, "bad approval: "+err.Error(), http.StatusBadRequest)
		return
	}
	var valid map[string]api.SignerKey
	var errs []error
	rec, fresh := s.cachedRecord()
	if fresh {
		valid, errs = s.approvalSigners(rec.Signers, sa)
	}
	if !fresh || len(valid) == 0 {
		if rec, err = s.Refresh(r.Context()); err != nil {
			http.Error(w, "no verified record: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		valid, errs = s.approvalSigners(rec.Signers, sa)
	}
	if len(valid) == 0 {
		err = errors.Join(append([]error{errors.New("no valid signature from the signer set")}, errs...)...)
		s.log.Warn("approval refused", "remote", r.RemoteAddr, "id", appr.ID, "err", err)
		http.Error(w, "approval: "+err.Error(), http.StatusForbidden)
		return
	}
	if !s.now().Before(appr.Expires) {
		http.Error(w, "approval expired", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	p, ok := s.pending[appr.ID]
	if !ok {
		s.mu.Unlock()
		http.Error(w, "no pending request "+appr.ID, http.StatusNotFound)
		return
	}
	if appr.Cluster != p.info.Context.Cluster || appr.RequestHash != p.info.RequestHash {
		s.mu.Unlock()
		err = fmt.Errorf("approval names cluster %q and request %q, pending request %s has cluster %q and request %q", appr.Cluster, appr.RequestHash, appr.ID, p.info.Context.Cluster, p.info.RequestHash)
		s.log.Warn("approval refused", "remote", r.RemoteAddr, "id", appr.ID, "err", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	expires := appr.Expires
	if limit := p.info.Received.Add(s.opts.Hold); expires.After(limit) {
		expires = limit
	}
	if !s.now().Before(expires) {
		s.mu.Unlock()
		http.Error(w, "approval expired: the request's hold time has run out", http.StatusForbidden)
		return
	}
	replaced := false
	switch {
	case p.body == nil:
	case bytes.Equal(p.body, sa.Body):
	case !s.now().Before(p.expires):
		replaced = true
	default:
		s.mu.Unlock()
		http.Error(w, "approval body differs from the one already accepted for "+appr.ID, http.StatusConflict)
		return
	}
	inputs, dropped, err := p.mergeInputs(sa.Inputs)
	if err != nil {
		s.mu.Unlock()
		s.log.Warn("approval refused", "remote", r.RemoteAddr, "id", appr.ID, "err", err)
		writeError(w, err)
		return
	}
	p.inputs = inputs
	if p.body == nil || replaced {
		p.body, p.expires, p.signers = bytes.Clone(sa.Body), expires, map[string]api.SignerKey{}
	}
	for id, k := range valid {
		p.signers[id] = k
	}
	have, need := countSigners(p.signers, rec.Signers), rec.Signers.Threshold
	decided := have >= need
	if decided {
		delete(s.pending, appr.ID)
		p.decision <- appr.Decision
	}
	info := p.view(rec.Signers, s.now())
	s.mu.Unlock()
	if replaced {
		s.log.Info("expired approval body replaced", "id", appr.ID, "remote", r.RemoteAddr)
	}
	if len(dropped) > 0 {
		s.log.Warn("relayed inputs dropped for slots the request did not name", "id", appr.ID, "slots", dropped, "remote", r.RemoteAddr)
	}
	if !decided {
		s.log.Info("approval recorded", "id", appr.ID, "decision", appr.Decision, "signers", have, "threshold", need, "remote", r.RemoteAddr)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		if err := json.NewEncoder(w).Encode(info); err != nil {
			s.log.Warn("write approval response", "id", appr.ID, "remote", r.RemoteAddr, "err", err)
		}
		return
	}
	s.log.Info("recovery decided", "id", appr.ID, "decision", appr.Decision, "signers", have, "threshold", need, "remote", r.RemoteAddr)
	if err := writeJSON(w, info); err != nil {
		s.log.Warn("write approval response", "id", appr.ID, "remote", r.RemoteAddr, "err", err)
	}
}

func decodeApproval(body []byte) (*api.Approval, error) {
	var a api.Approval
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	if a.ID == "" {
		return nil, errors.New("approval has no id")
	}
	if a.Decision != api.DecisionApprove && a.Decision != api.DecisionDeny {
		return nil, fmt.Errorf("unknown decision %q", a.Decision)
	}
	return &a, nil
}

func (s *Server) approvalSigners(trust api.SignerSet, sa api.SignedApproval) (map[string]api.SignerKey, []error) {
	keys := map[string]api.SignerKey{}
	for _, k := range trust.Keys {
		keys[k.ID] = k
	}
	good := map[string]api.SignerKey{}
	var errs []error
	for _, sig := range sa.Signatures {
		k, ok := keys[sig.SignerID]
		if _, dup := good[sig.SignerID]; !ok || dup {
			continue
		}
		if err := s.opts.Records.VerifySignature(k, api.NamespaceApproval, sa.Body, sig.Sig); err != nil {
			errs = append(errs, err)
			continue
		}
		good[sig.SignerID] = k
	}
	return good, errs
}

func countSigners(signers map[string]api.SignerKey, trust api.SignerSet) int {
	return len(countedSigners(signers, trust))
}

func countedSigners(signers map[string]api.SignerKey, trust api.SignerSet) []string {
	seen := map[string]bool{}
	var ids []string
	for _, k := range trust.Keys {
		if got, ok := signers[k.ID]; ok && got == k && !seen[k.ID] {
			seen[k.ID] = true
			ids = append(ids, k.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

// mergeInputs returns the entry's inputs with in added, the latest per slot
// ID, and the slot IDs of inputs dropped because the attested request did not
// name them. Sealed stays opaque.
func (p *pending) mergeInputs(in []api.SealedInput) (map[string]api.SealedInput, []string, error) {
	if len(in) == 0 {
		return p.inputs, nil, nil
	}
	next := maps.Clone(p.inputs)
	if next == nil {
		next = map[string]api.SealedInput{}
	}
	var dropped []string
	for _, x := range in {
		if !slices.Contains(p.info.Context.Operator, x.SlotID) {
			dropped = append(dropped, x.SlotID)
			continue
		}
		next[x.SlotID] = x
	}
	if len(next) > maxInputs {
		return nil, nil, errStatus(http.StatusRequestEntityTooLarge, "more than %d relayed inputs for one request", maxInputs)
	}
	size := 0
	for _, x := range next {
		size += len(x.SlotID) + len(x.Sealed)
	}
	if size > maxInputBytes {
		return nil, nil, errStatus(http.StatusRequestEntityTooLarge, "relayed inputs for one request exceed %d bytes", maxInputBytes)
	}
	return next, dropped, nil
}

func (p *pending) relayInputs() []api.SealedInput {
	var out []api.SealedInput
	seen := map[string]bool{}
	for _, id := range p.info.Context.Operator {
		if x, ok := p.inputs[id]; ok && !seen[id] {
			seen[id] = true
			out = append(out, x)
		}
	}
	return out
}

// An expired body can no longer collect signatures and gets replaced by the
// next valid one, so the view leaves it out and clients sign a fresh body.
func (p *pending) view(trust api.SignerSet, now time.Time) api.PendingUnlock {
	info := p.info
	if p.body != nil && now.Before(p.expires) {
		info.Approval = bytes.Clone(p.body)
		info.Signers = countedSigners(p.signers, trust)
	}
	return info
}

func (s *Server) notify(info api.PendingUnlock) {
	ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.opts.Notify[0], s.opts.Notify[1:]...) //nolint:gosec // runs the notify command the operator configured
	cmd.Env = append(os.Environ(),
		"KANEBITSU_PENDING_ID="+info.ID,
		"KANEBITSU_CLUSTER="+envSafe(info.Context.Cluster),
		"KANEBITSU_NODE="+envSafe(info.Context.Node),
		"KANEBITSU_KEY="+envSafe(info.Context.KeyID),
		"KANEBITSU_SLOT="+envSafe(info.Context.SlotID),
		"KANEBITSU_ATTESTED="+strconv.FormatBool(info.Attested),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		s.log.Warn("notify command failed", "id", info.ID, "err", err, "output", tail(out, 500))
	}
	if s.onNotify != nil {
		s.onNotify(info.ID, err)
	}
}

func envSafe(v string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
}

func tail(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

func writeJSON(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(v)
}

func (s *Server) cachedRecord() (*api.Record, bool) {
	s.recMu.Lock()
	defer s.recMu.Unlock()
	return s.record, s.record != nil && s.now().Sub(s.recordAt) < recordMaxAge
}

func (s *Server) Refresh(ctx context.Context) (*api.Record, error) {
	s.recMu.Lock()
	seen := s.refreshes
	s.recMu.Unlock()
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	s.recMu.Lock()
	rec, err, joined := s.record, s.refreshErr, s.refreshes != seen
	s.recMu.Unlock()
	if joined {
		return rec, err
	}
	rec, err = s.refresh(context.WithoutCancel(ctx), rec)
	s.recMu.Lock()
	s.record, s.recordAt, s.refreshErr = rec, s.now(), err
	s.refreshes++
	s.recMu.Unlock()
	return rec, err
}

func (s *Server) refresh(ctx context.Context, cur *api.Record) (*api.Record, error) {
	chains, err := s.opts.Chain.Chains(ctx)
	if err != nil {
		s.log.Warn("fetch chain", "err", err)
	}
	sort.SliceStable(chains, func(i, j int) bool { return len(chains[i]) > len(chains[j]) })
	for _, c := range chains {
		if len(c) == 0 {
			continue
		}
		if cerr := s.checkCluster(c); cerr != nil {
			s.log.Warn("verify chain", "records", len(c), "err", cerr)
			continue
		}
		rec, verr := s.opts.Records.VerifyChain(s.opts.Bootstrap, c, chainGeneration{store: s.opts.Generation, chain: c})
		if errors.Is(verr, errFork) {
			s.log.Error("forked chain refused", "records", len(c), "err", verr)
			continue
		}
		if verr != nil {
			s.log.Warn("verify chain", "records", len(c), "err", verr)
			continue
		}
		if cur == nil || rec.Generation != cur.Generation {
			s.log.Info("record loaded", "cluster", rec.Cluster, "generation", rec.Generation)
		}
		return rec, nil
	}
	if cur == nil {
		if err == nil {
			err = errors.New("no chain verified")
		}
		return nil, err
	}
	return cur, nil
}

func (s *Server) checkCluster(chain []api.SignedRecord) error {
	for i, sr := range chain {
		var r struct {
			Cluster string `json:"cluster"`
		}
		if err := json.Unmarshal(sr.Body, &r); err != nil {
			return fmt.Errorf("record %d: %w", i+1, err)
		}
		if r.Cluster != s.opts.Cluster {
			return fmt.Errorf("record %d is for cluster %q, this webhook serves %q", i+1, r.Cluster, s.opts.Cluster)
		}
	}
	return nil
}
