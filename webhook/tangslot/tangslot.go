package tangslot

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-jose/go-jose/v4"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
	"github.com/patrickdk77/kanebitsu/webhook/internal/tang"
)

type Config struct {
	HTTPClient *http.Client
	Attester   api.Attester
	Wait       time.Duration
	Servers    []ServerTLS
}

// ServerTLS holds one webhook's client TLS settings. URL is matched on
// scheme, host and port.
type ServerTLS struct {
	URL              string `json:"url"`
	CA               string `json:"ca,omitempty"`
	ServerCertSHA256 string `json:"serverCertSHA256,omitempty"`
	Cert             string `json:"cert,omitempty"`
	Key              string `json:"key,omitempty"`
}

const (
	versionClassical byte = 1
	versionHybrid    byte = 2

	DefaultWait  = 11 * time.Minute
	fetchTimeout = 30 * time.Second
	maxBody      = 1 << 20
	keySize      = 32

	AttestTPM  = "tpm"
	AttestNone = "none"

	schemeHTTPS = "https"
)

var errNotFound = errors.New("not found")

type slot struct {
	client *http.Client
	att    api.Attester
	wait   time.Duration
}

// New returns a slot whose every call fails with the error NewSlot would
// return when cfg.Servers cannot be loaded.
func New(cfg Config) api.Slot {
	s, err := NewSlot(cfg)
	if err != nil {
		return brokenSlot{err}
	}
	return s
}

func NewSlot(cfg Config) (api.Slot, error) {
	c, err := cfg.Client()
	if err != nil {
		return nil, err
	}
	s := &slot{client: c, att: cfg.Attester, wait: cfg.Wait}
	if s.wait <= 0 {
		s.wait = DefaultWait
	}
	return s, nil
}

type brokenSlot struct{ err error }

func (b brokenSlot) Type() string { return api.SlotTypeTang }

func (b brokenSlot) Wrap(context.Context, api.SlotRequest, []byte, *api.OperatorInput) ([]byte, error) {
	return nil, b.err
}

func (b brokenSlot) Unwrap(context.Context, api.SlotRequest, []byte, *api.OperatorInput) ([]byte, error) {
	return nil, b.err
}

func (s *slot) Type() string { return api.SlotTypeTang }

// Client returns an HTTP client that uses each server's settings from
// c.Servers and, for any other server, c.HTTPClient's own TLS config, whose
// RootCAs stand in for the system roots when set. Every link gets TLS 1.3
// with the hybrid ML-KEM groups only. A transport other than *http.Transport
// is used unchanged, and then c.Servers must be empty.
func (c Config) Client() (*http.Client, error) {
	base := c.HTTPClient
	if base == nil {
		base = &http.Client{}
	}
	out := *base
	var tr *http.Transport
	switch t := base.Transport.(type) {
	case nil:
		tr = http.DefaultTransport.(*http.Transport).Clone()
	case *http.Transport:
		tr = t.Clone()
	default:
		if len(c.Servers) > 0 {
			return nil, errors.New("tang servers: TLS settings need an *http.Transport in the HTTP client")
		}
		return &out, nil
	}
	def := tr.Clone()
	def.TLSClientConfig = hybridOnly(def.TLSClientConfig)
	rt := &router{def: def, byHost: map[string]http.RoundTripper{}}
	seen := map[string]bool{}
	for _, srv := range c.Servers {
		key, err := serverKey(srv.URL)
		if err != nil {
			return nil, err
		}
		if seen[key] {
			return nil, fmt.Errorf("tang servers: %s is listed twice", key)
		}
		seen[key] = true
		if !strings.HasPrefix(key, "https://") {
			if srv.CA != "" || srv.ServerCertSHA256 != "" || srv.Cert != "" || srv.Key != "" {
				return nil, fmt.Errorf("tang server %s: TLS settings need an https url", srv.URL)
			}
			continue
		}
		tc, err := srv.TLSConfig(tr.TLSClientConfig)
		if err != nil {
			return nil, err
		}
		t := tr.Clone()
		t.TLSClientConfig = tc
		rt.byHost[key] = t
	}
	out.Transport = rt
	return &out, nil
}

type router struct {
	def    http.RoundTripper
	byHost map[string]http.RoundTripper
}

func (r *router) RoundTrip(req *http.Request) (*http.Response, error) {
	if t, ok := r.byHost[hostKey(req.URL)]; ok {
		return t.RoundTrip(req)
	}
	return r.def.RoundTrip(req)
}

func serverKey(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("tang server url %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != schemeHTTPS {
		return "", fmt.Errorf("tang server url %q: scheme must be http or https", raw)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("tang server url %q has no host", raw)
	}
	return hostKey(u), nil
}

func hostKey(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		port = "80"
		if scheme == schemeHTTPS {
			port = "443"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// TLSConfig builds the client TLS config for this server on top of base,
// which may be nil. With ca or serverCertSHA256 set the server must present
// ML-DSA certificates. With neither, base's roots and the host name decide
// and a classical certificate passes. A client certificate must be ML-DSA.
func (s ServerTLS) TLSConfig(base *tls.Config) (*tls.Config, error) {
	c := &tls.Config{}
	if base != nil {
		c = base.Clone()
	}
	c.Certificates, c.GetClientCertificate = nil, nil
	if s.Cert != "" || s.Key != "" || s.CA != "" {
		f, err := pqtls.ClientConfig(pqtls.Files{Cert: s.Cert, Key: s.Key, CA: s.CA}, "")
		if err != nil {
			return nil, fmt.Errorf("tang server %s: %w", s.URL, err)
		}
		c.Certificates = f.Certificates
		if s.CA != "" {
			c.RootCAs = f.RootCAs
		}
	}
	if s.CA == "" && s.ServerCertSHA256 == "" {
		return hybridOnly(c), nil
	}
	var pin []byte
	if s.ServerCertSHA256 != "" {
		var err error
		if pin, err = ParsePin(s.ServerCertSHA256); err != nil {
			return nil, fmt.Errorf("tang server %s: %w", s.URL, err)
		}
	}
	c.InsecureSkipVerify = s.CA == "" //nolint:gosec // pin-only TLS has no CA to verify against; VerifyConnection checks the pin
	c = pqtls.Apply(c)
	if pin != nil {
		next := c.VerifyConnection
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if err := next(cs); err != nil {
				return err
			}
			return checkPin(cs, pin, time.Now())
		}
	}
	return c, nil
}

func ParsePin(v string) ([]byte, error) {
	h := v
	if _, after, ok := strings.Cut(h, "="); ok {
		h = after
	}
	h = strings.Map(func(r rune) rune {
		if r == ':' || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, h)
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("serverCertSHA256 %q is not a hex SHA-256 value", v)
	}
	return b, nil
}

func checkPin(cs tls.ConnectionState, pin []byte, now time.Time) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("tang: server sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	if sum := sha256.Sum256(leaf.Raw); !bytes.Equal(sum[:], pin) {
		return fmt.Errorf("tang: server certificate SHA-256 %x does not match the pinned %x", sum, pin)
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("tang: pinned server certificate is valid from %s to %s", leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

func hybridOnly(c *tls.Config) *tls.Config {
	if c == nil {
		c = &tls.Config{}
	}
	c.MinVersion = tls.VersionTLS13
	c.MaxVersion = tls.VersionTLS13
	c.CurvePreferences = slices.Clone(pqtls.Curves)
	return c
}

type clevisTang struct {
	URL string          `json:"url"`
	Adv json.RawMessage `json:"adv"`
}

type clevisHeader struct {
	Pin  string     `json:"pin"`
	Tang clevisTang `json:"tang"`
}

type hybridHeader struct {
	KEM   string `json:"kem"`
	KEMCT string `json:"kemct"`
}

type protectedHeader struct {
	Alg       string          `json:"alg"`
	Enc       string          `json:"enc"`
	Kid       string          `json:"kid"`
	Epk       json.RawMessage `json:"epk"`
	Apu       string          `json:"apu"`
	Apv       string          `json:"apv"`
	Clevis    clevisHeader    `json:"clevis"`
	Kanebitsu *hybridHeader   `json:"kanebitsu"`
}

type params struct {
	base   string
	thp    string
	kem    string
	attest string
}

func parseParams(p map[string]string) (*params, error) {
	base, err := BaseURL(p["url"])
	if err != nil {
		return nil, err
	}
	mode, err := attestMode(p)
	if err != nil {
		return nil, err
	}
	out := &params{base: base, thp: p["thp"], kem: p["kem"], attest: mode}
	if out.kem != "" && !strings.HasPrefix(base, "https://") {
		return nil, errors.New("tang slot: a kem pin needs an https url, because the server returns the ML-KEM secret over TLS")
	}
	return out, nil
}

func (s *slot) Wrap(ctx context.Context, req api.SlotRequest, secret []byte, op *api.OperatorInput) ([]byte, error) {
	p, err := parseParams(req.Params)
	if err != nil {
		return nil, err
	}
	if p.thp == "" {
		return nil, errors.New("tang slot needs a thp param naming the advertisement signing key")
	}
	adv, err := fetchAdv(ctx, s.client, p.base, p.thp)
	if err != nil {
		return nil, err
	}
	if !adv.SignedBy(p.thp) {
		return nil, fmt.Errorf("tang advertisement from %s is not signed by trusted key %s", p.base, p.thp)
	}
	if len(adv.Exchange) == 0 {
		return nil, fmt.Errorf("tang advertisement from %s has no exchange key", p.base)
	}
	exch := adv.Exchange[0]
	pub, err := exch.Public()
	if err != nil {
		return nil, err
	}
	kid, err := exch.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	aad := req.AAD()
	if len(aad) > 0xffff {
		return nil, errors.New("tang slot: AAD too long")
	}
	opts := (&jose.EncrypterOptions{}).WithHeader("clevis", clevisHeader{Pin: "tang", Tang: clevisTang{URL: p.base, Adv: adv.Payload}})
	version := versionClassical
	rcpt := jose.Recipient{Algorithm: jose.ECDH_ES, Key: pub, KeyID: kid}
	if p.kem != "" {
		version = versionHybrid
		if rcpt, err = s.hybridRecipient(ctx, p, pub, kid, opts); err != nil {
			return nil, err
		}
	}
	enc, err := jose.NewEncrypter(jose.A256GCM, rcpt, opts)
	if err != nil {
		return nil, err
	}
	framed, err := frame(aad, secret)
	if err != nil {
		return nil, err
	}
	obj, err := enc.Encrypt(framed)
	if err != nil {
		return nil, err
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		return nil, err
	}
	return append([]byte{version}, compact...), nil
}

// hybridRecipient does the ECDH-ES half itself, so the JWE uses "dir" with
// HKDF(tang_key || mlkem_shared) and carries epk and the ML-KEM ciphertext
// as protected headers.
func (s *slot) hybridRecipient(ctx context.Context, p *params, server *ecdsa.PublicKey, kid string, opts *jose.EncrypterOptions) (jose.Recipient, error) {
	ek, err := fetchKEM(ctx, s.client, p.base)
	if err != nil {
		return jose.Recipient{}, err
	}
	if got := tang.KEMThumbprint(ek); got != p.kem {
		return jose.Recipient{}, fmt.Errorf("tang ML-KEM key from %s has thumbprint %s, slot pins %s", p.base, got, p.kem)
	}
	shared, ct := ek.Encapsulate()
	srv, err := server.ECDH()
	if err != nil {
		return jose.Recipient{}, err
	}
	eph, err := ecdh.P521().GenerateKey(rand.Reader)
	if err != nil {
		return jose.Recipient{}, err
	}
	z, err := eph.ECDH(srv)
	if err != nil {
		return jose.Recipient{}, err
	}
	ephPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P521(), eph.PublicKey().Bytes())
	if err != nil {
		return jose.Recipient{}, err
	}
	epk, err := tang.PublicJWK(ephPub, "")
	if err != nil {
		return jose.Recipient{}, err
	}
	ecdhKey, err := tang.DeriveECDHES(z, string(jose.A256GCM), nil, nil, keySize)
	if err != nil {
		return jose.Recipient{}, err
	}
	key, err := tang.HybridKey(ecdhKey, shared)
	if err != nil {
		return jose.Recipient{}, err
	}
	opts.WithHeader("epk", json.RawMessage(epk))
	opts.WithHeader("kanebitsu", hybridHeader{KEM: p.kem, KEMCT: base64.RawURLEncoding.EncodeToString(ct)})
	return jose.Recipient{Algorithm: jose.DIRECT, Key: key, KeyID: kid}, nil
}

func (s *slot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	p, err := parseParams(req.Params)
	if err != nil {
		return nil, err
	}
	if p.attest == AttestTPM && s.att == nil {
		return nil, errors.New("tang slot with attest=tpm needs an attester")
	}
	if len(wrapped) < 2 {
		return nil, errors.New("tang slot: wrapped data too short")
	}
	version, compact := wrapped[0], string(wrapped[1:])
	alg := jose.ECDH_ES
	switch {
	case version == versionClassical && p.kem == "":
	case version == versionHybrid && p.kem != "":
		alg = jose.DIRECT
	case version == versionClassical || version == versionHybrid:
		return nil, fmt.Errorf("tang slot: wrapped version %d does not match the kem param %q", version, p.kem)
	default:
		return nil, fmt.Errorf("tang slot: unknown wrapped version %d", version)
	}
	obj, err := jose.ParseEncryptedCompact(compact, []jose.KeyAlgorithm{alg}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		return nil, fmt.Errorf("tang slot: %w", err)
	}
	hdr, err := parseProtected(compact, alg)
	if err != nil {
		return nil, err
	}
	var kemHeader string
	if version == versionHybrid {
		if hdr.Kanebitsu == nil || hdr.Kanebitsu.KEM != p.kem {
			return nil, errors.New("tang slot: wrapped kem thumbprint does not match the kem param")
		}
		ct, derr := base64.RawURLEncoding.DecodeString(hdr.Kanebitsu.KEMCT)
		if derr != nil || len(ct) != mlkem.CiphertextSize768 {
			return nil, errors.New("tang slot: bad ML-KEM ciphertext")
		}
		kemHeader = tang.FormatKEMHeader(p.kem, ct)
	}
	epkKey, err := tang.ParseKey(hdr.Epk)
	if err != nil {
		return nil, fmt.Errorf("tang slot: epk: %w", err)
	}
	epk, err := epkKey.Public()
	if err != nil {
		return nil, fmt.Errorf("tang slot: epk: %w", err)
	}
	advKeys, err := tang.ParseKeySet(hdr.Clevis.Tang.Adv)
	if err != nil {
		return nil, fmt.Errorf("tang slot: %w", err)
	}
	var server *tang.Key
	for _, k := range advKeys {
		if k.HasOp(tang.OpDeriveKey) && k.MatchThumbprint(hdr.Kid) {
			server = k
			break
		}
	}
	if server == nil {
		return nil, fmt.Errorf("tang slot: exchange key %s is not in the stored advertisement", hdr.Kid)
	}
	serverPub, err := server.Public()
	if err != nil {
		return nil, err
	}
	apu, err := base64.RawURLEncoding.DecodeString(hdr.Apu)
	if err != nil {
		return nil, fmt.Errorf("tang slot: apu: %w", err)
	}
	apv, err := base64.RawURLEncoding.DecodeString(hdr.Apv)
	if err != nil {
		return nil, fmt.Errorf("tang slot: apv: %w", err)
	}

	xfr, t, err := tang.Blind(epk)
	if err != nil {
		return nil, err
	}
	body, err := tang.PublicJWK(xfr, tang.AlgExchange, tang.OpDeriveKey)
	if err != nil {
		return nil, err
	}
	respBody, respHdr, err := s.recover(ctx, p, hdr.Kid, body, kemHeader, req)
	if err != nil {
		return nil, err
	}
	respKey, err := tang.ParseKey(respBody)
	if err != nil {
		return nil, fmt.Errorf("tang recovery response: %w", err)
	}
	respPub, err := respKey.Public()
	if err != nil {
		return nil, fmt.Errorf("tang recovery response: %w", err)
	}
	z, err := tang.Unblind(respPub, serverPub, t)
	if err != nil {
		return nil, err
	}
	key, err := tang.DeriveECDHES(z, hdr.Enc, apu, apv, keySize)
	if err != nil {
		return nil, err
	}
	var pt []byte
	if version == versionHybrid {
		shared, serr := base64.RawURLEncoding.DecodeString(respHdr.Get(api.WebhookHeaderKEM))
		if serr != nil || len(shared) != mlkem.SharedKeySize {
			return nil, fmt.Errorf("tang slot: %s returned no ML-KEM secret", p.base)
		}
		if key, serr = tang.HybridKey(key, shared); serr != nil {
			return nil, serr
		}
		pt, serr = obj.Decrypt(key)
		if serr != nil {
			return nil, fmt.Errorf("tang slot: %w", serr)
		}
	} else if pt, err = obj.Decrypt(cekKey(key)); err != nil {
		return nil, fmt.Errorf("tang slot: %w", err)
	}
	return unframe(pt, req.AAD())
}

func parseProtected(compact string, alg jose.KeyAlgorithm) (*protectedHeader, error) {
	seg, _, _ := strings.Cut(compact, ".")
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return nil, fmt.Errorf("tang slot: protected header: %w", err)
	}
	var h protectedHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("tang slot: protected header: %w", err)
	}
	if h.Alg != string(alg) || h.Enc != string(jose.A256GCM) {
		return nil, fmt.Errorf("tang slot: unsupported JWE alg %q enc %q", h.Alg, h.Enc)
	}
	if h.Kid == "" || len(h.Epk) == 0 {
		return nil, errors.New("tang slot: JWE header lacks kid or epk")
	}
	return &h, nil
}

type cekKey []byte

func (k cekKey) DecryptKey(encryptedKey []byte, _ jose.Header) ([]byte, error) {
	if len(encryptedKey) != 0 {
		return nil, errors.New("ECDH-ES JWE carries an encrypted key")
	}
	return k, nil
}

type relayKey struct{}

type relay struct {
	operator []string
	deliver  func(requestHash string, inputs []api.SealedInput)
}

// WithRelay returns a context under which a tang Unwrap names
// operatorSlotIDs in its unlock context and, on an approval response,
// passes the inputs from the X-Kanebitsu-Inputs header to deliver before
// it returns. requestHash is RequestHash of the request that node sent.
func WithRelay(ctx context.Context, operatorSlotIDs []string, deliver func(requestHash string, inputs []api.SealedInput)) context.Context {
	return context.WithValue(ctx, relayKey{}, &relay{operator: slices.Clone(operatorSlotIDs), deliver: deliver})
}

// RequestHash is the hex SHA-256 of the exact X-Kanebitsu-Unlock header
// value followed by the recovery request body, the value the webhook shows
// in api.PendingUnlock.RequestHash. unlock is empty for an unattested request.
func RequestHash(unlock string, body []byte) string {
	return tang.RequestHash(unlock, body)
}

func (s *slot) recover(ctx context.Context, p *params, kid string, body []byte, kemHeader string, req api.SlotRequest) ([]byte, http.Header, error) {
	rl, _ := ctx.Value(relayKey{}).(*relay)
	ctx, cancel := context.WithTimeout(ctx, s.wait)
	defer cancel()
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base+"/rec/"+url.PathEscape(kid), bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	hreq.Header.Set("Content-Type", tang.ContentTypeJWK)
	if kemHeader != "" {
		hreq.Header.Set(api.WebhookHeaderKEM, kemHeader)
	}
	var unlock string
	if p.attest == AttestTPM {
		nonce, cerr := challenge(ctx, s.client, p.base)
		if cerr != nil {
			return nil, nil, cerr
		}
		uc := api.UnlockContext{Cluster: req.Cluster, Node: s.att.Node(), KeyID: req.KeyID, SlotID: req.SlotID}
		if rl != nil {
			uc.Operator = rl.operator
		}
		ucJSON, cerr := json.Marshal(uc)
		if cerr != nil {
			return nil, nil, cerr
		}
		unlock = base64.StdEncoding.EncodeToString(ucJSON)
		att, cerr := s.att.Attest(ctx, AttestationData(nonce, unlock, body))
		if cerr != nil {
			return nil, nil, fmt.Errorf("tang slot: attest: %w", cerr)
		}
		attJSON, cerr := json.Marshal(att)
		if cerr != nil {
			return nil, nil, cerr
		}
		hreq.Header.Set(api.WebhookHeaderNonce, base64.StdEncoding.EncodeToString(nonce))
		hreq.Header.Set(api.WebhookHeaderUnlock, unlock)
		hreq.Header.Set(api.WebhookHeaderAttest, base64.StdEncoding.EncodeToString(attJSON))
	}
	out, hdr, err := do(s.client, hreq)
	if err != nil || rl == nil || rl.deliver == nil {
		return out, hdr, err
	}
	if h := hdr.Get(api.WebhookHeaderInputs); h != "" {
		inputs, err := tang.ParseInputsHeader(h)
		if err != nil {
			return nil, nil, fmt.Errorf("tang slot: bad %s header from %s: %w", api.WebhookHeaderInputs, p.base, err)
		}
		rl.deliver(tang.RequestHash(unlock, body), inputs)
	}
	return out, hdr, nil
}

func AttestationData(nonce []byte, unlock string, body []byte) []byte {
	h := sha256.New()
	h.Write(nonce)
	h.Write([]byte(unlock))
	h.Write(body)
	return h.Sum(nil)
}

func get(ctx context.Context, client *http.Client, method, u string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	b, _, err := do(client, req)
	return b, err
}

func challenge(ctx context.Context, client *http.Client, base string) ([]byte, error) {
	b, err := get(ctx, client, http.MethodPost, base+api.WebhookPathChallenge)
	if err != nil {
		return nil, err
	}
	var cr api.ChallengeResponse
	if err := json.Unmarshal(b, &cr); err != nil {
		return nil, fmt.Errorf("tang challenge: %w", err)
	}
	if len(cr.Nonce) == 0 {
		return nil, errors.New("tang challenge: empty nonce")
	}
	return cr.Nonce, nil
}

func fetchAdv(ctx context.Context, client *http.Client, base, thp string) (*tang.Advertisement, error) {
	u := base + "/adv"
	if thp != "" {
		u += "/" + url.PathEscape(thp)
	}
	b, err := get(ctx, client, http.MethodGet, u)
	if err != nil {
		return nil, err
	}
	return tang.ParseAdvertisement(b)
}

func fetchKEM(ctx context.Context, client *http.Client, base string) (*mlkem.EncapsulationKey768, error) {
	b, err := get(ctx, client, http.MethodGet, base+api.WebhookPathKEM)
	if err != nil {
		return nil, err
	}
	return tang.ParseKEMPublic(b)
}

func do(client *http.Client, req *http.Request) (_ []byte, _ http.Header, err error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", api.ErrUnavailable, err)
	}
	defer func() {
		err = errors.Join(err, resp.Body.Close())
	}()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	where := req.Method + " " + req.URL.Redacted()
	switch {
	case resp.StatusCode == http.StatusOK:
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %s: %w", api.ErrUnavailable, where, err)
		}
		return b, resp.Header, nil
	case resp.StatusCode == http.StatusForbidden:
		return nil, nil, fmt.Errorf("%w: %s: %s", api.ErrDenied, where, message(b))
	case resp.StatusCode >= 500:
		return nil, nil, fmt.Errorf("%w: %s: %s %s", api.ErrUnavailable, where, resp.Status, message(b))
	case resp.StatusCode == http.StatusNotFound:
		return nil, nil, fmt.Errorf("%w: %s: %s %s", errNotFound, where, resp.Status, message(b))
	default:
		return nil, nil, fmt.Errorf("%s: %s %s", where, resp.Status, message(b))
	}
}

func message(b []byte) string {
	const max = 200
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func frame(aad, secret []byte) ([]byte, error) {
	n := len(aad)
	if n > math.MaxUint16 {
		return nil, errors.New("tang slot: AAD too long")
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(n))
	out = append(out, aad...)
	return append(out, secret...), nil
}

func unframe(pt, aad []byte) ([]byte, error) {
	if len(pt) < 2 {
		return nil, errors.New("tang slot: plaintext too short")
	}
	n := int(binary.BigEndian.Uint16(pt))
	if len(pt) < 2+n || !bytes.Equal(pt[2:2+n], aad) {
		return nil, errors.New("tang slot: AAD mismatch")
	}
	return append([]byte(nil), pt[2+n:]...), nil
}

func attestMode(params map[string]string) (string, error) {
	switch m := params["attest"]; m {
	case "", AttestTPM:
		return AttestTPM, nil
	case AttestNone:
		return AttestNone, nil
	default:
		return "", fmt.Errorf("tang slot: unknown attest mode %q", m)
	}
}

func BaseURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("tang slot needs a url param")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("tang url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != schemeHTTPS {
		return "", fmt.Errorf("tang url %q: scheme must be http or https", raw)
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func Thumbprints(ctx context.Context, url string, client *http.Client) ([]string, error) {
	return Config{HTTPClient: client}.Thumbprints(ctx, url)
}

// KEMThumbprint returns the value for a tang slot's kem param, or "" when
// the server has no ML-KEM key (a stock Tang server).
func KEMThumbprint(ctx context.Context, url string, client *http.Client) (string, error) {
	return Config{HTTPClient: client}.KEMThumbprint(ctx, url)
}

func (c Config) Thumbprints(ctx context.Context, url string) ([]string, error) {
	base, err := BaseURL(url)
	if err != nil {
		return nil, err
	}
	client, err := c.Client()
	if err != nil {
		return nil, err
	}
	adv, err := fetchAdv(ctx, client, base, "")
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(adv.Verify))
	for _, k := range adv.Verify {
		t, err := k.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func (c Config) KEMThumbprint(ctx context.Context, url string) (string, error) {
	base, err := BaseURL(url)
	if err != nil {
		return "", err
	}
	client, err := c.Client()
	if err != nil {
		return "", err
	}
	ek, err := fetchKEM(ctx, client, base)
	if errors.Is(err, errNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return tang.KEMThumbprint(ek), nil
}
