package source

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/patrickdk77/kanebitsu/pqtls"
)

const (
	PathSnapshot = "/v1/snapshot"
	PathUpdate   = "/v1/update"

	maxPeerBody = 256 << 20
)

var peerUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}

func loadTLS(certFile, keyFile, caFile string, peerNames []string) (server, client *tls.Config, err error) {
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, nil, errors.New("source: peers need TLSCertFile, TLSKeyFile and TLSCAFile")
	}
	files := pqtls.Files{Cert: certFile, Key: keyFile, CA: caFile}
	server, err = pqtls.ServerConfig(files, tls.RequireAnyClientCert)
	if err != nil {
		return nil, nil, fmt.Errorf("source: peer TLS: %w", err)
	}
	client, err = pqtls.ClientConfig(files, "")
	if err != nil {
		return nil, nil, fmt.Errorf("source: peer TLS: %w", err)
	}
	client.InsecureSkipVerify = true //nolint:gosec // peers dial pod IPs their certificates do not name; verifyPeerChain checks the chain and CN
	verifyPeerChain(server, server.ClientCAs, peerNames)
	verifyPeerChain(client, client.RootCAs, peerNames)
	return server, client, nil
}

// Peers dial pod IPs that are not in their certificates, so crypto/tls does not
// verify either side. A peer's certificate must chain to the CA, allow both
// serverAuth and clientAuth, and carry a common name from names. The pqtls
// check runs over the verified chain.
func verifyPeerChain(c *tls.Config, pool *x509.CertPool, names []string) {
	check := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("peer sent no certificate")
		}
		leaf := cs.PeerCertificates[0]
		opts := x509.VerifyOptions{
			Roots:         pool,
			Intermediates: x509.NewCertPool(),
		}
		for _, c := range cs.PeerCertificates[1:] {
			opts.Intermediates.AddCert(c)
		}
		var chains [][]*x509.Certificate
		for _, usage := range peerUsages {
			opts.KeyUsages = []x509.ExtKeyUsage{usage}
			vc, err := leaf.Verify(opts)
			if err != nil {
				return err
			}
			if chains == nil {
				chains = vc
			}
		}
		cs.VerifiedChains = chains
		if err := check(cs); err != nil {
			return err
		}
		return checkPeerIdentity(leaf, names)
	}
}

// checkPeerIdentity wants both usages listed on the leaf, because x509 lets a
// leaf without extended key usages, or with anyExtendedKeyUsage, pass for any
// usage.
func checkPeerIdentity(leaf *x509.Certificate, names []string) error {
	for _, u := range peerUsages {
		if !slices.Contains(leaf.ExtKeyUsage, u) {
			return fmt.Errorf("peer certificate %q must list both serverAuth and clientAuth extended key usages", leaf.Subject.CommonName)
		}
	}
	if !slices.Contains(names, leaf.Subject.CommonName) {
		return fmt.Errorf("peer certificate common name %q is not in the peer names %q", leaf.Subject.CommonName, names)
	}
	return nil
}

func newPeerClient(tlsConf *tls.Config) *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig:     tlsConf,
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}}
}

func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PathSnapshot, a.handleSnapshot)
	mux.HandleFunc("POST "+PathUpdate, a.handleUpdate)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *Agent) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(a.snapshot()); err != nil {
		a.log.Warn("write snapshot", "peer", r.RemoteAddr, "err", err)
	}
}

func (a *Agent) handleUpdate(w http.ResponseWriter, r *http.Request) {
	var u Update
	if err := json.NewDecoder(io.LimitReader(r.Body, maxPeerBody)).Decode(&u); err != nil {
		http.Error(w, "bad update: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := validUpdate(u); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a.apply(u)
	w.WriteHeader(http.StatusNoContent)
}

func validUpdate(u Update) error {
	for _, e := range u.Entries {
		if e.Provider == "" || e.ID == "" {
			return errors.New("entry without provider or id")
		}
	}
	for _, c := range u.Confirmations {
		if c.Provider == "" || c.ID == "" {
			return errors.New("confirmation without provider or id")
		}
	}
	for _, d := range u.Decisions {
		if d.Provider == "" || d.ID == "" || d.Principal == "" {
			return errors.New("decision without provider, id or principal")
		}
	}
	return nil
}

// broadcast sends u to every other peer in parallel and returns at once.
// Failures are logged and dropped.
func (a *Agent) broadcast(u Update) {
	if a.client == nil {
		return
	}
	peers := a.peers.others()
	if len(peers) == 0 {
		return
	}
	body, err := json.Marshal(u)
	if err != nil {
		a.log.Error("encode peer update", "err", err)
		return
	}
	for _, p := range peers {
		a.sending.Add(1)
		go func() {
			defer a.sending.Done()
			ctx, cancel := context.WithTimeout(a.ctx, a.cfg.PeerTimeout)
			defer cancel()
			if err := a.postUpdate(ctx, p.addr, body); err != nil {
				a.log.Warn("peer update dropped", "peer", p.addr, "node", p.node, "err", err)
			}
		}()
	}
}

func (a *Agent) postUpdate(ctx context.Context, addr string, body []byte) (err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+PathUpdate, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, resp.Body.Close())
	}()
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return errors.Join(fmt.Errorf("status %s", resp.Status), err)
	}
	return err
}

func (a *Agent) fetchSnapshot(ctx context.Context, addr string) (_ Snapshot, err error) {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.SnapshotTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+PathSnapshot, nil)
	if err != nil {
		return Snapshot{}, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return Snapshot{}, err
	}
	defer func() {
		err = errors.Join(err, resp.Body.Close())
	}()
	if resp.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("status %s", resp.Status)
	}
	var s Snapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxPeerBody)).Decode(&s); err != nil {
		return Snapshot{}, err
	}
	if err := validUpdate(Update{Entries: s.Entries, Decisions: s.Decisions}); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

// copySnapshot merges the snapshot of the first peer that answers.
func (a *Agent) copySnapshot(ctx context.Context) bool {
	for _, p := range a.peers.others() {
		s, err := a.fetchSnapshot(ctx, p.addr)
		if err != nil {
			a.log.Warn("peer snapshot failed", "peer", p.addr, "node", p.node, "err", err)
			if ctx.Err() != nil {
				return false
			}
			continue
		}
		a.apply(Update{Entries: s.Entries, Decisions: s.Decisions})
		a.log.Info("copied peer snapshot", "peer", p.addr, "node", p.node, "entries", len(s.Entries), "decisions", len(s.Decisions))
		return true
	}
	return false
}
