package kmsplugin

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

type httpError struct {
	code int
	msg  string
}

func (e *httpError) Error() string { return e.msg }

func errorf(code int, format string, args ...any) error {
	return &httpError{code: code, msg: fmt.Sprintf(format, args...)}
}

const maxRequestBytes = 1 << 20

const (
	accessAdmin = iota
	accessPeer
)

// ServeAdmin serves the admin API on ln until the plugin closes. With local
// set, every request is allowed, because the listener already checked the
// peer UID. Otherwise ln must be a TLS listener that requires client
// certificates, and the certificate common name decides access.
func (p *Plugin) ServeAdmin(ln net.Listener, local bool) error {
	s := &http.Server{
		Handler:           p.AdminHandler(local),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if !p.trackHTTP(s) {
		return ln.Close()
	}
	if err := s.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (p *Plugin) AdminHandler(local bool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET "+api.AdminPathStatus, p.guard(local, accessAdmin, p.handleStatus))
	mux.Handle("POST "+api.AdminPathUnlock, p.guard(local, accessAdmin, p.handleUnlock))
	mux.Handle("GET "+api.AdminPathChain, p.guard(local, accessPeer, p.handleGetChain))
	mux.Handle("POST "+api.AdminPathChain, p.guard(local, accessPeer, p.handlePushChain))
	mux.Handle("GET "+api.AdminPathNodeInfo, p.guard(local, accessAdmin, p.handleNodeInfo))
	mux.Handle("POST "+api.AdminPathPropose, p.guard(local, accessAdmin, p.handlePropose))
	return mux
}

func clientCN(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	return r.TLS.VerifiedChains[0][0].Subject.CommonName
}

func (p *Plugin) guard(local bool, access int, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !local {
			cn := clientCN(r)
			ok := cn != "" && (slices.Contains(p.cfg.AdminNames, cn) ||
				access == accessPeer && slices.Contains(p.cfg.PeerNames, cn))
			if !ok {
				p.log.Warn("refused admin request", "cn", cn, "method", r.Method, "path", r.URL.Path, "remote", r.RemoteAddr)
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		h(w, r)
	})
}

func (p *Plugin) writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		p.log.Warn("write admin response", "path", r.URL.Path, "remote", r.RemoteAddr, "error", err)
	}
}

func writeError(w http.ResponseWriter, err error) {
	var he *httpError
	if errors.As(err, &he) {
		http.Error(w, he.msg, he.code)
		return
	}
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		return errorf(http.StatusBadRequest, "decode request: %v", err)
	}
	return nil
}

func (p *Plugin) handleStatus(w http.ResponseWriter, r *http.Request) {
	p.writeJSON(w, r, p.Status())
}

func (p *Plugin) handleUnlock(w http.ResponseWriter, r *http.Request) {
	var req api.UnlockRequest
	if err := decodeBody(w, r, maxRequestBytes, &req); err != nil {
		writeError(w, err)
		return
	}
	st, err := p.Unlock(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	p.writeJSON(w, r, api.UnlockResponse{Status: st})
}

func (p *Plugin) handleGetChain(w http.ResponseWriter, r *http.Request) {
	p.mu.RLock()
	var chain []api.SignedRecord
	if p.record != nil {
		chain = slices.Clone(p.chain)
	}
	p.mu.RUnlock()
	if chain == nil {
		chain = []api.SignedRecord{}
	}
	p.writeJSON(w, r, api.ChainResponse{Chain: chain})
}

func (p *Plugin) handlePushChain(w http.ResponseWriter, r *http.Request) {
	var push api.ChainPush
	if err := decodeBody(w, r, maxChainBytes, &push); err != nil {
		writeError(w, err)
		return
	}
	if _, err := p.Push(push.Records); err != nil {
		p.log.Warn("refused chain push", "cn", clientCN(r), "error", err)
		writeError(w, err)
		return
	}
	p.writeJSON(w, r, p.Status())
}

func (p *Plugin) handleNodeInfo(w http.ResponseWriter, r *http.Request) {
	if p.node == nil {
		http.Error(w, "this node has no TPM", http.StatusServiceUnavailable)
		return
	}
	ni, err := p.node.NodeInfo()
	if err != nil {
		http.Error(w, "node info: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	p.writeJSON(w, r, ni)
}

func (p *Plugin) handlePropose(w http.ResponseWriter, r *http.Request) {
	var req api.ProposeRequest
	if err := decodeBody(w, r, maxRequestBytes, &req); err != nil {
		writeError(w, err)
		return
	}
	resp, err := p.Propose(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	p.writeJSON(w, r, resp)
}

var HybridCurves = slices.Clone(pqtls.Curves)

func pqtlsFiles(c TLSConfig) pqtls.Files {
	return pqtls.Files{Cert: c.Cert, Key: c.Key, CA: c.CA}
}

// ServerTLSConfig is the peer and admin mTLS listener config: pqtls with a
// required client certificate from the CA.
func ServerTLSConfig(c TLSConfig) (*tls.Config, error) {
	return pqtls.ServerConfig(pqtlsFiles(c), tls.RequireAndVerifyClientCert)
}

// ClientTLSConfig is the config for chain pushes and pulls to peers.
func ClientTLSConfig(c TLSConfig) (*tls.Config, error) {
	return pqtls.ClientConfig(pqtlsFiles(c), "")
}
