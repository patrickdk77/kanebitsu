package adminclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

type pki struct {
	dir    string
	caCert []byte
	caKey  []byte
	caPool *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	certPEM, keyPEM, err := pqtls.NewCA("test ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p := &pki{dir: t.TempDir(), caCert: certPEM, caKey: keyPEM, caPool: x509.NewCertPool()}
	p.caPool.AppendCertsFromPEM(certPEM)
	if ferr := os.WriteFile(filepath.Join(p.dir, "ca.pem"), certPEM, 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	return p
}

func (p *pki) issue(t *testing.T, cn string, server bool) (tls.Certificate, string, string) {
	t.Helper()
	req := pqtls.Request{CommonName: cn, Client: !server, Server: server, Validity: time.Hour}
	if server {
		req.IPs = []net.IP{net.ParseIP("127.0.0.1")}
	}
	certPEM, keyPEM, err := pqtls.Issue(p.caCert, p.caKey, req)
	if err != nil {
		t.Fatal(err)
	}
	return writePair(t, p.dir, cn, certPEM, keyPEM)
}

func writePair(t *testing.T, dir, cn string, certPEM, keyPEM []byte) (tls.Certificate, string, string) {
	t.Helper()
	certPath, keyPath := filepath.Join(dir, cn+".crt"), filepath.Join(dir, cn+".key")
	if ferr := os.WriteFile(certPath, certPEM, 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	if ferr := os.WriteFile(keyPath, keyPEM, 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certPath, keyPath
}

type classicPKI struct {
	dir    string
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
}

func newClassicPKI(t *testing.T) *classicPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ecdsa ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	p := &classicPKI{dir: t.TempDir(), caCert: cert, caKey: key}
	if ferr := os.WriteFile(filepath.Join(p.dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	return p
}

func (p *classicPKI) issue(t *testing.T, cn string, server bool, pub any, keyPEM []byte) (tls.Certificate, string, string) {
	t.Helper()
	if pub == nil {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		keyDER, _ := x509.MarshalECPrivateKey(key)
		pub, keyPEM = &key.PublicKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, pub, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return writePair(t, p.dir, cn, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM)
}

func statusHandler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case api.AdminPathStatus:
			cn := ""
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				cn = r.TLS.PeerCertificates[0].Subject.CommonName
			}
			if jerr := json.NewEncoder(w).Encode(api.Status{Node: "m1", Cluster: cn}); jerr != nil {
				t.Error(jerr)
			}
		case api.AdminPathPropose:
			http.Error(w, "activate refused: key k2 is not loaded on this node", http.StatusConflict)
		case api.AdminPathChain:
			if r.Method == http.MethodPost {
				var push api.ChainPush
				if err := json.NewDecoder(r.Body).Decode(&push); err != nil || len(push.Records) != 2 {
					http.Error(w, "bad push", 400)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if jerr := json.NewEncoder(w).Encode(api.ChainResponse{Chain: []api.SignedRecord{{Body: []byte(`{"generation":1}`)}}}); jerr != nil {
				t.Error(jerr)
			}
		default:
			http.NotFound(w, r)
		}
	})
}

func TestMutualTLS(t *testing.T) {
	p := newPKI(t)
	serverCert, _, _ := p.issue(t, "m1", true)
	_, clientCert, clientKey := p.issue(t, "admin-alice", false)
	srv := httptest.NewUnstartedServer(statusHandler(t))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.caPool}
	srv.StartTLS()
	defer srv.Close()
	ctx := context.Background()

	cfg, err := TLSConfig(clientCert, clientKey, filepath.Join(p.dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	c := NewHTTPS(srv.URL, cfg, 5*time.Second)
	st, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Node != "m1" || st.Cluster != "admin-alice" {
		t.Fatalf("status %+v", st)
	}
	chain, err := c.Chain(ctx)
	if err != nil || len(chain) != 1 {
		t.Fatalf("chain %v %v", chain, err)
	}
	if err = c.Push(ctx, append(chain, api.SignedRecord{Body: []byte(`{"generation":2}`)})); err != nil {
		t.Fatalf("push: %v", err)
	}
	_, err = c.Propose(ctx, api.ProposeRequest{Action: api.ProposeActivate, KeyID: "k2"})
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusConflict || !strings.Contains(err.Error(), "not loaded on this node") {
		t.Fatalf("propose error %v", err)
	}

	noCert, _ := TLSConfig("", "", filepath.Join(p.dir, "ca.pem"))
	if _, err := NewHTTPS(srv.URL, noCert, 5*time.Second).Status(ctx); err == nil {
		t.Fatal("server accepted a client without a certificate")
	}
	noCA, _ := TLSConfig(clientCert, clientKey, "")
	if _, err := NewHTTPS(srv.URL, noCA, 5*time.Second).Status(ctx); err == nil {
		t.Fatal("client trusted the server without the CA")
	}
	if _, err := TLSConfig(clientCert, "", ""); err == nil {
		t.Fatal("cert without key accepted")
	}
	if _, err := TLSConfig("", "", clientKey); err == nil {
		t.Fatal("CA file without certificates accepted")
	}
}

func TestUnixSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: statusHandler(t), ReadHeaderTimeout: 10 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	defer func() {
		if cerr := srv.Close(); cerr != nil {
			t.Error(cerr)
		}
		if serr := <-serveErr; !errors.Is(serr, http.ErrServerClosed) {
			t.Error(serr)
		}
	}()
	st, err := NewUnix(path, 5*time.Second).Status(context.Background())
	if err != nil || st.Node != "m1" {
		t.Fatalf("status %+v %v", st, err)
	}
	if _, err := NewUnix(path, 5*time.Second).NodeInfo(context.Background()); err == nil {
		t.Fatal("404 not reported")
	}
}

func TestWebhookPendingShapes(t *testing.T) {
	list := []api.PendingUnlock{{ID: "p1", Context: api.UnlockContext{Node: "m2"}}}
	for name, body := range map[string]any{"array": list, "object": map[string]any{"pending": list}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if jerr := json.NewEncoder(w).Encode(body); jerr != nil {
				t.Error(jerr)
			}
		}))
		got, err := NewWebhook(srv.URL+"/", http.DefaultClient).Pending(context.Background())
		srv.Close()
		if err != nil || len(got) != 1 || got[0].ID != "p1" || got[0].Context.Node != "m2" {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != api.WebhookPathApprove {
			http.Error(w, "wrong", 400)
			return
		}
		http.Error(w, "approval needs 2 signatures", http.StatusForbidden)
	}))
	defer srv.Close()
	err := NewWebhook(srv.URL, http.DefaultClient).Approve(context.Background(), api.SignedApproval{Body: []byte("{}")})
	if err == nil || !strings.Contains(err.Error(), "needs 2 signatures") {
		t.Fatalf("approve error %v", err)
	}
}

func TestPostQuantumTLS(t *testing.T) {
	p := newPKI(t)
	serverCert, _, _ := p.issue(t, "m1", true)
	_, clientCert, clientKey := p.issue(t, "admin", false)
	cfg, err := TLSConfig(clientCert, clientKey, filepath.Join(p.dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("versions %x %x", cfg.MinVersion, cfg.MaxVersion)
	}
	var seen tls.ConnectionState
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = *r.TLS
		if jerr := json.NewEncoder(w).Encode(api.Status{Node: "m1"}); jerr != nil {
			t.Error(jerr)
		}
	})
	start := func(mod func(*tls.Config)) *httptest.Server {
		srv := httptest.NewUnstartedServer(handler)
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.caPool}
		if mod != nil {
			mod(srv.TLS)
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	ctx := context.Background()

	srv := start(nil)
	if _, err := NewHTTPS(srv.URL, cfg, 5*time.Second).Status(ctx); err != nil {
		t.Fatal(err)
	}
	if seen.Version != tls.VersionTLS13 || seen.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated version %x curve %v", seen.Version, seen.CurveID)
	}

	srv = start(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024} })
	if _, err := NewHTTPS(srv.URL, cfg, 5*time.Second).Status(ctx); err != nil || seen.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("SecP384r1MLKEM1024: %v %v", err, seen.CurveID)
	}

	srv = start(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} })
	if _, err := NewHTTPS(srv.URL, cfg, 5*time.Second).Status(ctx); err == nil {
		t.Fatal("handshake without a hybrid key exchange succeeded")
	}

	srv = start(func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }) //nolint:gosec // a TLS 1.2 server the client must refuse
	if _, err := NewHTTPS(srv.URL, cfg, 5*time.Second).Status(ctx); err == nil {
		t.Fatal("TLS 1.2 handshake succeeded")
	}
}

func hybridServer(t *testing.T, cert tls.Certificate, clientCAs *x509.CertPool, mod func(*tls.Config)) (*httptest.Server, *tls.ConnectionState) {
	t.Helper()
	var seen tls.ConnectionState
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = *r.TLS
		if jerr := json.NewEncoder(w).Encode(api.Status{Node: "m1"}); jerr != nil {
			t.Error(jerr)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: pqtls.Curves}
	if clientCAs != nil {
		srv.TLS.ClientAuth, srv.TLS.ClientCAs = tls.RequireAndVerifyClientCert, clientCAs
	}
	if mod != nil {
		mod(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestRefusesClassicalCertificates(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	_, clientCert, clientKey := p.issue(t, "admin", false)
	c := newClassicPKI(t)
	ecdsaServer, _, _ := c.issue(t, "m1", true, nil, nil)
	cfg, err := TLSConfig(clientCert, clientKey, filepath.Join(c.dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}

	srv, _ := hybridServer(t, ecdsaServer, nil, nil)
	_, err = NewHTTPS(srv.URL, cfg, 5*time.Second).Status(ctx)
	if err == nil || !strings.Contains(err.Error(), "ML-DSA required") {
		t.Fatalf("ECDSA server certificate: %v", err)
	}

	mlKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	kd, _ := x509.MarshalPKCS8PrivateKey(mlKey)
	mixed, _, _ := c.issue(t, "m1-mixed", true, mlKey.PublicKey(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	srv, _ = hybridServer(t, mixed, nil, nil)
	_, err = NewHTTPS(srv.URL, cfg, 5*time.Second).Status(ctx)
	if err == nil || !strings.Contains(err.Error(), "ML-DSA required") {
		t.Fatalf("ML-DSA leaf under an ECDSA CA: %v", err)
	}

	_, ecdsaClient, ecdsaClientKey := c.issue(t, "admin-ecdsa", false, nil, nil)
	if _, err := TLSConfig(ecdsaClient, ecdsaClientKey, ""); err == nil || !strings.Contains(err.Error(), "ML-DSA required") {
		t.Fatalf("ECDSA client certificate: %v", err)
	}
}
