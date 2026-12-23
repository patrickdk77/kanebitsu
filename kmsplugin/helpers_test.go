package kmsplugin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	kmsapi "k8s.io/kms/apis/v2"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/kmsplugin/peercred"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

var (
	myUID     = uint32(os.Getuid())
	fixedTime = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuffer) lines(substr string) []string {
	var out []string
	for _, l := range strings.Split(s.String(), "\n") {
		if strings.Contains(l, substr) {
			out = append(out, l)
		}
	}
	return out
}

func doRequest(t *testing.T, c *http.Client, method, url, contentType string, body io.Reader) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return c.Do(req)
}

func closeBody(t *testing.T, resp *http.Response) {
	t.Helper()
	if err := resp.Body.Close(); err != nil {
		t.Error(err)
	}
}

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "swk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(d); err != nil {
			t.Error(err)
		}
	})
	return d
}

type chainBuilder struct {
	f       *fakeKeyring
	signers api.SignerSet
	chain   []api.SignedRecord
}

func newChain(f *fakeKeyring) *chainBuilder {
	return &chainBuilder{f: f, signers: testSigners}
}

func (b *chainBuilder) clone() *chainBuilder {
	return &chainBuilder{f: b.f, signers: b.signers, chain: slices.Clone(b.chain)}
}

func (b *chainBuilder) record(ns []api.NodeInfo, keys ...api.KeyEntry) api.Record {
	r := api.Record{
		Format:     api.RecordFormat,
		Cluster:    testCluster,
		Generation: uint64(len(b.chain) + 1),
		Created:    fixedTime,
		Signers:    b.signers,
		Nodes:      ns,
		Keys:       keys,
	}
	if len(b.chain) > 0 {
		r.Parent = b.f.BodyHash(b.chain[len(b.chain)-1].Body)
	}
	return r
}

func (b *chainBuilder) addRecord(r api.Record) []api.SignedRecord {
	body, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	b.chain = append(b.chain, sign(body))
	return slices.Clone(b.chain)
}

func (b *chainBuilder) add(ns []api.NodeInfo, keys ...api.KeyEntry) []api.SignedRecord {
	return b.addRecord(b.record(ns, keys...))
}

func sign(body []byte) api.SignedRecord {
	return api.SignedRecord{Body: body, Signatures: []api.Signature{{SignerID: "admin1", Sig: fakeSig("admin1", body)}}}
}

type env struct {
	t    *testing.T
	w    *fakeWorld
	f    *fakeKeyring
	p    *Plugin
	cfg  *Config
	gens *memGen
	logs *syncBuffer
	dir  string
}

func newEnv(t *testing.T, f *fakeKeyring, chain []api.SignedRecord, mutate func(*Config)) *env {
	t.Helper()
	dir := shortDir(t)
	cfg := &Config{
		Cluster:          testCluster,
		Node:             f.node,
		StateDir:         filepath.Join(dir, "state"),
		KMSSocket:        filepath.Join(dir, "kms.sock"),
		AdminSocket:      filepath.Join(dir, "admin.sock"),
		BootstrapSigners: testSigners,
	}
	cfg.SetDefaults()
	cfg.KMSAllowUIDs = []uint32{myUID}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if chain != nil {
		if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(api.ChainResponse{Chain: chain})
		if err := os.WriteFile(filepath.Join(cfg.StateDir, chainFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logs := &syncBuffer{}
	gens := &memGen{}
	p, err := New(Options{
		Config:      cfg,
		Keyring:     f,
		Node:        fakeNode{f.node},
		Generations: gens,
		Logger:      slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	p.adminUIDs = []uint32{myUID}
	p.retryBase = 10 * time.Millisecond
	p.retryMax = 50 * time.Millisecond
	p.retryFor = 5 * time.Second
	p.pullTimeout = 5 * time.Second
	p.now = func() time.Time { return fixedTime }
	t.Cleanup(p.Close)
	return &env{t: t, w: f.w, f: f, p: p, cfg: cfg, gens: gens, logs: logs, dir: dir}
}

func (e *env) init() {
	e.t.Helper()
	if err := e.p.Init(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) waitFor(what string, cond func() bool) {
	e.t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		ch := e.p.watch()
		if cond() {
			return
		}
		select {
		case <-ch:
		case <-deadline.C:
			e.t.Fatalf("timed out waiting for %s; log:\n%s", what, e.logs.String())
		}
	}
}

func (e *env) keyStatus(id string) api.KeyStatus {
	for _, k := range e.p.Status().Keys {
		if k.ID == id {
			return k
		}
	}
	return api.KeyStatus{}
}

func (e *env) loaded(ids ...string) bool {
	for _, id := range ids {
		if !e.keyStatus(id).Loaded {
			return false
		}
	}
	return true
}

func (e *env) waitLoaded(ids ...string) {
	e.t.Helper()
	e.waitFor("keys "+strings.Join(ids, ",")+" loaded", func() bool { return e.loaded(ids...) })
}

func (e *env) storedChain() []api.SignedRecord {
	e.t.Helper()
	c, err := e.p.loadChain()
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) serveKMS(allow []uint32) kmsapi.KeyManagementServiceClient {
	e.t.Helper()
	ln, err := peercred.ListenUnix(e.cfg.KMSSocket, 0o600, 0o700)
	if err != nil {
		e.t.Fatal(err)
	}
	e.serve(func() error { return e.p.ServeKMS(peercred.Wrap(ln, allow, e.p.log)) })
	conn, err := grpc.NewClient("unix://"+e.cfg.KMSSocket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		if cerr := conn.Close(); cerr != nil {
			e.t.Error(cerr)
		}
	})
	return kmsapi.NewKeyManagementServiceClient(conn)
}

func (e *env) serveAdmin() *http.Client {
	e.t.Helper()
	ln, err := peercred.ListenUnix(e.cfg.AdminSocket, 0o600, 0o700)
	if err != nil {
		e.t.Fatal(err)
	}
	e.serve(func() error { return e.p.ServeAdmin(peercred.Wrap(ln, e.p.adminUIDs, e.p.log), true) })
	return unixClient(e.cfg.AdminSocket)
}

func (e *env) serve(run func() error) {
	errc := make(chan error, 1)
	go func() { errc <- run() }()
	e.t.Cleanup(func() {
		e.p.Close()
		if err := <-errc; err != nil {
			e.t.Error(err)
		}
	})
}

func (e *env) servePeer() string {
	e.t.Helper()
	tc, err := ServerTLSConfig(e.cfg.TLS)
	if err != nil {
		e.t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(e.t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.serve(func() error { return e.p.ServeAdmin(tls.NewListener(ln, tc), false) })
	return "https://" + ln.Addr().String()
}

func unixClient(path string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}},
	}
}

const unixBase = "http://localhost"

func doJSON(t *testing.T, c *http.Client, method, url string, in, out any) (int, string) {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer closeBody(t, resp)
	b, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode/100 == 2 {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s %s: decode %q: %v", method, url, b, err)
		}
	}
	return resp.StatusCode, strings.TrimSpace(string(b))
}

type testPKI struct {
	pem    []byte
	keyPEM []byte
	dir    string
}

func newPKI(t *testing.T, dir, name string) *testPKI {
	t.Helper()
	c, k, err := pqtls.NewCA(name, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &testPKI{pem: c, keyPEM: k, dir: dir}
}

func (p *testPKI) issue(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	c, k, err := pqtls.Issue(p.pem, p.keyPEM, pqtls.Request{
		CommonName: cn,
		DNSNames:   []string{"localhost"},
		IPs:        []net.IP{net.ParseIP("127.0.0.1")},
		Server:     true,
		Client:     true,
		Validity:   time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

// issueECDSA signs an ECDSA leaf with the ML-DSA CA, so the chain verifies
// and only the key type check can refuse it.
func (p *testPKI) issueECDSA(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	cb, _ := pem.Decode(p.pem)
	ca, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(p.keyPEM)
	caKey, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100 + serial.Add(1)),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k})
}

var serial atomic.Int64

func (p *testPKI) files(t *testing.T, cn string) TLSConfig {
	t.Helper()
	c, k := p.issue(t, cn)
	tc := TLSConfig{
		Cert: filepath.Join(p.dir, cn+".crt"),
		Key:  filepath.Join(p.dir, cn+".key"),
		CA:   filepath.Join(p.dir, "ca.crt"),
	}
	for path, b := range map[string][]byte{tc.Cert: c, tc.Key: k, tc.CA: p.pem} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return tc
}

func (p *testPKI) client(t *testing.T, cn string, trust *testPKI) *http.Client {
	t.Helper()
	c, k := p.issue(t, cn)
	return trust.clientWith(t, c, k)
}

func (p *testPKI) clientWith(t *testing.T, certPEM, keyPEM []byte) *http.Client {
	t.Helper()
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(p.pem)
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool}},
	}
}

func (p *Plugin) watch() <-chan struct{} {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.changed
}
