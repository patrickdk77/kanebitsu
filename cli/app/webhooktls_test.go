package app

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

type fakeWebhook struct {
	*httptest.Server
	mu     sync.Mutex
	lines  []string
	states []tls.ConnectionState
}

func newFakeWebhook(t *testing.T, tc *tls.Config) *fakeWebhook {
	t.Helper()
	f := &fakeWebhook{}
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn := "-"
		if len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		f.mu.Lock()
		f.lines = append(f.lines, r.Method+" "+r.URL.Path+" "+cn)
		f.states = append(f.states, *r.TLS)
		f.mu.Unlock()
		switch r.URL.Path {
		case api.WebhookPathPending:
			writeJSON(t, w, []api.PendingUnlock{{ID: "p-1", Context: api.UnlockContext{Cluster: "prod", Node: "m2", KeyID: "k1", SlotID: "tang-0"}}})
		case api.WebhookPathApprove:
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	f.TLS = tc
	f.StartTLS()
	t.Cleanup(f.Close)
	return f
}

func (f *fakeWebhook) requests() ([]string, []tls.ConnectionState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.lines), slices.Clone(f.states)
}

func pinOf(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func colonPin(pin, sep string) string {
	var parts []string
	for i := 0; i+2 <= len(pin); i += 2 {
		parts = append(parts, pin[i:i+2])
	}
	return strings.Join(parts, sep)
}

func hybridOnlyServer(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: pqtls.Curves}
}

func datedMLDSA(t *testing.T, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "dated"},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, sk.PublicKey(), sk)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: sk}
}

func mldsaCA(t *testing.T, dir, name string) string {
	t.Helper()
	caDir := filepath.Join(dir, name)
	if r := runCLI(t, Deps{}, "pki", "ca", "--cn", name, "--out", caDir); r.code != 0 {
		t.Fatal(r.err)
	}
	return caDir
}

func serverConfig(t *testing.T, f pqtls.Files, clientAuth tls.ClientAuthType) *tls.Config {
	t.Helper()
	c, err := pqtls.ServerConfig(f, clientAuth)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWebhookServerVerification(t *testing.T) {
	dir := isolate(t)
	caDir := mldsaCA(t, dir, "ca")
	otherCA := filepath.Join(mldsaCA(t, dir, "other-ca"), "ca.crt")
	good := issue(t, caDir, filepath.Join(dir, "wh"), "--cn", "webhook", "--ip", "127.0.0.1", "--server")
	dnsOnly := issue(t, caDir, filepath.Join(dir, "wh-dns"), "--cn", "webhook-dns", "--dns", "other.example", "--server")
	ecdsaCA, ecdsaCert := ecdsaServer(t, dir)

	mldsaSrv := newFakeWebhook(t, serverConfig(t, good, tls.NoClientCert))
	dnsSrv := newFakeWebhook(t, serverConfig(t, dnsOnly, tls.NoClientCert))
	ecdsaSrv := newFakeWebhook(t, hybridOnlyServer(ecdsaCert))
	expired := datedMLDSA(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	expiredSrv := newFakeWebhook(t, hybridOnlyServer(expired))
	future := datedMLDSA(t, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour))
	futureSrv := newFakeWebhook(t, hybridOnlyServer(future))

	pin := pinOf(readCert(t, good.Cert).Raw)
	wrongPin := pinOf(readCert(t, good.CA).Raw)
	d := Deps{SystemRoots: x509.NewCertPool()}

	for _, tc := range []struct {
		name string
		srv  *fakeWebhook
		args []string
		want string
	}{
		{"pin alone, chain not checked", mldsaSrv, []string{"--webhook-server-cert-sha256", pin}, ""},
		{"upper-case pin", mldsaSrv, []string{"--webhook-server-cert-sha256", strings.ToUpper(pin)}, ""},
		{"pin with colons", mldsaSrv, []string{"--webhook-server-cert-sha256", strings.ToUpper(colonPin(pin, ":"))}, ""},
		{"pin with spaces", mldsaSrv, []string{"--webhook-server-cert-sha256", colonPin(pin, " ")}, ""},
		{"pin and CA", mldsaSrv, []string{"--webhook-server-cert-sha256", pin, "--webhook-ca", good.CA}, ""},
		{"CA alone", mldsaSrv, []string{"--webhook-ca", good.CA}, ""},
		{"pin of a leaf without the host name", dnsSrv, []string{"--webhook-server-cert-sha256", pinOf(readCert(t, dnsOnly.Cert).Raw)}, ""},
		{"wrong pin", mldsaSrv, []string{"--webhook-server-cert-sha256", wrongPin}, "does not match serverCertSHA256"},
		{"wrong pin with the right CA", mldsaSrv, []string{"--webhook-server-cert-sha256", wrongPin, "--webhook-ca", good.CA}, "does not match serverCertSHA256"},
		{"right pin with another CA", mldsaSrv, []string{"--webhook-server-cert-sha256", pin, "--webhook-ca", otherCA}, "unknown authority"},
		{"another CA", mldsaSrv, []string{"--webhook-ca", otherCA}, "unknown authority"},
		{"CA checks the host name", dnsSrv, []string{"--webhook-ca", good.CA}, "doesn't contain any IP SANs"},
		{"system roots without the CA", mldsaSrv, nil, "unknown authority"},
		{"pinned ECDSA leaf", ecdsaSrv, []string{"--webhook-server-cert-sha256", pinOf(ecdsaCert.Certificate[0])}, "ML-DSA required"},
		{"CA mode with an ECDSA server", ecdsaSrv, []string{"--webhook-ca", ecdsaCA}, "ML-DSA required"},
		{"pinned expired leaf", expiredSrv, []string{"--webhook-server-cert-sha256", pinOf(expired.Certificate[0])}, "pinned server certificate is valid from"},
		{"pinned leaf not yet valid", futureSrv, []string{"--webhook-server-cert-sha256", pinOf(future.Certificate[0])}, "pinned server certificate is valid from"},
	} {
		before, _ := tc.srv.requests()
		r := runCLI(t, d, append(append([]string{"--webhook", tc.srv.URL}, tc.args...), "webhook", "pending")...)
		after, _ := tc.srv.requests()
		if tc.want == "" {
			if r.code != 0 || !strings.Contains(r.out, "p-1") || len(after) != len(before)+1 {
				t.Errorf("%s: %d %q %s", tc.name, r.code, r.out, r.err)
			}
			continue
		}
		if r.code == 0 || !strings.Contains(r.err, tc.want) || len(after) != len(before) {
			t.Errorf("%s: %d %s, %d requests reached the server", tc.name, r.code, r.err, len(after)-len(before))
		}
	}

	tang, _, seen := stockTang(t, ecdsaCert, nil)
	r := runCLI(t, d, "--webhook", tang.URL, "--webhook-ca", ecdsaCA, "webhook", "thumbprint", tang.URL)
	if r.code == 0 || !strings.Contains(r.err, "ML-DSA required") || len(*seen) != 0 {
		t.Fatalf("thumbprint in CA mode against an ECDSA server: %d %s", r.code, r.err)
	}
	r = runCLI(t, d, "--webhook-server-cert-sha256", pinOf(ecdsaCert.Certificate[0]), "webhook", "thumbprint", tang.URL)
	if r.code == 0 || !strings.Contains(r.err, "ML-DSA required") || len(*seen) != 0 {
		t.Fatalf("thumbprint with a pinned ECDSA leaf: %d %s", r.code, r.err)
	}
}

func TestWebhookSystemRoots(t *testing.T) {
	dir := isolate(t)
	ecdsaCA, cert := ecdsaServer(t, dir)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(readTestFile(t, ecdsaCA))
	d := Deps{SystemRoots: roots}

	srv := newFakeWebhook(t, hybridOnlyServer(cert))
	r := runCLI(t, d, "--webhook", srv.URL, "webhook", "pending")
	lines, states := srv.requests()
	if r.code != 0 || !strings.Contains(r.out, "p-1") || len(lines) != 1 {
		t.Fatalf("ECDSA server under the system roots: %d %q %s", r.code, r.out, r.err)
	}
	if states[0].Version != tls.VersionTLS13 || !slices.Contains(pqtls.Curves, states[0].CurveID) {
		t.Fatalf("version %x curve %v", states[0].Version, states[0].CurveID)
	}
	bob := newAdmin(t, "bob")
	r = runCLI(t, d, "--webhook", srv.URL, "--signer-ssh-key-file", bob.keyFile, "webhook", "approve", "p-1")
	if lines, _ = srv.requests(); r.code != 0 || len(lines) != 3 || lines[2] != "POST /v1/approve -" {
		t.Fatalf("approve under the system roots: %d %s %v", r.code, r.err, lines)
	}

	for name, mod := range map[string]func(*tls.Config){
		"TLS 1.2 only":          func(c *tls.Config) { c.MinVersion = tls.VersionTLS12; c.MaxVersion = tls.VersionTLS12 }, //nolint:gosec // a TLS 1.2 webhook the CLI must refuse
		"classical groups only": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} },
	} {
		c := hybridOnlyServer(cert)
		mod(c)
		bad := newFakeWebhook(t, c)
		r = runCLI(t, d, "--webhook", bad.URL, "webhook", "pending")
		if lines, _ = bad.requests(); r.code == 0 || len(lines) != 0 {
			t.Errorf("%s: %d %q, %d requests", name, r.code, r.out, len(lines))
		}
	}

	r = runCLI(t, d, "--webhook", strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), "webhook", "pending")
	if lines, _ = srv.requests(); r.code == 0 || !strings.Contains(r.err, "wanted to match localhost") || len(lines) != 3 {
		t.Fatalf("host name not in the certificate: %d %s", r.code, r.err)
	}
	r = runCLI(t, Deps{SystemRoots: x509.NewCertPool()}, "--webhook", srv.URL, "webhook", "pending")
	if lines, _ = srv.requests(); r.code == 0 || !strings.Contains(r.err, "unknown authority") || len(lines) != 3 {
		t.Fatalf("CA outside the system roots: %d %s", r.code, r.err)
	}
}

func TestWebhookClientCertificate(t *testing.T) {
	dir := isolate(t)
	caDir := mldsaCA(t, dir, "ca")
	srvFiles := issue(t, caDir, filepath.Join(dir, "wh"), "--cn", "webhook", "--ip", "127.0.0.1", "--server")
	whClient := issue(t, caDir, filepath.Join(dir, "whc"), "--cn", "wh-client", "--client")
	admin := issue(t, caDir, filepath.Join(dir, "alice"), "--cn", "alice", "--client")
	bob := newAdmin(t, "bob")

	srv := newFakeWebhook(t, serverConfig(t, srvFiles, tls.RequireAndVerifyClientCert))
	base := []string{"--webhook", srv.URL, "--webhook-ca", srvFiles.CA, "--tls-cert", admin.Cert, "--tls-key", admin.Key}
	withCert := append(slices.Clone(base), "--webhook-cert", whClient.Cert, "--webhook-key", whClient.Key)

	if r := runCLI(t, Deps{}, append(slices.Clone(withCert), "webhook", "pending")...); r.code != 0 {
		t.Fatalf("pending with a client certificate: %s", r.err)
	}
	if r := runCLI(t, Deps{}, append(slices.Clone(withCert), "--signer-ssh-key-file", bob.keyFile, "webhook", "approve", "p-1")...); r.code != 0 {
		t.Fatalf("approve with a client certificate: %s", r.err)
	}
	if r := runCLI(t, Deps{}, append(slices.Clone(base), "webhook", "pending")...); r.code != 0 {
		t.Fatalf("pending with the admin certificate: %s", r.err)
	}
	want := []string{"GET /v1/pending wh-client", "GET /v1/pending wh-client", "POST /v1/approve wh-client", "GET /v1/pending alice"}
	if lines, _ := srv.requests(); !slices.Equal(lines, want) {
		t.Fatalf("server saw %v, want %v", lines, want)
	}
	r := runCLI(t, Deps{}, "--webhook", srv.URL, "--webhook-ca", srvFiles.CA, "webhook", "pending")
	if lines, _ := srv.requests(); r.code == 0 || len(lines) != len(want) {
		t.Fatalf("pending without any client certificate: %d %s", r.code, r.err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(readTestFile(t, srvFiles.CA))
	srvCert, err := tls.LoadX509KeyPair(srvFiles.Cert, srvFiles.Key)
	if err != nil {
		t.Fatal(err)
	}
	tang, thp, seen := stockTang(t, srvCert, func(c *tls.Config) {
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCAs = pool
	})
	r = runCLI(t, Deps{}, "--webhook", tang.URL, "--webhook-ca", srvFiles.CA, "--webhook-cert", whClient.Cert, "--webhook-key", whClient.Key, "webhook", "thumbprint", tang.URL+"/")
	if r.code != 0 || r.out != "thp "+thp+"\nkem none\n" || len(*seen) != 2 {
		t.Fatalf("thumbprint with a client certificate: %d %q %s", r.code, r.out, r.err)
	}
	for _, cs := range *seen {
		if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0].Subject.CommonName != "wh-client" {
			t.Fatalf("thumbprint request without the webhook client certificate")
		}
	}
	r = runCLI(t, Deps{}, "--webhook-ca", srvFiles.CA, "--webhook-cert", whClient.Cert, "--webhook-key", whClient.Key, "webhook", "thumbprint", tang.URL)
	if r.code != 0 || len(*seen) != 4 {
		t.Fatalf("thumbprint with no webhook.url set: %d %s", r.code, r.err)
	}
	r = runCLI(t, Deps{}, "--webhook", tang.URL, "--webhook-ca", srvFiles.CA, "--tls-cert", admin.Cert, "--tls-key", admin.Key, "webhook", "thumbprint", tang.URL)
	if r.code == 0 || len(*seen) != 4 {
		t.Fatalf("thumbprint sent the admin certificate: %d %s", r.code, r.err)
	}
	spacedPin := colonPin(pinOf(srvCert.Certificate[0]), " ")
	r = runCLI(t, Deps{}, "--webhook", tang.URL, "--webhook-server-cert-sha256", spacedPin, "--webhook-cert", whClient.Cert, "--webhook-key", whClient.Key, "webhook", "thumbprint", tang.URL)
	if r.code != 0 || r.out != "thp "+thp+"\nkem none\n" || len(*seen) != 6 {
		t.Fatalf("thumbprint with a space-separated pin: %d %q %s", r.code, r.out, r.err)
	}

	ecdsaCA, ecdsaCert := ecdsaServer(t, dir)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(readTestFile(t, ecdsaCA))
	other, otherThp, otherSeen := stockTang(t, ecdsaCert, nil)
	r = runCLI(t, Deps{SystemRoots: roots}, "--webhook", tang.URL, "--webhook-ca", srvFiles.CA, "--webhook-cert", whClient.Cert, "--webhook-key", whClient.Key, "webhook", "thumbprint", other.URL)
	if r.code != 0 || r.out != "thp "+otherThp+"\nkem none\n" || len(*otherSeen) != 2 || len((*otherSeen)[0].PeerCertificates) != 0 {
		t.Fatalf("thumbprint of a server other than webhook.url: %d %q %s", r.code, r.out, r.err)
	}

	fake := Deps{
		Thumbprints:   func(context.Context, tangslot.Config, string) ([]string, error) { return []string{"x"}, nil },
		KEMThumbprint: func(context.Context, tangslot.Config, string) (string, error) { return "", nil },
	}
	tlsArgs := []string{"--webhook-ca", srvFiles.CA, "--webhook-cert", whClient.Cert, "--webhook-key", whClient.Key}
	for _, args := range [][]string{
		append(slices.Clone(tlsArgs), "webhook", "thumbprint", "http://stock-tang.example"),
		append([]string{"--webhook", "http://unlock.example"}, append(slices.Clone(tlsArgs), "webhook", "thumbprint", "http://unlock.example")...),
	} {
		if r := runCLI(t, fake, args...); r.code != 0 || r.out != "thp x\nkem none\n" {
			t.Errorf("%v: %d %q %s", args, r.code, r.out, r.err)
		}
	}
}

func TestWebhookTLSSettingsValidated(t *testing.T) {
	dir := isolate(t)
	caDir := mldsaCA(t, dir, "ca")
	srvFiles := issue(t, caDir, filepath.Join(dir, "wh"), "--cn", "webhook", "--ip", "127.0.0.1", "--server")
	whClient := issue(t, caDir, filepath.Join(dir, "whc"), "--cn", "wh-client", "--client")
	ecdsaServer(t, dir)
	srv := newFakeWebhook(t, serverConfig(t, srvFiles, tls.RequireAndVerifyClientCert))
	pin := pinOf(readCert(t, srvFiles.Cert).Raw)
	missing := filepath.Join(dir, "missing.pem")
	bob := newAdmin(t, "bob")

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"63 hex characters", []string{"--webhook-server-cert-sha256", pin[:63]}, "webhook.serverCertSHA256"},
		{"66 hex characters", []string{"--webhook-server-cert-sha256", pin + "00"}, "webhook.serverCertSHA256"},
		{"not hex", []string{"--webhook-server-cert-sha256", strings.Repeat("zz", 32)}, "webhook.serverCertSHA256"},
		{"colon-separated", []string{"--webhook-server-cert-sha256", pin[:62] + ":" + pin[62:63]}, "webhook.serverCertSHA256"},
		{"cert without key", []string{"--webhook-cert", whClient.Cert}, "webhook.cert and webhook.key must be set together"},
		{"key without cert", []string{"--webhook-key", whClient.Key}, "webhook.cert and webhook.key must be set together"},
		{"missing CA", []string{"--webhook-ca", missing}, "webhook.ca: stat " + missing},
		{"missing cert", []string{"--webhook-cert", missing, "--webhook-key", whClient.Key}, "webhook.cert: stat " + missing},
		{"missing key", []string{"--webhook-cert", whClient.Cert, "--webhook-key", missing}, "webhook.key: stat " + missing},
		{"ECDSA client certificate", []string{"--webhook-cert", filepath.Join(dir, "classic.crt"), "--webhook-key", filepath.Join(dir, "classic.key")}, "ML-DSA required"},
	} {
		for _, cmd := range [][]string{
			{"webhook", "pending"},
			{"--signer-ssh-key-file", bob.keyFile, "webhook", "approve", "p-1"},
			{"webhook", "thumbprint", srv.URL},
		} {
			args := append(append([]string{"--webhook", srv.URL, "--webhook-ca", srvFiles.CA}, tc.args...), cmd...)
			r := runCLI(t, Deps{}, args...)
			if r.code == 0 || !strings.Contains(r.err, tc.want) {
				t.Errorf("%s, %v: %d %s", tc.name, cmd, r.code, r.err)
			}
		}
	}
	if lines, _ := srv.requests(); len(lines) != 0 {
		t.Fatalf("invalid settings reached the server: %v", lines)
	}

	cfgDir := filepath.Join(dir, ".config", "kanebitsu")
	if ferr := os.MkdirAll(cfgDir, 0o700); ferr != nil {
		t.Fatal(ferr)
	}
	cfg := "webhook:\n  url: " + srv.URL + "\n  ca: ~/wh/ca.crt\n  serverCertSHA256: " + pin + "\n  cert: ~/whc/tls.crt\n  key: ~/whc/tls.key\n"
	if ferr := os.WriteFile(filepath.Join(cfgDir, "cli.yaml"), []byte(cfg), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	r := runCLI(t, Deps{}, "webhook", "pending")
	if r.code != 0 || !strings.Contains(r.out, "p-1") {
		t.Fatalf("settings from cli.yaml: %d %s", r.code, r.err)
	}
	c := r.app.cfg.Webhook
	if c.CA != srvFiles.CA || c.ServerCertSHA256 != pin || c.Cert != whClient.Cert || c.Key != whClient.Key {
		t.Fatalf("webhook config %+v", c)
	}
	if lines, _ := srv.requests(); !slices.Equal(lines, []string{"GET /v1/pending wh-client"}) {
		t.Fatalf("server saw %v", lines)
	}
}

func TestWebhookUnsentClientCertificate(t *testing.T) {
	dir := isolate(t)
	caDir := mldsaCA(t, dir, "ca")
	otherCA := mldsaCA(t, dir, "other-ca")
	srvFiles := issue(t, caDir, filepath.Join(dir, "wh"), "--cn", "webhook", "--ip", "127.0.0.1", "--server")
	good := issue(t, caDir, filepath.Join(dir, "good"), "--cn", "alice", "--client")
	stray := issue(t, otherCA, filepath.Join(dir, "stray"), "--cn", "alice", "--client")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(readTestFile(t, srvFiles.CA))
	tc := serverConfig(t, srvFiles, tls.VerifyClientCertIfGiven)
	tc.ClientCAs = pool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		writeJSON(t, w, []api.PendingUnlock{})
	}))
	srv.TLS = tc
	srv.StartTLS()
	t.Cleanup(srv.Close)
	base := []string{"--webhook", srv.URL, "--webhook-ca", srvFiles.CA}

	if r := runCLI(t, Deps{}, append(slices.Clone(base), "--webhook-cert", good.Cert, "--webhook-key", good.Key, "webhook", "pending")...); r.code != 0 {
		t.Fatalf("pending with a certificate the webhook asks for: %d %s", r.code, r.err)
	}
	want := "HTTP 401: client certificate required (client certificate " + stray.Cert + " was not sent, because the webhook did not name its CA in the TLS handshake"
	for _, args := range [][]string{
		{"--webhook-cert", stray.Cert, "--webhook-key", stray.Key},
		{"--tls-cert", stray.Cert, "--tls-key", stray.Key},
	} {
		r := runCLI(t, Deps{}, append(append(slices.Clone(base), args...), "webhook", "pending")...)
		if r.code == 0 || !strings.Contains(r.err, want) {
			t.Errorf("%v: %d %s", args, r.code, r.err)
		}
	}
	r := runCLI(t, Deps{}, append(slices.Clone(base), "webhook", "pending")...)
	if r.code == 0 || !strings.Contains(r.err, "HTTP 401: client certificate required\n") {
		t.Errorf("no certificate configured: %d %s", r.code, r.err)
	}
}
