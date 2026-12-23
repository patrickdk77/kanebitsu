package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

var testMLDSAKey = func() string {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
}()

var testECDSAKey = func() string {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}()

func testSigners() string {
	return "bootstrapSigners: {threshold: 1, keys: [{id: a, type: mldsa, alg: ML-DSA-65, public: " + testMLDSAKey + "}]}\n"
}

func minimalConfig() string {
	return "cluster: c1\nchain: {file: /x}\n" + testSigners()
}

var sampleConfig = fmt.Sprintf(`
cluster: c1
listen: ":9443"
tls:
  cert: /etc/kanebitsu-webhook/tls.crt
  key: /etc/kanebitsu-webhook/tls.key
  ca: /etc/kanebitsu-webhook/admin-ca.crt
  adminNames: [alice-laptop]
keyDir: /var/lib/kanebitsu-webhook/keys
chain:
  masters:
    - https://m1.example:9443
    - https://m2.example:9443
  tls:
    cert: /etc/kanebitsu-webhook/peer.crt
    key: /etc/kanebitsu-webhook/peer.key
    ca: /etc/kanebitsu-webhook/cluster-ca.crt
bootstrapSigners:
  threshold: 2
  keys:
    - id: alice
      type: mldsa
      alg: ML-DSA-65
      public: %s
    - id: ops-kms
      type: awskms
      public: %s
      keyArn: arn:aws:kms:us-east-1:111122223333:key/abcd
      alg: ECDSA_SHA_256
approval: manual
attest: required
hold: 15m
notify: ["/usr/local/bin/page-oncall", "--team", "security"]
`, testMLDSAKey, testECDSAKey)

func TestParseConfig(t *testing.T) {
	cfg, err := ParseConfig([]byte(sampleConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Cluster != "c1" || cfg.Listen != ":9443" || cfg.TLS.CA == "" || cfg.TLS.ClientAuth != ClientAuthAdmin || len(cfg.TLS.AdminNames) != 1 || len(cfg.Chain.Masters) != 2 || cfg.Chain.TLS.CA == "" {
		t.Fatalf("parsed %+v", cfg)
	}
	if cfg.Hold.Duration != 15*time.Minute || cfg.GenerationFile != DefaultGenFile || len(cfg.Notify) != 3 {
		t.Fatalf("parsed %+v", cfg)
	}
	k := cfg.BootstrapSigners.Keys[1]
	if cfg.BootstrapSigners.Threshold != 2 || k.KeyARN != "arn:aws:kms:us-east-1:111122223333:key/abcd" || k.Alg != "ECDSA_SHA_256" {
		t.Fatalf("signers %+v", cfg.BootstrapSigners)
	}

	minimal, err := ParseConfig([]byte(minimalConfig()))
	if err != nil {
		t.Fatal(err)
	}
	if minimal.Approval != ApprovalManual || minimal.Attest != AttestRequired || minimal.Hold.Duration != DefaultHold || minimal.Listen != DefaultListen || minimal.KeyDir != DefaultKeyDir {
		t.Fatalf("defaults %+v", minimal)
	}

	bad := map[string]string{
		"unknown key":       strings.Replace(sampleConfig, "approval: manual", "approvals: manual", 1),
		"approval value":    strings.Replace(sampleConfig, "approval: manual", "approval: maybe", 1),
		"attest value":      strings.Replace(sampleConfig, "attest: required", "attest: tpm", 1),
		"hold not string":   strings.Replace(sampleConfig, "hold: 15m", "hold: 900", 1),
		"file and masters":  strings.Replace(sampleConfig, "chain:\n", "chain:\n  file: /x\n", 1),
		"masters no tls":    strings.Replace(sampleConfig, "    ca: /etc/kanebitsu-webhook/cluster-ca.crt\n", "", 1),
		"threshold":         strings.Replace(sampleConfig, "threshold: 2", "threshold: 3", 1),
		"no cluster":        strings.Replace(sampleConfig, "cluster: c1\n", "", 1),
		"empty cluster":     strings.Replace(sampleConfig, "cluster: c1\n", "cluster: \"\"\n", 1),
		"mldsa without alg": strings.Replace(sampleConfig, "      alg: ML-DSA-65\n", "", 1),
		"unknown alg":       strings.Replace(sampleConfig, "alg: ECDSA_SHA_256", "alg: ECDSA_SHA_512", 1),
		"bad public key":    strings.Replace(sampleConfig, testECDSAKey, "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE", 1),
		"one key twice":     strings.Replace(sampleConfig, testECDSAKey, testMLDSAKey, 1),
		"empty document":    "",
		"ca without cert":   strings.Replace(strings.Replace(sampleConfig, "  cert: /etc/kanebitsu-webhook/tls.crt\n", "", 1), "  key: /etc/kanebitsu-webhook/tls.key\n", "", 1),
	}
	for name, doc := range bad {
		if _, err := ParseConfig([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseClientAuth(t *testing.T) {
	base := minimalConfig()
	ca := newPKI(t, "ca")
	cert, key := ca.issue(t, "webhook", true)
	withCA := fmt.Sprintf("tls: {cert: %s, key: %s, ca: %s, adminNames: [admin]", cert, key, ca.caPath)
	cases := []struct {
		doc  string
		mode string
		auth tls.ClientAuthType
	}{
		{"", ClientAuthNone, tls.NoClientCert},
		{fmt.Sprintf("tls: {cert: %s, key: %s}\n", cert, key), ClientAuthNone, tls.NoClientCert},
		{withCA + "}\n", ClientAuthAdmin, tls.VerifyClientCertIfGiven},
		{fmt.Sprintf("tls: {cert: %s, key: %s, ca: %s, clientAuth: none}\n", cert, key, ca.caPath), ClientAuthNone, tls.NoClientCert},
		{withCA + ", clientAuth: admin}\n", ClientAuthAdmin, tls.VerifyClientCertIfGiven},
		{withCA + ", clientAuth: all, clientNames: [m1]}\n", ClientAuthAll, tls.RequireAndVerifyClientCert},
	}
	for _, c := range cases {
		cfg, err := ParseConfig([]byte(base + c.doc))
		if err != nil {
			t.Fatalf("%q: %v", c.doc, err)
		}
		if cfg.TLS.ClientAuth != c.mode {
			t.Errorf("%q: clientAuth %q, want %q", c.doc, cfg.TLS.ClientAuth, c.mode)
		}
		tc, err := cfg.ServerTLS()
		if err != nil {
			t.Fatalf("%q: %v", c.doc, err)
		}
		if tc != nil && tc.ClientAuth != c.auth {
			t.Errorf("%q: tls client auth %v, want %v", c.doc, tc.ClientAuth, c.auth)
		}
	}
	for name, doc := range map[string]string{
		"all without ca":          fmt.Sprintf("tls: {cert: %s, key: %s, clientAuth: all, adminNames: [a], clientNames: [b]}\n", cert, key),
		"admin without ca":        fmt.Sprintf("tls: {cert: %s, key: %s, clientAuth: admin, adminNames: [a]}\n", cert, key),
		"ca without adminNames":   fmt.Sprintf("tls: {cert: %s, key: %s, ca: %s}\n", cert, key, ca.caPath),
		"all without clientNames": withCA + ", clientAuth: all}\n",
		"clientNames with admin":  withCA + ", clientNames: [m1]}\n",
		"adminNames with none":    fmt.Sprintf("tls: {cert: %s, key: %s, ca: %s, clientAuth: none, adminNames: [a]}\n", cert, key, ca.caPath),
		"empty admin name":        fmt.Sprintf("tls: {cert: %s, key: %s, ca: %s, adminNames: [a, \"\"]}\n", cert, key, ca.caPath),
		"empty client name":       withCA + ", clientAuth: all, clientNames: [\"\"]}\n",
		"all without tls":         "tls: {clientAuth: all}\n",
		"unknown mode":            withCA + ", clientAuth: some}\n",
		"in chain.tls":            "cluster: c1\nchain: {masters: [https://m1.example], tls: {cert: a, key: b, ca: c, clientAuth: all}}\n" + testSigners(),
	} {
		full := base + doc
		if name == "in chain.tls" {
			full = doc
		}
		if _, err := ParseConfig([]byte(full)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseExpectedPCRs(t *testing.T) {
	base := minimalConfig()
	v7 := strings.Repeat("ab", 32)
	v0 := strings.Repeat("CD", 32)
	zeros := strings.Repeat("0", 64)
	digits := strings.Repeat("12", 32)
	cfg, err := ParseConfig([]byte(base + "expectedPCRs:\n  7: " + v7 + "\n  \"0\": \"0x" + v0 + "\"\n  8: " + zeros + "\n  9: " + digits + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := PCRValues{7: bytes.Repeat([]byte{0xab}, 32), 0: bytes.Repeat([]byte{0xcd}, 32), 8: make([]byte, 32), 9: bytes.Repeat([]byte{0x12}, 32)}
	if len(cfg.ExpectedPCRs) != len(want) {
		t.Fatalf("expectedPCRs %x", cfg.ExpectedPCRs)
	}
	for i, v := range want {
		if !bytes.Equal(cfg.ExpectedPCRs[i], v) {
			t.Fatalf("PCR %d = %x, want %x", i, cfg.ExpectedPCRs[i], v)
		}
	}
	none, err := ParseConfig([]byte(base))
	if err != nil || none.ExpectedPCRs != nil {
		t.Fatalf("no expectedPCRs: %v %v", none.ExpectedPCRs, err)
	}
	for name, doc := range map[string]string{
		"index too high": "expectedPCRs: {24: " + v7 + "}\n",
		"negative index": "expectedPCRs: {-1: " + v7 + "}\n",
		"name index":     "expectedPCRs: {pcr7: " + v7 + "}\n",
		"not hex":        "expectedPCRs: {7: " + strings.Repeat("zz", 32) + "}\n",
		"short value":    "expectedPCRs: {7: abcd}\n",
		"empty value":    "expectedPCRs: {7: }\n",
		"list":           "expectedPCRs: [7]\n",
	} {
		if _, err := ParseConfig([]byte(base + doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDecodeChainFormats(t *testing.T) {
	c := chainOf(t, 2)
	arr, _ := json.Marshal(c)
	obj, _ := json.Marshal(api.ChainResponse{Chain: c})
	for _, b := range [][]byte{arr, obj} {
		got, err := DecodeChain(b)
		if err != nil || len(got) != 2 || !bytes.Equal(got[1].Body, c[1].Body) {
			t.Fatalf("decode %s: %v", b[:1], err)
		}
	}
	path := filepath.Join(t.TempDir(), "chain.json")
	if err := os.WriteFile(path, obj, 0o600); err != nil {
		t.Fatal(err)
	}
	chains, err := FileSource{Path: path}.Chains(context.Background())
	if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
		t.Fatalf("file source: %v", err)
	}
}

type pki struct {
	dir     string
	caPath  string
	certPEM []byte
	keyPEM  []byte
	pool    *x509.CertPool
}

func newPKI(t *testing.T, name string) *pki {
	t.Helper()
	certPEM, keyPEM, err := pqtls.NewCA(name, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p := &pki{dir: t.TempDir(), certPEM: certPEM, keyPEM: keyPEM, pool: x509.NewCertPool()}
	p.pool.AppendCertsFromPEM(certPEM)
	p.caPath = filepath.Join(p.dir, "ca.crt")
	writeFile(t, p.caPath, certPEM)
	return p
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (p *pki) issue(t *testing.T, name string, server bool) (string, string) {
	t.Helper()
	req := pqtls.Request{CommonName: name, Validity: time.Hour, Server: server, Client: !server}
	if server {
		req.IPs = []net.IP{net.ParseIP("127.0.0.1")}
	}
	certPEM, keyPEM, err := pqtls.Issue(p.certPEM, p.keyPEM, req)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(p.dir, name+".crt"), filepath.Join(p.dir, name+".key")
	writeFile(t, cert, certPEM)
	writeFile(t, key, keyPEM)
	return cert, key
}

func (p *pki) issueECDSA(t *testing.T, name string, server bool) tls.Certificate {
	t.Helper()
	cb, _ := pem.Decode(p.certPEM)
	kb, _ := pem.Decode(p.keyPEM)
	ca, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func clientFor(t *testing.T, ca *pki, cert, key string) *http.Client {
	t.Helper()
	tc, err := pqtls.ClientConfig(pqtls.Files{Cert: cert, Key: key, CA: ca.caPath}, "")
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
}

func TestAdminEndpointsNeedClientCert(t *testing.T) {
	serverCA := newPKI(t, "server-ca")
	adminCA := newPKI(t, "admin-ca")
	otherCA := newPKI(t, "other-ca")
	srvCert, srvKey := serverCA.issue(t, "webhook", true)
	adminCert, adminKey := adminCA.issue(t, "admin", false)
	strayCert, strayKey := otherCA.issue(t, "stray", false)
	unlistedCert, unlistedKey := adminCA.issue(t, "node-agent", false)

	for _, mode := range []string{"", ClientAuthAdmin} {
		t.Run("clientAuth="+mode, func(t *testing.T) {
			cfg := &Config{TLS: ListenTLS{TLSConfig: TLSConfig{Cert: srvCert, Key: srvKey, CA: adminCA.caPath}, ClientAuth: mode, AdminNames: []string{"admin"}}}
			adminEndpoints(t, cfg, serverCA, adminCA, adminCert, adminKey, strayCert, strayKey, clientFor(t, serverCA, unlistedCert, unlistedKey))
		})
	}
}

func adminEndpoints(t *testing.T, cfg *Config, serverCA, adminCA *pki, adminCert, adminKey, strayCert, strayKey string, unlisted *http.Client) {
	tc, err := cfg.ServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) { *o = o.WithClientAuth(cfg) })
	var serverLog bytes.Buffer
	var logMu sync.Mutex
	ts := httptest.NewUnstartedServer(e.srv.Handler())
	ts.TLS = tc
	ts.Config.ErrorLog = log.New(writerFunc(func(b []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return serverLog.Write(b)
	}), "", 0)
	ts.StartTLS()
	defer ts.Close()

	anon := clientFor(t, serverCA, "", "")
	admin := clientFor(t, serverCA, adminCert, adminKey)
	stray := clientFor(t, serverCA, strayCert, strayKey)
	ecdsaAdmin := &http.Client{Transport: &http.Transport{TLSClientConfig: pqtls.Apply(&tls.Config{
		RootCAs:      serverCA.pool,
		Certificates: []tls.Certificate{adminCA.issueECDSA(t, "ecdsa-admin", false)},
	})}}
	approval, _ := json.Marshal(signedApproval(api.PendingUnlock{ID: "0000"}, api.DecisionApprove, e.clock.Now().Add(time.Minute), "alice", "bob"))

	status := func(c *http.Client, method, path string) int {
		t.Helper()
		resp, err := doRequest(t, c, method, ts.URL+path, "", bytes.NewReader(approval))
		if err != nil {
			return -1
		}
		closeBody(t, resp)
		return resp.StatusCode
	}
	checks := []struct {
		name   string
		c      *http.Client
		method string
		path   string
		want   int
	}{
		{"anon adv", anon, http.MethodGet, "/adv", http.StatusOK},
		{"anon challenge", anon, http.MethodPost, api.WebhookPathChallenge, http.StatusOK},
		{"anon pending", anon, http.MethodGet, api.WebhookPathPending, http.StatusUnauthorized},
		{"anon approve", anon, http.MethodPost, api.WebhookPathApprove, http.StatusUnauthorized},
		{"admin pending", admin, http.MethodGet, api.WebhookPathPending, http.StatusOK},
		{"admin approve", admin, http.MethodPost, api.WebhookPathApprove, http.StatusNotFound},
		{"stray pending", stray, http.MethodGet, api.WebhookPathPending, http.StatusUnauthorized},
		{"unlisted CN pending", unlisted, http.MethodGet, api.WebhookPathPending, http.StatusForbidden},
		{"unlisted CN approve", unlisted, http.MethodPost, api.WebhookPathApprove, http.StatusForbidden},
		{"unlisted CN adv", unlisted, http.MethodGet, "/adv", http.StatusOK},
		{"ecdsa admin approve", ecdsaAdmin, http.MethodPost, api.WebhookPathApprove, -1},
	}
	for _, c := range checks {
		if got := status(c.c, c.method, c.path); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
	const refusal = `peer certificate "ecdsa-admin" has a ECDSA key, ML-DSA required`
	deadline := time.Now().Add(5 * time.Second)
	for {
		logMu.Lock()
		got := serverLog.String()
		logMu.Unlock()
		if strings.Contains(got, refusal) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server log does not show the ECDSA refusal:\n%s", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

func TestMasterSource(t *testing.T) {
	ca := newPKI(t, "cluster-ca")
	srvCert, srvKey := ca.issue(t, "m1", true)
	cliCert, cliKey := ca.issue(t, "webhook", false)
	c := chainOf(t, 4)
	var sawCN string
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != api.AdminPathChain || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		sawCN = r.TLS.PeerCertificates[0].Subject.CommonName
		if werr := writeJSON(w, api.ChainResponse{Chain: c}); werr != nil {
			t.Error(werr)
		}
	}))
	tc, err := pqtls.ServerConfig(pqtls.Files{Cert: srvCert, Key: srvKey, CA: ca.caPath}, tls.RequireAndVerifyClientCert)
	if err != nil {
		t.Fatal(err)
	}
	ts.TLS = tc
	ts.StartTLS()
	defer ts.Close()

	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()

	cfg := &Config{Chain: ChainConfig{Masters: []string{downURL, ts.URL + "/"}, TLS: TLSConfig{Cert: cliCert, Key: cliKey, CA: ca.caPath}}}
	src, err := cfg.ChainSource()
	if err != nil {
		t.Fatal(err)
	}
	chains, err := src.Chains(context.Background())
	if err != nil || len(chains) != 1 || len(chains[0]) != 4 {
		t.Fatalf("chains %d %v", len(chains), err)
	}
	if sawCN != "webhook" {
		t.Fatalf("client cert CN %q", sawCN)
	}
}
