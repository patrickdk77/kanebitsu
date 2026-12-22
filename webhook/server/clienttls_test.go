package server

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

func serveCert(t *testing.T, h http.Handler, cert tls.Certificate) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(h)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: pqtls.Curves}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func leafPin(ts *httptest.Server) string {
	sum := sha256.Sum256(ts.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func (p *pki) issueMLDSA(t *testing.T, name string, notBefore, notAfter time.Time) tls.Certificate {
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
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, sk.PublicKey(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: sk}
}

func (p *pki) writePair(t *testing.T, name string, c tls.Certificate) (string, string) {
	t.Helper()
	kd, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(p.dir, name+".crt"), filepath.Join(p.dir, name+".key")
	writeFile(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}))
	writeFile(t, key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	return cert, key
}

func (e *env) at(u string, hybrid bool) api.SlotRequest {
	r := e.req(tangslot.AttestTPM)
	if hybrid {
		r = e.hybridReq(tangslot.AttestTPM)
	}
	r.Params["url"] = u
	return r
}

func roundTrip(base *http.Client, r api.SlotRequest, servers ...tangslot.ServerTLS) error {
	s, err := tangslot.NewSlot(tangslot.Config{HTTPClient: base, Attester: fakeAttester{node: "m1"}, Servers: servers})
	if err != nil {
		return err
	}
	ctx := context.Background()
	w, err := s.Wrap(ctx, r, secret, nil)
	if err != nil {
		return fmt.Errorf("wrap: %w", err)
	}
	got, err := s.Unwrap(ctx, r, w, nil)
	if err != nil {
		return fmt.Errorf("unwrap: %w", err)
	}
	if !bytes.Equal(got, secret) {
		return errors.New("secret mismatch")
	}
	return nil
}

func wantErr(t *testing.T, name string, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Errorf("%s: got %v, want an error with %q", name, err, sub)
	}
}

func TestServerCertPin(t *testing.T) {
	e := newPQEnv(t, nil)
	other := newPKI(t, "other-ca")
	pin := leafPin(e.ts)
	bare := &http.Client{}
	ctx := context.Background()

	wantErr(t, "no settings and a private CA", roundTrip(bare, e.at(e.ts.URL, true)), "unknown authority")
	if err := roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: e.ts.URL, ServerCertSHA256: pin}); err != nil {
		t.Fatalf("pinned leaf: %v", err)
	}
	var colons []string
	for i := 0; i < len(pin); i += 2 {
		colons = append(colons, strings.ToUpper(pin[i:i+2]))
	}
	if err := roundTrip(bare, e.at(e.ts.URL+"/", true), tangslot.ServerTLS{URL: strings.Replace(e.ts.URL, "https", "HTTPS", 1) + "/tang", ServerCertSHA256: strings.Join(colons, ":")}); err != nil {
		t.Fatalf("pin as upper case with colons, url with a path: %v", err)
	}
	if err := roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: e.ts.URL, ServerCertSHA256: "sha256 Fingerprint=" + strings.Join(colons, ":")}); err != nil {
		t.Fatalf("pin as openssl prints it: %v", err)
	}
	if err := roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: e.ts.URL, ServerCertSHA256: pin, CA: e.ca.caPath}); err != nil {
		t.Fatalf("pin and CA: %v", err)
	}
	wrong := strings.Repeat("0", 64)
	wantErr(t, "wrong pin", roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: e.ts.URL, ServerCertSHA256: wrong}), "does not match the pinned")
	wantErr(t, "right pin, wrong CA", roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: e.ts.URL, ServerCertSHA256: pin, CA: other.caPath}), "unknown authority")
	wantErr(t, "pin for another port", roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: "https://127.0.0.1:1", ServerCertSHA256: pin}), "unknown authority")

	ecdsaSrv := serveCert(t, e.srv.Handler(), e.ca.issueECDSA(t, "ecdsa-webhook", true))
	wantErr(t, "pinned ECDSA leaf", roundTrip(bare, e.at(ecdsaSrv.URL, false), tangslot.ServerTLS{URL: ecdsaSrv.URL, ServerCertSHA256: leafPin(ecdsaSrv)}), `peer certificate "ecdsa-webhook" has a ECDSA key, ML-DSA required`)

	expired := serveCert(t, e.srv.Handler(), e.ca.issueMLDSA(t, "expired", time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)))
	wantErr(t, "pinned expired leaf", roundTrip(bare, e.at(expired.URL, false), tangslot.ServerTLS{URL: expired.URL, ServerCertSHA256: leafPin(expired)}), "pinned server certificate is valid from")

	cfg := tangslot.Config{HTTPClient: bare, Servers: []tangslot.ServerTLS{{URL: e.ts.URL, ServerCertSHA256: pin}}}
	if thps, err := cfg.Thumbprints(ctx, e.ts.URL); err != nil || len(thps) != 1 || thps[0] != e.thp {
		t.Fatalf("Thumbprints with a pin: %v %v", thps, err)
	}
	if kem, err := cfg.KEMThumbprint(ctx, e.ts.URL); err != nil || kem != e.srv.opts.Keys.KEMThumbprint() {
		t.Fatalf("KEMThumbprint with a pin: %q %v", kem, err)
	}
	cfg.Servers[0].ServerCertSHA256 = wrong
	if _, err := cfg.Thumbprints(ctx, e.ts.URL); err == nil {
		t.Fatal("Thumbprints ignored a wrong pin")
	}
	if _, err := cfg.KEMThumbprint(ctx, e.ts.URL); err == nil {
		t.Fatal("KEMThumbprint ignored a wrong pin")
	}
}

func TestServerCAMode(t *testing.T) {
	e := newPQEnv(t, nil)
	bare := &http.Client{}
	if err := roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: e.ts.URL, CA: e.ca.caPath}); err != nil {
		t.Fatalf("ML-DSA server under its CA: %v", err)
	}
	ecdsaSrv := serveCert(t, e.srv.Handler(), e.ca.issueECDSA(t, "ecdsa-webhook", true))
	for name, r := range map[string]api.SlotRequest{"classical": e.at(ecdsaSrv.URL, false), "hybrid": e.at(ecdsaSrv.URL, true)} {
		wantErr(t, "ECDSA server, "+name+" slot", roundTrip(bare, r, tangslot.ServerTLS{URL: ecdsaSrv.URL, CA: e.ca.caPath}), `peer certificate "ecdsa-webhook" has a ECDSA key, ML-DSA required`)
	}
	byName := strings.Replace(e.ts.URL, "127.0.0.1", "localhost", 1)
	wantErr(t, "host name not in the certificate", roundTrip(bare, e.at(byName, true), tangslot.ServerTLS{URL: byName, CA: e.ca.caPath}), "wanted to match localhost")
}

func TestSystemRootsMode(t *testing.T) {
	e := newPQEnv(t, nil)
	ecdsaSrv := serveCert(t, e.srv.Handler(), e.ca.issueECDSA(t, "public-webhook", true))
	roots := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.ca.pool}}}
	ctx := context.Background()
	for name, r := range map[string]api.SlotRequest{"classical": e.at(ecdsaSrv.URL, false), "hybrid": e.at(ecdsaSrv.URL, true)} {
		if err := roundTrip(roots, r); err != nil {
			t.Errorf("%s slot, ECDSA server under the roots: %v", name, err)
		}
		if err := roundTrip(roots, r, tangslot.ServerTLS{URL: ecdsaSrv.URL}); err != nil {
			t.Errorf("%s slot, entry with only a url: %v", name, err)
		}
	}
	cfg := tangslot.Config{HTTPClient: roots}
	if thps, err := cfg.Thumbprints(ctx, ecdsaSrv.URL); err != nil || len(thps) != 1 {
		t.Fatalf("Thumbprints: %v %v", thps, err)
	}
	if kem, err := cfg.KEMThumbprint(ctx, ecdsaSrv.URL); err != nil || kem == "" {
		t.Fatalf("KEMThumbprint: %q %v", kem, err)
	}
	wantErr(t, "real system roots", roundTrip(&http.Client{}, e.at(ecdsaSrv.URL, true)), "unknown authority")
	byName := strings.Replace(ecdsaSrv.URL, "127.0.0.1", "localhost", 1)
	wantErr(t, "host name not in the certificate", roundTrip(roots, e.at(byName, true)), "wanted to match localhost")
}

func TestServerSettingsRefused(t *testing.T) {
	ca := newPKI(t, "ca")
	cert, key := ca.issue(t, "client", false)
	ecdsaCert, ecdsaKey := ca.writePair(t, "ecdsa-client", ca.issueECDSA(t, "ecdsa-client", false))
	pin := strings.Repeat("ab", 32)
	cases := map[string]struct {
		client  *http.Client
		servers []tangslot.ServerTLS
		want    string
	}{
		"ECDSA client certificate": {nil, []tangslot.ServerTLS{{URL: "https://w.example", CA: ca.caPath, Cert: ecdsaCert, Key: ecdsaKey}}, "ML-DSA required"},
		"cert without key":         {nil, []tangslot.ServerTLS{{URL: "https://w.example", Cert: cert}}, "load key pair"},
		"short pin":                {nil, []tangslot.ServerTLS{{URL: "https://w.example", ServerCertSHA256: "abcd"}}, "not a hex SHA-256"},
		"pin on http":              {nil, []tangslot.ServerTLS{{URL: "http://w.example", ServerCertSHA256: pin}}, "need an https url"},
		"client cert on http":      {nil, []tangslot.ServerTLS{{URL: "http://w.example", Cert: cert, Key: key}}, "need an https url"},
		"listed twice":             {nil, []tangslot.ServerTLS{{URL: "https://W.example/a", CA: ca.caPath}, {URL: "https://w.example:443/b", ServerCertSHA256: pin}}, "listed twice"},
		"no host":                  {nil, []tangslot.ServerTLS{{URL: "https:///tang", CA: ca.caPath}}, "has no host"},
		"foreign transport":        {&http.Client{Transport: rtFunc(http.DefaultTransport.RoundTrip)}, []tangslot.ServerTLS{{URL: "https://w.example", CA: ca.caPath}}, "*http.Transport"},
	}
	for name, c := range cases {
		cfg := tangslot.Config{HTTPClient: c.client, Servers: c.servers}
		_, err := tangslot.NewSlot(cfg)
		wantErr(t, name, err, c.want)
		_, werr := tangslot.New(cfg).Wrap(context.Background(), api.SlotRequest{}, secret, nil)
		if err != nil && (werr == nil || werr.Error() != err.Error()) {
			t.Errorf("%s: New's slot returned %v, want %v", name, werr, err)
		}
		if _, terr := cfg.Thumbprints(context.Background(), "https://w.example"); err != nil && (terr == nil || terr.Error() != err.Error()) {
			t.Errorf("%s: Thumbprints returned %v, want %v", name, terr, err)
		}
	}
}

func TestClientAuthAll(t *testing.T) {
	serverCA := newPKI(t, "server-ca")
	clientCA := newPKI(t, "client-ca")
	otherCA := newPKI(t, "other-ca")
	srvCert, srvKey := serverCA.issue(t, "webhook", true)
	nodeCert, nodeKey := clientCA.issue(t, "m1", false)
	adminCert, adminKey := clientCA.issue(t, "admin", false)
	intruderCert, intruderKey := clientCA.issue(t, "intruder", false)
	strayCert, strayKey := otherCA.issue(t, "stray", false)
	cfg, err := ParseConfig(fmt.Appendf(nil, "tls: {cert: %s, key: %s, ca: %s, clientAuth: all, adminNames: [admin], clientNames: [m1, m2]}\n%s", srvCert, srvKey, clientCA.caPath, minimalConfig()))
	if err != nil {
		t.Fatal(err)
	}
	tc, err := cfg.ServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	var serverLog bytes.Buffer
	var logMu sync.Mutex
	e := newEnvTLS(t, func(o *Options) { *o = o.WithClientAuth(cfg) }, func(e *env, h http.Handler) {
		e.ts = httptest.NewUnstartedServer(h)
		e.ts.TLS = tc
		e.ts.Config.ErrorLog = log.New(writerFunc(func(b []byte) (int, error) {
			logMu.Lock()
			defer logMu.Unlock()
			return serverLog.Write(b)
		}), "", 0)
		e.ts.StartTLS()
		e.client = clientFor(t, serverCA, adminCert, adminKey)
	})
	bare := &http.Client{}
	node := tangslot.ServerTLS{URL: e.ts.URL, CA: serverCA.caPath, Cert: nodeCert, Key: nodeKey}
	if err := roundTrip(bare, e.at(e.ts.URL, true), node); err != nil {
		t.Fatalf("node with an ML-DSA client certificate: %v", err)
	}
	pinned := tangslot.ServerTLS{URL: e.ts.URL, ServerCertSHA256: leafPin(e.ts), Cert: nodeCert, Key: nodeKey}
	if err := roundTrip(bare, e.at(e.ts.URL, false), pinned); err != nil {
		t.Fatalf("pinned server with a client certificate: %v", err)
	}
	if thps, err := (tangslot.Config{HTTPClient: bare, Servers: []tangslot.ServerTLS{node}}).Thumbprints(context.Background(), e.ts.URL); err != nil || len(thps) != 1 {
		t.Fatalf("Thumbprints with a client certificate: %v %v", thps, err)
	}
	if ids := e.pendingIDs(); len(ids) != 0 {
		t.Fatalf("pending %v", ids)
	}
	wantErr(t, "no client certificate", roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: e.ts.URL, CA: serverCA.caPath}), "certificate required")
	wantErr(t, "unlisted CN", roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: e.ts.URL, CA: serverCA.caPath, Cert: intruderCert, Key: intruderKey}), `client certificate "intruder" is not allowed here`)
	nodeClient, intruder := clientFor(t, serverCA, nodeCert, nodeKey), clientFor(t, serverCA, intruderCert, intruderKey)
	for _, c := range []struct {
		name   string
		c      *http.Client
		method string
		path   string
		want   int
	}{
		{"admin adv", e.client, http.MethodGet, "/adv", http.StatusOK},
		{"admin kem", e.client, http.MethodGet, api.WebhookPathKEM, http.StatusOK},
		{"node kem", nodeClient, http.MethodGet, api.WebhookPathKEM, http.StatusOK},
		{"node pending", nodeClient, http.MethodGet, api.WebhookPathPending, http.StatusForbidden},
		{"node approve", nodeClient, http.MethodPost, api.WebhookPathApprove, http.StatusForbidden},
		{"intruder adv", intruder, http.MethodGet, "/adv", http.StatusForbidden},
		{"intruder challenge", intruder, http.MethodPost, api.WebhookPathChallenge, http.StatusForbidden},
		{"intruder pending", intruder, http.MethodGet, api.WebhookPathPending, http.StatusForbidden},
	} {
		req, _ := http.NewRequest(c.method, e.ts.URL+c.path, strings.NewReader("{}"))
		resp, err := c.c.Do(req)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s: got %d, want %d", c.name, resp.StatusCode, c.want)
		}
	}
	wantErr(t, "client certificate from another CA", roundTrip(bare, e.at(e.ts.URL, true), tangslot.ServerTLS{URL: e.ts.URL, CA: serverCA.caPath, Cert: strayCert, Key: strayKey}), "certificate required")

	ecdsaClient := &http.Client{Transport: &http.Transport{TLSClientConfig: pqtls.Apply(&tls.Config{
		RootCAs:      serverCA.pool,
		Certificates: []tls.Certificate{clientCA.issueECDSA(t, "ecdsa-node", false)},
	})}}
	anon := clientFor(t, serverCA, "", "")
	for _, path := range []string{"/adv", api.WebhookPathKEM, api.WebhookPathChallenge, api.WebhookPathPending} {
		for name, c := range map[string]*http.Client{"anon": anon, "ecdsa": ecdsaClient} {
			req, _ := http.NewRequest(http.MethodGet, e.ts.URL+path, nil)
			if path == api.WebhookPathChallenge {
				req.Method = http.MethodPost
			}
			if resp, err := c.Do(req); err == nil {
				resp.Body.Close()
				t.Errorf("%s %s: got %d, want a failed handshake", name, path, resp.StatusCode)
			}
		}
	}
	logMu.Lock()
	defer logMu.Unlock()
	if !strings.Contains(serverLog.String(), `peer certificate "ecdsa-node" has a ECDSA key, ML-DSA required`) {
		t.Fatalf("server log does not show the ECDSA refusal:\n%s", serverLog.String())
	}
}
