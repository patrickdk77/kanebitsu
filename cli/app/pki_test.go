package app

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data := readTestFile(t, path)
	b, _ := pem.Decode(data)
	if b == nil {
		t.Fatalf("%s: no PEM", path)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func pkiFiles(dir string) pqtls.Files {
	return pqtls.Files{Cert: filepath.Join(dir, "tls.crt"), Key: filepath.Join(dir, "tls.key"), CA: filepath.Join(dir, "ca.crt")}
}

func TestPKICommands(t *testing.T) {
	dir := isolate(t)
	caDir := filepath.Join(dir, "ca")
	r := runCLI(t, Deps{}, "pki", "ca", "--cn", "prod ca", "--out", caDir, "--days", "30")
	if r.code != 0 || !strings.Contains(r.out, filepath.Join(caDir, "ca.key")) {
		t.Fatalf("pki ca: %d %s %s", r.code, r.out, r.err)
	}
	if m := mode(t, filepath.Join(caDir, "ca.key")); m != 0o600 {
		t.Fatalf("ca.key mode %o", m)
	}
	if m := mode(t, caDir); m != 0o700 {
		t.Fatalf("CA dir mode %o", m)
	}
	ca := readCert(t, filepath.Join(caDir, "ca.crt"))
	if !ca.IsCA || ca.PublicKeyAlgorithm != x509.MLDSA || ca.Subject.CommonName != "prod ca" {
		t.Fatalf("CA %v %v %q", ca.IsCA, ca.PublicKeyAlgorithm, ca.Subject.CommonName)
	}
	if d := time.Until(ca.NotAfter); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("CA expires in %v", d)
	}

	before := readTestFile(t, filepath.Join(caDir, "ca.key"))
	r = runCLI(t, Deps{}, "pki", "ca", "--cn", "again", "--out", caDir)
	after := readTestFile(t, filepath.Join(caDir, "ca.key"))
	if r.code == 0 || !strings.Contains(r.err, "already exists") || string(before) != string(after) {
		t.Fatalf("CA overwrite: %d %s", r.code, r.err)
	}

	peer := filepath.Join(dir, "m1")
	r = runCLI(t, Deps{}, "pki", "issue", "--ca", caDir, "--cn", "m1", "--dns", "m1.example,localhost", "--ip", "127.0.0.1",
		"--ip", "::1", "--server", "--client", "--out", peer)
	if r.code != 0 {
		t.Fatalf("pki issue: %s", r.err)
	}
	if m := mode(t, filepath.Join(peer, "tls.key")); m != 0o600 {
		t.Fatalf("tls.key mode %o", m)
	}
	leaf := readCert(t, filepath.Join(peer, "tls.crt"))
	if leaf.PublicKeyAlgorithm != x509.MLDSA || leaf.Subject.CommonName != "m1" || leaf.IsCA ||
		!slices.Equal(leaf.DNSNames, []string{"m1.example", "localhost"}) || len(leaf.IPAddresses) != 2 ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) {
		t.Fatalf("leaf %v %q %v %v %v", leaf.PublicKeyAlgorithm, leaf.Subject.CommonName, leaf.DNSNames, leaf.IPAddresses, leaf.ExtKeyUsage)
	}
	if d := time.Until(leaf.NotAfter); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Fatalf("leaf expires in %v", d)
	}
	if err := leaf.CheckSignatureFrom(ca); err != nil {
		t.Fatalf("leaf not signed by the CA: %v", err)
	}
	if string(readTestFile(t, filepath.Join(peer, "ca.crt"))) != string(readTestFile(t, filepath.Join(caDir, "ca.crt"))) {
		t.Fatal("ca.crt copy differs")
	}

	before = readTestFile(t, filepath.Join(peer, "tls.key"))
	r = runCLI(t, Deps{}, "pki", "issue", "--ca", caDir, "--cn", "m1", "--server", "--out", peer)
	after = readTestFile(t, filepath.Join(peer, "tls.key"))
	if r.code == 0 || !strings.Contains(r.err, "already exists") || string(before) != string(after) {
		t.Fatalf("leaf overwrite: %d %s", r.code, r.err)
	}
	half := filepath.Join(dir, "half")
	if ferr := os.MkdirAll(half, 0o700); ferr != nil {
		t.Fatal(ferr)
	}
	if ferr := os.WriteFile(filepath.Join(half, "ca.crt"), []byte("mine"), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	r = runCLI(t, Deps{}, "pki", "issue", "--ca", caDir, "--cn", "x", "--client", "--out", half)
	if _, err := os.Stat(filepath.Join(half, "tls.key")); r.code == 0 || err == nil || string(readTestFile(t, filepath.Join(half, "ca.crt"))) != "mine" {
		t.Fatalf("partial overwrite: %d %s", r.code, r.err)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"pki", "issue", "--ca", caDir, "--cn", "x", "--out", filepath.Join(dir, "x1")}, "server or client usage"},
		{[]string{"pki", "issue", "--ca", caDir, "--cn", "x", "--client", "--ip", "m1", "--out", filepath.Join(dir, "x2")}, "not an IP address"},
		{[]string{"pki", "issue", "--ca", filepath.Join(dir, "nope"), "--cn", "x", "--client", "--out", filepath.Join(dir, "x3")}, "no such file"},
		{[]string{"pki", "issue", "--ca", peer, "--cn", "x", "--client", "--out", filepath.Join(dir, "x4")}, "no such file"},
		{[]string{"pki", "issue", "--ca", caDir, "--cn", "x", "--client", "--days", "0", "--out", filepath.Join(dir, "x5")}, "--days 0"},
		{[]string{"pki", "ca", "--cn", "x", "--out", filepath.Join(dir, "x6"), "--days", "99999999"}, "--days 99999999"},
		{[]string{"pki", "ca", "--out", filepath.Join(dir, "x7")}, `"cn" not set`},
		{[]string{"pki", "issue", "--ca", caDir, "--cn", "x", "--client"}, `"out" not set`},
	} {
		r := runCLI(t, Deps{}, tc.args...)
		if r.code == 0 || !strings.Contains(r.err, tc.want) {
			t.Errorf("%v: %d %s", tc.args, r.code, r.err)
		}
	}
	for _, d := range []string{"x1", "x2", "x3", "x4", "x5", "x6", "x7"} {
		if _, err := os.Stat(filepath.Join(dir, d)); err == nil {
			t.Errorf("%s created by a failed command", d)
		}
	}
	halfRoot, err := os.OpenRoot(half)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := halfRoot.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	if err := writeNew(halfRoot, "ca.crt", []byte("new"), 0o600); err == nil || string(must(halfRoot.ReadFile("ca.crt"))) != "mine" {
		t.Fatalf("writeNew replaced an existing file: %v", err)
	}
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := readFileIn(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func issue(t *testing.T, caDir, out string, args ...string) pqtls.Files {
	t.Helper()
	r := runCLI(t, Deps{}, append([]string{"pki", "issue", "--ca", caDir, "--out", out}, args...)...)
	if r.code != 0 {
		t.Fatalf("pki issue %v: %s", args, r.err)
	}
	return pkiFiles(out)
}

type serverSide struct {
	cn       string
	err      error
	closeErr error
}

func handshake(t *testing.T, server, client pqtls.Files, clientAuth tls.ClientAuthType) (tls.ConnectionState, string, error) {
	t.Helper()
	sc, err := pqtls.ServerConfig(server, clientAuth)
	if err != nil {
		t.Fatal(err)
	}
	sc.SessionTicketsDisabled = true
	cc, err := pqtls.ClientConfig(client, "")
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	tcpLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := tls.NewListener(tcpLn, sc)
	defer func() {
		if cerr := ln.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	done := make(chan serverSide, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			done <- serverSide{err: aerr}
			return
		}
		tc := c.(*tls.Conn)
		side := serverSide{err: c.SetDeadline(time.Now().Add(5 * time.Second))}
		if side.err == nil {
			side.err = tc.HandshakeContext(t.Context())
		}
		if side.err == nil {
			if pc := tc.ConnectionState().PeerCertificates; len(pc) > 0 {
				side.cn = pc[0].Subject.CommonName
			}
		}
		side.closeErr = c.Close()
		done <- side
	}()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cc}
	nc, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		if srv := <-done; srv.closeErr != nil {
			t.Error(srv.closeErr)
		}
		return tls.ConnectionState{}, "", err
	}
	conn := nc.(*tls.Conn)
	cs := conn.ConnectionState()
	srv := <-done
	if srv.closeErr != nil {
		t.Error(srv.closeErr)
	}
	cerr := conn.Close()
	if srv.err != nil {
		return cs, "", errors.Join(fmt.Errorf("server: %w", srv.err), cerr)
	}
	if cerr != nil {
		t.Error(cerr)
	}
	return cs, srv.cn, nil
}

func TestPKIIssueFollowsCAKeySymlink(t *testing.T) {
	dir := isolate(t)
	caDir := filepath.Join(dir, "ca")
	if r := runCLI(t, Deps{}, "pki", "ca", "--cn", "prod ca", "--out", caDir); r.code != 0 {
		t.Fatalf("pki ca: %d %s", r.code, r.err)
	}
	stick := t.TempDir()
	for _, name := range []string{"ca.key", "ca.crt"} {
		moved := filepath.Join(stick, name)
		if err := os.Rename(filepath.Join(caDir, name), moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, filepath.Join(caDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if r := runCLI(t, Deps{}, "pki", "issue", "--ca", caDir, "--cn", "m1", "--server", "--out", filepath.Join(dir, "m1")); r.code != 0 {
		t.Fatalf("pki issue with ca.key and ca.crt symlinked out of --ca: %d %s", r.code, r.err)
	}
}

func TestPKIOutputHandshakes(t *testing.T) {
	dir := isolate(t)
	caDir := filepath.Join(dir, "ca")
	if r := runCLI(t, Deps{}, "pki", "ca", "--cn", "kanebitsu ca", "--out", caDir); r.code != 0 {
		t.Fatal(r.err)
	}
	peer1 := issue(t, caDir, filepath.Join(dir, "m1"), "--cn", "m1", "--ip", "127.0.0.1", "--server", "--client")
	peer2 := issue(t, caDir, filepath.Join(dir, "m2"), "--cn", "m2", "--ip", "127.0.0.1", "--server", "--client")
	admin := issue(t, caDir, filepath.Join(dir, "alice"), "--cn", "alice", "--client")
	webhook := issue(t, caDir, filepath.Join(dir, "webhook"), "--cn", "webhook", "--ip", "127.0.0.1", "--server")

	for _, tc := range []struct {
		name           string
		server, client pqtls.Files
		wantCN         string
	}{
		{"plugin peers", peer1, peer2, "m2"},
		{"plugin peers reversed", peer2, peer1, "m1"},
		{"admin to plugin", peer1, admin, "alice"},
		{"admin to webhook", webhook, admin, "alice"},
	} {
		cs, cn, err := handshake(t, tc.server, tc.client, tls.RequireAndVerifyClientCert)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 || cn != tc.wantCN ||
			cs.PeerCertificates[0].PublicKeyAlgorithm != x509.MLDSA {
			t.Errorf("%s: version %x curve %v client %q", tc.name, cs.Version, cs.CurveID, cn)
		}
	}
	noClientCert := pqtls.Files{CA: admin.CA}
	if _, _, err := handshake(t, webhook, noClientCert, tls.VerifyClientCertIfGiven); err != nil {
		t.Errorf("thumbprint-style client without a certificate: %v", err)
	}
	if _, _, err := handshake(t, admin, peer1, tls.RequireAndVerifyClientCert); err == nil {
		t.Error("a client-only certificate served as a server")
	}
	if _, _, err := handshake(t, peer1, webhook, tls.RequireAndVerifyClientCert); err == nil {
		t.Error("a server-only certificate accepted as a client")
	}

	sc, err := pqtls.ServerConfig(peer1, tls.RequireAndVerifyClientCert)
	if err != nil {
		t.Fatal(err)
	}
	var seenCN string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCN = r.TLS.PeerCertificates[0].Subject.CommonName
		writeJSON(t, w, api.Status{Node: "m1", Cluster: "prod", Generation: 3})
	}))
	srv.TLS = sc
	srv.StartTLS()
	defer srv.Close()
	r := runCLI(t, Deps{}, "--master", srv.URL, "--tls-cert", admin.Cert, "--tls-key", admin.Key, "--tls-ca", admin.CA, "status")
	if r.code != 0 || !strings.Contains(r.out, "m1") || seenCN != "alice" {
		t.Fatalf("status over pki certificates: %d %s %s %q", r.code, r.out, r.err, seenCN)
	}
}

func ecdsaServer(t *testing.T, dir string) (caFile string, cert tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ecdsa ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "classic"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(dir, "ecdsa-ca.pem")
	if ferr := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if ferr := os.WriteFile(filepath.Join(dir, "classic.crt"), certPEM, 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	if ferr := os.WriteFile(filepath.Join(dir, "classic.key"), keyPEM, 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caFile, cert
}

func TestCLIRefusesClassicalServers(t *testing.T) {
	dir := isolate(t)
	caDir := filepath.Join(dir, "ca")
	if r := runCLI(t, Deps{}, "pki", "ca", "--cn", "ca", "--out", caDir); r.code != 0 {
		t.Fatal(r.err)
	}
	admin := issue(t, caDir, filepath.Join(dir, "alice"), "--cn", "alice", "--client")
	ecdsaCA, cert := ecdsaServer(t, dir)
	hits := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case api.AdminPathNodeInfo:
			writeJSON(t, w, api.NodeInfo{Name: "m4", TPMWrapPub: "w", TPMAKPub: "a"})
		case api.WebhookPathPending:
			writeJSON(t, w, []api.PendingUnlock{})
		default:
			writeJSON(t, w, api.Status{Node: "m1"})
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: pqtls.Curves}
	srv.StartTLS()
	defer srv.Close()
	tlsFlags := []string{"--tls-cert", admin.Cert, "--tls-key", admin.Key}

	for _, args := range [][]string{
		{"--master", srv.URL, "--tls-ca", ecdsaCA, "status"},
		{"--master", srv.URL, "--tls-ca", ecdsaCA, "status", "--all"},
		{"--tls-ca", ecdsaCA, "node", "add", "m4", "--from", srv.URL},
		{"--webhook", srv.URL, "--webhook-ca", ecdsaCA, "webhook", "pending"},
		{"--webhook", srv.URL, "--webhook-ca", ecdsaCA, "--signer-ssh-key-file", newAdmin(t, "bob").keyFile, "webhook", "approve", "p-1"},
	} {
		r := runCLI(t, Deps{}, append(tlsFlags, args...)...)
		if r.code == 0 || !strings.Contains(r.err+r.out, "ML-DSA required") {
			t.Errorf("%v: %d %s %s", args, r.code, r.out, r.err)
		}
	}
	if hits != 0 {
		t.Fatalf("the ECDSA server answered %d requests", hits)
	}

	r := runCLI(t, Deps{}, "--tls-cert", filepath.Join(dir, "classic.crt"), "--tls-key", filepath.Join(dir, "classic.key"), "--master", srv.URL, "status")
	if r.code == 0 || !strings.Contains(r.err, "ML-DSA required") {
		t.Fatalf("ECDSA admin certificate: %d %s", r.code, r.err)
	}
}

func stockTang(t *testing.T, cert tls.Certificate, mod func(*tls.Config)) (*httptest.Server, string, *[]tls.ConnectionState) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: &priv.PublicKey, Algorithm: "ES512"}
	var m map[string]any
	if jerr := json.Unmarshal(must(jwk.MarshalJSON()), &m); jerr != nil {
		t.Fatal(jerr)
	}
	m["key_ops"] = []string{"verify"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES512, Key: priv}, (&jose.SignerOptions{}).WithContentType("jwk-set+json"))
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(must(json.Marshal(map[string]any{"keys": []any{m}})))
	if err != nil {
		t.Fatal(err)
	}
	adv := jws.FullSerialize()
	var seen []tls.ConnectionState
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, *r.TLS)
		if r.URL.Path != "/adv" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/jose+json")
		if _, werr := w.Write([]byte(adv)); werr != nil {
			t.Error(werr)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert}
	if mod != nil {
		mod(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return srv, base64.RawURLEncoding.EncodeToString(tp), &seen
}

func TestThumbprintStockTangOverHTTPS(t *testing.T) {
	dir := isolate(t)
	caDir := filepath.Join(dir, "ca")
	if r := runCLI(t, Deps{}, "pki", "ca", "--cn", "ca", "--out", caDir); r.code != 0 {
		t.Fatal(r.err)
	}
	admin := issue(t, caDir, filepath.Join(dir, "alice"), "--cn", "alice", "--client")
	ecdsaCA, cert := ecdsaServer(t, dir)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(readTestFile(t, ecdsaCA))
	sys := Deps{SystemRoots: roots}
	base := []string{"--tls-cert", admin.Cert, "--tls-key", admin.Key, "--tls-ca", admin.CA, "webhook", "thumbprint"}

	srv, thp, seen := stockTang(t, cert, nil)
	r := runCLI(t, sys, append(base, srv.URL)...)
	if r.code != 0 || r.out != "thp "+thp+"\nkem none\n" {
		t.Fatalf("stock Tang over https: %d %q %s", r.code, r.out, r.err)
	}
	if len(*seen) != 2 {
		t.Fatalf("%d requests, want /adv and /v1/kem", len(*seen))
	}
	for _, cs := range *seen {
		if cs.Version != tls.VersionTLS13 || !slices.Contains(pqtls.Curves, cs.CurveID) || len(cs.PeerCertificates) != 0 {
			t.Fatalf("version %x curve %v, %d client certificates", cs.Version, cs.CurveID, len(cs.PeerCertificates))
		}
	}

	for name, mod := range map[string]func(*tls.Config){
		"classical curves only": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} },
		"TLS 1.2 only":          func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }, //nolint:gosec // a TLS 1.2 Tang server the CLI must refuse
	} {
		modSrv, _, modSeen := stockTang(t, cert, mod)
		if r = runCLI(t, sys, append(base, modSrv.URL)...); r.code == 0 || len(*modSeen) != 0 {
			t.Errorf("%s: %d %q", name, r.code, r.out)
		}
	}
	r = runCLI(t, Deps{SystemRoots: x509.NewCertPool()}, "webhook", "thumbprint", srv.URL)
	if r.code == 0 || !strings.Contains(r.err, "unknown authority") || len(*seen) != 2 {
		t.Fatalf("stock Tang certificate from a CA outside the system roots: %d %q %s", r.code, r.out, r.err)
	}
	r = runCLI(t, sys, "--webhook-ca", ecdsaCA, "webhook", "thumbprint", srv.URL)
	if r.code == 0 || !strings.Contains(r.err, "ML-DSA required") || len(*seen) != 2 {
		t.Fatalf("stock Tang ECDSA certificate with webhook.ca set: %d %q %s", r.code, r.out, r.err)
	}
}

func TestEtcdTLSKeepsDefaults(t *testing.T) {
	dir := t.TempDir()
	caFile, cert := ecdsaServer(t, dir)
	cfg, err := plainTLS(filepath.Join(dir, "classic.crt"), filepath.Join(dir, "classic.key"), caFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != 0 || cfg.MaxVersion != 0 || cfg.CurvePreferences != nil || cfg.VerifyConnection != nil || len(cfg.Certificates) != 1 {
		t.Fatalf("etcd config is not Go's default: %+v", cfg)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(readTestFile(t, caFile))
	var seen *tls.ConnectionState
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.TLS
		if jerr := json.NewEncoder(w).Encode(map[string]string{}); jerr != nil {
			t.Error(jerr)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool} //nolint:gosec // a TLS 1.2 etcd-style server the etcd client must still reach
	srv.StartTLS()
	defer srv.Close()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("etcd-style TLS 1.2 server with ECDSA certificates: %v", err)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if seen == nil || seen.Version != tls.VersionTLS12 || len(seen.PeerCertificates) != 1 {
		t.Fatalf("server saw %+v", seen)
	}
	if _, err := plainTLS(filepath.Join(dir, "classic.crt"), "", ""); err == nil {
		t.Fatal("cert without key accepted")
	}
}
