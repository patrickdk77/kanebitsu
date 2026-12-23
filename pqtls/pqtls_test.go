package pqtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type pki struct {
	dir            string
	caCert, caKey  []byte
	server, client Files
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	dir := t.TempDir()
	caCert, caKey, err := NewCA("test-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p := &pki{dir: dir, caCert: caCert, caKey: caKey}
	caFile := write(t, dir, "ca.pem", caCert)
	p.server = p.leaf(t, "server", Request{CommonName: "server", DNSNames: []string{"server.example"}, Server: true, Client: true, Validity: time.Hour}, caFile)
	p.client = p.leaf(t, "client", Request{CommonName: "admin", Client: true, Validity: time.Hour}, caFile)
	return p
}

func (p *pki) leaf(t *testing.T, name string, req Request, caFile string) Files {
	t.Helper()
	c, k, err := Issue(p.caCert, p.caKey, req)
	if err != nil {
		t.Fatal(err)
	}
	return Files{Cert: write(t, p.dir, name+".pem", c), Key: write(t, p.dir, name+".key", k), CA: caFile}
}

func write(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func handshake(t *testing.T, sc, cc *tls.Config) (tls.ConnectionState, error, error) {
	t.Helper()
	sc = sc.Clone()
	sc.SessionTicketsDisabled = true
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := ln.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	type result struct{ handshake, close error }
	resc := make(chan result, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			resc <- result{handshake: aerr}
			return
		}
		herr := c.SetDeadline(time.Now().Add(10 * time.Second))
		if herr == nil {
			herr = tls.Server(c, sc).HandshakeContext(t.Context())
		}
		resc <- result{handshake: herr, close: c.Close()}
	}()
	var d net.Dialer
	raw, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err = raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(errors.Join(err, raw.Close()))
	}
	cli := tls.Client(raw, cc)
	cerr := cli.HandshakeContext(t.Context())
	if cerr != nil {
		if err = raw.Close(); err != nil {
			t.Error(err)
		}
	}
	res := <-resc
	if res.close != nil {
		t.Error(res.close)
	}
	if cerr == nil {
		if err = raw.Close(); err != nil {
			t.Error(err)
		}
	}
	return cli.ConnectionState(), res.handshake, cerr
}

func TestMutualMLDSA(t *testing.T) {
	p := newPKI(t)
	sc, err := ServerConfig(p.server, tls.RequireAndVerifyClientCert)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := ClientConfig(p.client, "server.example")
	if err != nil {
		t.Fatal(err)
	}
	cs, serr, cerr := handshake(t, sc, cc)
	if serr != nil || cerr != nil {
		t.Fatalf("handshake: server %v, client %v", serr, cerr)
	}
	if cs.Version != tls.VersionTLS13 {
		t.Fatalf("version %x", cs.Version)
	}
	if cs.CurveID != tls.X25519MLKEM768 && cs.CurveID != tls.SecP256r1MLKEM768 && cs.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("curve %v is not hybrid", cs.CurveID)
	}
	if got := cs.PeerCertificates[0].PublicKeyAlgorithm; got != x509.MLDSA {
		t.Fatalf("server key %v", got)
	}
}

func TestClassicalCurvesRefused(t *testing.T) {
	p := newPKI(t)
	sc, err := ServerConfig(p.server, tls.RequireAndVerifyClientCert)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := ClientConfig(p.client, "server.example")
	if err != nil {
		t.Fatal(err)
	}
	cc.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	if _, serr, cerr := handshake(t, sc, cc); serr == nil && cerr == nil {
		t.Fatal("classical key exchange was accepted")
	}
}

func TestTLS12Refused(t *testing.T) {
	p := newPKI(t)
	sc, err := ServerConfig(p.server, tls.NoClientCert)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := ClientConfig(Files{CA: p.server.CA}, "server.example")
	if err != nil {
		t.Fatal(err)
	}
	cc.MinVersion, cc.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	cc.VerifyConnection = nil
	if _, serr, cerr := handshake(t, sc, cc); serr == nil && cerr == nil {
		t.Fatal("TLS 1.2 was accepted")
	}
}

func ecdsaPair(t *testing.T, dir string) (Files, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "classical"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"server.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return Files{
		Cert: write(t, dir, "ec.pem", certPEM),
		Key:  write(t, dir, "ec.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})),
	}, certPEM
}

func TestClassicalCertificatesRefused(t *testing.T) {
	p := newPKI(t)
	ec, ecPEM := ecdsaPair(t, p.dir)
	if _, err := ServerConfig(Files{Cert: ec.Cert, Key: ec.Key}, tls.NoClientCert); err == nil || !strings.Contains(err.Error(), "ML-DSA required") {
		t.Fatalf("loading an ECDSA server certificate: %v", err)
	}

	mixedCA := write(t, p.dir, "mixed-ca.pem", append(append([]byte{}, p.caCert...), ecPEM...))
	sc, err := ServerConfig(Files{Cert: p.server.Cert, Key: p.server.Key, CA: mixedCA}, tls.RequireAndVerifyClientCert)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := tls.LoadX509KeyPair(ec.Cert, ec.Key)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := ClientConfig(Files{CA: p.server.CA}, "server.example")
	if err != nil {
		t.Fatal(err)
	}
	cc.Certificates = []tls.Certificate{kp}
	_, serr, _ := handshake(t, sc, cc)
	if serr == nil || !strings.Contains(serr.Error(), "ML-DSA required") {
		t.Fatalf("server accepted an ECDSA client certificate: %v", serr)
	}

	csc := Apply(&tls.Config{Certificates: []tls.Certificate{kp}})
	ccc, err := ClientConfig(Files{CA: mixedCA}, "server.example")
	if err != nil {
		t.Fatal(err)
	}
	_, _, cerr := handshake(t, csc, ccc)
	if cerr == nil || !strings.Contains(cerr.Error(), "ML-DSA required") {
		t.Fatalf("client accepted an ECDSA server certificate: %v", cerr)
	}
}

func TestIssueChecks(t *testing.T) {
	caCert, caKey, err := NewCA("ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Issue(caCert, caKey, Request{CommonName: "x", Validity: time.Hour}); err == nil {
		t.Fatal("leaf without usage was issued")
	}
	if _, _, err = Issue(caCert, caKey, Request{Server: true, Validity: time.Hour}); err == nil {
		t.Fatal("leaf without common name was issued")
	}
	leafCert, leafKey, err := Issue(caCert, caKey, Request{CommonName: "x", Server: true, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Issue(leafCert, leafKey, Request{CommonName: "y", Server: true, Validity: time.Hour}); err == nil {
		t.Fatal("a leaf was used as a CA")
	}
	if _, err := ServerConfig(Files{}, tls.NoClientCert); err == nil {
		t.Fatal("server config without a certificate")
	}
}
