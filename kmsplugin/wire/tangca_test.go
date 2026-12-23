package wire

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/kmsplugin"
	"github.com/patrickdk77/kanebitsu/pqtls"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

func TestTangCAFileForUnlistedServers(t *testing.T) {
	dir := t.TempDir()
	caPEM, caKey, err := pqtls.NewCA("webhook-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	mldsaCert := func(cn string) tls.Certificate {
		c, k, issueErr := pqtls.Issue(caPEM, caKey, pqtls.Request{CommonName: cn, IPs: []net.IP{net.ParseIP("127.0.0.1")}, Server: true, Validity: time.Hour})
		if issueErr != nil {
			t.Fatal(issueErr)
		}
		kp, issueErr := tls.X509KeyPair(c, k)
		if issueErr != nil {
			t.Fatal(issueErr)
		}
		return kp
	}
	serve := func(cert tls.Certificate) string {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.StartTLS()
		t.Cleanup(s.Close)
		return s.URL
	}
	unlisted := serve(mldsaCert("unlisted"))
	classical := serve(ecdsaLeaf(t, caPEM, caKey))
	listedPlain := serve(mldsaCert("listed-plain"))
	listedCA := serve(mldsaCert("listed-ca"))

	roots, err := tangCARoots(caFile)
	if err != nil {
		t.Fatal(err)
	}
	client := func(roots *x509.CertPool) *http.Client {
		cfg, err := tangConfig(tangSetup{
			Config:  tangslot.Config{HTTPClient: &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}},
			Servers: []kmsplugin.TangServer{{URL: listedPlain}, {URL: listedCA, CA: caFile}},
			CARoots: roots,
		})
		if err != nil {
			t.Fatal(err)
		}
		c, err := cfg.Client()
		if err != nil {
			t.Fatal(err)
		}
		c.Timeout = 10 * time.Second
		return c
	}
	get := func(c *http.Client, u string) error {
		req, rerr := http.NewRequestWithContext(t.Context(), http.MethodGet, u+"/adv", nil)
		if rerr != nil {
			return rerr
		}
		resp, rerr := c.Do(req)
		if rerr != nil {
			return rerr
		}
		return resp.Body.Close()
	}

	c := client(roots)
	if err := get(c, unlisted); err != nil {
		t.Fatalf("ML-DSA server without an entry, CA in tang.caFile: %v", err)
	}
	if err := get(c, classical); err == nil || !strings.Contains(err.Error(), "ML-DSA") {
		t.Fatalf("ECDSA server without an entry, signed by the tang.caFile CA: %v, want the ML-DSA refusal", err)
	}
	if err := get(c, listedCA); err != nil {
		t.Fatalf("server with its own ca entry: %v", err)
	}
	if err := get(c, listedPlain); err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("server with an entry but no ca took tang.caFile: %v, want the system roots to refuse it", err)
	}

	c = client(nil)
	if err := get(c, unlisted); err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("without tang.caFile the unlisted server passed: %v", err)
	}
	if err := get(c, listedCA); err != nil {
		t.Fatalf("server with its own ca entry, no tang.caFile: %v", err)
	}
}

// ecdsaLeaf signs an ECDSA server certificate with the ML-DSA CA, so the
// chain verifies and only the key type rule can refuse it.
func ecdsaLeaf(t *testing.T, caPEM, caKeyPEM []byte) tls.Certificate {
	t.Helper()
	cb, _ := pem.Decode(caPEM)
	ca, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(caKeyPEM)
	caKey, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4242),
		Subject:      pkix.Name{CommonName: "classical"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
