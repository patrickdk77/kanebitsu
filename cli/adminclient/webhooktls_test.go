package adminclient

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/patrickdk77/kanebitsu/pqtls"
)

func TestWebhookTLSConfigModes(t *testing.T) {
	p := newPKI(t)
	_, cert, key := p.issue(t, "wh-client", false)
	ca := filepath.Join(p.dir, "ca.pem")
	pin := strings.Repeat("ab", 32)
	roots := x509.NewCertPool()

	sys, err := WebhookTLSConfig(WebhookTLS{Cert: cert, Key: key}, roots)
	if err != nil {
		t.Fatal(err)
	}
	if sys.RootCAs != roots || len(sys.Certificates) != 1 || sys.VerifyConnection != nil || sys.InsecureSkipVerify ||
		sys.MinVersion != tls.VersionTLS13 || sys.MaxVersion != tls.VersionTLS13 || !slices.Equal(sys.CurvePreferences, pqtls.Curves) {
		t.Fatalf("system roots config: %+v", sys)
	}

	for _, tc := range []struct {
		name     string
		s        WebhookTLS
		skipping bool
	}{
		{"ca", WebhookTLS{CA: ca}, false},
		{"pin", WebhookTLS{ServerCertSHA256: pin}, true},
		{"ca and pin", WebhookTLS{CA: ca, ServerCertSHA256: pin}, false},
	} {
		c, err := WebhookTLSConfig(tc.s, roots)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if c.VerifyConnection == nil || c.InsecureSkipVerify != tc.skipping || c.RootCAs == roots ||
			c.MinVersion != tls.VersionTLS13 || c.MaxVersion != tls.VersionTLS13 || !slices.Equal(c.CurvePreferences, pqtls.Curves) {
			t.Fatalf("%s: %+v", tc.name, c)
		}
	}

	for _, bad := range []string{pin[:63], pin + "ab", strings.Repeat("zz", 32), ""} {
		if _, err := ParsePin(bad); err == nil {
			t.Errorf("pin %q accepted", bad)
		}
	}
	want, _ := ParsePin(pin)
	pairs := make([]string, 32)
	for i := range pairs {
		pairs[i] = pin[2*i : 2*i+2]
	}
	colons := strings.Join(pairs, ":")
	for _, good := range []string{
		strings.ToUpper(pin),
		colons,
		strings.ToUpper(colons),
		strings.Join(pairs, " "),
		" " + colons + "\n",
		"sha256 Fingerprint=" + strings.ToUpper(colons),
	} {
		got, err := ParsePin(good)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("pin %q: %x %v", good, got, err)
		}
	}
	for _, bad := range []string{colons[:len(colons)-3], colons + ":ab", strings.Join(pairs[:31], " "), "sha256 Fingerprint=", "zz:" + colons[3:]} {
		if _, err := ParsePin(bad); err == nil {
			t.Errorf("pin %q accepted", bad)
		}
	}
	if _, err := WebhookTLSConfig(WebhookTLS{Cert: cert}, nil); err == nil {
		t.Error("cert without key accepted")
	}
}
