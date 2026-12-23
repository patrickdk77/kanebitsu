package adminclient

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/patrickdk77/kanebitsu/pqtls"
)

type WebhookTLS struct {
	CA               string
	ServerCertSHA256 string
	Cert             string
	Key              string
}

func ParsePin(s string) ([]byte, error) {
	h := s
	if _, after, ok := strings.Cut(h, "="); ok {
		h = after
	}
	h = strings.Map(func(r rune) rune {
		if r == ':' || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, h)
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("%q is not a SHA-256 value: want 64 hex characters, optionally with colons or spaces between bytes", s)
	}
	return b, nil
}

func WebhookTLSConfig(s WebhookTLS, systemRoots *x509.CertPool) (*tls.Config, error) {
	if (s.Cert == "") != (s.Key == "") {
		return nil, errors.New("tls: cert and key must be set together")
	}
	var pin []byte
	if s.ServerCertSHA256 != "" {
		p, err := ParsePin(s.ServerCertSHA256)
		if err != nil {
			return nil, fmt.Errorf("serverCertSHA256: %w", err)
		}
		pin = p
	}
	base, err := pqtls.ClientConfig(pqtls.Files{Cert: s.Cert, Key: s.Key, CA: s.CA}, "")
	if err != nil {
		return nil, err
	}
	if s.CA == "" && pin == nil {
		return &tls.Config{
			Certificates:     base.Certificates,
			RootCAs:          systemRoots,
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: slices.Clone(pqtls.Curves),
		}, nil
	}
	if pin == nil {
		return base, nil
	}
	return pqtls.Apply(&tls.Config{
		Certificates: base.Certificates,
		RootCAs:      base.RootCAs,
		// The pin replaces chain verification when no CA is set. VerifyConnection still runs.
		InsecureSkipVerify: s.CA == "", //nolint:gosec // pin-only TLS has no CA to verify against; VerifyConnection checks the pin
		VerifyConnection:   func(cs tls.ConnectionState) error { return checkPin(cs, pin, time.Now()) },
	}), nil
}

func checkPin(cs tls.ConnectionState, pin []byte, now time.Time) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("tls: the server sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	if !bytes.Equal(sum[:], pin) {
		return fmt.Errorf("tls: server certificate SHA-256 %x does not match serverCertSHA256", sum)
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("tls: pinned server certificate is valid from %s to %s", leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}
