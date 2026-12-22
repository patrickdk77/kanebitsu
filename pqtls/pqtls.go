package pqtls

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

var Curves = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

type Files struct {
	Cert string
	Key  string
	CA   string
}

func Apply(c *tls.Config) *tls.Config {
	if c == nil {
		c = &tls.Config{}
	}
	c.MinVersion = tls.VersionTLS13
	c.MaxVersion = tls.VersionTLS13
	c.CurvePreferences = append([]tls.CurveID(nil), Curves...)
	next := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := CheckPeer(cs); err != nil {
			return err
		}
		if next != nil {
			return next(cs)
		}
		return nil
	}
	return c
}

func CheckPeer(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 {
		return errors.New("pqtls: TLS 1.3 required")
	}
	for _, c := range cs.PeerCertificates {
		if c.PublicKeyAlgorithm != x509.MLDSA {
			return fmt.Errorf("pqtls: peer certificate %q has a %s key, ML-DSA required", c.Subject.CommonName, c.PublicKeyAlgorithm)
		}
	}
	for _, chain := range cs.VerifiedChains {
		for _, c := range chain {
			if c.PublicKeyAlgorithm != x509.MLDSA {
				return fmt.Errorf("pqtls: chain certificate %q has a %s key, ML-DSA required", c.Subject.CommonName, c.PublicKeyAlgorithm)
			}
		}
	}
	return nil
}

func load(f Files) ([]tls.Certificate, *x509.CertPool, error) {
	var certs []tls.Certificate
	if f.Cert != "" || f.Key != "" {
		kp, err := tls.LoadX509KeyPair(f.Cert, f.Key)
		if err != nil {
			return nil, nil, fmt.Errorf("pqtls: load key pair: %w", err)
		}
		leaf, err := x509.ParseCertificate(kp.Certificate[0])
		if err != nil {
			return nil, nil, fmt.Errorf("pqtls: parse %s: %w", f.Cert, err)
		}
		if leaf.PublicKeyAlgorithm != x509.MLDSA {
			return nil, nil, fmt.Errorf("pqtls: %s has a %s key, ML-DSA required", f.Cert, leaf.PublicKeyAlgorithm)
		}
		certs = []tls.Certificate{kp}
	}
	var pool *x509.CertPool
	if f.CA != "" {
		b, err := os.ReadFile(f.CA)
		if err != nil {
			return nil, nil, fmt.Errorf("pqtls: read CA: %w", err)
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, nil, fmt.Errorf("pqtls: no certificates in %s", f.CA)
		}
	}
	return certs, pool, nil
}

func ServerConfig(f Files, clientAuth tls.ClientAuthType) (*tls.Config, error) {
	certs, pool, err := load(f)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("pqtls: a server needs a certificate and key")
	}
	if clientAuth >= tls.VerifyClientCertIfGiven && pool == nil {
		return nil, errors.New("pqtls: client certificate checks need a CA file")
	}
	return Apply(&tls.Config{Certificates: certs, ClientCAs: pool, ClientAuth: clientAuth}), nil
}

func ClientConfig(f Files, serverName string) (*tls.Config, error) {
	certs, pool, err := load(f)
	if err != nil {
		return nil, err
	}
	return Apply(&tls.Config{Certificates: certs, RootCAs: pool, ServerName: serverName}), nil
}

type Request struct {
	CommonName string
	DNSNames   []string
	IPs        []net.IP
	Server     bool
	Client     bool
	Validity   time.Duration
}

func NewCA(commonName string, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	return issue(nil, nil, Request{CommonName: commonName, Validity: validity}, true)
}

func Issue(caCertPEM, caKeyPEM []byte, req Request) (certPEM, keyPEM []byte, err error) {
	caCert, caKey, err := parseCA(caCertPEM, caKeyPEM)
	if err != nil {
		return nil, nil, err
	}
	return issue(caCert, caKey, req, false)
}

func parseCA(certPEM, keyPEM []byte) (*x509.Certificate, *mldsa.PrivateKey, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, nil, errors.New("pqtls: CA certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("pqtls: parse CA certificate: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil || kb.Type != "PRIVATE KEY" {
		return nil, nil, errors.New("pqtls: CA key is not a PEM PRIVATE KEY")
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("pqtls: parse CA key: %w", err)
	}
	sk, ok := k.(*mldsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("pqtls: CA key is not ML-DSA")
	}
	if !cert.IsCA || cert.PublicKeyAlgorithm != x509.MLDSA {
		return nil, nil, errors.New("pqtls: CA certificate is not an ML-DSA CA")
	}
	return cert, sk, nil
}

func issue(parent *x509.Certificate, parentKey *mldsa.PrivateKey, req Request, isCA bool) ([]byte, []byte, error) {
	if req.CommonName == "" {
		return nil, nil, errors.New("pqtls: common name required")
	}
	if req.Validity <= 0 {
		return nil, nil, errors.New("pqtls: validity must be positive")
	}
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: req.CommonName},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(req.Validity),
		DNSNames:     req.DNSNames,
		IPAddresses:  req.IPs,
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.MaxPathLenZero = true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		parent, parentKey = tmpl, sk
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		if req.Server {
			tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		}
		if req.Client {
			tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		}
		if len(tmpl.ExtKeyUsage) == 0 {
			return nil, nil, errors.New("pqtls: a leaf needs server or client usage")
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, sk.PublicKey(), parentKey)
	if err != nil {
		return nil, nil, fmt.Errorf("pqtls: create certificate: %w", err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		return nil, nil, fmt.Errorf("pqtls: marshal key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), nil
}
