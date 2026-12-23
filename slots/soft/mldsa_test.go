package soft

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/patrickdk77/kanebitsu/api"
)

func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func TestMLDSAKeyFile(t *testing.T) {
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	path := filepath.Join(dir, "admin.key")
	pubB64, err := GenerateMLDSAKey(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, want 0600", st.Mode().Perm())
	}
	raw, err := root.ReadFile("admin.key")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("key file is not one PRIVATE KEY block: %q", raw)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := k.(*mldsa.PrivateKey)
	if !ok || key.PublicKey().Parameters() != mldsa.MLDSA65() {
		t.Fatalf("key file holds %T", k)
	}
	seedField := append([]byte{0x80, mldsa.PrivateKeySize}, key.Bytes()...)
	if !bytes.HasSuffix(block.Bytes, seedField) {
		t.Fatal("PKCS#8 private key is not the seed-only form")
	}
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != mldsa.MLDSA65PublicKeySize || !bytes.Equal(pub, key.PublicKey().Bytes()) {
		t.Fatalf("returned public key (%d bytes) does not match the key file", len(pub))
	}
	again, err := MLDSAPublicKey(path)
	if err != nil || again != pubB64 {
		t.Fatalf("MLDSAPublicKey: %v", err)
	}
	if _, err = GenerateMLDSAKey(path); err == nil {
		t.Fatal("generated over an existing key file")
	}
	after, err := root.ReadFile("admin.key")
	if err != nil || !bytes.Equal(after, raw) {
		t.Fatal("a refused generate changed the key file")
	}
	if _, err := GenerateMLDSAKey(filepath.Join(t.TempDir(), "missing", "k")); err == nil {
		t.Fatal("generated into a missing directory")
	}
}

func TestMLDSASigner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.key")
	pubB64, err := GenerateMLDSAKey(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewMLDSASigner("admin-pq", path)
	if err != nil {
		t.Fatal(err)
	}
	if s.ID() != "admin-pq" {
		t.Fatalf("id %q", s.ID())
	}
	raw, _ := base64.StdEncoding.DecodeString(pubB64)
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		t.Fatal(err)
	}
	message := func(ns string, msg []byte) []byte {
		d := sha512.Sum512(append([]byte(ns+"\x00"), msg...))
		return d[:]
	}
	msg := []byte(`{"format":1,"cluster":"c1","generation":2}`)
	for _, ns := range []string{api.NamespaceRecord, api.NamespaceApproval} {
		sig, err := s.Sign(context.Background(), ns, msg)
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != mldsa.MLDSA65SignatureSize {
			t.Fatalf("signature length %d", len(sig))
		}
		if err := mldsa.Verify(pub, message(ns, msg), sig, nil); err != nil {
			t.Fatalf("%s: %v", ns, err)
		}
		other := api.NamespaceApproval
		if ns == api.NamespaceApproval {
			other = api.NamespaceRecord
		}
		if mldsa.Verify(pub, message(other, msg), sig, nil) == nil {
			t.Fatalf("%s signature verified under %s", ns, other)
		}
		if mldsa.Verify(pub, message(ns, append(bytes.Clone(msg), ' ')), sig, nil) == nil {
			t.Fatalf("%s signature verified for another message", ns)
		}
		if mldsa.Verify(pub, message(ns, msg), sig, &mldsa.Options{Context: ns}) == nil {
			t.Fatalf("%s signature verified with a non-empty context", ns)
		}
		if mldsa.Verify(pub, append([]byte(ns+"\x00"), msg...), sig, nil) == nil {
			t.Fatalf("%s signature verified over the unhashed message", ns)
		}
	}
}

func TestMLDSASignerRejects(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pkcs8 := func(k any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	key44 := genTestKey(t, "mldsa44")
	key65 := genTestKey(t, "mldsa65")
	der65, err := x509.MarshalPKCS8PrivateKey(key65)
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing":   filepath.Join(dir, "missing"),
		"not PEM":   write("raw", key65.(*mldsa.PrivateKey).Bytes()),
		"wrong PEM": write("type", pem.EncodeToMemory(&pem.Block{Type: "ML-DSA PRIVATE KEY", Bytes: der65})),
		"bad DER":   write("der", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der65[:len(der65)-1]})),
		"ML-DSA-44": write("44", pkcs8(key44)),
		"P-256":     write("ec", pkcs8(genTestKey(t, "p256"))),
	} {
		if _, err := NewMLDSASigner("x", path); err == nil {
			t.Errorf("%s: signer created", name)
		}
		if _, err := MLDSAPublicKey(path); err == nil {
			t.Errorf("%s: public key read", name)
		}
	}
}
