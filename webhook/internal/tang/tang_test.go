package tang

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	josecipher "github.com/go-jose/go-jose/v4/cipher"
)

func ecdsaPair(t *testing.T) (*ecdh.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdh.P521().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e, err := ecdsa.ParseRawPrivateKey(elliptic.P521(), k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return k, e
}

func TestMcCallumRelyeaMatchesECDH(t *testing.T) {
	for i := 0; i < 20; i++ {
		srvECDH, srv := ecdsaPair(t)
		ephECDH, eph := ecdsaPair(t)
		want, err := ephECDH.ECDH(srvECDH.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		x, tScalar, err := Blind(&eph.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		y, err := Exchange(srv, x)
		if err != nil {
			t.Fatal(err)
		}
		z, err := Unblind(y, &srv.PublicKey, tScalar)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(z, want) {
			t.Fatalf("round %d: recovered x coordinate differs from ECDH", i)
		}
	}
}

func TestDeriveECDHESMatchesGoJose(t *testing.T) {
	aECDH, a := ecdsaPair(t)
	bECDH, b := ecdsaPair(t)
	z, err := aECDH.ECDH(bECDH.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	want := josecipher.DeriveECDHES("A256GCM", []byte("u"), []byte("v"), a, &b.PublicKey, 32)
	got, err := DeriveECDHES(z, "A256GCM", []byte("u"), []byte("v"), 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("Concat KDF output differs from go-jose")
	}
}

func TestStockTangKeyThumbprints(t *testing.T) {
	root, err := os.OpenRoot(filepath.Join("..", "..", "testdata", "tangkeys"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := root.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	files, err := fs.Glob(root.FS(), "*.jwk")
	if err != nil || len(files) == 0 {
		t.Fatalf("no test keys: %v", err)
	}
	hidden, err := fs.Glob(root.FS(), ".*.jwk")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range append(files, hidden...) {
		b, err := root.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ParseKey(b)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		want := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "."), ".jwk")
		got, err := k.Thumbprint(crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: S256 thumbprint %s", f, got)
		}
		s1, _ := k.Thumbprint(crypto.SHA1)
		if !k.MatchThumbprint(s1) || !k.MatchThumbprint(want) {
			t.Errorf("%s: thumbprint match failed", f)
		}
		if k.MatchThumbprint(want[:len(want)-1]+"A") || k.MatchThumbprint("not base64!") {
			t.Errorf("%s: matched a wrong thumbprint", f)
		}
		if _, err := k.Private(); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func payloadFor(t *testing.T, sign []*ecdsa.PrivateKey, exch *ecdsa.PrivateKey) []byte {
	t.Helper()
	keys := make([]json.RawMessage, 0, len(sign)+1)
	for _, k := range sign {
		b, err := PublicJWK(&k.PublicKey, AlgSign, OpVerify)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, b)
	}
	b, err := PublicJWK(&exch.PublicKey, AlgExchange, OpDeriveKey)
	if err != nil {
		t.Fatal(err)
	}
	keys = append(keys, b)
	p, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAdvertisementSignatures(t *testing.T) {
	_, s1 := ecdsaPair(t)
	_, s2 := ecdsaPair(t)
	_, ex := ecdsaPair(t)
	payload := payloadFor(t, []*ecdsa.PrivateKey{s1, s2}, ex)

	adv, err := SignAdvertisement(payload, []*ecdsa.PrivateKey{s1, s2})
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseAdvertisement(adv)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Verify) != 2 || len(a.Exchange) != 1 {
		t.Fatalf("verify %d exchange %d", len(a.Verify), len(a.Exchange))
	}
	thp, _ := a.Verify[1].Thumbprint(crypto.SHA256)
	if !a.SignedBy(thp) {
		t.Fatal("SignedBy missed an advertised key")
	}
	exThp, _ := a.Exchange[0].Thumbprint(crypto.SHA256)
	if a.SignedBy(exThp) {
		t.Fatal("SignedBy accepted the exchange key")
	}
	var hdr struct {
		Protected  string `json:"protected"`
		Signatures []struct {
			Protected string `json:"protected"`
		} `json:"signatures"`
	}
	if err = json.Unmarshal(adv, &hdr); err != nil || len(hdr.Signatures) != 2 {
		t.Fatalf("want general JWS with 2 signatures: %v", err)
	}

	partial, err := SignAdvertisement(payload, []*ecdsa.PrivateKey{s1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAdvertisement(partial); err == nil {
		t.Fatal("accepted an advertisement missing a listed key's signature")
	}

	other := payloadFor(t, []*ecdsa.PrivateKey{s1}, s2)
	swapped := bytes.Replace(adv, []byte(b64(payload)), []byte(b64(other)), 1)
	if _, err := ParseAdvertisement(swapped); err == nil {
		t.Fatal("accepted a tampered payload")
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestHybridKeyKnownAnswer(t *testing.T) {
	tk := bytes.Repeat([]byte{0x11}, 32)
	ss := bytes.Repeat([]byte{0x22}, 32)
	got, err := HybridKey(tk, ss)
	if err != nil {
		t.Fatal(err)
	}
	extract := hmac.New(sha256.New, make([]byte, sha256.Size))
	extract.Write(tk)
	extract.Write(ss)
	expand := hmac.New(sha256.New, extract.Sum(nil))
	expand.Write([]byte("kanebitsu tang hybrid v2"))
	expand.Write([]byte{1})
	if want := expand.Sum(nil); !bytes.Equal(got, want) {
		t.Fatal("HybridKey is not HKDF-SHA256(tang_key || mlkem_shared, info)")
	}
	other, _ := HybridKey(tk, bytes.Repeat([]byte{0x23}, 32))
	if bytes.Equal(got, other) {
		t.Fatal("HybridKey ignores the ML-KEM secret")
	}
}

func TestKEMKeyEncoding(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := MarshalKEMPrivate(dk)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseKEMPrivate(priv)
	if err != nil || !bytes.Equal(back.Bytes(), dk.Bytes()) {
		t.Fatalf("private round trip: %v", err)
	}
	pub, err := MarshalKEMPublic(dk.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(pub, []byte("priv")) {
		t.Fatal("public encoding holds the seed")
	}
	ek, err := ParseKEMPublic(pub)
	if err != nil || KEMThumbprint(ek) != KEMThumbprint(dk.EncapsulationKey()) {
		t.Fatalf("public round trip: %v", err)
	}
	h := sha256.Sum256(dk.EncapsulationKey().Bytes())
	if KEMThumbprint(ek) != base64.RawURLEncoding.EncodeToString(h[:]) {
		t.Fatal("kem thumbprint is not SHA-256 of the encapsulation key")
	}
	other, _ := mlkem.GenerateKey768()
	var m map[string]string
	if err = json.Unmarshal(priv, &m); err != nil {
		t.Fatal(err)
	}
	m["pub"] = base64.RawURLEncoding.EncodeToString(other.EncapsulationKey().Bytes())
	mixed, _ := json.Marshal(m)
	if _, err = ParseKEMPrivate(mixed); err == nil {
		t.Fatal("accepted a kem key whose pub does not match priv")
	}
	_, ct := ek.Encapsulate()
	thp, gotCT, err := ParseKEMHeader(FormatKEMHeader("abc", ct))
	if err != nil || thp != "abc" || !bytes.Equal(gotCT, ct) {
		t.Fatalf("kem header round trip: %v", err)
	}
	for _, bad := range []string{"", "abc", ".AAAA", "abc.AAAA"} {
		if _, _, err := ParseKEMHeader(bad); err == nil {
			t.Errorf("ParseKEMHeader(%q) accepted", bad)
		}
	}
}
