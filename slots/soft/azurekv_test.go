package soft

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"net/http"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	azfake "github.com/Azure/azure-sdk-for-go/sdk/azcore/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys/fake"

	"github.com/patrickdk77/kanebitsu/api"
)

type fakeAzureKV struct {
	mu          sync.Mutex
	keys        map[string]crypto.Signer
	algs        map[string]string
	aesKeys     map[string][]byte
	lastWrap    []byte
	lastEncrypt [2][]byte
}

func newFakeAzureKV() *fakeAzureKV {
	return &fakeAzureKV{keys: map[string]crypto.Signer{}, algs: map[string]string{}, aesKeys: map[string][]byte{}}
}

func (f *fakeAzureKV) addAES(keyID string) {
	k := make([]byte, 32)
	rand.Read(k)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aesKeys[keyID] = k
}

func (f *fakeAzureKV) KeyType(ctx context.Context, keyID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.aesKeys[keyID]; ok {
		return string(azkeys.KeyTypeOctHSM), nil
	}
	switch f.keys[keyID].(type) {
	case *rsa.PrivateKey:
		return string(azkeys.KeyTypeRSA), nil
	case *ecdsa.PrivateKey:
		return string(azkeys.KeyTypeEC), nil
	}
	return "", errors.New("KeyNotFound")
}

func (f *fakeAzureKV) gcm(keyID string) (cipher.AEAD, error) {
	f.mu.Lock()
	k, ok := f.aesKeys[keyID]
	f.mu.Unlock()
	if !ok {
		return nil, errors.New("KeyNotFound")
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (f *fakeAzureKV) Encrypt(ctx context.Context, keyID string, plaintext, aad []byte) ([]byte, []byte, []byte, error) {
	g, err := f.gcm(keyID)
	if err != nil {
		return nil, nil, nil, err
	}
	f.mu.Lock()
	f.lastEncrypt = [2][]byte{bytes.Clone(plaintext), bytes.Clone(aad)}
	f.mu.Unlock()
	iv := make([]byte, g.NonceSize())
	rand.Read(iv)
	out := g.Seal(nil, iv, plaintext, aad)
	n := len(out) - g.Overhead()
	return iv, out[:n], out[n:], nil
}

func (f *fakeAzureKV) Decrypt(ctx context.Context, keyID string, iv, ciphertext, tag, aad []byte) ([]byte, error) {
	g, err := f.gcm(keyID)
	if err != nil {
		return nil, err
	}
	if len(iv) != g.NonceSize() || len(tag) != g.Overhead() {
		return nil, errors.New("BadParameter: iv or tag length")
	}
	pt, err := g.Open(nil, iv, append(bytes.Clone(ciphertext), tag...), aad)
	if err != nil {
		return nil, errors.New("BadParameter: decryption failed")
	}
	return pt, nil
}

func (f *fakeAzureKV) add(keyID, alg string, k crypto.Signer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[keyID] = k
	f.algs[keyID] = alg
}

func (f *fakeAzureKV) rsaKey(keyID string) (*rsa.PrivateKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[keyID].(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("KeyNotFound")
	}
	return k, nil
}

func (f *fakeAzureKV) WrapKey(ctx context.Context, keyID string, plaintext []byte) ([]byte, error) {
	k, err := f.rsaKey(keyID)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.lastWrap = bytes.Clone(plaintext)
	f.mu.Unlock()
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, plaintext, nil)
}

func (f *fakeAzureKV) UnwrapKey(ctx context.Context, keyID string, ciphertext []byte) ([]byte, error) {
	k, err := f.rsaKey(keyID)
	if err != nil {
		return nil, err
	}
	return rsa.DecryptOAEP(sha256.New(), nil, k, ciphertext, nil)
}

func (f *fakeAzureKV) Sign(ctx context.Context, keyID, alg string, digest []byte) ([]byte, error) {
	f.mu.Lock()
	k, ok := f.keys[keyID]
	keyAlg := f.algs[keyID]
	f.mu.Unlock()
	if !ok || alg != keyAlg {
		return nil, errors.New("BadParameter: wrong key or algorithm")
	}
	h := azureKVAlgs[alg]
	if len(digest) != h.Size() {
		return nil, errors.New("BadParameter: digest length")
	}
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return k.Sign(rand.Reader, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h})
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			return nil, err
		}
		n := (k.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*n)
		r.FillBytes(out[:n])
		s.FillBytes(out[n:])
		return out, nil
	}
	return nil, errors.New("unsupported key")
}

func (f *fakeAzureKV) PublicKey(ctx context.Context, keyID string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[keyID]
	if !ok {
		return nil, errors.New("KeyNotFound")
	}
	return x509.MarshalPKIXPublicKey(k.Public())
}

const testAzureKey = "https://vault1.vault.example.test/keys/kanebitsu/0123456789abcdef0123456789abcdef"

func azureRequest() api.SlotRequest {
	return api.SlotRequest{
		Cluster: "c1",
		KeyID:   "k20261221-3fa9c1d2",
		SlotID:  "azurekv-2",
		Params:  map[string]string{"keyId": testAzureKey},
	}
}

func TestAzureKVSlotRoundTrip(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzureKV()
	f.add(testAzureKey, "", genTestKey(t, "rsa2048"))
	s := NewAzureKVSlot(f)
	if s.Type() != api.SlotTypeAzureKV {
		t.Fatalf("type %q", s.Type())
	}
	req := azureRequest()
	secret := []byte("0123456789abcdef0123456789abcdef")
	w, err := s.Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	aad := req.AAD()
	want := append(bytes.Clone(aad), secret...)
	if len(f.lastWrap) < 2 || int(binary.BigEndian.Uint16(f.lastWrap)) != len(aad) || !bytes.Equal(f.lastWrap[2:], want) {
		t.Fatalf("wrapKey plaintext %q, want the AAD length %d, the AAD and the secret", f.lastWrap, len(aad))
	}
	got, err := s.Unwrap(ctx, req, w, nil)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("got %x %v", got, err)
	}
}

func TestAzureKVSlotAADEnforced(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzureKV()
	f.add(testAzureKey, "", genTestKey(t, "rsa2048"))
	s := NewAzureKVSlot(f)
	req := azureRequest()
	w, err := s.Wrap(ctx, req, []byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*api.SlotRequest){
		"cluster": func(r *api.SlotRequest) { r.Cluster = "c2" },
		"key":     func(r *api.SlotRequest) { r.KeyID = "k20261221-00000000" },
		"slot":    func(r *api.SlotRequest) { r.SlotID = "azurekv-3" },
	} {
		r := azureRequest()
		mod(&r)
		if got, unwrapErr := s.Unwrap(ctx, r, w, nil); unwrapErr == nil {
			t.Errorf("%s changed: unwrapped %q", name, got)
		}
	}
	other := azureRequest()
	other.SlotID = "azurekv-9"
	forged, err := bindAAD(other.AAD(), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	for name, pt := range map[string][]byte{
		"foreign AAD": forged,
		"empty":       {},
		"one byte":    {0},
		"long length": {0xff, 0xff, 's'},
	} {
		ct, err := f.WrapKey(ctx, testAzureKey, pt)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := s.Unwrap(ctx, req, ct, nil); err == nil {
			t.Errorf("%s: unwrapped %q", name, got)
		}
	}
	r := azureRequest()
	r.Params = map[string]string{"keyId": testAzureKey + "x"}
	if _, err := s.Unwrap(ctx, r, w, nil); err == nil {
		t.Error("unwrap with another key ID succeeded")
	}
	r.Params = nil
	if _, err := s.Wrap(ctx, r, []byte("x"), nil); err == nil {
		t.Error("wrap without keyId succeeded")
	}
	if _, err := s.Unwrap(ctx, r, w, nil); err == nil {
		t.Error("unwrap without keyId succeeded")
	}
}

func TestAzureKVSigner(t *testing.T) {
	for alg, kind := range map[string]string{"ES256": "p256", "ES384": "p384", "PS256": "rsa2048"} {
		t.Run(alg, func(t *testing.T) {
			f := newFakeAzureKV()
			f.add(testAzureKey, alg, genTestKey(t, kind))
			s := NewAzureKVSigner("admin-az", f, testAzureKey, alg)
			if s.ID() != "admin-az" {
				t.Fatalf("id %q", s.ID())
			}
			der, err := f.PublicKey(context.Background(), testAzureKey)
			if err != nil {
				t.Fatal(err)
			}
			h := map[string]crypto.Hash{"ES256": crypto.SHA256, "ES384": crypto.SHA384, "PS256": crypto.SHA256}[alg]
			checkSignerNamespaces(t, s, base64.StdEncoding.EncodeToString(der), h, true)
		})
	}
	s := NewAzureKVSigner("x", newFakeAzureKV(), testAzureKey, "RS256")
	if _, err := s.Sign(context.Background(), api.NamespaceRecord, []byte("m")); err == nil {
		t.Fatal("unsupported algorithm signed")
	}
}

func TestParseAzureKeyID(t *testing.T) {
	vault, name, version, err := parseAzureKeyID(testAzureKey)
	if err != nil || vault != "https://vault1.vault.example.test" || name != "kanebitsu" || version != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("got %q %q %q %v", vault, name, version, err)
	}
	for _, bad := range []string{
		"",
		"http://vault1.vault.example.test/keys/k/v",
		"https://vault1.vault.example.test/keys/k",
		"https://vault1.vault.example.test/keys/k/",
		"https://vault1.vault.example.test/secrets/k/v",
		"https://vault1.vault.example.test/keys/k/v/extra",
		"https://vault1.vault.example.test/keys/k/v?x=1",
		"https:///keys/k/v",
	} {
		if _, _, _, err := parseAzureKeyID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAzureKVSDKRequests(t *testing.T) {
	ecKey := genTestKey(t, "p256").(*ecdsa.PrivateKey)
	rsaKey := genTestKey(t, "rsa2048").(*rsa.PrivateKey)
	var mu sync.Mutex
	var seen []string
	note := func(s string) {
		mu.Lock()
		seen = append(seen, s)
		mu.Unlock()
	}
	kid := func(name, version string) *azkeys.ID {
		return to.Ptr(azkeys.ID("https://vault1.vault.example.test/keys/" + name + "/" + version))
	}
	srv := fake.Server{
		WrapKey: func(ctx context.Context, name, version string, p azkeys.KeyOperationParameters, _ *azkeys.WrapKeyOptions) (resp azfake.Responder[azkeys.WrapKeyResponse], errResp azfake.ErrorResponder) {
			note("wrap " + name + "/" + version + " " + string(*p.Algorithm))
			resp.SetResponse(http.StatusOK, azkeys.WrapKeyResponse{KeyOperationResult: azkeys.KeyOperationResult{
				KID: kid(name, version), Result: append([]byte("w|"), p.Value...)}}, nil)
			return
		},
		UnwrapKey: func(ctx context.Context, name, version string, p azkeys.KeyOperationParameters, _ *azkeys.UnwrapKeyOptions) (resp azfake.Responder[azkeys.UnwrapKeyResponse], errResp azfake.ErrorResponder) {
			note("unwrap " + name + "/" + version + " " + string(*p.Algorithm))
			resp.SetResponse(http.StatusOK, azkeys.UnwrapKeyResponse{KeyOperationResult: azkeys.KeyOperationResult{
				KID: kid(name, version), Result: bytes.TrimPrefix(p.Value, []byte("w|"))}}, nil)
			return
		},
		Sign: func(ctx context.Context, name, version string, p azkeys.SignParameters, _ *azkeys.SignOptions) (resp azfake.Responder[azkeys.SignResponse], errResp azfake.ErrorResponder) {
			note("sign " + name + "/" + version + " " + string(*p.Algorithm))
			resp.SetResponse(http.StatusOK, azkeys.SignResponse{KeyOperationResult: azkeys.KeyOperationResult{
				KID: kid(name, version), Result: append([]byte("s|"), p.Value...)}}, nil)
			return
		},
		GetKey: func(ctx context.Context, name, version string, _ *azkeys.GetKeyOptions) (resp azfake.Responder[azkeys.GetKeyResponse], errResp azfake.ErrorResponder) {
			note("get " + name + "/" + version)
			var jwk azkeys.JSONWebKey
			switch name {
			case "ec":
				pt, _ := ecKey.PublicKey.Bytes()
				jwk = azkeys.JSONWebKey{Kty: to.Ptr(azkeys.KeyTypeECHSM), Crv: to.Ptr(azkeys.CurveNameP256), X: pt[1:33], Y: pt[33:]}
			case "rsa":
				jwk = azkeys.JSONWebKey{Kty: to.Ptr(azkeys.KeyTypeRSA), N: rsaKey.N.Bytes(), E: big.NewInt(int64(rsaKey.E)).Bytes()}
			default:
				errResp.SetResponseError(http.StatusNotFound, "KeyNotFound")
				return
			}
			jwk.KID = kid(name, version)
			resp.SetResponse(http.StatusOK, azkeys.GetKeyResponse{KeyBundle: azkeys.KeyBundle{Key: &jwk}}, nil)
			return
		},
	}
	c := newAzureKV(&azfake.TokenCredential{}, &azkeys.ClientOptions{
		ClientOptions: azcore.ClientOptions{Transport: fake.NewServerTransport(&srv)},
	})
	ctx := context.Background()
	id := "https://vault1.vault.example.test/keys/wrapkey/v1"
	ct, err := c.WrapKey(ctx, id, []byte("plain"))
	if err != nil || string(ct) != "w|plain" {
		t.Fatalf("wrap: %q %v", ct, err)
	}
	pt, err := c.UnwrapKey(ctx, id, ct)
	if err != nil || string(pt) != "plain" {
		t.Fatalf("unwrap: %q %v", pt, err)
	}
	digest := testDigest(crypto.SHA256, "ns", []byte("m"))
	sig, err := c.Sign(ctx, "https://vault1.vault.example.test/keys/ec/v2", "ES256", digest)
	if err != nil || !bytes.Equal(sig, append([]byte("s|"), digest...)) {
		t.Fatalf("sign: %q %v", sig, err)
	}
	if _, err := c.Sign(ctx, id, "RS256", digest); err == nil {
		t.Fatal("sign with an unsupported algorithm reached the SDK")
	}
	for _, k := range []struct {
		name string
		pub  crypto.PublicKey
	}{{"ec", &ecKey.PublicKey}, {"rsa", &rsaKey.PublicKey}} {
		want, _ := x509.MarshalPKIXPublicKey(k.pub)
		got, err := c.PublicKey(ctx, "https://vault1.vault.example.test/keys/"+k.name+"/v3")
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("public key %s: %v", k.name, err)
		}
	}
	if _, err := c.PublicKey(ctx, "https://vault1.vault.example.test/keys/missing/v3"); err == nil {
		t.Fatal("missing key returned a public key")
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"wrap wrapkey/v1 RSA-OAEP-256",
		"unwrap wrapkey/v1 RSA-OAEP-256",
		"sign ec/v2 ES256",
		"get ec/v3",
		"get rsa/v3",
		"get missing/v3",
	}
	if len(seen) != len(want) {
		t.Fatalf("calls %q", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("call %d = %q, want %q", i, seen[i], want[i])
		}
	}
}

func TestJWKToSPKIRejects(t *testing.T) {
	for name, k := range map[string]*azkeys.JSONWebKey{
		"nil":       nil,
		"no type":   {},
		"oct":       {Kty: to.Ptr(azkeys.KeyTypeOct)},
		"rsa no n":  {Kty: to.Ptr(azkeys.KeyTypeRSA), E: []byte{1, 0, 1}},
		"rsa e=1":   {Kty: to.Ptr(azkeys.KeyTypeRSA), N: []byte{1, 2, 3}, E: []byte{1}},
		"ec no crv": {Kty: to.Ptr(azkeys.KeyTypeEC), X: make([]byte, 32), Y: make([]byte, 32)},
		"ec short":  {Kty: to.Ptr(azkeys.KeyTypeEC), Crv: to.Ptr(azkeys.CurveNameP256), X: make([]byte, 31), Y: make([]byte, 32)},
		"ec off":    {Kty: to.Ptr(azkeys.KeyTypeEC), Crv: to.Ptr(azkeys.CurveNameP256), X: make([]byte, 32), Y: make([]byte, 32)},
	} {
		if _, err := jwkToSPKI(k); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAzureKVSlotA256GCMRoundTrip(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzureKV()
	f.addAES(testAzureKey)
	s := NewAzureKVSlot(f)
	req := azureRequest()
	secret := []byte("0123456789abcdef0123456789abcdef")
	w, err := s.Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w[0] != 0x02 || len(w) != 1+12+16+len(secret) {
		t.Fatalf("wrapped version %#x, length %d", w[0], len(w))
	}
	if f.lastWrap != nil {
		t.Fatal("A256GCM slot called wrapKey")
	}
	if !bytes.Equal(f.lastEncrypt[0], secret) || !bytes.Equal(f.lastEncrypt[1], req.AAD()) {
		t.Fatalf("encrypt got plaintext %q aad %q", f.lastEncrypt[0], f.lastEncrypt[1])
	}
	got, err := s.Unwrap(ctx, req, w, nil)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("got %x %v", got, err)
	}
	w2, err := s.Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(w[1:13], w2[1:13]) {
		t.Fatal("two wraps used the same IV")
	}
	for _, n := range []int{256, 384, 512} {
		long := bytes.Repeat([]byte{0x5a}, n-1-12-16)
		w, err := s.Wrap(ctx, req, long, nil)
		if err != nil || len(w) != n {
			t.Fatalf("%d-byte secret: wrapped %d bytes, %v", len(long), len(w), err)
		}
		if got, err := s.Unwrap(ctx, req, w, nil); err != nil || !bytes.Equal(got, long) {
			t.Fatalf("%d-byte blob: got %x %v", n, got, err)
		}
	}
}

func TestAzureKVSlotA256GCMWrongAAD(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzureKV()
	f.addAES(testAzureKey)
	s := NewAzureKVSlot(f)
	req := azureRequest()
	secret := []byte("0123456789abcdef0123456789abcdef")
	w, err := s.Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*api.SlotRequest){
		"cluster": func(r *api.SlotRequest) { r.Cluster = "c2" },
		"key":     func(r *api.SlotRequest) { r.KeyID = "k20261221-00000000" },
		"slot":    func(r *api.SlotRequest) { r.SlotID = "azurekv-3" },
	} {
		r := azureRequest()
		mod(&r)
		if got, err := s.Unwrap(ctx, r, w, nil); err == nil {
			t.Errorf("%s changed: unwrapped %q", name, got)
		}
	}
	for name, i := range map[string]int{"iv": 1, "tag": 13, "ciphertext": 29, "last": len(w) - 1} {
		bad := bytes.Clone(w)
		bad[i] ^= 1
		if got, err := s.Unwrap(ctx, req, bad, nil); err == nil {
			t.Errorf("flipped %s: unwrapped %q", name, got)
		}
	}
	for _, n := range []int{0, 1, 13, 28} {
		if got, err := s.Unwrap(ctx, req, w[:n], nil); err == nil {
			t.Errorf("%d-byte prefix: unwrapped %q", n, got)
		}
	}
}

func TestAzureKVSlotRSAKeySizes(t *testing.T) {
	ctx := context.Background()
	req := azureRequest()
	secret := []byte("0123456789abcdef0123456789abcdef")
	framed, err := bindAAD(req.AAD(), secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"rsa2048", "rsa3072", "rsa4096"} {
		t.Run(kind, func(t *testing.T) {
			f := newFakeAzureKV()
			k := genTestKey(t, kind).(*rsa.PrivateKey)
			f.add(testAzureKey, "", k)
			s := NewAzureKVSlot(f)
			w, err := s.Wrap(ctx, req, secret, nil)
			if err != nil {
				t.Fatal(err)
			}
			if w[0] != 0x01 || len(w) != k.Size()+1 {
				t.Fatalf("wrapped version %#x, length %d", w[0], len(w))
			}
			if got, err := s.Unwrap(ctx, req, w, nil); err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("versioned: got %x %v", got, err)
			}
			for _, first := range []int{-1, 0x01, 0x02} {
				var bare []byte
				for i := 0; i < 5000; i++ {
					ct, err := f.WrapKey(ctx, testAzureKey, framed)
					if err != nil {
						t.Fatal(err)
					}
					if first < 0 || int(ct[0]) == first {
						bare = ct
						break
					}
				}
				if bare == nil {
					t.Fatalf("no RSA ciphertext starting with %#x", first)
				}
				if got, err := s.Unwrap(ctx, req, bare, nil); err == nil {
					t.Fatalf("unwrapped a bare RSA ciphertext starting with %#x: %x", bare[0], got)
				}
			}
		})
	}
}

func TestAzureKVSlotKeyTypes(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzureKV()
	f.add(testAzureKey, "ES256", genTestKey(t, "p256"))
	s := NewAzureKVSlot(f)
	req := azureRequest()
	if _, err := s.Wrap(ctx, req, []byte("secret"), nil); err == nil {
		t.Fatal("wrapped with an EC key")
	}
	r := azureRequest()
	r.Params = map[string]string{"keyId": testAzureKey + "x"}
	if _, err := s.Wrap(ctx, r, []byte("secret"), nil); err == nil {
		t.Fatal("wrapped with a missing key")
	}
	for name, w := range map[string][]byte{
		"version 3":   append([]byte{0x03}, make([]byte, 60)...),
		"version 0":   make([]byte, 61),
		"bare v1":     {0x01},
		"empty":       {},
		"short v2":    append([]byte{0x02}, make([]byte, 27)...),
		"257 version": append([]byte{0x03}, make([]byte, 256)...),
	} {
		if _, err := s.Unwrap(ctx, req, w, nil); err == nil {
			t.Errorf("%s: unwrapped", name)
		}
	}
}

func TestAzureKVSDKA256GCMRequests(t *testing.T) {
	aesKey := make([]byte, 32)
	rand.Read(aesKey)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		t.Fatal(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	note := func(s string) {
		mu.Lock()
		seen = append(seen, s)
		mu.Unlock()
	}
	const hsm = "https://hsm1.managedhsm.example.test"
	kid := func(name, version string) *azkeys.ID {
		return to.Ptr(azkeys.ID(hsm + "/keys/" + name + "/" + version))
	}
	srv := fake.Server{
		GetKey: func(ctx context.Context, name, version string, _ *azkeys.GetKeyOptions) (resp azfake.Responder[azkeys.GetKeyResponse], errResp azfake.ErrorResponder) {
			note("get " + name + "/" + version)
			resp.SetResponse(http.StatusOK, azkeys.GetKeyResponse{KeyBundle: azkeys.KeyBundle{Key: &azkeys.JSONWebKey{
				KID: kid(name, version), Kty: to.Ptr(azkeys.KeyTypeOctHSM)}}}, nil)
			return
		},
		Encrypt: func(ctx context.Context, name, version string, p azkeys.KeyOperationParameters, _ *azkeys.EncryptOptions) (resp azfake.Responder[azkeys.EncryptResponse], errResp azfake.ErrorResponder) {
			note("encrypt " + name + "/" + version + " " + string(*p.Algorithm) + " iv=" + base64.StdEncoding.EncodeToString(p.IV) + " aad=" + string(p.AdditionalAuthenticatedData))
			iv := make([]byte, g.NonceSize())
			rand.Read(iv)
			out := g.Seal(nil, iv, p.Value, p.AdditionalAuthenticatedData)
			n := len(out) - g.Overhead()
			resp.SetResponse(http.StatusOK, azkeys.EncryptResponse{KeyOperationResult: azkeys.KeyOperationResult{
				KID: kid(name, version), Result: out[:n], IV: iv, AuthenticationTag: out[n:],
				AdditionalAuthenticatedData: p.AdditionalAuthenticatedData}}, nil)
			return
		},
		Decrypt: func(ctx context.Context, name, version string, p azkeys.KeyOperationParameters, _ *azkeys.DecryptOptions) (resp azfake.Responder[azkeys.DecryptResponse], errResp azfake.ErrorResponder) {
			note("decrypt " + name + "/" + version + " " + string(*p.Algorithm) + " aad=" + string(p.AdditionalAuthenticatedData))
			if len(p.IV) != g.NonceSize() {
				errResp.SetResponseError(http.StatusBadRequest, "BadParameter")
				return
			}
			pt, openErr := g.Open(nil, p.IV, append(bytes.Clone(p.Value), p.AuthenticationTag...), p.AdditionalAuthenticatedData)
			if openErr != nil {
				errResp.SetResponseError(http.StatusBadRequest, "BadParameter")
				return
			}
			resp.SetResponse(http.StatusOK, azkeys.DecryptResponse{KeyOperationResult: azkeys.KeyOperationResult{
				KID: kid(name, version), Result: pt}}, nil)
			return
		},
	}
	c := newAzureKV(&azfake.TokenCredential{}, &azkeys.ClientOptions{
		ClientOptions: azcore.ClientOptions{Transport: fake.NewServerTransport(&srv)},
	})
	ctx := context.Background()
	id := hsm + "/keys/aes/v1"
	kty, err := c.KeyType(ctx, id)
	if err != nil || kty != "oct-HSM" {
		t.Fatalf("key type %q %v", kty, err)
	}
	iv, ct, tag, err := c.Encrypt(ctx, id, []byte("plain"), []byte("aad1"))
	if err != nil || len(iv) != 12 || len(tag) != 16 || len(ct) != 5 {
		t.Fatalf("encrypt: iv %d tag %d ct %d %v", len(iv), len(tag), len(ct), err)
	}
	if pt, decErr := c.Decrypt(ctx, id, iv, ct, tag, []byte("aad1")); decErr != nil || string(pt) != "plain" {
		t.Fatalf("decrypt: %q %v", pt, decErr)
	}
	if _, err = c.Decrypt(ctx, id, iv, ct, tag, []byte("aad2")); err == nil {
		t.Fatal("decrypt with another AAD succeeded")
	}

	s := NewAzureKVSlot(c)
	req := azureRequest()
	req.Params = map[string]string{"keyId": hsm + "/keys/slot/v2"}
	secret := []byte("0123456789abcdef0123456789abcdef")
	w, err := s.Wrap(ctx, req, secret, nil)
	if err != nil || w[0] != 0x02 {
		t.Fatalf("slot wrap: %x %v", w, err)
	}
	if got, err := s.Unwrap(ctx, req, w, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("slot unwrap: %x %v", got, err)
	}
	other := req
	other.SlotID = "azurekv-9"
	if _, err := s.Unwrap(ctx, other, w, nil); err == nil {
		t.Fatal("slot unwrap under another slot ID succeeded")
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"get aes/v1",
		"encrypt aes/v1 A256GCM iv= aad=aad1",
		"decrypt aes/v1 A256GCM aad=aad1",
		"decrypt aes/v1 A256GCM aad=aad2",
		"get slot/v2",
		"encrypt slot/v2 A256GCM iv= aad=" + string(req.AAD()),
		"decrypt slot/v2 A256GCM aad=" + string(req.AAD()),
		"decrypt slot/v2 A256GCM aad=" + string(other.AAD()),
	}
	if len(seen) != len(want) {
		t.Fatalf("calls %q", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("call %d = %q, want %q", i, seen[i], want[i])
		}
	}
}
