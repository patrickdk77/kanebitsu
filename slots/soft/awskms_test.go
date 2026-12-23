package soft

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/patrickdk77/kanebitsu/api"
)

type fakeKMSBlob struct {
	keyARN string
	pt     []byte
	encCtx map[string]string
}

type fakeKMS struct {
	mu    sync.Mutex
	blobs map[string]fakeKMSBlob
	keys  map[string]crypto.Signer
	algs  map[string]string
}

func newFakeKMS() *fakeKMS {
	return &fakeKMS{blobs: map[string]fakeKMSBlob{}, keys: map[string]crypto.Signer{}, algs: map[string]string{}}
}

var errFakeInvalidCiphertext = errors.New("InvalidCiphertextException")

func (f *fakeKMS) Encrypt(ctx context.Context, keyARN string, plaintext []byte, encCtx map[string]string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := make([]byte, 32)
	rand.Read(h)
	f.blobs[string(h)] = fakeKMSBlob{keyARN: keyARN, pt: bytes.Clone(plaintext), encCtx: maps.Clone(encCtx)}
	return h, nil
}

func (f *fakeKMS) Decrypt(ctx context.Context, keyARN string, ciphertext []byte, encCtx map[string]string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.blobs[string(ciphertext)]
	if !ok || b.keyARN != keyARN || !maps.Equal(b.encCtx, encCtx) {
		return nil, errFakeInvalidCiphertext
	}
	return bytes.Clone(b.pt), nil
}

func (f *fakeKMS) addKey(t *testing.T, keyARN, alg string) {
	t.Helper()
	var k crypto.Signer
	var err error
	switch alg {
	case "ECDSA_SHA_256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ECDSA_SHA_384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "RSASSA_PSS_SHA_256":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ML_DSA_SHAKE_256":
		k, err = mldsa.GenerateKey(mldsa.MLDSA65())
	default:
		t.Fatalf("fake KMS has no key type for %s", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[keyARN] = k
	f.algs[keyARN] = alg
}

func (f *fakeKMS) Sign(ctx context.Context, keyARN, alg string, digest []byte) ([]byte, error) {
	f.mu.Lock()
	k, ok := f.keys[keyARN]
	keyAlg := f.algs[keyARN]
	f.mu.Unlock()
	if !ok {
		return nil, errors.New("NotFoundException")
	}
	if alg != keyAlg {
		return nil, errors.New("InvalidKeyUsageException")
	}
	switch alg {
	case "ECDSA_SHA_256":
		if len(digest) != sha256.Size {
			return nil, errors.New("ValidationException: digest length")
		}
		return k.Sign(rand.Reader, digest, crypto.SHA256)
	case "ECDSA_SHA_384":
		if len(digest) != sha512.Size384 {
			return nil, errors.New("ValidationException: digest length")
		}
		return k.Sign(rand.Reader, digest, crypto.SHA384)
	case "RSASSA_PSS_SHA_256":
		if len(digest) != sha256.Size {
			return nil, errors.New("ValidationException: digest length")
		}
		return k.Sign(rand.Reader, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	case "ML_DSA_SHAKE_256":
		if len(digest) > 4096 {
			return nil, errors.New("ValidationException: message length")
		}
		return k.Sign(rand.Reader, digest, nil)
	}
	return nil, errors.New("UnsupportedOperationException")
}

func (f *fakeKMS) PublicKey(ctx context.Context, keyARN string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[keyARN]
	if !ok {
		return nil, errors.New("NotFoundException")
	}
	return x509.MarshalPKIXPublicKey(k.Public())
}

const testKeyARN = "arn:aws:kms:us-east-1:111122223333:key/abcd"

func testSlotRequest() api.SlotRequest {
	return api.SlotRequest{
		Cluster: "c1",
		KeyID:   "k20261221-3fa9c1d2",
		SlotID:  "awskms-0",
		Params:  map[string]string{"keyArn": testKeyARN},
	}
}

func TestAWSKMSSlotRoundTrip(t *testing.T) {
	ctx := context.Background()
	f := newFakeKMS()
	s := NewAWSKMSSlot(f)
	if s.Type() != api.SlotTypeAWSKMS {
		t.Fatalf("type %q", s.Type())
	}
	req := testSlotRequest()
	secret := []byte("0123456789abcdef0123456789abcdef")
	w, err := s.Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range f.blobs {
		want := map[string]string{
			"kanebitsu:cluster": "c1",
			"kanebitsu:key":     "k20261221-3fa9c1d2",
			"kanebitsu:slot":    "awskms-0",
		}
		if !maps.Equal(b.encCtx, want) {
			t.Fatalf("encryption context %v, want %v", b.encCtx, want)
		}
		if b.keyARN != testKeyARN {
			t.Fatalf("key %q", b.keyARN)
		}
	}
	got, err := s.Unwrap(ctx, req, w, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("got %x", got)
	}
}

func TestAWSKMSSlotContextEnforced(t *testing.T) {
	ctx := context.Background()
	f := newFakeKMS()
	s := NewAWSKMSSlot(f)
	req := testSlotRequest()
	w, err := s.Wrap(ctx, req, []byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(r *api.SlotRequest){
		"cluster": func(r *api.SlotRequest) { r.Cluster = "c2" },
		"key":     func(r *api.SlotRequest) { r.KeyID = "k20261221-00000000" },
		"slot":    func(r *api.SlotRequest) { r.SlotID = "awskms-1" },
		"keyArn":  func(r *api.SlotRequest) { r.Params = map[string]string{"keyArn": testKeyARN + "x"} },
	}
	for name, mod := range cases {
		r := testSlotRequest()
		mod(&r)
		if _, err := s.Unwrap(ctx, r, w, nil); !errors.Is(err, errFakeInvalidCiphertext) {
			t.Errorf("%s changed: err = %v, want InvalidCiphertext", name, err)
		}
	}
	r := testSlotRequest()
	r.Params = nil
	if _, err := s.Wrap(ctx, r, []byte("x"), nil); err == nil {
		t.Error("wrap without keyArn succeeded")
	}
	if _, err := s.Unwrap(ctx, r, w, nil); err == nil {
		t.Error("unwrap without keyArn succeeded")
	}
}

func verifyKMSSignature(t *testing.T, key api.SignerKey, namespace string, msg, sig []byte) error {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(key.Public)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	signed := append([]byte(namespace+"\x00"), msg...)
	switch key.Alg {
	case "ECDSA_SHA_256":
		d := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], sig) {
			return errors.New("bad ECDSA P-256 signature")
		}
	case "ECDSA_SHA_384":
		d := sha512.Sum384(signed)
		if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], sig) {
			return errors.New("bad ECDSA P-384 signature")
		}
	case "RSASSA_PSS_SHA_256":
		d := sha256.Sum256(signed)
		return rsa.VerifyPSS(pub.(*rsa.PublicKey), crypto.SHA256, d[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ML_DSA_SHAKE_256":
		pk, ok := pub.(*mldsa.PublicKey)
		if !ok || pk.Parameters() != mldsa.MLDSA65() {
			t.Fatalf("public key %T is not ML-DSA-65", pub)
		}
		d := sha512.Sum512(signed)
		return mldsa.Verify(pk, d[:], sig, nil)
	default:
		t.Fatalf("unknown alg %s", key.Alg)
	}
	return nil
}

func TestAWSKMSSigner(t *testing.T) {
	ctx := context.Background()
	msg := []byte(`{"format":1,"cluster":"c1","generation":1}`)
	for _, alg := range []string{"ECDSA_SHA_256", "ECDSA_SHA_384", "RSASSA_PSS_SHA_256", "ML_DSA_SHAKE_256"} {
		t.Run(alg, func(t *testing.T) {
			f := newFakeKMS()
			arn := "arn:aws:kms:us-east-1:111122223333:key/" + alg
			f.addKey(t, arn, alg)
			s := NewAWSKMSSigner("admin-kms", f, arn, alg)
			if s.ID() != "admin-kms" {
				t.Fatalf("id %q", s.ID())
			}
			der, err := f.PublicKey(ctx, arn)
			if err != nil {
				t.Fatal(err)
			}
			key := api.SignerKey{
				ID:     "admin-kms",
				Type:   api.SignerTypeAWSKMS,
				Public: base64.StdEncoding.EncodeToString(der),
				KeyARN: arn,
				Alg:    alg,
			}
			for _, ns := range []string{api.NamespaceRecord, api.NamespaceApproval} {
				sig, err := s.Sign(ctx, ns, msg)
				if err != nil {
					t.Fatal(err)
				}
				if err := verifyKMSSignature(t, key, ns, msg, sig); err != nil {
					t.Fatalf("%s: %v", ns, err)
				}
				other := api.NamespaceApproval
				if ns == api.NamespaceApproval {
					other = api.NamespaceRecord
				}
				if verifyKMSSignature(t, key, other, msg, sig) == nil {
					t.Fatalf("%s signature verified under %s", ns, other)
				}
				if verifyKMSSignature(t, key, ns, append(bytes.Clone(msg), ' '), sig) == nil {
					t.Fatalf("%s signature verified for another message", ns)
				}
			}
		})
	}
}

func TestAWSKMSSignerUnsupportedAlg(t *testing.T) {
	f := newFakeKMS()
	s := NewAWSKMSSigner("x", f, testKeyARN, "RSASSA_PKCS1_V1_5_SHA_256")
	if _, err := s.Sign(context.Background(), api.NamespaceRecord, []byte("m")); err == nil {
		t.Fatal("unsupported algorithm signed")
	}
}

func TestAWSKMSSDKRequests(t *testing.T) {
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pqSPKI, err := x509.MarshalPKIXPublicKey(pqKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	const pqARN = "arn:aws:kms:us-east-1:111122223333:key/mldsa"
	type call struct {
		target string
		body   map[string]any
	}
	var mu sync.Mutex
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if decodeErr := json.Unmarshal(raw, &body); decodeErr != nil {
			http.Error(w, decodeErr.Error(), 400)
			return
		}
		target := r.Header.Get("X-Amz-Target")
		mu.Lock()
		calls = append(calls, call{target, body})
		mu.Unlock()
		b64 := base64.StdEncoding.EncodeToString
		var resp map[string]any
		switch target {
		case "TrentService.Encrypt":
			resp = map[string]any{"CiphertextBlob": b64([]byte("blob")), "KeyId": testKeyARN}
		case "TrentService.Decrypt":
			resp = map[string]any{"Plaintext": b64([]byte("plain")), "KeyId": testKeyARN}
		case "TrentService.Sign":
			resp = map[string]any{"Signature": b64([]byte("sig")), "KeyId": testKeyARN, "SigningAlgorithm": "ECDSA_SHA_256"}
			if body["KeyId"] == pqARN {
				m, _ := base64.StdEncoding.DecodeString(fmt.Sprint(body["Message"]))
				sig, signErr := pqKey.Sign(rand.Reader, m, nil)
				if signErr != nil {
					http.Error(w, signErr.Error(), 400)
					return
				}
				resp = map[string]any{"Signature": b64(sig), "KeyId": pqARN, "SigningAlgorithm": "ML_DSA_SHAKE_256"}
			}
		case "TrentService.GetPublicKey":
			resp = map[string]any{"PublicKey": b64([]byte("spki")), "KeyId": testKeyARN}
			if body["KeyId"] == pqARN {
				resp = map[string]any{"PublicKey": b64(pqSPKI), "KeyId": pqARN, "KeySpec": "ML_DSA_65"}
			}
		default:
			http.Error(w, "unknown target "+target, 400)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if encodeErr := json.NewEncoder(w).Encode(resp); encodeErr != nil {
			t.Error(encodeErr)
		}
	}))
	defer srv.Close()

	cfg := aws.Config{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", ""),
	}
	c := newAWSKMSFromConfig(cfg, func(o *kms.Options) { o.BaseEndpoint = aws.String(srv.URL) })
	ctx := context.Background()
	encCtx := map[string]string{"kanebitsu:cluster": "c1", "kanebitsu:key": "k", "kanebitsu:slot": "s"}

	if got, encErr := c.Encrypt(ctx, testKeyARN, []byte("plain"), encCtx); encErr != nil || string(got) != "blob" {
		t.Fatalf("encrypt: %q %v", got, encErr)
	}
	if got, decErr := c.Decrypt(ctx, testKeyARN, []byte("blob"), encCtx); decErr != nil || string(got) != "plain" {
		t.Fatalf("decrypt: %q %v", got, decErr)
	}
	digest := sha256.Sum256([]byte("m"))
	if got, signErr := c.Sign(ctx, testKeyARN, "ECDSA_SHA_256", digest[:]); signErr != nil || string(got) != "sig" {
		t.Fatalf("sign: %q %v", got, signErr)
	}
	if got, pubErr := c.PublicKey(ctx, testKeyARN); pubErr != nil || string(got) != "spki" {
		t.Fatalf("public key: %q %v", got, pubErr)
	}
	msg := []byte(`{"format":1,"cluster":"c1","generation":3}`)
	pqSig, err := NewAWSKMSSigner("pq", c, pqARN, "ML_DSA_SHAKE_256").Sign(ctx, api.NamespaceRecord, msg)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := c.PublicKey(ctx, pqARN)
	if err != nil || !bytes.Equal(pub, pqSPKI) {
		t.Fatalf("ML-DSA public key: %v", err)
	}
	pqSigner := api.SignerKey{ID: "pq", Type: api.SignerTypeAWSKMS, Public: base64.StdEncoding.EncodeToString(pub), KeyARN: pqARN, Alg: "ML_DSA_SHAKE_256"}
	if err := verifyKMSSignature(t, pqSigner, api.NamespaceRecord, msg, pqSig); err != nil {
		t.Fatalf("ML-DSA signature through the SDK: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 6 {
		t.Fatalf("%d calls", len(calls))
	}
	wantCtx := map[string]any{"kanebitsu:cluster": "c1", "kanebitsu:key": "k", "kanebitsu:slot": "s"}
	check := func(i int, target string, want map[string]any) {
		t.Helper()
		c := calls[i]
		if c.target != target {
			t.Fatalf("call %d target %q, want %q", i, c.target, target)
		}
		for k, v := range want {
			got := c.body[k]
			if fmt.Sprint(got) != fmt.Sprint(v) {
				t.Errorf("%s %s = %v, want %v", target, k, got, v)
			}
		}
	}
	b64 := base64.StdEncoding.EncodeToString
	check(0, "TrentService.Encrypt", map[string]any{"KeyId": testKeyARN, "Plaintext": b64([]byte("plain")), "EncryptionContext": wantCtx})
	check(1, "TrentService.Decrypt", map[string]any{"KeyId": testKeyARN, "CiphertextBlob": b64([]byte("blob")), "EncryptionContext": wantCtx})
	check(2, "TrentService.Sign", map[string]any{"KeyId": testKeyARN, "Message": b64(digest[:]), "MessageType": "DIGEST", "SigningAlgorithm": "ECDSA_SHA_256"})
	check(3, "TrentService.GetPublicKey", map[string]any{"KeyId": testKeyARN})
	pqMsg := sha512.Sum512(append([]byte(api.NamespaceRecord+"\x00"), msg...))
	check(4, "TrentService.Sign", map[string]any{"KeyId": pqARN, "Message": b64(pqMsg[:]), "MessageType": "RAW", "SigningAlgorithm": "ML_DSA_SHAKE_256"})
	check(5, "TrentService.GetPublicKey", map[string]any{"KeyId": pqARN})
}
