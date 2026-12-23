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
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/patrickdk77/kanebitsu/api"
)

func genTestKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var k crypto.Signer
	var err error
	switch kind {
	case "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa2048":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		k, err = rsa.GenerateKey(rand.Reader, 3072)
	case "rsa4096":
		k, err = rsa.GenerateKey(rand.Reader, 4096)
	case "mldsa44":
		k, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		k, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "mldsa87":
		k, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		t.Fatalf("unknown key kind %s", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testDigest(h crypto.Hash, namespace string, msg []byte) []byte {
	d := h.New()
	d.Write(append([]byte(namespace+"\x00"), msg...))
	return d.Sum(nil)
}

func verifyTestSignature(t *testing.T, publicB64 string, h crypto.Hash, rawECDSA bool, namespace string, msg, sig []byte) error {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(publicB64)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := testDigest(h, namespace, msg)
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		if !rawECDSA {
			if !ecdsa.VerifyASN1(pub, digest, sig) {
				return errors.New("bad DER ECDSA signature")
			}
			return nil
		}
		n := (pub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*n {
			return errors.New("raw ECDSA signature has the wrong length")
		}
		r := new(big.Int).SetBytes(sig[:n])
		s := new(big.Int).SetBytes(sig[n:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return errors.New("bad raw ECDSA signature")
		}
		return nil
	case *rsa.PublicKey:
		return rsa.VerifyPSS(pub, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case *mldsa.PublicKey:
		return mldsa.Verify(pub, digest, sig, nil)
	}
	t.Fatalf("unexpected key type %T", pub)
	return nil
}

func checkSignerNamespaces(t *testing.T, s api.Signer, publicB64 string, h crypto.Hash, rawECDSA bool) {
	t.Helper()
	ctx := context.Background()
	msg := []byte(`{"format":1,"cluster":"c1","generation":7}`)
	for _, ns := range []string{api.NamespaceRecord, api.NamespaceApproval} {
		sig, err := s.Sign(ctx, ns, msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyTestSignature(t, publicB64, h, rawECDSA, ns, msg, sig); err != nil {
			t.Fatalf("%s: %v", ns, err)
		}
		other := api.NamespaceApproval
		if ns == api.NamespaceApproval {
			other = api.NamespaceRecord
		}
		if verifyTestSignature(t, publicB64, h, rawECDSA, other, msg, sig) == nil {
			t.Fatalf("%s signature verified under %s", ns, other)
		}
		if verifyTestSignature(t, publicB64, h, rawECDSA, ns, append(bytes.Clone(msg), ' '), sig) == nil {
			t.Fatalf("%s signature verified for another message", ns)
		}
	}
}

type fakeGCPBlob struct {
	keyName string
	pt, aad []byte
}

type fakeGCPKMS struct {
	mu    sync.Mutex
	blobs map[string]fakeGCPBlob
	keys  map[string]crypto.Signer
	algs  map[string]string
}

func newFakeGCPKMS() *fakeGCPKMS {
	return &fakeGCPKMS{blobs: map[string]fakeGCPBlob{}, keys: map[string]crypto.Signer{}, algs: map[string]string{}}
}

var errFakeGCPDecrypt = errors.New("rpc error: code = InvalidArgument desc = Decryption failed")

func (f *fakeGCPKMS) Encrypt(ctx context.Context, keyName string, plaintext, aad []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := make([]byte, 32)
	rand.Read(h)
	f.blobs[string(h)] = fakeGCPBlob{keyName: keyName, pt: bytes.Clone(plaintext), aad: bytes.Clone(aad)}
	return h, nil
}

func (f *fakeGCPKMS) Decrypt(ctx context.Context, keyName string, ciphertext, aad []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.blobs[string(ciphertext)]
	if !ok || b.keyName != keyName || !bytes.Equal(b.aad, aad) {
		return nil, errFakeGCPDecrypt
	}
	return bytes.Clone(b.pt), nil
}

func (f *fakeGCPKMS) add(name, alg string, k crypto.Signer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[name] = k
	f.algs[name] = alg
}

func (f *fakeGCPKMS) Sign(ctx context.Context, keyVersionName, alg string, digest []byte) ([]byte, error) {
	f.mu.Lock()
	k, ok := f.keys[keyVersionName]
	keyAlg := f.algs[keyVersionName]
	f.mu.Unlock()
	if !ok || alg != keyAlg {
		return nil, errors.New("FailedPrecondition: wrong key or algorithm")
	}
	h := gcpKMSAlgs[alg]
	if len(digest) != h.Size() {
		return nil, errors.New("InvalidArgument: digest length")
	}
	switch k.(type) {
	case *rsa.PrivateKey:
		return k.Sign(rand.Reader, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h})
	case *mldsa.PrivateKey:
		return k.Sign(rand.Reader, digest, nil)
	}
	return k.Sign(rand.Reader, digest, h)
}

func (f *fakeGCPKMS) PublicKey(ctx context.Context, keyVersionName string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[keyVersionName]
	if !ok {
		return nil, errors.New("NotFound")
	}
	return x509.MarshalPKIXPublicKey(k.Public())
}

const testGCPKey = "projects/p1/locations/global/keyRings/r1/cryptoKeys/k1"

func gcpRequest() api.SlotRequest {
	return api.SlotRequest{
		Cluster: "c1",
		KeyID:   "k20261221-3fa9c1d2",
		SlotID:  "gcpkms-1",
		Params:  map[string]string{"keyName": testGCPKey},
	}
}

func TestGCPKMSSlotRoundTrip(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCPKMS()
	s := NewGCPKMSSlot(f)
	if s.Type() != api.SlotTypeGCPKMS {
		t.Fatalf("type %q", s.Type())
	}
	req := gcpRequest()
	secret := []byte("0123456789abcdef0123456789abcdef")
	w, err := s.Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range f.blobs {
		if !bytes.Equal(b.aad, req.AAD()) || b.keyName != testGCPKey {
			t.Fatalf("encrypt got key %q aad %q", b.keyName, b.aad)
		}
	}
	got, err := s.Unwrap(ctx, req, w, nil)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("got %x %v", got, err)
	}
}

func TestGCPKMSSlotAADEnforced(t *testing.T) {
	ctx := context.Background()
	s := NewGCPKMSSlot(newFakeGCPKMS())
	w, err := s.Wrap(ctx, gcpRequest(), []byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*api.SlotRequest){
		"cluster": func(r *api.SlotRequest) { r.Cluster = "c2" },
		"key":     func(r *api.SlotRequest) { r.KeyID = "k20261221-00000000" },
		"slot":    func(r *api.SlotRequest) { r.SlotID = "gcpkms-2" },
		"keyName": func(r *api.SlotRequest) { r.Params = map[string]string{"keyName": testGCPKey + "x"} },
	} {
		r := gcpRequest()
		mod(&r)
		if _, err := s.Unwrap(ctx, r, w, nil); !errors.Is(err, errFakeGCPDecrypt) {
			t.Errorf("%s changed: err = %v", name, err)
		}
	}
	r := gcpRequest()
	r.Params = nil
	if _, err := s.Wrap(ctx, r, []byte("x"), nil); err == nil {
		t.Error("wrap without keyName succeeded")
	}
	if _, err := s.Unwrap(ctx, r, w, nil); err == nil {
		t.Error("unwrap without keyName succeeded")
	}
}

func TestGCPKMSSigner(t *testing.T) {
	kinds := map[string]string{
		"EC_SIGN_P256_SHA256":      "p256",
		"EC_SIGN_P384_SHA384":      "p384",
		"RSA_SIGN_PSS_2048_SHA256": "rsa2048",
		"RSA_SIGN_PSS_3072_SHA256": "rsa3072",
		"RSA_SIGN_PSS_4096_SHA256": "rsa4096",
		"PQ_SIGN_ML_DSA_44":        "mldsa44",
		"PQ_SIGN_ML_DSA_65":        "mldsa65",
		"PQ_SIGN_ML_DSA_87":        "mldsa87",
	}
	hashes := map[string]crypto.Hash{
		"PQ_SIGN_ML_DSA_44":        crypto.SHA512,
		"PQ_SIGN_ML_DSA_65":        crypto.SHA512,
		"PQ_SIGN_ML_DSA_87":        crypto.SHA512,
		"EC_SIGN_P256_SHA256":      crypto.SHA256,
		"EC_SIGN_P384_SHA384":      crypto.SHA384,
		"RSA_SIGN_PSS_2048_SHA256": crypto.SHA256,
		"RSA_SIGN_PSS_3072_SHA256": crypto.SHA256,
		"RSA_SIGN_PSS_4096_SHA256": crypto.SHA256,
	}
	for alg, kind := range kinds {
		t.Run(alg, func(t *testing.T) {
			f := newFakeGCPKMS()
			name := testGCPKey + "/cryptoKeyVersions/1"
			f.add(name, alg, genTestKey(t, kind))
			s := NewGCPKMSSigner("admin-gcp", f, name, alg)
			if s.ID() != "admin-gcp" {
				t.Fatalf("id %q", s.ID())
			}
			der, err := f.PublicKey(context.Background(), name)
			if err != nil {
				t.Fatal(err)
			}
			checkSignerNamespaces(t, s, base64.StdEncoding.EncodeToString(der), hashes[alg], false)
		})
	}
	s := NewGCPKMSSigner("x", newFakeGCPKMS(), testGCPKey+"/cryptoKeyVersions/1", "EC_SIGN_SECP256K1_SHA256")
	if _, err := s.Sign(context.Background(), api.NamespaceRecord, []byte("m")); err == nil {
		t.Fatal("unsupported algorithm signed")
	}
}

type fakeKMSGRPC struct {
	kmspb.UnimplementedKeyManagementServiceServer
	mu      sync.Mutex
	corrupt bool
	pem     string
	digests []string
	pqName  string
	pqKey   *mldsa.PrivateKey
	formats []string
	noCheck bool
}

func (s *fakeKMSGRPC) badCRC(b []byte) *wrapperspb.Int64Value {
	c := crc32c(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		c.Value++
	}
	return c
}

func (s *fakeKMSGRPC) Encrypt(ctx context.Context, req *kmspb.EncryptRequest) (*kmspb.EncryptResponse, error) {
	if req.Name != testGCPKey {
		return nil, status.Error(codes.NotFound, "key")
	}
	ct := append([]byte("ct|"+string(req.AdditionalAuthenticatedData)+"|"), req.Plaintext...)
	return &kmspb.EncryptResponse{
		Name:                    req.Name + "/cryptoKeyVersions/1",
		Ciphertext:              ct,
		CiphertextCrc32C:        s.badCRC(ct),
		VerifiedPlaintextCrc32C: crc32cMatches(req.Plaintext, req.PlaintextCrc32C),
		VerifiedAdditionalAuthenticatedDataCrc32C: crc32cMatches(req.AdditionalAuthenticatedData, req.AdditionalAuthenticatedDataCrc32C),
	}, nil
}

func (s *fakeKMSGRPC) Decrypt(ctx context.Context, req *kmspb.DecryptRequest) (*kmspb.DecryptResponse, error) {
	if !crc32cMatches(req.Ciphertext, req.CiphertextCrc32C) || !crc32cMatches(req.AdditionalAuthenticatedData, req.AdditionalAuthenticatedDataCrc32C) {
		return nil, status.Error(codes.InvalidArgument, "crc")
	}
	prefix := []byte("ct|" + string(req.AdditionalAuthenticatedData) + "|")
	if req.Name != testGCPKey || !bytes.HasPrefix(req.Ciphertext, prefix) {
		return nil, status.Error(codes.InvalidArgument, "Decryption failed")
	}
	pt := req.Ciphertext[len(prefix):]
	return &kmspb.DecryptResponse{Plaintext: pt, PlaintextCrc32C: s.badCRC(pt)}, nil
}

func (s *fakeKMSGRPC) AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
	if req.Data != nil {
		s.mu.Lock()
		s.digests = append(s.digests, "data")
		s.mu.Unlock()
		if req.Name != s.pqName || req.Digest != nil {
			return nil, status.Error(codes.InvalidArgument, "data needs an ML-DSA key and no digest")
		}
		sig, err := s.pqKey.Sign(rand.Reader, req.Data, nil)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return &kmspb.AsymmetricSignResponse{
			Name:               req.Name,
			Signature:          sig,
			SignatureCrc32C:    s.badCRC(sig),
			VerifiedDataCrc32C: !s.noCheck && crc32cMatches(req.Data, req.DataCrc32C),
		}, nil
	}
	var digest []byte
	s.mu.Lock()
	switch d := req.Digest.GetDigest().(type) {
	case *kmspb.Digest_Sha256:
		s.digests = append(s.digests, "sha256")
		digest = d.Sha256
	case *kmspb.Digest_Sha384:
		s.digests = append(s.digests, "sha384")
		digest = d.Sha384
	default:
		s.digests = append(s.digests, "other")
	}
	s.mu.Unlock()
	sig := append([]byte("sig|"), digest...)
	return &kmspb.AsymmetricSignResponse{
		Name:                 req.Name,
		Signature:            sig,
		SignatureCrc32C:      s.badCRC(sig),
		VerifiedDigestCrc32C: crc32cMatches(digest, req.DigestCrc32C),
	}, nil
}

func (s *fakeKMSGRPC) GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
	if req.Name == s.pqName {
		s.mu.Lock()
		s.formats = append(s.formats, req.PublicKeyFormat.String())
		s.mu.Unlock()
		if req.PublicKeyFormat != kmspb.PublicKey_NIST_PQC {
			return nil, status.Error(codes.InvalidArgument, "public_key_format is required for PQC algorithms")
		}
		raw := s.pqKey.PublicKey().Bytes()
		return &kmspb.PublicKey{
			Name:            req.Name,
			Algorithm:       kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
			PublicKey:       &kmspb.ChecksummedData{Data: raw, Crc32CChecksum: s.badCRC(raw)},
		}, nil
	}
	if req.Name != testGCPKey+"/cryptoKeyVersions/1" {
		return nil, status.Error(codes.NotFound, "no such version")
	}
	return &kmspb.PublicKey{Name: req.Name, Pem: s.pem, PemCrc32C: s.badCRC([]byte(s.pem))}, nil
}

func TestGCPKMSSDKRequests(t *testing.T) {
	key := genTestKey(t, "p256")
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	pqKey := genTestKey(t, "mldsa65").(*mldsa.PrivateKey)
	pqSPKI, err := x509.MarshalPKIXPublicKey(pqKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	pqVersion := testGCPKey + "/cryptoKeyVersions/2"
	fake := &fakeKMSGRPC{
		pem:    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		pqName: pqVersion,
		pqKey:  pqKey,
	}
	var lc net.ListenConfig
	lis, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on loopback: %v", err)
	}
	srv := grpc.NewServer()
	kmspb.RegisterKeyManagementServiceServer(srv, fake)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(lis) }()
	defer func() {
		srv.Stop()
		if serr := <-serveErr; serr != nil {
			t.Error(serr)
		}
	}()

	ctx := context.Background()
	c, err := newGCPKMS(ctx,
		option.WithEndpoint(lis.Addr().String()),
		option.WithoutAuthentication(),
		option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
	)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("kanebitsu-slot-v1\x00c1\x00k\x00s")
	ct, err := c.Encrypt(ctx, testGCPKey, []byte("plain"), aad)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := c.Decrypt(ctx, testGCPKey, ct, aad)
	if err != nil || string(pt) != "plain" {
		t.Fatalf("decrypt: %q %v", pt, err)
	}
	if _, err = c.Decrypt(ctx, testGCPKey, ct, []byte("other")); err == nil {
		t.Fatal("decrypt with other AAD succeeded")
	}
	version := testGCPKey + "/cryptoKeyVersions/1"
	d256 := testDigest(crypto.SHA256, "ns", []byte("m"))
	d384 := testDigest(crypto.SHA384, "ns", []byte("m"))
	if sig, signErr := c.Sign(ctx, version, "EC_SIGN_P256_SHA256", d256); signErr != nil || !bytes.Equal(sig, append([]byte("sig|"), d256...)) {
		t.Fatalf("sign p256: %q %v", sig, signErr)
	}
	if sig, signErr := c.Sign(ctx, version, "EC_SIGN_P384_SHA384", d384); signErr != nil || !bytes.Equal(sig, append([]byte("sig|"), d384...)) {
		t.Fatalf("sign p384: %q %v", sig, signErr)
	}
	fake.mu.Lock()
	got := append([]string(nil), fake.digests...)
	fake.mu.Unlock()
	if len(got) != 2 || got[0] != "sha256" || got[1] != "sha384" {
		t.Fatalf("digest fields %v", got)
	}
	if got, pubErr := c.PublicKey(ctx, version); pubErr != nil || !bytes.Equal(got, der) {
		t.Fatalf("public key: %v", pubErr)
	}
	pqPub, err := c.PublicKey(ctx, pqVersion)
	if err != nil || !bytes.Equal(pqPub, pqSPKI) {
		t.Fatalf("ML-DSA public key: %v", err)
	}
	checkSignerNamespaces(t, NewGCPKMSSigner("pq", c, pqVersion, "PQ_SIGN_ML_DSA_65"), base64.StdEncoding.EncodeToString(pqPub), crypto.SHA512, false)
	fake.mu.Lock()
	gotDigests, gotFormats := append([]string(nil), fake.digests...), append([]string(nil), fake.formats...)
	fake.mu.Unlock()
	if len(gotDigests) != 4 || gotDigests[2] != "data" || gotDigests[3] != "data" {
		t.Fatalf("digest fields %v", gotDigests)
	}
	if len(gotFormats) != 2 || gotFormats[0] != "PUBLIC_KEY_FORMAT_UNSPECIFIED" || gotFormats[1] != "NIST_PQC" {
		t.Fatalf("public key formats %v", gotFormats)
	}
	if _, err := c.PublicKey(ctx, testGCPKey+"/cryptoKeyVersions/9"); status.Code(err) != codes.NotFound {
		t.Fatalf("public key of an unknown version: %v", err)
	}
	fake.mu.Lock()
	fake.noCheck = true
	fake.mu.Unlock()
	if _, err := c.Sign(ctx, pqVersion, "PQ_SIGN_ML_DSA_65", testDigest(crypto.SHA512, "ns", []byte("m"))); !errors.Is(err, errGCPCorrupt) {
		t.Errorf("ML-DSA sign without a verified data CRC: %v", err)
	}
	fake.mu.Lock()
	fake.noCheck = false
	fake.mu.Unlock()

	fake.mu.Lock()
	fake.corrupt = true
	fake.mu.Unlock()
	if _, err := c.Encrypt(ctx, testGCPKey, []byte("plain"), aad); !errors.Is(err, errGCPCorrupt) {
		t.Errorf("encrypt with bad CRC: %v", err)
	}
	if _, err := c.Decrypt(ctx, testGCPKey, ct, aad); !errors.Is(err, errGCPCorrupt) {
		t.Errorf("decrypt with bad CRC: %v", err)
	}
	if _, err := c.Sign(ctx, version, "EC_SIGN_P256_SHA256", d256); !errors.Is(err, errGCPCorrupt) {
		t.Errorf("sign with bad CRC: %v", err)
	}
	if _, err := c.PublicKey(ctx, version); !errors.Is(err, errGCPCorrupt) {
		t.Errorf("public key with bad CRC: %v", err)
	}
	if _, err := c.Sign(ctx, pqVersion, "PQ_SIGN_ML_DSA_65", testDigest(crypto.SHA512, "ns", []byte("m"))); !errors.Is(err, errGCPCorrupt) {
		t.Errorf("ML-DSA sign with bad CRC: %v", err)
	}
	if _, err := c.PublicKey(ctx, pqVersion); !errors.Is(err, errGCPCorrupt) {
		t.Errorf("ML-DSA public key with bad CRC: %v", err)
	}
}
