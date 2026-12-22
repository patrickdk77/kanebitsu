package keyring

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"

	"github.com/patrickdk77/kanebitsu/api"
)

type sshTestSigner struct {
	id     string
	signer ssh.Signer
	hash   sshsig.HashAlgorithm
}

func newSSHSigner(t *testing.T, id string) *sshTestSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &sshTestSigner{id: id, signer: s, hash: sshsig.HashSHA512}
}

func (s *sshTestSigner) ID() string { return s.id }

func (s *sshTestSigner) Sign(_ context.Context, namespace string, msg []byte) ([]byte, error) {
	sig, err := sshsig.Sign(bytes.NewReader(msg), s.signer, s.hash, namespace)
	if err != nil {
		return nil, err
	}
	return sig.Marshal(), nil
}

func (s *sshTestSigner) Key() api.SignerKey {
	return api.SignerKey{ID: s.id, Type: api.SignerTypeSSH, Public: string(ssh.MarshalAuthorizedKey(s.signer.PublicKey()))}
}

type cloudTestSigner struct {
	id   string
	typ  string
	alg  string
	priv crypto.Signer
}

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
	rsaErr  error
)

func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	rsaOnce.Do(func() { rsaKey, rsaErr = rsa.GenerateKey(rand.Reader, 2048) })
	if rsaErr != nil {
		t.Fatal(rsaErr)
	}
	return rsaKey
}

func newCloudSigner(t *testing.T, id, typ, alg string) *cloudTestSigner {
	t.Helper()
	var priv crypto.Signer
	var err error
	switch {
	case strings.Contains(alg, "384"):
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case strings.HasPrefix(alg, "ECDSA") || strings.HasPrefix(alg, "EC_SIGN") || strings.HasPrefix(alg, "ES"):
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		priv = testRSAKey(t)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &cloudTestSigner{id: id, typ: typ, alg: alg, priv: priv}
}

func (s *cloudTestSigner) ID() string { return s.id }

func (s *cloudTestSigner) Key() api.SignerKey {
	der, err := x509.MarshalPKIXPublicKey(s.priv.Public())
	if err != nil {
		panic(err)
	}
	k := api.SignerKey{ID: s.id, Type: s.typ, Public: base64.StdEncoding.EncodeToString(der), Alg: s.alg}
	if s.typ == api.SignerTypeAWSKMS {
		k.KeyARN = "arn:aws:kms:us-east-1:111122223333:key/" + s.id
	} else {
		k.KeyName = "test/" + s.id
	}
	return k
}

func testDigest(alg, namespace string, msg []byte) (crypto.Hash, []byte) {
	data := append([]byte(namespace+"\x00"), msg...)
	if strings.Contains(alg, "384") {
		d := sha512.Sum384(data)
		return crypto.SHA384, d[:]
	}
	d := sha256.Sum256(data)
	return crypto.SHA256, d[:]
}

func (s *cloudTestSigner) Sign(_ context.Context, namespace string, msg []byte) ([]byte, error) {
	h, digest := testDigest(s.alg, namespace, msg)
	switch k := s.priv.(type) {
	case *ecdsa.PrivateKey:
		if s.typ == api.SignerTypeAzureKV {
			r, ss, err := ecdsa.Sign(rand.Reader, k, digest)
			if err != nil {
				return nil, err
			}
			size := (k.Curve.Params().BitSize + 7) / 8
			out := make([]byte, 2*size)
			r.FillBytes(out[:size])
			ss.FillBytes(out[size:])
			return out, nil
		}
		return ecdsa.SignASN1(rand.Reader, k, digest)
	case *rsa.PrivateKey:
		return rsa.SignPSS(rand.Reader, k, h, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	return nil, errors.New("unknown key")
}

type mldsaTestSigner struct {
	id   string
	typ  string
	alg  string
	raw  bool
	priv *mldsa.PrivateKey
}

func mldsaParamsFor(alg string) mldsa.Parameters {
	switch alg {
	case "PQ_SIGN_ML_DSA_44":
		return mldsa.MLDSA44()
	case "PQ_SIGN_ML_DSA_87":
		return mldsa.MLDSA87()
	}
	return mldsa.MLDSA65()
}

func newMLDSASigner(t *testing.T, id, typ, alg string, raw bool) *mldsaTestSigner {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsaParamsFor(alg))
	if err != nil {
		t.Fatal(err)
	}
	return &mldsaTestSigner{id: id, typ: typ, alg: alg, raw: raw, priv: priv}
}

func (s *mldsaTestSigner) ID() string { return s.id }

func (s *mldsaTestSigner) Key() api.SignerKey {
	enc := s.priv.PublicKey().Bytes()
	if !s.raw {
		der, err := x509.MarshalPKIXPublicKey(s.priv.PublicKey())
		if err != nil {
			panic(err)
		}
		enc = der
	}
	k := api.SignerKey{ID: s.id, Type: s.typ, Public: base64.StdEncoding.EncodeToString(enc), Alg: s.alg}
	switch s.typ {
	case api.SignerTypeAWSKMS:
		k.KeyARN = "arn:aws:kms:us-east-1:111122223333:key/" + s.id
	case api.SignerTypeGCPKMS:
		k.KeyName = "projects/p/locations/global/keyRings/r/cryptoKeys/" + s.id + "/cryptoKeyVersions/1"
	}
	return k
}

func mldsaMessage(namespace string, msg []byte) []byte {
	m := sha512.Sum512(append([]byte(namespace+"\x00"), msg...))
	return m[:]
}

func (s *mldsaTestSigner) Sign(_ context.Context, namespace string, msg []byte) ([]byte, error) {
	return s.priv.Sign(nil, mldsaMessage(namespace, msg), nil)
}

type keyedSigner interface {
	api.Signer
	Key() api.SignerKey
}

func signerSet(threshold int, signers ...keyedSigner) api.SignerSet {
	ss := api.SignerSet{Threshold: threshold}
	for _, s := range signers {
		ss.Keys = append(ss.Keys, s.Key())
	}
	return ss
}

func TestSignatureFormats(t *testing.T) {
	cases := []keyedSigner{
		newSSHSigner(t, "ssh"),
		newCloudSigner(t, "aws-p256", api.SignerTypeAWSKMS, "ECDSA_SHA_256"),
		newCloudSigner(t, "aws-p384", api.SignerTypeAWSKMS, "ECDSA_SHA_384"),
		newCloudSigner(t, "aws-pss", api.SignerTypeAWSKMS, "RSASSA_PSS_SHA_256"),
		newCloudSigner(t, "gcp-p256", api.SignerTypeGCPKMS, "EC_SIGN_P256_SHA256"),
		newCloudSigner(t, "gcp-p384", api.SignerTypeGCPKMS, "EC_SIGN_P384_SHA384"),
		newCloudSigner(t, "gcp-pss", api.SignerTypeGCPKMS, "RSA_SIGN_PSS_2048_SHA256"),
		newCloudSigner(t, "az-es256", api.SignerTypeAzureKV, "ES256"),
		newCloudSigner(t, "az-es384", api.SignerTypeAzureKV, "ES384"),
		newCloudSigner(t, "az-ps256", api.SignerTypeAzureKV, "PS256"),
		newMLDSASigner(t, "mldsa", api.SignerTypeMLDSA, "ML-DSA-65", true),
		newMLDSASigner(t, "aws-mldsa", api.SignerTypeAWSKMS, "ML_DSA_SHAKE_256", false),
		newMLDSASigner(t, "gcp-mldsa44-spki", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_44", false),
		newMLDSASigner(t, "gcp-mldsa44-raw", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_44", true),
		newMLDSASigner(t, "gcp-mldsa65-spki", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_65", false),
		newMLDSASigner(t, "gcp-mldsa65-raw", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_65", true),
		newMLDSASigner(t, "gcp-mldsa87-spki", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_87", false),
		newMLDSASigner(t, "gcp-mldsa87-raw", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_87", true),
	}
	msg := []byte("record body")
	for _, s := range cases {
		t.Run(s.ID(), func(t *testing.T) {
			key := s.Key()
			sig, err := s.Sign(context.Background(), api.NamespaceRecord, msg)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifySignature(key, api.NamespaceRecord, msg, sig); err != nil {
				t.Fatalf("good signature rejected: %v", err)
			}
			if err := VerifySignature(key, api.NamespaceApproval, msg, sig); err == nil {
				t.Fatal("signature accepted under another namespace")
			}
			if err := VerifySignature(key, api.NamespaceRecord, []byte("record bodz"), sig); err == nil {
				t.Fatal("signature accepted for another message")
			}
			bad := bytes.Clone(sig)
			bad[len(bad)-1] ^= 1
			if err := VerifySignature(key, api.NamespaceRecord, msg, bad); err == nil {
				t.Fatal("tampered signature accepted")
			}
			other := newSSHSigner(t, s.ID())
			if c, ok := s.(*cloudTestSigner); ok {
				oc := newCloudSigner(t, c.id, c.typ, c.alg)
				if _, isRSA := c.priv.(*rsa.PrivateKey); isRSA {
					k2, err := rsa.GenerateKey(rand.Reader, 2048)
					if err != nil {
						t.Fatal(err)
					}
					oc.priv = k2
				}
				if err := VerifySignature(oc.Key(), api.NamespaceRecord, msg, sig); err == nil {
					t.Fatal("signature accepted under another key")
				}
			} else if m, ok := s.(*mldsaTestSigner); ok {
				om := newMLDSASigner(t, m.id, m.typ, m.alg, m.raw)
				if err := VerifySignature(om.Key(), api.NamespaceRecord, msg, sig); err == nil {
					t.Fatal("signature accepted under another key")
				}
			} else if err := VerifySignature(other.Key(), api.NamespaceRecord, msg, sig); err == nil {
				t.Fatal("signature accepted under another key")
			}
		})
	}
}

func TestSignatureEncodingIsPerCloud(t *testing.T) {
	msg := []byte("m")
	az := newCloudSigner(t, "az", api.SignerTypeAzureKV, "ES256")
	raw, err := az.Sign(context.Background(), api.NamespaceRecord, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 64 {
		t.Fatalf("raw signature has %d bytes", len(raw))
	}
	aws := &cloudTestSigner{id: "aws", typ: api.SignerTypeAWSKMS, alg: "ECDSA_SHA_256", priv: az.priv}
	der, err := aws.Sign(context.Background(), api.NamespaceRecord, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(aws.Key(), api.NamespaceRecord, msg, raw); err == nil {
		t.Fatal("awskms accepted a raw r||s signature")
	}
	if err := VerifySignature(az.Key(), api.NamespaceRecord, msg, der); err == nil {
		t.Fatal("azurekv accepted a DER signature")
	}
	if err := VerifySignature(az.Key(), api.NamespaceRecord, msg, raw[:63]); err == nil {
		t.Fatal("azurekv accepted a short signature")
	}
}

func TestSignerKeyChecks(t *testing.T) {
	p384 := newCloudSigner(t, "p384", api.SignerTypeAWSKMS, "ECDSA_SHA_384")
	p256 := newCloudSigner(t, "p256", api.SignerTypeGCPKMS, "EC_SIGN_P256_SHA256")
	rsa2048 := newCloudSigner(t, "rsa", api.SignerTypeGCPKMS, "RSA_SIGN_PSS_2048_SHA256")
	bad := []api.SignerKey{
		func() api.SignerKey { k := p384.Key(); k.Alg = "ECDSA_SHA_256"; return k }(),
		func() api.SignerKey { k := p256.Key(); k.Alg = "RSA_SIGN_PSS_2048_SHA256"; return k }(),
		func() api.SignerKey { k := rsa2048.Key(); k.Alg = "RSA_SIGN_PSS_3072_SHA256"; return k }(),
		func() api.SignerKey { k := rsa2048.Key(); k.Alg = "ES256"; return k }(),
		func() api.SignerKey { k := p256.Key(); k.Alg = ""; return k }(),
		func() api.SignerKey { k := p256.Key(); k.Type = "gpg"; return k }(),
		func() api.SignerKey { k := p256.Key(); k.Public = "%%%"; return k }(),
		{ID: "s", Type: api.SignerTypeSSH, Public: "ssh-ed25519 AAAA"},
	}
	for i, k := range bad {
		if err := VerifySignature(k, api.NamespaceRecord, []byte("m"), []byte("sig")); err == nil {
			t.Errorf("case %d: bad signer key accepted", i)
		}
		if err := ValidateSignerSet(api.SignerSet{Threshold: 1, Keys: []api.SignerKey{k}}); err == nil {
			t.Errorf("case %d: signer set with a bad key accepted", i)
		}
	}
}

func TestSSHSignatureNeedsSHA512(t *testing.T) {
	s := newSSHSigner(t, "a")
	s.hash = sshsig.HashSHA256
	sig, err := s.Sign(context.Background(), api.NamespaceRecord, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(s.Key(), api.NamespaceRecord, []byte("m"), sig); err == nil {
		t.Fatal("sha256 sshsig accepted")
	}
}

func TestSignerSetValidation(t *testing.T) {
	a, b := newSSHSigner(t, "a"), newSSHSigner(t, "b")
	cases := map[string]api.SignerSet{
		"zero threshold":   signerSet(0, a, b),
		"threshold > keys": signerSet(3, a, b),
		"duplicate id":     {Threshold: 1, Keys: []api.SignerKey{a.Key(), func() api.SignerKey { k := b.Key(); k.ID = "a"; return k }()}},
		"shared key":       {Threshold: 2, Keys: []api.SignerKey{a.Key(), func() api.SignerKey { k := a.Key(); k.ID = "a2"; return k }()}},
		"empty id":         {Threshold: 1, Keys: []api.SignerKey{func() api.SignerKey { k := a.Key(); k.ID = ""; return k }()}},
	}
	for name, ss := range cases {
		if err := ValidateSignerSet(ss); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := ValidateSignerSet(signerSet(2, a, b)); err != nil {
		t.Fatal(err)
	}
}

func TestMLDSASignatureMessage(t *testing.T) {
	ns, msg := api.NamespaceRecord, []byte("record body")
	for _, s := range []*mldsaTestSigner{
		newMLDSASigner(t, "local", api.SignerTypeMLDSA, "ML-DSA-65", true),
		newMLDSASigner(t, "aws", api.SignerTypeAWSKMS, "ML_DSA_SHAKE_256", false),
		newMLDSASigner(t, "gcp44", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_44", true),
		newMLDSASigner(t, "gcp65", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_65", false),
		newMLDSASigner(t, "gcp87", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_87", true),
	} {
		t.Run(s.id, func(t *testing.T) {
			key := s.Key()
			want := sha512.Sum512([]byte(ns + "\x00" + string(msg)))
			d, err := SignatureDigest(s.typ, s.alg, ns, msg)
			if err != nil || !bytes.Equal(d, want[:]) {
				t.Fatalf("SignatureDigest %x, %v", d, err)
			}
			good, err := s.priv.SignDeterministic(want[:], nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifySignature(key, ns, msg, good); err != nil {
				t.Fatalf("signature over SHA-512(namespace NUL msg) rejected: %v", err)
			}
			sum256 := sha256.Sum256([]byte(ns + "\x00" + string(msg)))
			wrong := map[string]struct {
				m    []byte
				opts *mldsa.Options
			}{
				"raw message":          {m: msg},
				"unhashed namespace":   {m: []byte(ns + "\x00" + string(msg))},
				"sha256 digest":        {m: sum256[:]},
				"no separator":         {m: func() []byte { h := sha512.Sum512([]byte(ns + string(msg))); return h[:] }()},
				"approval namespace":   {m: mldsaMessage(api.NamespaceApproval, msg)},
				"non-empty context":    {m: want[:], opts: &mldsa.Options{Context: "kanebitsu"}},
				"context is namespace": {m: msg, opts: &mldsa.Options{Context: ns}},
			}
			for name, w := range wrong {
				var opts crypto.SignerOpts
				if w.opts != nil {
					opts = w.opts
				}
				sig, err := s.priv.Sign(nil, w.m, opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := VerifySignature(key, ns, msg, sig); err == nil {
					t.Errorf("%s: accepted", name)
				}
			}
			if err := VerifySignature(key, ns, msg, good[:len(good)-1]); err == nil {
				t.Error("short signature accepted")
			}
			if err := VerifySignature(key, ns, msg, append(bytes.Clone(good), 0)); err == nil {
				t.Error("long signature accepted")
			}
		})
	}
}

func TestMLDSAWrongNamespaceSignature(t *testing.T) {
	s := newMLDSASigner(t, "a", api.SignerTypeMLDSA, "ML-DSA-65", true)
	body := []byte("body")
	sig, err := SignApproval(context.Background(), s, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(s.Key(), api.NamespaceRecord, body, sig.Sig); err == nil {
		t.Fatal("approval signature accepted as a record signature")
	}
	if err := VerifySignature(s.Key(), api.NamespaceApproval, body, sig.Sig); err != nil {
		t.Fatal(err)
	}
}

func TestMLDSASignerKeyChecks(t *testing.T) {
	m65 := newMLDSASigner(t, "m65", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_65", true)
	m44 := newMLDSASigner(t, "m44", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_44", true)
	m87 := newMLDSASigner(t, "m87", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_87", false)
	p256 := newCloudSigner(t, "p256", api.SignerTypeGCPKMS, "EC_SIGN_P256_SHA256")
	with := func(s keyedSigner, f func(*api.SignerKey)) api.SignerKey {
		k := s.Key()
		f(&k)
		return k
	}
	spki := func(s *mldsaTestSigner) string {
		der, err := x509.MarshalPKIXPublicKey(s.priv.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	bad := map[string]api.SignerKey{
		"mldsa with spki":   with(m65, func(k *api.SignerKey) { k.Type, k.Alg, k.Public = api.SignerTypeMLDSA, "ML-DSA-65", spki(m65) }),
		"mldsa with 44 key": with(m44, func(k *api.SignerKey) { k.Type, k.Alg = api.SignerTypeMLDSA, "ML-DSA-65" }),
		"mldsa alg 44":      with(m44, func(k *api.SignerKey) { k.Type, k.Alg = api.SignerTypeMLDSA, "ML-DSA-44" }),
		"mldsa no alg":      with(m65, func(k *api.SignerKey) { k.Type, k.Alg = api.SignerTypeMLDSA, "" }),
		"mldsa short key": with(m65, func(k *api.SignerKey) {
			k.Type, k.Alg, k.Public = api.SignerTypeMLDSA, "ML-DSA-65", base64.StdEncoding.EncodeToString(m65.priv.PublicKey().Bytes()[1:])
		}),
		"aws with raw key":        with(m65, func(k *api.SignerKey) { k.Type, k.Alg = api.SignerTypeAWSKMS, "ML_DSA_SHAKE_256" }),
		"aws with 87 key":         with(m87, func(k *api.SignerKey) { k.Type, k.Alg = api.SignerTypeAWSKMS, "ML_DSA_SHAKE_256" }),
		"aws with ec key":         with(p256, func(k *api.SignerKey) { k.Type, k.Alg = api.SignerTypeAWSKMS, "ML_DSA_SHAKE_256" }),
		"aws ecdsa alg mldsa key": with(m65, func(k *api.SignerKey) { k.Type, k.Alg, k.Public = api.SignerTypeAWSKMS, "ECDSA_SHA_256", spki(m65) }),
		"gcp 65 alg 44 raw key":   with(m44, func(k *api.SignerKey) { k.Alg = "PQ_SIGN_ML_DSA_65" }),
		"gcp 65 alg 87 spki key":  with(m87, func(k *api.SignerKey) { k.Alg = "PQ_SIGN_ML_DSA_65" }),
		"gcp 44 alg ec key":       with(p256, func(k *api.SignerKey) { k.Alg = "PQ_SIGN_ML_DSA_44" }),
		"gcp ec alg mldsa key":    with(m87, func(k *api.SignerKey) { k.Alg = "EC_SIGN_P256_SHA256" }),
		"gcp aws alg":             with(m65, func(k *api.SignerKey) { k.Alg = "ML_DSA_SHAKE_256" }),
		"gcp external mu alg":     with(m65, func(k *api.SignerKey) { k.Alg = "PQ_SIGN_ML_DSA_65_EXTERNAL_MU" }),
		"azure mldsa":             with(m65, func(k *api.SignerKey) { k.Type, k.Alg = api.SignerTypeAzureKV, "PQ_SIGN_ML_DSA_65" }),
		"mldsa bad base64":        with(m65, func(k *api.SignerKey) { k.Type, k.Alg, k.Public = api.SignerTypeMLDSA, "ML-DSA-65", "%%%" }),
	}
	for name, k := range bad {
		if err := VerifySignature(k, api.NamespaceRecord, []byte("m"), []byte("sig")); err == nil {
			t.Errorf("%s: bad signer key accepted", name)
		}
		if err := ValidateSignerSet(api.SignerSet{Threshold: 1, Keys: []api.SignerKey{k}}); err == nil {
			t.Errorf("%s: signer set with a bad key accepted", name)
		}
	}
}

func TestMLDSAGCPEncodingsAreOneKey(t *testing.T) {
	raw := newMLDSASigner(t, "raw", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_65", true)
	der := &mldsaTestSigner{id: "der", typ: raw.typ, alg: raw.alg, priv: raw.priv}
	sig, err := raw.Sign(context.Background(), api.NamespaceRecord, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []api.SignerKey{raw.Key(), der.Key()} {
		if err := VerifySignature(k, api.NamespaceRecord, []byte("m"), sig); err != nil {
			t.Fatalf("%s: %v", k.ID, err)
		}
	}
	if raw.Key().Public == der.Key().Public {
		t.Fatal("encodings should differ")
	}
	if err := ValidateSignerSet(signerSet(1, raw, der)); err == nil {
		t.Fatal("one ML-DSA key listed twice in two encodings was accepted")
	}
	other := newMLDSASigner(t, "other", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_65", false)
	if err := ValidateSignerSet(signerSet(2, raw, other)); err != nil {
		t.Fatal(err)
	}
}

func TestOneKeyUnderTwoSignerTypes(t *testing.T) {
	m := newMLDSASigner(t, "a", api.SignerTypeMLDSA, "ML-DSA-65", true)
	mGCP := &mldsaTestSigner{id: "b", typ: api.SignerTypeGCPKMS, alg: "PQ_SIGN_ML_DSA_65", raw: true, priv: m.priv}
	ec := newCloudSigner(t, "c", api.SignerTypeAWSKMS, "ECDSA_SHA_256")
	ecGCP := &cloudTestSigner{id: "d", typ: api.SignerTypeGCPKMS, alg: "EC_SIGN_P256_SHA256", priv: ec.priv}
	ecAzure := &cloudTestSigner{id: "e", typ: api.SignerTypeAzureKV, alg: "ES256", priv: ec.priv}
	rsaAWS := newCloudSigner(t, "f", api.SignerTypeAWSKMS, "RSASSA_PSS_SHA_256")
	rsaAzure := &cloudTestSigner{id: "g", typ: api.SignerTypeAzureKV, alg: "PS256", priv: rsaAWS.priv}
	sshPub, err := ssh.NewPublicKey(ec.priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	sshEC := api.SignerKey{ID: "h", Type: api.SignerTypeSSH, Public: string(ssh.MarshalAuthorizedKey(sshPub))}

	for name, ss := range map[string]api.SignerSet{
		"mldsa and gcpkms":   signerSet(2, m, mGCP),
		"awskms and gcpkms":  signerSet(2, ec, ecGCP),
		"awskms and azurekv": signerSet(2, ec, ecAzure),
		"rsa aws and azure":  signerSet(2, rsaAWS, rsaAzure),
		"ssh and awskms":     {Threshold: 2, Keys: []api.SignerKey{sshEC, ec.Key()}},
	} {
		if err := ValidateSignerSet(ss); err == nil || !strings.Contains(err.Error(), "share one public key") {
			t.Errorf("%s: one key under two types accepted: %v", name, err)
		}
	}

	body := []byte(`{"id":"p1","decision":"approve","expires":"2026-12-21T12:00:00Z"}`)
	sig, err := m.Sign(context.Background(), api.NamespaceApproval, body)
	if err != nil {
		t.Fatal(err)
	}
	sa := api.SignedApproval{Body: body, Signatures: []api.Signature{{SignerID: "a", Sig: sig}, {SignerID: "b", Sig: sig}}}
	if _, err := VerifyApproval(signerSet(2, m, mGCP), sa); err == nil {
		t.Fatal("one signature counted as two signers")
	}

	other := newMLDSASigner(t, "i", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_65", true)
	if err := ValidateSignerSet(api.SignerSet{Threshold: 3, Keys: []api.SignerKey{m.Key(), other.Key(), ec.Key()}}); err != nil {
		t.Fatal(err)
	}
}
