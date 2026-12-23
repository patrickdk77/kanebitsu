package tang

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	_ "crypto/sha1" //nolint:gosec // Tang and clevis use SHA-1 JWK thumbprints
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"

	"filippo.io/nistec"
	"github.com/go-jose/go-jose/v4"
	josecipher "github.com/go-jose/go-jose/v4/cipher"
)

const (
	AlgSign     = "ES512"
	AlgExchange = "ECMR"
	OpSign      = "sign"
	OpVerify    = "verify"
	OpDeriveKey = "deriveKey"

	ContentTypeJWS = "application/jose+json"
	ContentTypeJWK = "application/jwk+json"

	advContentType = "jwk-set+json"
)

var thumbprintHashes = []crypto.Hash{crypto.SHA1, crypto.SHA224, crypto.SHA256, crypto.SHA384, crypto.SHA512}

type Key struct {
	JWK    jose.JSONWebKey
	KeyOps []string
}

func ParseKey(b []byte) (*Key, error) {
	k := new(Key)
	if err := k.UnmarshalJSON(b); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *Key) UnmarshalJSON(b []byte) error {
	var aux struct {
		KeyOps []string `json:"key_ops"`
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	if err := k.JWK.UnmarshalJSON(b); err != nil {
		return err
	}
	k.KeyOps = aux.KeyOps
	return nil
}

func (k Key) MarshalJSON() ([]byte, error) {
	b, err := k.JWK.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if len(k.KeyOps) > 0 {
		ops, err := json.Marshal(k.KeyOps)
		if err != nil {
			return nil, err
		}
		m["key_ops"] = ops
	}
	return json.Marshal(m)
}

func (k *Key) HasOp(op string) bool { return slices.Contains(k.KeyOps, op) }

func (k *Key) Public() (*ecdsa.PublicKey, error) {
	var pub *ecdsa.PublicKey
	switch v := k.JWK.Key.(type) {
	case *ecdsa.PublicKey:
		pub = v
	case *ecdsa.PrivateKey:
		pub = &v.PublicKey
	default:
		return nil, fmt.Errorf("key type %T is not EC", k.JWK.Key)
	}
	if pub.Curve != elliptic.P521() {
		return nil, fmt.Errorf("curve %s is not P-521", pub.Curve.Params().Name)
	}
	return pub, nil
}

func (k *Key) Private() (*ecdsa.PrivateKey, error) {
	priv, ok := k.JWK.Key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an EC private key")
	}
	if priv.Curve != elliptic.P521() {
		return nil, fmt.Errorf("curve %s is not P-521", priv.Curve.Params().Name)
	}
	return priv, nil
}

func (k *Key) Thumbprint(h crypto.Hash) (string, error) {
	b, err := k.JWK.Thumbprint(h)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (k *Key) Thumbprints() ([]string, error) {
	out := make([]string, 0, len(thumbprintHashes))
	for _, h := range thumbprintHashes {
		t, err := k.Thumbprint(h)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func (k *Key) MatchThumbprint(thp string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(thp)
	if err != nil {
		return false
	}
	for _, h := range thumbprintHashes {
		if h.Size() != len(raw) {
			continue
		}
		b, err := k.JWK.Thumbprint(h)
		if err == nil && bytes.Equal(b, raw) {
			return true
		}
	}
	return false
}

func PublicJWK(pub *ecdsa.PublicKey, alg string, ops ...string) ([]byte, error) {
	return Key{JWK: jose.JSONWebKey{Key: pub, Algorithm: alg}, KeyOps: ops}.MarshalJSON()
}

func ParseKeySet(b []byte) ([]*Key, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, fmt.Errorf("key set: %w", err)
	}
	keys := make([]*Key, 0, len(set.Keys))
	for i, raw := range set.Keys {
		k, err := ParseKey(raw)
		if err != nil {
			return nil, fmt.Errorf("key set entry %d: %w", i, err)
		}
		if !k.JWK.IsPublic() {
			return nil, fmt.Errorf("key set entry %d holds private key material", i)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

type Advertisement struct {
	Payload  []byte
	Verify   []*Key
	Exchange []*Key
}

func SignAdvertisement(payload []byte, signers []*ecdsa.PrivateKey) ([]byte, error) {
	if len(signers) == 0 {
		return nil, errors.New("no signing keys")
	}
	sks := make([]jose.SigningKey, len(signers))
	for i, k := range signers {
		sks[i] = jose.SigningKey{Algorithm: jose.ES512, Key: k}
	}
	s, err := jose.NewMultiSigner(sks, (&jose.SignerOptions{}).WithContentType(advContentType))
	if err != nil {
		return nil, err
	}
	obj, err := s.Sign(payload)
	if err != nil {
		return nil, err
	}
	return []byte(obj.FullSerialize()), nil
}

func ParseAdvertisement(b []byte) (*Advertisement, error) {
	jws, err := jose.ParseSignedJSON(string(b), []jose.SignatureAlgorithm{jose.ES512})
	if err != nil {
		return nil, fmt.Errorf("advertisement: %w", err)
	}
	adv := &Advertisement{Payload: jws.UnsafePayloadWithoutVerification()}
	keys, err := ParseKeySet(adv.Payload)
	if err != nil {
		return nil, fmt.Errorf("advertisement: %w", err)
	}
	for _, k := range keys {
		if k.HasOp(OpVerify) {
			if k.JWK.Algorithm != "" && k.JWK.Algorithm != AlgSign {
				return nil, fmt.Errorf("advertisement: signing key algorithm %q is not %s", k.JWK.Algorithm, AlgSign)
			}
			pub, err := k.Public()
			if err != nil {
				return nil, fmt.Errorf("advertisement: signing key: %w", err)
			}
			if _, _, _, err := jws.VerifyMulti(pub); err != nil {
				t, _ := k.Thumbprint(crypto.SHA256)
				return nil, fmt.Errorf("advertisement: no valid signature by advertised key %s: %w", t, err)
			}
			adv.Verify = append(adv.Verify, k)
		}
		if k.HasOp(OpDeriveKey) && (k.JWK.Algorithm == "" || k.JWK.Algorithm == AlgExchange) {
			if _, err := k.Public(); err == nil {
				adv.Exchange = append(adv.Exchange, k)
			}
		}
	}
	if len(adv.Verify) == 0 {
		return nil, errors.New("advertisement has no signing keys")
	}
	return adv, nil
}

func (a *Advertisement) SignedBy(thp string) bool {
	for _, k := range a.Verify {
		if k.MatchThumbprint(thp) {
			return true
		}
	}
	return false
}

func point(pub *ecdsa.PublicKey) (*nistec.P521Point, error) {
	if pub.Curve != elliptic.P521() {
		return nil, errors.New("point is not on P-521")
	}
	b, err := pub.Bytes()
	if err != nil {
		return nil, err
	}
	return nistec.NewP521Point().SetBytes(b)
}

func publicKey(p *nistec.P521Point) (*ecdsa.PublicKey, error) {
	if p.IsInfinity() == 1 {
		return nil, errors.New("point at infinity")
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P521(), p.Bytes())
}

// Blind returns the McCallum-Relyea request point X = E + t*G for the JWE
// ephemeral key E and a fresh scalar t.
func Blind(epk *ecdsa.PublicKey) (*ecdsa.PublicKey, []byte, error) {
	e, err := point(epk)
	if err != nil {
		return nil, nil, fmt.Errorf("epk: %w", err)
	}
	tk, err := ecdh.P521().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tg, err := nistec.NewP521Point().SetBytes(tk.PublicKey().Bytes())
	if err != nil {
		return nil, nil, err
	}
	x, err := publicKey(nistec.NewP521Point().Add(e, tg))
	if err != nil {
		return nil, nil, err
	}
	return x, tk.Bytes(), nil
}

// Exchange is the server half: Y = d*X.
func Exchange(priv *ecdsa.PrivateKey, req *ecdsa.PublicKey) (*ecdsa.PublicKey, error) {
	d, err := priv.Bytes()
	if err != nil {
		return nil, err
	}
	x, err := point(req)
	if err != nil {
		return nil, err
	}
	y, err := nistec.NewP521Point().ScalarMult(x, d)
	if err != nil {
		return nil, err
	}
	return publicKey(y)
}

// Unblind returns the x coordinate of Z = Y - t*S, which equals the ECDH
// shared point between the JWE ephemeral key and the server key S.
func Unblind(resp, server *ecdsa.PublicKey, t []byte) ([]byte, error) {
	y, err := point(resp)
	if err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}
	s, err := point(server)
	if err != nil {
		return nil, fmt.Errorf("server key: %w", err)
	}
	ts, err := nistec.NewP521Point().ScalarMult(s, t)
	if err != nil {
		return nil, err
	}
	z := nistec.NewP521Point().Add(y, ts.Negate(ts))
	return z.BytesX()
}

func lengthPrefixed(b []byte) ([]byte, error) {
	n := len(b)
	if n > math.MaxUint32 {
		return nil, fmt.Errorf("tang: field of %d bytes is too long", n)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(n))
	return append(out, b...), nil
}

// DeriveECDHES is the JWA ECDH-ES Concat KDF (RFC 7518 section 4.6.2) over
// an already computed shared x coordinate.
func DeriveECDHES(z []byte, enc string, apu, apv []byte, size int) ([]byte, error) {
	if size < 0 || size > math.MaxUint32/8 {
		return nil, fmt.Errorf("tang: key size %d is out of range", size)
	}
	algID, err := lengthPrefixed([]byte(enc))
	if err != nil {
		return nil, err
	}
	partyU, err := lengthPrefixed(apu)
	if err != nil {
		return nil, err
	}
	partyV, err := lengthPrefixed(apv)
	if err != nil {
		return nil, err
	}
	r := josecipher.NewConcatKDF(crypto.SHA256, z, algID, partyU, partyV,
		binary.BigEndian.AppendUint32(nil, uint32(size)*8), nil)
	key := make([]byte, size)
	if _, err = io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

func GenerateKey(alg string) (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		return nil, err
	}
	k := &Key{JWK: jose.JSONWebKey{Key: priv, Algorithm: alg}}
	switch alg {
	case AlgSign:
		k.KeyOps = []string{OpSign, OpVerify}
	case AlgExchange:
		k.KeyOps = []string{OpDeriveKey}
	default:
		return nil, fmt.Errorf("unknown key algorithm %q", alg)
	}
	return k, nil
}
