package tang

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	AlgKEM = "ML-KEM-768"
	ktyAKP = "AKP"

	hybridInfo = "kanebitsu tang hybrid v2"
)

type kemJSON struct {
	Kty  string `json:"kty"`
	Alg  string `json:"alg"`
	Pub  string `json:"pub"`
	Priv string `json:"priv,omitempty"`
}

func KEMThumbprint(ek *mlkem.EncapsulationKey768) string {
	h := sha256.Sum256(ek.Bytes())
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func MarshalKEMPublic(ek *mlkem.EncapsulationKey768) ([]byte, error) {
	return json.Marshal(kemJSON{Kty: ktyAKP, Alg: AlgKEM, Pub: base64.RawURLEncoding.EncodeToString(ek.Bytes())})
}

func MarshalKEMPrivate(dk *mlkem.DecapsulationKey768) ([]byte, error) {
	return json.Marshal(kemJSON{
		Kty:  ktyAKP,
		Alg:  AlgKEM,
		Pub:  base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
		Priv: base64.RawURLEncoding.EncodeToString(dk.Bytes()),
	})
}

func parseKEM(b []byte) (*kemJSON, []byte, error) {
	var k kemJSON
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, nil, fmt.Errorf("kem key: %w", err)
	}
	if k.Kty != ktyAKP || k.Alg != AlgKEM {
		return nil, nil, fmt.Errorf("kem key is %s %s, want %s %s", k.Kty, k.Alg, ktyAKP, AlgKEM)
	}
	pub, err := base64.RawURLEncoding.DecodeString(k.Pub)
	if err != nil {
		return nil, nil, fmt.Errorf("kem key pub: %w", err)
	}
	return &k, pub, nil
}

func ParseKEMPublic(b []byte) (*mlkem.EncapsulationKey768, error) {
	_, pub, err := parseKEM(b)
	if err != nil {
		return nil, err
	}
	return mlkem.NewEncapsulationKey768(pub)
}

func ParseKEMPrivate(b []byte) (*mlkem.DecapsulationKey768, error) {
	k, pub, err := parseKEM(b)
	if err != nil {
		return nil, err
	}
	seed, err := base64.RawURLEncoding.DecodeString(k.Priv)
	if err != nil {
		return nil, fmt.Errorf("kem key priv: %w", err)
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, err
	}
	if string(dk.EncapsulationKey().Bytes()) != string(pub) {
		return nil, errors.New("kem key pub does not match priv")
	}
	return dk, nil
}

func HybridKey(tangKey, kemShared []byte) ([]byte, error) {
	secret := make([]byte, 0, len(tangKey)+len(kemShared))
	secret = append(append(secret, tangKey...), kemShared...)
	return hkdf.Key(sha256.New, secret, nil, hybridInfo, 32)
}

func FormatKEMHeader(thp string, ct []byte) string {
	return thp + "." + base64.RawURLEncoding.EncodeToString(ct)
}

func ParseKEMHeader(h string) (string, []byte, error) {
	thp, enc, ok := strings.Cut(h, ".")
	if !ok || thp == "" {
		return "", nil, fmt.Errorf("%s header must be <thumbprint>.<ciphertext>", api.WebhookHeaderKEM)
	}
	ct, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(ct) != mlkem.CiphertextSize768 {
		return "", nil, fmt.Errorf("%s header ciphertext is not an %s ciphertext", api.WebhookHeaderKEM, AlgKEM)
	}
	return thp, ct, nil
}
