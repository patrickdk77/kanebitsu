package soft

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	mldsaAlg     = "ML-DSA-65"
	mldsaPEMType = "PRIVATE KEY"
)

var mldsaAlgs = map[string]crypto.Hash{mldsaAlg: crypto.SHA512}

type mldsaSigner struct {
	id  string
	key *mldsa.PrivateKey
}

func NewMLDSASigner(id, keyFile string) (api.Signer, error) {
	key, err := readMLDSAKey(keyFile)
	if err != nil {
		return nil, err
	}
	return &mldsaSigner{id: id, key: key}, nil
}

func (s *mldsaSigner) ID() string { return s.id }

func (s *mldsaSigner) Sign(_ context.Context, namespace string, msg []byte) ([]byte, error) {
	m, err := namespacedDigest(mldsaAlgs, mldsaAlg, namespace, msg)
	if err != nil {
		return nil, fmt.Errorf("mldsa signer: %w", err)
	}
	sig, err := s.key.Sign(rand.Reader, m, nil)
	if err != nil {
		return nil, fmt.Errorf("mldsa signer: %w", err)
	}
	return sig, nil
}

func GenerateMLDSAKey(path string) (publicB64 string, err error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", fmt.Errorf("mldsa: generate: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("mldsa: encode: %w", err)
	}
	defer clear(der)
	block := pem.EncodeToMemory(&pem.Block{Type: mldsaPEMType, Bytes: der})
	defer clear(block)
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("mldsa: %w", err)
	}
	_, err = f.Write(block)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", errors.Join(fmt.Errorf("mldsa: write %s: %w", path, err), os.Remove(path))
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func MLDSAPublicKey(keyFile string) (publicB64 string, err error) {
	key, err := readMLDSAKey(keyFile)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func readMLDSAKey(keyFile string) (*mldsa.PrivateKey, error) {
	raw, err := os.ReadFile(filepath.Clean(keyFile))
	if err != nil {
		return nil, fmt.Errorf("mldsa: %w", err)
	}
	defer clear(raw)
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != mldsaPEMType {
		return nil, fmt.Errorf("mldsa: %s has no %s PEM block", keyFile, mldsaPEMType)
	}
	defer clear(block.Bytes)
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mldsa: %s: %w", keyFile, err)
	}
	key, ok := k.(*mldsa.PrivateKey)
	if !ok || key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("mldsa: " + keyFile + " is not an ML-DSA-65 key")
	}
	return key, nil
}
