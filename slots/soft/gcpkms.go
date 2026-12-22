package soft

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/patrickdk77/kanebitsu/api"
)

type GCPKMSAPI interface {
	Encrypt(ctx context.Context, keyName string, plaintext, aad []byte) ([]byte, error)
	Decrypt(ctx context.Context, keyName string, ciphertext, aad []byte) ([]byte, error)
	Sign(ctx context.Context, keyVersionName, alg string, digest []byte) ([]byte, error)
	PublicKey(ctx context.Context, keyVersionName string) ([]byte, error)
}

var gcpKMSAlgs = map[string]crypto.Hash{
	"EC_SIGN_P256_SHA256":      crypto.SHA256,
	"EC_SIGN_P384_SHA384":      crypto.SHA384,
	"RSA_SIGN_PSS_2048_SHA256": crypto.SHA256,
	"RSA_SIGN_PSS_3072_SHA256": crypto.SHA256,
	"RSA_SIGN_PSS_4096_SHA256": crypto.SHA256,
	"PQ_SIGN_ML_DSA_44":        crypto.SHA512,
	"PQ_SIGN_ML_DSA_65":        crypto.SHA512,
	"PQ_SIGN_ML_DSA_87":        crypto.SHA512,
}

var gcpKMSMLDSA = map[string]mldsa.Parameters{
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44.String(): mldsa.MLDSA44(),
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65.String(): mldsa.MLDSA65(),
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87.String(): mldsa.MLDSA87(),
}

func NewGCPKMS(ctx context.Context) (GCPKMSAPI, error) {
	return newGCPKMS(ctx)
}

func newGCPKMS(ctx context.Context, opts ...option.ClientOption) (GCPKMSAPI, error) {
	c, err := kms.NewKeyManagementClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("gcpkms: client: %w", err)
	}
	return &sdkGCPKMS{c: c}, nil
}

type sdkGCPKMS struct {
	c *kms.KeyManagementClient
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func crc32c(b []byte) *wrapperspb.Int64Value {
	return wrapperspb.Int64(int64(crc32.Checksum(b, castagnoli)))
}

func crc32cMatches(b []byte, got *wrapperspb.Int64Value) bool {
	return got != nil && got.Value == int64(crc32.Checksum(b, castagnoli))
}

var errGCPCorrupt = errors.New("gcpkms: CRC32C mismatch, data corrupted in transit")

func (k *sdkGCPKMS) Encrypt(ctx context.Context, keyName string, plaintext, aad []byte) ([]byte, error) {
	out, err := k.c.Encrypt(ctx, &kmspb.EncryptRequest{
		Name:                              keyName,
		Plaintext:                         plaintext,
		AdditionalAuthenticatedData:       aad,
		PlaintextCrc32C:                   crc32c(plaintext),
		AdditionalAuthenticatedDataCrc32C: crc32c(aad),
	})
	if err != nil {
		return nil, err
	}
	if !out.VerifiedPlaintextCrc32C || (len(aad) > 0 && !out.VerifiedAdditionalAuthenticatedDataCrc32C) {
		return nil, errGCPCorrupt
	}
	if !crc32cMatches(out.Ciphertext, out.CiphertextCrc32C) {
		return nil, errGCPCorrupt
	}
	return out.Ciphertext, nil
}

func (k *sdkGCPKMS) Decrypt(ctx context.Context, keyName string, ciphertext, aad []byte) ([]byte, error) {
	out, err := k.c.Decrypt(ctx, &kmspb.DecryptRequest{
		Name:                              keyName,
		Ciphertext:                        ciphertext,
		AdditionalAuthenticatedData:       aad,
		CiphertextCrc32C:                  crc32c(ciphertext),
		AdditionalAuthenticatedDataCrc32C: crc32c(aad),
	})
	if err != nil {
		return nil, err
	}
	if !crc32cMatches(out.Plaintext, out.PlaintextCrc32C) {
		return nil, errGCPCorrupt
	}
	return out.Plaintext, nil
}

func (k *sdkGCPKMS) Sign(ctx context.Context, keyVersionName, alg string, digest []byte) ([]byte, error) {
	h, ok := gcpKMSAlgs[alg]
	if !ok {
		return nil, fmt.Errorf("gcpkms: unsupported signing algorithm %q", alg)
	}
	if _, ok := gcpKMSMLDSA[alg]; ok {
		return k.signData(ctx, keyVersionName, digest)
	}
	d := &kmspb.Digest{}
	switch h {
	case crypto.SHA256:
		d.Digest = &kmspb.Digest_Sha256{Sha256: digest}
	case crypto.SHA384:
		d.Digest = &kmspb.Digest_Sha384{Sha384: digest}
	}
	out, err := k.c.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
		Name:         keyVersionName,
		Digest:       d,
		DigestCrc32C: crc32c(digest),
	})
	if err != nil {
		return nil, err
	}
	if !out.VerifiedDigestCrc32C || out.Name != keyVersionName || !crc32cMatches(out.Signature, out.SignatureCrc32C) {
		return nil, errGCPCorrupt
	}
	return out.Signature, nil
}

func (k *sdkGCPKMS) signData(ctx context.Context, keyVersionName string, data []byte) ([]byte, error) {
	out, err := k.c.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
		Name:       keyVersionName,
		Data:       data,
		DataCrc32C: crc32c(data),
	})
	if err != nil {
		return nil, err
	}
	if !out.VerifiedDataCrc32C || out.Name != keyVersionName || !crc32cMatches(out.Signature, out.SignatureCrc32C) {
		return nil, errGCPCorrupt
	}
	return out.Signature, nil
}

func (k *sdkGCPKMS) PublicKey(ctx context.Context, keyVersionName string) ([]byte, error) {
	out, err := k.c.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: keyVersionName})
	if err != nil {
		// Cloud KMS refuses the default PEM format for post-quantum keys.
		pq, pqErr := k.c.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
			Name:            keyVersionName,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
		})
		if pqErr != nil {
			return nil, err
		}
		return gcpMLDSASPKI(keyVersionName, pq)
	}
	if out.Name != keyVersionName || !crc32cMatches([]byte(out.Pem), out.PemCrc32C) {
		return nil, errGCPCorrupt
	}
	b, _ := pem.Decode([]byte(out.Pem))
	if b == nil || b.Type != "PUBLIC KEY" {
		return nil, errors.New("gcpkms: public key is not a PEM PUBLIC KEY block")
	}
	return b.Bytes, nil
}

type gcpKMSSlot struct {
	client GCPKMSAPI
}

func NewGCPKMSSlot(client GCPKMSAPI) api.Slot { return &gcpKMSSlot{client: client} }

func (s *gcpKMSSlot) Type() string { return api.SlotTypeGCPKMS }

func gcpKMSKey(req api.SlotRequest) (string, error) {
	name := req.Params["keyName"]
	if name == "" {
		return "", errors.New("gcpkms slot: params.keyName is empty")
	}
	return name, nil
}

func (s *gcpKMSSlot) Wrap(ctx context.Context, req api.SlotRequest, secret []byte, _ *api.OperatorInput) ([]byte, error) {
	name, err := gcpKMSKey(req)
	if err != nil {
		return nil, err
	}
	ct, err := s.client.Encrypt(ctx, name, secret, req.AAD())
	if err != nil {
		return nil, fmt.Errorf("gcpkms slot: encrypt: %w", err)
	}
	return ct, nil
}

func (s *gcpKMSSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, _ *api.OperatorInput) ([]byte, error) {
	name, err := gcpKMSKey(req)
	if err != nil {
		return nil, err
	}
	pt, err := s.client.Decrypt(ctx, name, wrapped, req.AAD())
	if err != nil {
		return nil, fmt.Errorf("gcpkms slot: decrypt: %w", err)
	}
	return pt, nil
}

type gcpKMSSigner struct {
	id      string
	client  GCPKMSAPI
	keyName string
	alg     string
}

func NewGCPKMSSigner(id string, client GCPKMSAPI, keyName, alg string) api.Signer {
	return &gcpKMSSigner{id: id, client: client, keyName: keyName, alg: alg}
}

func (s *gcpKMSSigner) ID() string { return s.id }

func (s *gcpKMSSigner) Sign(ctx context.Context, namespace string, msg []byte) ([]byte, error) {
	digest, err := namespacedDigest(gcpKMSAlgs, s.alg, namespace, msg)
	if err != nil {
		return nil, fmt.Errorf("gcpkms signer: %w", err)
	}
	sig, err := s.client.Sign(ctx, s.keyName, s.alg, digest)
	if err != nil {
		return nil, fmt.Errorf("gcpkms signer: sign: %w", err)
	}
	return sig, nil
}

func gcpMLDSASPKI(keyVersionName string, out *kmspb.PublicKey) ([]byte, error) {
	if out.Name != keyVersionName || out.PublicKey == nil || !crc32cMatches(out.PublicKey.Data, out.PublicKey.Crc32CChecksum) {
		return nil, errGCPCorrupt
	}
	params, ok := gcpKMSMLDSA[out.Algorithm.String()]
	if !ok || (out.PublicKeyFormat != kmspb.PublicKey_NIST_PQC && out.PublicKeyFormat != kmspb.PublicKey_PUBLIC_KEY_FORMAT_UNSPECIFIED) {
		return nil, fmt.Errorf("gcpkms: got a %s public key in format %s, want ML-DSA in NIST_PQC", out.Algorithm, out.PublicKeyFormat)
	}
	pub, err := mldsa.NewPublicKey(params, out.PublicKey.Data)
	if err != nil {
		return nil, fmt.Errorf("gcpkms: %w", err)
	}
	return x509.MarshalPKIXPublicKey(pub)
}
