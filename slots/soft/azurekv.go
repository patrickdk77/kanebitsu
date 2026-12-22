package soft

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"

	"github.com/patrickdk77/kanebitsu/api"
)

type AzureKVAPI interface {
	WrapKey(ctx context.Context, keyID string, plaintext []byte) ([]byte, error)
	UnwrapKey(ctx context.Context, keyID string, ciphertext []byte) ([]byte, error)
	Sign(ctx context.Context, keyID, alg string, digest []byte) ([]byte, error)
	PublicKey(ctx context.Context, keyID string) ([]byte, error)
	KeyType(ctx context.Context, keyID string) (string, error)
	Encrypt(ctx context.Context, keyID string, plaintext, aad []byte) (iv, ciphertext, tag []byte, err error)
	Decrypt(ctx context.Context, keyID string, iv, ciphertext, tag, aad []byte) ([]byte, error)
}

var azureKVAlgs = map[string]crypto.Hash{
	"ES256": crypto.SHA256,
	"ES384": crypto.SHA384,
	"PS256": crypto.SHA256,
}

func NewAzureKV(ctx context.Context) (AzureKVAPI, error) {
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azurekv: credential: %w", err)
	}
	return newAzureKV(cred, nil), nil
}

type sdkAzureKV struct {
	cred    azcore.TokenCredential
	opts    *azkeys.ClientOptions
	mu      sync.Mutex
	clients map[string]*azkeys.Client
}

func newAzureKV(cred azcore.TokenCredential, opts *azkeys.ClientOptions) *sdkAzureKV {
	return &sdkAzureKV{cred: cred, opts: opts, clients: map[string]*azkeys.Client{}}
}

func parseAzureKeyID(keyID string) (vault, name, version string, err error) {
	u, err := url.Parse(keyID)
	if err != nil {
		return "", "", "", fmt.Errorf("azurekv: key ID: %w", err)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" ||
		len(parts) != 3 || parts[0] != "keys" || parts[1] == "" || parts[2] == "" {
		return "", "", "", fmt.Errorf("azurekv: key ID %q is not https://VAULT/keys/NAME/VERSION", keyID)
	}
	return "https://" + u.Host, parts[1], parts[2], nil
}

func (k *sdkAzureKV) client(keyID string) (*azkeys.Client, string, string, error) {
	vault, name, version, err := parseAzureKeyID(keyID)
	if err != nil {
		return nil, "", "", err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	c, ok := k.clients[vault]
	if !ok {
		c, err = azkeys.NewClient(vault, k.cred, k.opts)
		if err != nil {
			return nil, "", "", fmt.Errorf("azurekv: client: %w", err)
		}
		k.clients[vault] = c
	}
	return c, name, version, nil
}

func (k *sdkAzureKV) WrapKey(ctx context.Context, keyID string, plaintext []byte) ([]byte, error) {
	c, name, version, err := k.client(keyID)
	if err != nil {
		return nil, err
	}
	out, err := c.WrapKey(ctx, name, version, azkeys.KeyOperationParameters{
		Algorithm: to.Ptr(azkeys.EncryptionAlgorithmRSAOAEP256),
		Value:     plaintext,
	}, nil)
	if err != nil {
		return nil, err
	}
	return out.Result, nil
}

func (k *sdkAzureKV) UnwrapKey(ctx context.Context, keyID string, ciphertext []byte) ([]byte, error) {
	c, name, version, err := k.client(keyID)
	if err != nil {
		return nil, err
	}
	out, err := c.UnwrapKey(ctx, name, version, azkeys.KeyOperationParameters{
		Algorithm: to.Ptr(azkeys.EncryptionAlgorithmRSAOAEP256),
		Value:     ciphertext,
	}, nil)
	if err != nil {
		return nil, err
	}
	return out.Result, nil
}

func (k *sdkAzureKV) Sign(ctx context.Context, keyID, alg string, digest []byte) ([]byte, error) {
	if _, ok := azureKVAlgs[alg]; !ok {
		return nil, fmt.Errorf("azurekv: unsupported signing algorithm %q", alg)
	}
	c, name, version, err := k.client(keyID)
	if err != nil {
		return nil, err
	}
	out, err := c.Sign(ctx, name, version, azkeys.SignParameters{
		Algorithm: to.Ptr(azkeys.SignatureAlgorithm(alg)),
		Value:     digest,
	}, nil)
	if err != nil {
		return nil, err
	}
	return out.Result, nil
}

func (k *sdkAzureKV) PublicKey(ctx context.Context, keyID string) ([]byte, error) {
	c, name, version, err := k.client(keyID)
	if err != nil {
		return nil, err
	}
	out, err := c.GetKey(ctx, name, version, nil)
	if err != nil {
		return nil, err
	}
	return jwkToSPKI(out.Key)
}

func (k *sdkAzureKV) KeyType(ctx context.Context, keyID string) (string, error) {
	c, name, version, err := k.client(keyID)
	if err != nil {
		return "", err
	}
	out, err := c.GetKey(ctx, name, version, nil)
	if err != nil {
		return "", err
	}
	if out.Key == nil || out.Key.Kty == nil {
		return "", errors.New("azurekv: key has no type")
	}
	return string(*out.Key.Kty), nil
}

func (k *sdkAzureKV) Encrypt(ctx context.Context, keyID string, plaintext, aad []byte) ([]byte, []byte, []byte, error) {
	c, name, version, err := k.client(keyID)
	if err != nil {
		return nil, nil, nil, err
	}
	out, err := c.Encrypt(ctx, name, version, azkeys.KeyOperationParameters{
		Algorithm:                   to.Ptr(azkeys.EncryptionAlgorithmA256GCM),
		Value:                       plaintext,
		AdditionalAuthenticatedData: aad,
	}, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	return out.IV, out.Result, out.AuthenticationTag, nil
}

func (k *sdkAzureKV) Decrypt(ctx context.Context, keyID string, iv, ciphertext, tag, aad []byte) ([]byte, error) {
	c, name, version, err := k.client(keyID)
	if err != nil {
		return nil, err
	}
	out, err := c.Decrypt(ctx, name, version, azkeys.KeyOperationParameters{
		Algorithm:                   to.Ptr(azkeys.EncryptionAlgorithmA256GCM),
		Value:                       ciphertext,
		IV:                          iv,
		AuthenticationTag:           tag,
		AdditionalAuthenticatedData: aad,
	}, nil)
	if err != nil {
		return nil, err
	}
	return out.Result, nil
}

func jwkToSPKI(k *azkeys.JSONWebKey) ([]byte, error) {
	if k == nil || k.Kty == nil {
		return nil, errors.New("azurekv: key has no type")
	}
	switch *k.Kty {
	case azkeys.KeyTypeRSA, azkeys.KeyTypeRSAHSM:
		e := new(big.Int).SetBytes(k.E)
		if len(k.N) == 0 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return nil, errors.New("azurekv: bad RSA public key")
		}
		return x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: new(big.Int).SetBytes(k.N), E: int(e.Int64())})
	case azkeys.KeyTypeEC, azkeys.KeyTypeECHSM:
		var curve elliptic.Curve
		switch {
		case k.Crv != nil && *k.Crv == azkeys.CurveNameP256:
			curve = elliptic.P256()
		case k.Crv != nil && *k.Crv == azkeys.CurveNameP384:
			curve = elliptic.P384()
		default:
			return nil, errors.New("azurekv: unsupported EC curve")
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(k.X) != size || len(k.Y) != size {
			return nil, errors.New("azurekv: bad EC public key")
		}
		point := append([]byte{4}, k.X...)
		point = append(point, k.Y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, fmt.Errorf("azurekv: bad EC public key: %w", err)
		}
		return x509.MarshalPKIXPublicKey(pub)
	}
	return nil, fmt.Errorf("azurekv: unsupported key type %q", *k.Kty)
}

type azureKVSlot struct {
	client AzureKVAPI
}

func NewAzureKVSlot(client AzureKVAPI) api.Slot { return &azureKVSlot{client: client} }

func (s *azureKVSlot) Type() string { return api.SlotTypeAzureKV }

func azureKVKey(req api.SlotRequest) (string, error) {
	id := req.Params["keyId"]
	if id == "" {
		return "", errors.New("azurekv slot: params.keyId is empty")
	}
	return id, nil
}

const (
	azureKVWrappedRSAOAEP256 byte = 0x01
	azureKVWrappedA256GCM    byte = 0x02
	azureKVGCMIVSize              = 12
	azureKVGCMTagSize             = 16
	azureKVGCMHeader              = 1 + azureKVGCMIVSize + azureKVGCMTagSize
)

func (s *azureKVSlot) Wrap(ctx context.Context, req api.SlotRequest, secret []byte, _ *api.OperatorInput) ([]byte, error) {
	id, err := azureKVKey(req)
	if err != nil {
		return nil, err
	}
	kty, err := s.client.KeyType(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("azurekv slot: get key: %w", err)
	}
	switch azkeys.KeyType(kty) {
	case azkeys.KeyTypeOct, azkeys.KeyTypeOctHSM:
		return s.wrapGCM(ctx, id, req, secret)
	case azkeys.KeyTypeRSA, azkeys.KeyTypeRSAHSM:
		return s.wrapRSA(ctx, id, req, secret)
	}
	return nil, fmt.Errorf("azurekv slot: key type %q is neither RSA nor oct", kty)
}

func (s *azureKVSlot) wrapRSA(ctx context.Context, id string, req api.SlotRequest, secret []byte) ([]byte, error) {
	pt, err := bindAAD(req.AAD(), secret)
	if err != nil {
		return nil, fmt.Errorf("azurekv slot: %w", err)
	}
	defer clear(pt)
	ct, err := s.client.WrapKey(ctx, id, pt)
	if err != nil {
		return nil, fmt.Errorf("azurekv slot: wrap: %w", err)
	}
	return append([]byte{azureKVWrappedRSAOAEP256}, ct...), nil
}

func (s *azureKVSlot) wrapGCM(ctx context.Context, id string, req api.SlotRequest, secret []byte) ([]byte, error) {
	iv, ct, tag, err := s.client.Encrypt(ctx, id, secret, req.AAD())
	if err != nil {
		return nil, fmt.Errorf("azurekv slot: encrypt: %w", err)
	}
	if len(iv) != azureKVGCMIVSize || len(tag) != azureKVGCMTagSize || len(ct) != len(secret) {
		return nil, fmt.Errorf("azurekv slot: A256GCM returned a %d-byte IV, a %d-byte tag and a %d-byte ciphertext for a %d-byte secret",
			len(iv), len(tag), len(ct), len(secret))
	}
	out := make([]byte, 0, azureKVGCMHeader+len(secret))
	out = append(out, azureKVWrappedA256GCM)
	out = append(out, iv...)
	out = append(out, tag...)
	return append(out, ct...), nil
}

func (s *azureKVSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, _ *api.OperatorInput) ([]byte, error) {
	id, err := azureKVKey(req)
	if err != nil {
		return nil, err
	}
	switch {
	case len(wrapped) > 1 && wrapped[0] == azureKVWrappedRSAOAEP256:
		return s.unwrapRSA(ctx, id, req, wrapped[1:])
	case len(wrapped) >= azureKVGCMHeader && wrapped[0] == azureKVWrappedA256GCM:
		iv := wrapped[1 : 1+azureKVGCMIVSize]
		tag := wrapped[1+azureKVGCMIVSize : azureKVGCMHeader]
		pt, err := s.client.Decrypt(ctx, id, iv, wrapped[azureKVGCMHeader:], tag, req.AAD())
		if err != nil {
			return nil, fmt.Errorf("azurekv slot: decrypt: %w", err)
		}
		return pt, nil
	}
	return nil, errors.New("azurekv slot: wrapped bytes have an unknown version or are truncated")
}

func (s *azureKVSlot) unwrapRSA(ctx context.Context, id string, req api.SlotRequest, wrapped []byte) ([]byte, error) {
	pt, err := s.client.UnwrapKey(ctx, id, wrapped)
	if err != nil {
		return nil, fmt.Errorf("azurekv slot: unwrap: %w", err)
	}
	defer clear(pt)
	secret, err := openAAD(pt, req.AAD())
	if err != nil {
		return nil, fmt.Errorf("azurekv slot: %w", err)
	}
	return secret, nil
}

type azureKVSigner struct {
	id     string
	client AzureKVAPI
	keyID  string
	alg    string
}

func NewAzureKVSigner(id string, client AzureKVAPI, keyID, alg string) api.Signer {
	return &azureKVSigner{id: id, client: client, keyID: keyID, alg: alg}
}

func (s *azureKVSigner) ID() string { return s.id }

func (s *azureKVSigner) Sign(ctx context.Context, namespace string, msg []byte) ([]byte, error) {
	digest, err := namespacedDigest(azureKVAlgs, s.alg, namespace, msg)
	if err != nil {
		return nil, fmt.Errorf("azurekv signer: %w", err)
	}
	sig, err := s.client.Sign(ctx, s.keyID, s.alg, digest)
	if err != nil {
		return nil, fmt.Errorf("azurekv signer: sign: %w", err)
	}
	return sig, nil
}
