package soft

import (
	"context"
	"crypto"
	"errors"
	"fmt"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	encCtxCluster = "kanebitsu:cluster"
	encCtxKey     = "kanebitsu:key"
	encCtxSlot    = "kanebitsu:slot"
)

var awsKMSAlgs = map[string]crypto.Hash{
	"ECDSA_SHA_256":      crypto.SHA256,
	"ECDSA_SHA_384":      crypto.SHA384,
	"RSASSA_PSS_SHA_256": crypto.SHA256,
	awsKMSMLDSA:          crypto.SHA512,
}

const awsKMSMLDSA = "ML_DSA_SHAKE_256"

type awsKMSSlot struct {
	client KMSAPI
}

func NewAWSKMSSlot(client KMSAPI) api.Slot { return &awsKMSSlot{client: client} }

func (s *awsKMSSlot) Type() string { return api.SlotTypeAWSKMS }

func awsKMSContext(req api.SlotRequest) map[string]string {
	return map[string]string{
		encCtxCluster: req.Cluster,
		encCtxKey:     req.KeyID,
		encCtxSlot:    req.SlotID,
	}
}

func awsKMSKey(req api.SlotRequest) (string, error) {
	arn := req.Params["keyArn"]
	if arn == "" {
		return "", errors.New("awskms slot: params.keyArn is empty")
	}
	return arn, nil
}

func (s *awsKMSSlot) Wrap(ctx context.Context, req api.SlotRequest, secret []byte, _ *api.OperatorInput) ([]byte, error) {
	arn, err := awsKMSKey(req)
	if err != nil {
		return nil, err
	}
	ct, err := s.client.Encrypt(ctx, arn, secret, awsKMSContext(req))
	if err != nil {
		return nil, fmt.Errorf("awskms slot: encrypt: %w", err)
	}
	return ct, nil
}

func (s *awsKMSSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, _ *api.OperatorInput) ([]byte, error) {
	arn, err := awsKMSKey(req)
	if err != nil {
		return nil, err
	}
	pt, err := s.client.Decrypt(ctx, arn, wrapped, awsKMSContext(req))
	if err != nil {
		return nil, fmt.Errorf("awskms slot: decrypt: %w", err)
	}
	return pt, nil
}

type awsKMSSigner struct {
	id     string
	client KMSAPI
	keyARN string
	alg    string
}

func NewAWSKMSSigner(id string, client KMSAPI, keyARN, alg string) api.Signer {
	return &awsKMSSigner{id: id, client: client, keyARN: keyARN, alg: alg}
}

func (s *awsKMSSigner) ID() string { return s.id }

func (s *awsKMSSigner) Sign(ctx context.Context, namespace string, msg []byte) ([]byte, error) {
	digest, err := namespacedDigest(awsKMSAlgs, s.alg, namespace, msg)
	if err != nil {
		return nil, fmt.Errorf("awskms signer: %w", err)
	}
	sig, err := s.client.Sign(ctx, s.keyARN, s.alg, digest)
	if err != nil {
		return nil, fmt.Errorf("awskms signer: sign: %w", err)
	}
	return sig, nil
}
