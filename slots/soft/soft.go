package soft

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

type KMSAPI interface {
	Encrypt(ctx context.Context, keyARN string, plaintext []byte, encCtx map[string]string) ([]byte, error)
	Decrypt(ctx context.Context, keyARN string, ciphertext []byte, encCtx map[string]string) ([]byte, error)
	Sign(ctx context.Context, keyARN, alg string, digest []byte) ([]byte, error)
	PublicKey(ctx context.Context, keyARN string) ([]byte, error)
}

func NewAWSKMS(ctx context.Context, region string) (KMSAPI, error) {
	var opts []func(*config.LoadOptions) error
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("awskms: load AWS config: %w", err)
	}
	return newAWSKMSFromConfig(cfg), nil
}

type sdkKMS struct {
	c *kms.Client
}

func newAWSKMSFromConfig(cfg aws.Config, optFns ...func(*kms.Options)) KMSAPI {
	return &sdkKMS{c: kms.NewFromConfig(cfg, optFns...)}
}

func (k *sdkKMS) Encrypt(ctx context.Context, keyARN string, plaintext []byte, encCtx map[string]string) ([]byte, error) {
	out, err := k.c.Encrypt(ctx, &kms.EncryptInput{
		KeyId:             aws.String(keyARN),
		Plaintext:         plaintext,
		EncryptionContext: encCtx,
	})
	if err != nil {
		return nil, err
	}
	return out.CiphertextBlob, nil
}

func (k *sdkKMS) Decrypt(ctx context.Context, keyARN string, ciphertext []byte, encCtx map[string]string) ([]byte, error) {
	out, err := k.c.Decrypt(ctx, &kms.DecryptInput{
		KeyId:             aws.String(keyARN),
		CiphertextBlob:    ciphertext,
		EncryptionContext: encCtx,
	})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}

func (k *sdkKMS) Sign(ctx context.Context, keyARN, alg string, digest []byte) ([]byte, error) {
	messageType := types.MessageTypeDigest
	// ML-DSA signs the SHA-512 value as its message, so KMS must not treat it as a digest.
	if alg == awsKMSMLDSA {
		messageType = types.MessageTypeRaw
	}
	out, err := k.c.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(keyARN),
		Message:          digest,
		MessageType:      messageType,
		SigningAlgorithm: types.SigningAlgorithmSpec(alg),
	})
	if err != nil {
		return nil, err
	}
	return out.Signature, nil
}

func (k *sdkKMS) PublicKey(ctx context.Context, keyARN string) ([]byte, error) {
	out, err := k.c.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyARN)})
	if err != nil {
		return nil, err
	}
	return out.PublicKey, nil
}
