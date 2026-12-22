package source

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	stageCurrent = "AWSCURRENT"
	stagePending = "AWSPENDING"
)

type AWS interface {
	AssumeRoleWithWebIdentity(ctx context.Context, region, roleARN, sessionName, token string) (Credential, error)
	GetSecretValue(ctx context.Context, region string, creds Credential, secretID string) (SecretValue, error)
	DescribeSecret(ctx context.Context, region string, creds Credential, secretID string) (map[string][]string, error)
}

type stsAPI interface {
	AssumeRoleWithWebIdentity(ctx context.Context, in *sts.AssumeRoleWithWebIdentityInput, optFns ...func(*sts.Options)) (*sts.AssumeRoleWithWebIdentityOutput, error)
}

type secretsManagerAPI interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
	DescribeSecret(ctx context.Context, in *secretsmanager.DescribeSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.DescribeSecretOutput, error)
}

type sdkAWS struct {
	newSTS func(region string) stsAPI
	newSM  func(region string) secretsManagerAPI

	mu  sync.Mutex
	sts map[string]stsAPI
	sm  map[string]secretsManagerAPI
}

// newSDKAWS reads the SDK's shared settings (endpoint URLs, CA bundle, FIPS,
// dual-stack, retries) from the environment and config files. It never loads
// credentials from them: STS calls are unsigned, and every Secrets Manager
// call carries the pod's own credentials.
func newSDKAWS(ctx context.Context, httpClient aws.HTTPClient) (*sdkAWS, error) {
	opts := []func(*config.LoadOptions) error{config.WithCredentialsProvider(aws.AnonymousCredentials{})}
	if httpClient != nil {
		opts = append(opts, config.WithHTTPClient(httpClient))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return &sdkAWS{
		newSTS: func(region string) stsAPI {
			return sts.NewFromConfig(cfg, func(o *sts.Options) { o.Region = region })
		},
		newSM: func(region string) secretsManagerAPI {
			return secretsmanager.NewFromConfig(cfg, func(o *secretsmanager.Options) { o.Region = region })
		},
		sts: map[string]stsAPI{},
		sm:  map[string]secretsManagerAPI{},
	}, nil
}

func (s *sdkAWS) stsFor(region string) stsAPI {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.sts[region]
	if c == nil {
		c = s.newSTS(region)
		s.sts[region] = c
	}
	return c
}

func (s *sdkAWS) smFor(region string) secretsManagerAPI {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.sm[region]
	if c == nil {
		c = s.newSM(region)
		s.sm[region] = c
	}
	return c
}

func (s *sdkAWS) AssumeRoleWithWebIdentity(ctx context.Context, region, roleARN, sessionName, token string) (Credential, error) {
	out, err := s.stsFor(region).AssumeRoleWithWebIdentity(ctx, &sts.AssumeRoleWithWebIdentityInput{
		RoleArn:          aws.String(roleARN),
		RoleSessionName:  aws.String(sessionName),
		WebIdentityToken: aws.String(token),
	})
	if err != nil {
		return Credential{}, err
	}
	c := out.Credentials
	if c == nil || c.AccessKeyId == nil || c.SecretAccessKey == nil || c.SessionToken == nil || c.Expiration == nil {
		return Credential{}, errors.New("sts returned incomplete credentials")
	}
	return Credential{
		AccessKeyID:     *c.AccessKeyId,
		SecretAccessKey: *c.SecretAccessKey,
		SessionToken:    *c.SessionToken,
		Expires:         *c.Expiration,
	}, nil
}

func withCreds(creds Credential) func(*secretsmanager.Options) {
	return func(o *secretsmanager.Options) {
		o.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{
				AccessKeyID:     creds.AccessKeyID,
				SecretAccessKey: creds.SecretAccessKey,
				SessionToken:    creds.SessionToken,
				Source:          "kanebitsu",
				CanExpire:       true,
				Expires:         creds.Expires,
			}, nil
		})
	}
}

func (s *sdkAWS) GetSecretValue(ctx context.Context, region string, creds Credential, secretID string) (SecretValue, error) {
	out, err := s.smFor(region).GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(secretID)}, withCreds(creds))
	if err != nil {
		return SecretValue{}, err
	}
	var v SecretValue
	switch {
	case out.SecretBinary != nil:
		v.Value = out.SecretBinary
	case out.SecretString != nil:
		v.Value = []byte(*out.SecretString)
	default:
		return SecretValue{}, errors.New("secret has neither SecretString nor SecretBinary")
	}
	if out.VersionId != nil {
		v.VersionID = *out.VersionId
	}
	return v, nil
}

func (s *sdkAWS) DescribeSecret(ctx context.Context, region string, creds Credential, secretID string) (map[string][]string, error) {
	out, err := s.smFor(region).DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: aws.String(secretID)}, withCreds(creds))
	if err != nil {
		return nil, err
	}
	return out.VersionIdsToStages, nil
}

// stages returns the AWSCURRENT version ID and whether some version holds
// AWSPENDING without AWSCURRENT.
func stages(versions map[string][]string) (current string, pending bool) {
	for id, st := range versions {
		var cur, pend bool
		for _, s := range st {
			switch s {
			case stageCurrent:
				cur = true
			case stagePending:
				pend = true
			}
		}
		if cur {
			current = id
		}
		if pend && !cur {
			pending = true
		}
	}
	return current, pending
}

// sessionName follows the RoleSessionName rules: 2 to 64 characters from
// [A-Za-z0-9+=,.@_-].
func sessionName(pod api.PodIdentity) string {
	raw := "kanebitsu." + pod.Namespace + "." + pod.Name
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("+=,.@_-", r):
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	s := b.String()
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}
