package source

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/url"
	"os"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google/externalaccount"
	"google.golang.org/api/option"
	secretmanager "google.golang.org/api/secretmanager/v1"
)

const (
	gcpScope      = "https://www.googleapis.com/auth/cloud-platform"
	gcpJWTSubject = "urn:ietf:params:oauth:token-type:jwt"

	gcpUniverseEnv     = "GOOGLE_CLOUD_UNIVERSE_DOMAIN"
	gcpDefaultUniverse = "googleapis.com"
)

type GCP interface {
	ExchangeToken(ctx context.Context, audience, subjectToken, serviceAccount string) (Credential, error)
	AccessSecretVersion(ctx context.Context, cred Credential, name string) (SecretValue, error)
	GetSecretVersion(ctx context.Context, cred Credential, name string) (string, error)
}

// sdkGCP reads the universe domain the way the client libraries do, from
// GOOGLE_CLOUD_UNIVERSE_DOMAIN, and uses it for STS, IAM credentials and
// Secret Manager alike.
type sdkGCP struct {
	httpClient *http.Client
	universe   string
}

func newSDKGCP(httpClient *http.Client) *sdkGCP {
	if httpClient == nil {
		httpClient = &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}
	}
	universe := os.Getenv(gcpUniverseEnv)
	if universe == "" {
		universe = gcpDefaultUniverse
	}
	return &sdkGCP{httpClient: httpClient, universe: universe}
}

type subjectToken string

func (s subjectToken) SubjectToken(context.Context, externalaccount.SupplierOptions) (string, error) {
	return string(s), nil
}

func (g *sdkGCP) ExchangeToken(ctx context.Context, audience, token, serviceAccount string) (Credential, error) {
	conf := externalaccount.Config{
		Audience:             audience,
		SubjectTokenType:     gcpJWTSubject,
		TokenURL:             "https://sts." + g.universe + "/v1/token",
		Scopes:               []string{gcpScope},
		SubjectTokenSupplier: subjectToken(token),
		UniverseDomain:       g.universe,
	}
	if serviceAccount != "" {
		conf.ServiceAccountImpersonationURL = "https://iamcredentials." + g.universe + "/v1/projects/-/serviceAccounts/" +
			url.PathEscape(serviceAccount) + ":generateAccessToken"
	}
	ts, err := externalaccount.NewTokenSource(context.WithValue(ctx, oauth2.HTTPClient, g.httpClient), conf)
	if err != nil {
		return Credential{}, err
	}
	tok, err := ts.Token()
	if err != nil {
		return Credential{}, err
	}
	if tok.AccessToken == "" {
		return Credential{}, errors.New("gcp token exchange returned no access token")
	}
	return Credential{Token: tok.AccessToken, Expires: tok.Expiry}, nil
}

func (g *sdkGCP) service(ctx context.Context, cred Credential) (*secretmanager.Service, error) {
	hc := &http.Client{Transport: &oauth2.Transport{
		Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: cred.Token, TokenType: "Bearer", Expiry: cred.Expires}),
		Base:   g.httpClient.Transport,
	}}
	return secretmanager.NewService(ctx, option.WithHTTPClient(hc), option.WithUniverseDomain(g.universe))
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func (g *sdkGCP) AccessSecretVersion(ctx context.Context, cred Credential, name string) (SecretValue, error) {
	svc, err := g.service(ctx, cred)
	if err != nil {
		return SecretValue{}, err
	}
	resp, err := svc.Projects.Secrets.Versions.Access(name).Context(ctx).Do()
	if err != nil {
		return SecretValue{}, err
	}
	if resp.Payload == nil {
		return SecretValue{}, fmt.Errorf("gcp secret %s has no payload", name)
	}
	data, err := base64.StdEncoding.DecodeString(resp.Payload.Data)
	if err != nil {
		return SecretValue{}, fmt.Errorf("gcp secret %s payload: %w", name, err)
	}
	if resp.Payload.DataCrc32c != 0 && int64(crc32.Checksum(data, castagnoli)) != resp.Payload.DataCrc32c {
		return SecretValue{}, fmt.Errorf("gcp secret %s payload fails its CRC32C check", name)
	}
	return SecretValue{Value: data, VersionID: resp.Name}, nil
}

func (g *sdkGCP) GetSecretVersion(ctx context.Context, cred Credential, name string) (string, error) {
	svc, err := g.service(ctx, cred)
	if err != nil {
		return "", err
	}
	v, err := svc.Projects.Secrets.Versions.Get(name).Context(ctx).Do()
	if err != nil {
		return "", err
	}
	if v.Name == "" {
		return "", fmt.Errorf("gcp secret version %s has no name", name)
	}
	return v.Name, nil
}
