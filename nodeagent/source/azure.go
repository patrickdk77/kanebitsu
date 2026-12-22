package source

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

type Azure interface {
	GetToken(ctx context.Context, tenantID, clientID, assertion, scope string) (Credential, error)
	GetSecret(ctx context.Context, cred Credential, vaultURL, name, version string) (SecretValue, error)
}

type azClientKey struct {
	vault string
	token string
}

type azClient struct {
	c       *azsecrets.Client
	expires time.Time
}

// sdkAzure keeps one Key Vault client per vault and access token, because
// the SDK's bearer policy caches the token inside the client and must never
// hand one pod's token to another.
type sdkAzure struct {
	opts azcore.ClientOptions

	mu      sync.Mutex
	clients map[azClientKey]azClient
}

func newSDKAzure(transport policy.Transporter) *sdkAzure {
	z := &sdkAzure{clients: map[azClientKey]azClient{}}
	if transport != nil {
		z.opts.Transport = transport
	}
	return z
}

// azureScope is the token scope for a vault URL: the vault's host name
// without its first label, which is the resource Key Vault names in its
// challenge in every Azure cloud.
func azureScope(vault string) string {
	host := strings.TrimPrefix(vault, "https://")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if _, rest, ok := strings.Cut(host, "."); ok && rest != "" {
		host = rest
	}
	return "https://" + host + "/.default"
}

// GetToken leaves the authority to azidentity, which reads
// AZURE_AUTHORITY_HOST and falls back to the public cloud.
func (z *sdkAzure) GetToken(ctx context.Context, tenantID, clientID, assertion, scope string) (Credential, error) {
	cred, err := azidentity.NewClientAssertionCredential(tenantID, clientID, func(context.Context) (string, error) {
		return assertion, nil
	}, &azidentity.ClientAssertionCredentialOptions{ClientOptions: z.opts})
	if err != nil {
		return Credential{}, err
	}
	tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{scope}})
	if err != nil {
		return Credential{}, err
	}
	if tok.Token == "" {
		return Credential{}, errors.New("azure token request returned no access token")
	}
	return Credential{Token: tok.Token, Expires: tok.ExpiresOn}, nil
}

type staticToken azcore.AccessToken

func (s staticToken) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken(s), nil
}

func (z *sdkAzure) client(vault string, cred Credential) (*azsecrets.Client, error) {
	k := azClientKey{vault: vault, token: cred.Token}
	now := time.Now()
	z.mu.Lock()
	defer z.mu.Unlock()
	if c, ok := z.clients[k]; ok {
		return c.c, nil
	}
	for key, c := range z.clients {
		if !now.Before(c.expires) {
			delete(z.clients, key)
		}
	}
	c, err := azsecrets.NewClient(vault, staticToken{Token: cred.Token, ExpiresOn: cred.Expires}, &azsecrets.ClientOptions{ClientOptions: z.opts})
	if err != nil {
		return nil, err
	}
	z.clients[k] = azClient{c: c, expires: cred.Expires}
	return c, nil
}

func (z *sdkAzure) GetSecret(ctx context.Context, cred Credential, vault, name, version string) (SecretValue, error) {
	c, err := z.client(vault, cred)
	if err != nil {
		return SecretValue{}, err
	}
	resp, err := c.GetSecret(ctx, name, version, nil)
	if err != nil {
		return SecretValue{}, err
	}
	if resp.Value == nil {
		return SecretValue{}, fmt.Errorf("azure secret %s/secrets/%s has no value", vault, name)
	}
	v := SecretValue{Value: []byte(*resp.Value)}
	if resp.ID != nil {
		v.VersionID = resp.ID.Version()
	}
	if v.VersionID == "" {
		return SecretValue{}, fmt.Errorf("azure secret %s/secrets/%s has no version in its id", vault, name)
	}
	return v, nil
}
