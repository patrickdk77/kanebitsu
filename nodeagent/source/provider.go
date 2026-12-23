package source

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	AudienceAWS   = "sts.amazonaws.com"
	AudienceAzure = "api://AzureADTokenExchange"

	AnnotationGCPServiceAccount = "iam.gke.io/gcp-service-account"
	AnnotationAzureClientID     = "azure.workload.identity/client-id"
	AnnotationAzureTenantID     = "azure.workload.identity/tenant-id"

	credentialMargin = time.Minute

	segmentSecrets = "secrets"
	versionLatest  = "latest"
)

var (
	ErrNoToken         = errors.New("source: pod has no valid token for the provider's audience")
	ErrNoRole          = errors.New("source: pod has no AWS role ARN")
	ErrNoRegion        = errors.New("source: secret has no region and no default region is set")
	ErrNoGCPAudience   = errors.New("source: GCPAudience is not configured")
	ErrNoClientID      = errors.New("source: service account has no " + AnnotationAzureClientID + " annotation")
	ErrNoTenant        = errors.New("source: no Azure tenant from annotation or AzureTenantID")
	ErrBadSecretID     = errors.New("source: malformed secret id")
	ErrUnknownProvider = errors.New("source: unknown provider")
)

// Ref is a resolved secret reference and the key of the value map. Region
// is set for aws only, and Account for aws secrets named without an ARN.
type Ref struct {
	Provider string
	Region   string
	Account  string
	ID       string
}

type Credential struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Token           string
	Expires         time.Time
}

type SecretValue struct {
	Value     []byte
	VersionID string
}

// Latest is the result of a version check. Value is set when the check
// already returned the secret, so no separate fetch is needed.
type Latest struct {
	VersionID string
	Pending   bool
	Value     *SecretValue
}

type Provider interface {
	Resolve(ref api.SecretRef) (Ref, error)
	Principal(pod api.PodIdentity) (string, error)
	Exchange(ctx context.Context, pod api.PodIdentity, ref Ref) (Credential, error)
	Fetch(ctx context.Context, cred Credential, ref Ref) (SecretValue, error)
	Latest(ctx context.Context, cred Credential, ref Ref) (Latest, error)
	Pinned(ref Ref) bool
}

type awsProvider struct {
	api           AWS
	defaultRegion string
	clock         Clock
}

func (p *awsProvider) Resolve(ref api.SecretRef) (Ref, error) {
	if ref.ID == "" {
		return Ref{}, fmt.Errorf("%w: empty", ErrBadSecretID)
	}
	region := ref.Region
	if region == "" {
		region = p.defaultRegion
	}
	if region == "" {
		return Ref{}, fmt.Errorf("%w: %s", ErrNoRegion, ref.ID)
	}
	return Ref{Provider: api.ProviderAWS, Region: region, ID: ref.ID}, nil
}

func (p *awsProvider) account(pod api.PodIdentity, ref Ref) (string, error) {
	if strings.HasPrefix(ref.ID, "arn:") {
		return "", nil
	}
	if pod.RoleARN == "" {
		return "", ErrNoRole
	}
	parts := strings.SplitN(pod.RoleARN, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[4] == "" {
		return "", fmt.Errorf("source: role ARN %q names no account", pod.RoleARN)
	}
	return parts[4], nil
}

func (p *awsProvider) Principal(pod api.PodIdentity) (string, error) {
	if pod.RoleARN == "" {
		return "", ErrNoRole
	}
	return pod.RoleARN, nil
}

func (p *awsProvider) Exchange(ctx context.Context, pod api.PodIdentity, ref Ref) (Credential, error) {
	if pod.RoleARN == "" {
		return Credential{}, ErrNoRole
	}
	token := pod.Token
	if token == "" {
		token = pod.Tokens[AudienceAWS]
	}
	if token == "" || (!pod.TokenExpiry.IsZero() && !p.clock.Now().Before(pod.TokenExpiry)) {
		return Credential{}, ErrNoToken
	}
	return p.api.AssumeRoleWithWebIdentity(ctx, ref.Region, pod.RoleARN, sessionName(pod), token)
}

func (p *awsProvider) Fetch(ctx context.Context, cred Credential, ref Ref) (SecretValue, error) {
	return p.api.GetSecretValue(ctx, ref.Region, cred, ref.ID)
}

func (p *awsProvider) Latest(ctx context.Context, cred Credential, ref Ref) (Latest, error) {
	versions, err := p.api.DescribeSecret(ctx, ref.Region, cred, ref.ID)
	if err != nil {
		return Latest{}, err
	}
	current, pending := stages(versions)
	return Latest{VersionID: current, Pending: pending}, nil
}

func (p *awsProvider) Pinned(Ref) bool { return false }

type gcpProvider struct {
	api      GCP
	audience string
}

// gcpParse splits projects/P/secrets/S[/versions/V] into the secret name
// and the version, "" when none is given.
func gcpParse(id string) (secret, version string, err error) {
	parts := strings.Split(id, "/")
	switch {
	case len(parts) == 4 && parts[0] == "projects" && parts[2] == segmentSecrets:
	case len(parts) == 6 && parts[0] == "projects" && parts[2] == segmentSecrets && parts[4] == "versions":
		version = parts[5]
	default:
		return "", "", fmt.Errorf("%w: gcp wants projects/P/secrets/S[/versions/V], got %q", ErrBadSecretID, id)
	}
	for _, p := range parts {
		if p == "" {
			return "", "", fmt.Errorf("%w: gcp id %q has an empty segment", ErrBadSecretID, id)
		}
	}
	return strings.Join(parts[:4], "/"), version, nil
}

func (p *gcpProvider) Resolve(ref api.SecretRef) (Ref, error) {
	secret, version, err := gcpParse(ref.ID)
	if err != nil {
		return Ref{}, err
	}
	if version == "" || version == versionLatest {
		return Ref{Provider: api.ProviderGCP, ID: secret}, nil
	}
	return Ref{Provider: api.ProviderGCP, ID: secret + "/versions/" + version}, nil
}

func (p *gcpProvider) Principal(pod api.PodIdentity) (string, error) {
	if sa := pod.Annotations[AnnotationGCPServiceAccount]; sa != "" {
		return "serviceAccount:" + sa, nil
	}
	if p.audience == "" {
		return "", ErrNoGCPAudience
	}
	return gcpFederatedPrincipal(p.audience, pod), nil
}

// gcpFederatedPrincipal turns the provider audience
// //iam.googleapis.com/projects/N/locations/global/workloadIdentityPools/P/providers/X
// into the pool principal for the pod's service account subject.
func gcpFederatedPrincipal(audience string, pod api.PodIdentity) string {
	subject := "system:serviceaccount:" + pod.Namespace + ":" + pod.ServiceAccount
	pool, _, ok := strings.Cut(strings.TrimPrefix(audience, "//"), "/providers/")
	if !ok {
		return "federated:" + audience + ":" + subject
	}
	return "principal://" + pool + "/subject/" + subject
}

func (p *gcpProvider) Exchange(ctx context.Context, pod api.PodIdentity, ref Ref) (Credential, error) {
	if p.audience == "" {
		return Credential{}, ErrNoGCPAudience
	}
	token := pod.Tokens[p.audience]
	if token == "" {
		return Credential{}, ErrNoToken
	}
	return p.api.ExchangeToken(ctx, p.audience, token, pod.Annotations[AnnotationGCPServiceAccount])
}

func (p *gcpProvider) Fetch(ctx context.Context, cred Credential, ref Ref) (SecretValue, error) {
	secret, version, err := gcpParse(ref.ID)
	if err != nil {
		return SecretValue{}, err
	}
	if version == "" {
		version = versionLatest
	}
	return p.api.AccessSecretVersion(ctx, cred, secret+"/versions/"+version)
}

func (p *gcpProvider) Latest(ctx context.Context, cred Credential, ref Ref) (Latest, error) {
	secret, _, err := gcpParse(ref.ID)
	if err != nil {
		return Latest{}, err
	}
	name, err := p.api.GetSecretVersion(ctx, cred, secret+"/versions/latest")
	if err != nil {
		return Latest{}, err
	}
	return Latest{VersionID: name}, nil
}

func (p *gcpProvider) Pinned(ref Ref) bool {
	_, version, err := gcpParse(ref.ID)
	return err == nil && version != "" && version != versionLatest
}

type azureProvider struct {
	api           Azure
	defaultTenant string
}

// azureParse splits https://VAULT/secrets/NAME[/VERSION] into the vault
// URL, the secret name and the version, "" when none is given.
func azureParse(id string) (vault, name, version string, err error) {
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", "", "", fmt.Errorf("%w: azure wants https://VAULT/secrets/NAME[/VERSION], got %q", ErrBadSecretID, id)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if (len(parts) != 2 && len(parts) != 3) || parts[0] != segmentSecrets || parts[1] == "" || (len(parts) == 3 && parts[2] == "") {
		return "", "", "", fmt.Errorf("%w: azure wants https://VAULT/secrets/NAME[/VERSION], got %q", ErrBadSecretID, id)
	}
	if len(parts) == 3 {
		version = parts[2]
	}
	return "https://" + strings.ToLower(u.Host), parts[1], version, nil
}

func (p *azureProvider) Resolve(ref api.SecretRef) (Ref, error) {
	vault, name, version, err := azureParse(ref.ID)
	if err != nil {
		return Ref{}, err
	}
	id := vault + "/secrets/" + name
	if version != "" {
		id += "/" + version
	}
	return Ref{Provider: api.ProviderAzure, ID: id}, nil
}

func (p *azureProvider) Principal(pod api.PodIdentity) (string, error) {
	if c := pod.Annotations[AnnotationAzureClientID]; c != "" {
		return c, nil
	}
	return "", ErrNoClientID
}

func (p *azureProvider) Exchange(ctx context.Context, pod api.PodIdentity, ref Ref) (Credential, error) {
	clientID := pod.Annotations[AnnotationAzureClientID]
	if clientID == "" {
		return Credential{}, ErrNoClientID
	}
	tenant := pod.Annotations[AnnotationAzureTenantID]
	if tenant == "" {
		tenant = p.defaultTenant
	}
	if tenant == "" {
		return Credential{}, ErrNoTenant
	}
	token := pod.Tokens[AudienceAzure]
	if token == "" {
		return Credential{}, ErrNoToken
	}
	vault, _, _, err := azureParse(ref.ID)
	if err != nil {
		return Credential{}, err
	}
	return p.api.GetToken(ctx, tenant, clientID, token, azureScope(vault))
}

func (p *azureProvider) credScope(ref Ref) string {
	vault, _, _, err := azureParse(ref.ID)
	if err != nil {
		return ""
	}
	return azureScope(vault)
}

func (p *azureProvider) Fetch(ctx context.Context, cred Credential, ref Ref) (SecretValue, error) {
	vault, name, version, err := azureParse(ref.ID)
	if err != nil {
		return SecretValue{}, err
	}
	return p.api.GetSecret(ctx, cred, vault, name, version)
}

func (p *azureProvider) Latest(ctx context.Context, cred Credential, ref Ref) (Latest, error) {
	vault, name, _, err := azureParse(ref.ID)
	if err != nil {
		return Latest{}, err
	}
	sv, err := p.api.GetSecret(ctx, cred, vault, name, "")
	if err != nil {
		return Latest{}, err
	}
	return Latest{VersionID: sv.VersionID, Value: &sv}, nil
}

func (p *azureProvider) Pinned(ref Ref) bool {
	_, _, version, err := azureParse(ref.ID)
	return err == nil && version != ""
}

func (a *Agent) provider(name string) (Provider, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		key = api.ProviderAWS
	}
	p := a.providers[key]
	if p == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, name)
	}
	return p, nil
}

type credKey struct {
	Provider       string
	Namespace      string
	ServiceAccount string
	PodUID         string
	Principal      string
	Scope          string
}

// scopedProvider is a provider whose credentials are good for one scope
// only, so the cache keys them by that scope.
type scopedProvider interface {
	credScope(ref Ref) string
}

type accountProvider interface {
	account(pod api.PodIdentity, ref Ref) (string, error)
}

func (a *Agent) credentials(ctx context.Context, p Provider, pod api.PodIdentity, ref Ref) (Credential, error) {
	principal, err := p.Principal(pod)
	if err != nil {
		return Credential{}, err
	}
	k := credKey{Provider: ref.Provider, Namespace: pod.Namespace, ServiceAccount: pod.ServiceAccount, PodUID: pod.UID, Principal: principal}
	if sp, ok := p.(scopedProvider); ok {
		k.Scope = sp.credScope(ref)
	}
	now := a.clock.Now()
	a.credMu.Lock()
	c, ok := a.creds[k]
	a.credMu.Unlock()
	if ok && now.Before(c.Expires.Add(-credentialMargin)) {
		return c, nil
	}
	fk := strings.Join([]string{k.Provider, k.Namespace, k.ServiceAccount, k.PodUID, k.Principal, k.Scope}, "\x00")
	v, err, _ := a.credFlight.Do(fk, func() (any, error) {
		a.credMu.Lock()
		c, ok := a.creds[k]
		a.credMu.Unlock()
		if ok && a.clock.Now().Before(c.Expires.Add(-credentialMargin)) {
			return c, nil
		}
		c, xerr := p.Exchange(ctx, pod, ref)
		if xerr != nil {
			return nil, xerr
		}
		a.credMu.Lock()
		now := a.clock.Now()
		for ck, cc := range a.creds {
			if !now.Before(cc.Expires) {
				delete(a.creds, ck)
			}
		}
		a.creds[k] = c
		a.credMu.Unlock()
		return c, nil
	})
	if err != nil {
		return Credential{}, fmt.Errorf("%s identity exchange for %s as pod %s/%s: %w", ref.Provider, principal, pod.Namespace, pod.Name, err)
	}
	return v.(Credential), nil
}
