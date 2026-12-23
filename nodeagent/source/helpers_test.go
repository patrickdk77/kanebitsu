package source

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

func TestMain(m *testing.M) {
	lockMemory = func() error { return nil }
	os.Exit(m.Run())
}

var t0 = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: t0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeVersion struct {
	id     string
	value  []byte
	stages []string
}

// fakeCloud is one secret store behind three provider adapters. Counters:
// "exchange" for identity exchanges, "api" for every secret read or check.
type fakeCloud struct {
	mu        sync.Mutex
	clock     *fakeClock
	credTTL   time.Duration
	secrets   map[string][]*fakeVersion
	calls     map[string]int
	issued    map[string]bool
	n         int
	fetchErr  error
	gate      chan struct{}
	exchGate  chan struct{}
	started   int
	exchanges []string
	scopes    []string
	owners    map[string]string
	denied    map[string]bool
}

var errFakeDenied = errors.New("fake: access denied")

func newFakeCloud(clock *fakeClock) *fakeCloud {
	return &fakeCloud{
		clock:   clock,
		credTTL: time.Hour,
		secrets: map[string][]*fakeVersion{},
		calls:   map[string]int{},
		issued:  map[string]bool{},
		owners:  map[string]string{},
		denied:  map[string]bool{},
	}
}

// deny makes every API call with a credential issued to identity fail with
// errFakeDenied, the way a revoked permission policy does.
func (c *fakeCloud) deny(identity string) {
	c.mu.Lock()
	c.denied[identity] = true
	c.mu.Unlock()
}

func (c *fakeCloud) lastExchange() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.exchanges[len(c.exchanges)-1]
}

func (c *fakeCloud) count(kind string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[kind]
}

// put adds a version and makes it AWSCURRENT.
func (c *fakeCloud) put(name, id, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var kept []*fakeVersion
	for _, v := range c.secrets[name] {
		if v.id == id {
			continue
		}
		var st []string
		for _, s := range v.stages {
			if s != stageCurrent {
				st = append(st, s)
			} else {
				st = append(st, "AWSPREVIOUS")
			}
		}
		v.stages = st
		kept = append(kept, v)
	}
	c.secrets[name] = append(kept, &fakeVersion{id: id, value: []byte(value), stages: []string{stageCurrent}})
}

func (c *fakeCloud) putPending(name, id, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.secrets[name] = append(c.secrets[name], &fakeVersion{id: id, value: []byte(value), stages: []string{stagePending}})
}

func (c *fakeCloud) exchange(identity, token string) (Credential, error) {
	c.mu.Lock()
	c.started++
	gate := c.exchGate
	c.mu.Unlock()
	if gate != nil {
		<-gate
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls["exchange"]++
	c.exchanges = append(c.exchanges, identity)
	if token == "" {
		return Credential{}, errors.New("fake: empty token")
	}
	c.n++
	cred := Credential{
		AccessKeyID:     fmt.Sprintf("AK%d", c.n),
		SecretAccessKey: "secret",
		SessionToken:    "session",
		Token:           fmt.Sprintf("tok%d", c.n),
		Expires:         c.clock.Now().Add(c.credTTL),
	}
	c.issued[cred.AccessKeyID+cred.Token] = true
	c.owners[cred.AccessKeyID+cred.Token] = identity
	return cred, nil
}

func (c *fakeCloud) enter(ctx context.Context, cred Credential) error {
	c.mu.Lock()
	gate := c.gate
	c.calls["api"]++
	ok := c.issued[cred.AccessKeyID+cred.Token] && c.clock.Now().Before(cred.Expires)
	c.mu.Unlock()
	if !ok {
		return errors.New("fake: credential not issued or expired")
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	c.mu.Lock()
	denied := c.denied[c.owners[cred.AccessKeyID+cred.Token]]
	c.mu.Unlock()
	if denied {
		return errFakeDenied
	}
	return nil
}

func (c *fakeCloud) find(name, id string) (*fakeVersion, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fetchErr != nil {
		return nil, c.fetchErr
	}
	for _, v := range c.secrets[name] {
		if id == "" {
			for _, s := range v.stages {
				if s == stageCurrent {
					return v, nil
				}
			}
		} else if v.id == id {
			return v, nil
		}
	}
	return nil, fmt.Errorf("fake: no version %q of %q", id, name)
}

func (c *fakeCloud) stageMap(name string) map[string][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := map[string][]string{}
	for _, v := range c.secrets[name] {
		m[v.id] = append([]string(nil), v.stages...)
	}
	return m
}

type fakeAWSAPI struct{ c *fakeCloud }

func (f fakeAWSAPI) AssumeRoleWithWebIdentity(_ context.Context, region, roleARN, session, token string) (Credential, error) {
	return f.c.exchange("aws:"+roleARN, token)
}

// awsName is the name the fake keeps an AWS secret under. A name-style ID
// resolves inside the calling role's account, so a secret added with putIn
// is what roles of that account see under the name, as in AWS.
func (c *fakeCloud) awsName(cred Credential, id string) string {
	if strings.HasPrefix(id, "arn:") {
		return id
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	parts := strings.SplitN(strings.TrimPrefix(c.owners[cred.AccessKeyID+cred.Token], "aws:"), ":", 6)
	if len(parts) == 6 {
		if scoped := parts[4] + ":" + id; c.secrets[scoped] != nil {
			return scoped
		}
	}
	return id
}

func (c *fakeCloud) putIn(account, name, id, value string) {
	c.put(account+":"+name, id, value)
}

func (f fakeAWSAPI) GetSecretValue(ctx context.Context, region string, cred Credential, id string) (SecretValue, error) {
	if err := f.c.enter(ctx, cred); err != nil {
		return SecretValue{}, err
	}
	v, err := f.c.find(f.c.awsName(cred, id), "")
	if err != nil {
		return SecretValue{}, err
	}
	return SecretValue{Value: append([]byte(nil), v.value...), VersionID: v.id}, nil
}

func (f fakeAWSAPI) DescribeSecret(ctx context.Context, region string, cred Credential, id string) (map[string][]string, error) {
	if err := f.c.enter(ctx, cred); err != nil {
		return nil, err
	}
	return f.c.stageMap(f.c.awsName(cred, id)), nil
}

type fakeGCPAPI struct{ c *fakeCloud }

func (f fakeGCPAPI) ExchangeToken(_ context.Context, audience, token, sa string) (Credential, error) {
	return f.c.exchange("gcp:"+audience+":"+sa, token)
}

func gcpFakeName(secret, id string) string {
	return "projects/123/secrets/" + secret + "/versions/" + id
}

func gcpFakeSplit(name string) (secret, version string) {
	parts := strings.Split(name, "/")
	return parts[3], parts[5]
}

func (f fakeGCPAPI) AccessSecretVersion(ctx context.Context, cred Credential, name string) (SecretValue, error) {
	if err := f.c.enter(ctx, cred); err != nil {
		return SecretValue{}, err
	}
	secret, version := gcpFakeSplit(name)
	if version == "latest" {
		version = ""
	}
	v, err := f.c.find(secret, version)
	if err != nil {
		return SecretValue{}, err
	}
	return SecretValue{Value: append([]byte(nil), v.value...), VersionID: gcpFakeName(secret, v.id)}, nil
}

func (f fakeGCPAPI) GetSecretVersion(ctx context.Context, cred Credential, name string) (string, error) {
	if err := f.c.enter(ctx, cred); err != nil {
		return "", err
	}
	secret, version := gcpFakeSplit(name)
	if version != "latest" {
		return "", fmt.Errorf("fake: check wants versions/latest, got %s", name)
	}
	v, err := f.c.find(secret, "")
	if err != nil {
		return "", err
	}
	return gcpFakeName(secret, v.id), nil
}

type fakeAzureAPI struct{ c *fakeCloud }

func (f fakeAzureAPI) GetToken(_ context.Context, tenant, clientID, assertion, scope string) (Credential, error) {
	f.c.mu.Lock()
	f.c.scopes = append(f.c.scopes, scope)
	f.c.mu.Unlock()
	return f.c.exchange("azure:"+tenant+":"+clientID, assertion)
}

func (f fakeAzureAPI) GetSecret(ctx context.Context, cred Credential, vault, name, version string) (SecretValue, error) {
	if err := f.c.enter(ctx, cred); err != nil {
		return SecretValue{}, err
	}
	v, err := f.c.find(name, version)
	if err != nil {
		return SecretValue{}, err
	}
	return SecretValue{Value: append([]byte(nil), v.value...), VersionID: v.id}, nil
}

const testGCPAudience = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/k8s"

// cloudCase describes one provider for the shared rule tables. The fake
// secret is always named "db".
type cloudCase struct {
	name        string
	ref         api.SecretRef
	pinned      api.SecretRef
	key         Ref
	version     func(id string) string
	changeCalls int
	hasPending  bool
	pod         func(uid string) api.PodIdentity
	otherIdent  func(p api.PodIdentity) api.PodIdentity
	dropIdent   func(p api.PodIdentity) api.PodIdentity
	noIdentErr  error
}

func cloudCases() []cloudCase {
	return []cloudCase{
		{
			name:        "aws",
			ref:         api.SecretRef{ID: "db", File: "db"},
			key:         Ref{Provider: api.ProviderAWS, Region: "us-east-1", Account: "111122223333", ID: "db"},
			version:     func(id string) string { return id },
			changeCalls: 2,
			hasPending:  true,
			pod: func(uid string) api.PodIdentity {
				return api.PodIdentity{
					Namespace: "ns", Name: "pod-" + uid, UID: uid, ServiceAccount: "app",
					RoleARN: "arn:aws:iam::111122223333:role/app", Token: "aws-token-" + uid,
				}
			},
			otherIdent: func(p api.PodIdentity) api.PodIdentity {
				p.RoleARN = "arn:aws:iam::111122223333:role/other"
				return p
			},
			dropIdent:  func(p api.PodIdentity) api.PodIdentity { p.RoleARN = ""; return p },
			noIdentErr: ErrNoRole,
		},
		{
			name:        "gcp",
			ref:         api.SecretRef{Provider: api.ProviderGCP, ID: "projects/p1/secrets/db", File: "db"},
			pinned:      api.SecretRef{Provider: api.ProviderGCP, ID: "projects/p1/secrets/db/versions/v1", File: "db"},
			key:         Ref{Provider: api.ProviderGCP, ID: "projects/p1/secrets/db"},
			version:     func(id string) string { return gcpFakeName("db", id) },
			changeCalls: 2,
			pod: func(uid string) api.PodIdentity {
				return api.PodIdentity{
					Namespace: "ns", Name: "pod-" + uid, UID: uid, ServiceAccount: "app",
					Tokens:      map[string]string{testGCPAudience: "gcp-token-" + uid},
					Annotations: map[string]string{AnnotationGCPServiceAccount: "app@p1.iam.example"},
				}
			},
			otherIdent: func(p api.PodIdentity) api.PodIdentity {
				p.Annotations = map[string]string{AnnotationGCPServiceAccount: "other@p1.iam.example"}
				return p
			},
			dropIdent:  func(p api.PodIdentity) api.PodIdentity { p.Tokens = nil; return p },
			noIdentErr: ErrNoToken,
		},
		{
			name:        "azure",
			ref:         api.SecretRef{Provider: api.ProviderAzure, ID: "https://v1.vault.example/secrets/db", File: "db"},
			pinned:      api.SecretRef{Provider: api.ProviderAzure, ID: "https://v1.vault.example/secrets/db/v1", File: "db"},
			key:         Ref{Provider: api.ProviderAzure, ID: "https://v1.vault.example/secrets/db"},
			version:     func(id string) string { return id },
			changeCalls: 1,
			pod: func(uid string) api.PodIdentity {
				return api.PodIdentity{
					Namespace: "ns", Name: "pod-" + uid, UID: uid, ServiceAccount: "app",
					Tokens:      map[string]string{AudienceAzure: "azure-token-" + uid},
					Annotations: map[string]string{AnnotationAzureClientID: "client-1"},
				}
			},
			otherIdent: func(p api.PodIdentity) api.PodIdentity {
				p.Annotations = map[string]string{AnnotationAzureClientID: "client-2"}
				return p
			},
			dropIdent:  func(p api.PodIdentity) api.PodIdentity { p.Annotations = nil; return p },
			noIdentErr: ErrNoClientID,
		},
	}
}

type env struct {
	t     *testing.T
	clock *fakeClock
	cloud *fakeCloud
	a     *Agent
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newEnv(t *testing.T, mutate func(*Config)) *env {
	t.Helper()
	clock := newFakeClock()
	cloud := newFakeCloud(clock)
	cfg := Config{
		NodeName:      "n1",
		DefaultRegion: "us-east-1",
		GCPAudience:   testGCPAudience,
		AzureTenantID: "tenant-1",
		Logger:        discardLogger(),
		Clock:         clock,
		AWS:           fakeAWSAPI{cloud},
		GCP:           fakeGCPAPI{cloud},
		Azure:         fakeAzureAPI{cloud},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	a, err := newAgent(cfg)
	if err != nil {
		t.Fatalf("newAgent: %v", err)
	}
	t.Cleanup(func() {
		if cerr := a.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	return &env{t: t, clock: clock, cloud: cloud, a: a}
}

func doRequest(t *testing.T, c *http.Client, method, url, contentType string, body io.Reader) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return c.Do(req)
}

func closeBody(t *testing.T, resp *http.Response) {
	t.Helper()
	if err := resp.Body.Close(); err != nil {
		t.Error(err)
	}
}

func (e *env) entry(k Ref) Entry {
	e.t.Helper()
	e.a.mu.Lock()
	defer e.a.mu.Unlock()
	p := e.a.entries[k]
	if p == nil {
		e.t.Fatalf("no entry for %+v", k)
	}
	c := *p
	return c
}

func (e *env) calls() (exchange, api int) {
	return e.cloud.count("exchange"), e.cloud.count("api")
}

// withPeerClient gives the agent an mTLS peer client and a static peer list.
func (e *env) withPeerClient(pki *testPKI, addrs ...string) {
	_, client := pki.tls(e.t, DefaultPeerName)
	e.a.client = newPeerClient(client)
	ps := make([]peer, 0, len(addrs))
	for i, addr := range addrs {
		ps = append(ps, peer{addr: addr, node: fmt.Sprintf("peer%d", i), ready: true})
	}
	e.a.peers.set("static", ps)
}

type testPKI struct {
	pool     *x509.CertPool
	caPEM    []byte
	caKeyPEM []byte
}

func newPKI(t *testing.T, cn string) *testPKI {
	t.Helper()
	certPEM, keyPEM, err := pqtls.NewCA(cn, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("CA certificate does not parse")
	}
	return &testPKI{pool: pool, caPEM: certPEM, caKeyPEM: keyPEM}
}

func (p *testPKI) issuePEM(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	certPEM, keyPEM, err := pqtls.Issue(p.caPEM, p.caKeyPEM, pqtls.Request{CommonName: cn, Server: true, Client: true, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM
}

func (p *testPKI) issue(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	c, k := p.issuePEM(t, cn)
	cert, err := tls.X509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func (p *testPKI) files(t *testing.T, cn string) (certFile, keyFile, caFile string) {
	t.Helper()
	dir := t.TempDir()
	c, k := p.issuePEM(t, cn)
	certFile, keyFile, caFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt")
	for name, data := range map[string][]byte{certFile: c, keyFile: k, caFile: p.caPEM} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile, caFile
}

func (p *testPKI) tls(t *testing.T, cn string) (server, client *tls.Config) {
	t.Helper()
	certFile, keyFile, caFile := p.files(t, cn)
	server, client, err := loadTLS(certFile, keyFile, caFile, []string{DefaultPeerName})
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

// peerDecision is the allow decision a peer would send for pod reading ref.
func (e *env) peerDecision(pod api.PodIdentity, ref api.SecretRef, at time.Time) Decision {
	e.t.Helper()
	p, k, err := e.a.resolve(pod, ref)
	if err != nil {
		e.t.Fatal(err)
	}
	principal, err := p.Principal(pod)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.a.decisionKey(pod, k, principal).decision(at)
}

// capturePeer is an mTLS peer that records every update it receives.
func capturePeer(t *testing.T, pki *testPKI) (string, chan Update) {
	t.Helper()
	ch := make(chan Update, 64)
	server, _ := pki.tls(t, DefaultPeerName)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var u Update
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ch <- u
		w.WriteHeader(http.StatusNoContent)
	}))
	ts.TLS = server
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts.Listener.Addr().String(), ch
}

func drain(ch chan Update) []Update {
	var out []Update
	for {
		select {
		case u := <-ch:
			out = append(out, u)
		default:
			return out
		}
	}
}
