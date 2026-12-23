package source

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/patrickdk77/kanebitsu/api"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func respond(status int, contentType, body string, header ...string) *http.Response {
	h := http.Header{"Content-Type": {contentType}}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

type recorded struct {
	method, host, url, auth string
	header                  http.Header
	body                    string
}

type recorder struct {
	mu   sync.Mutex
	reqs []recorded
}

func (r *recorder) add(req *http.Request) recorded {
	var body string
	if req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		body = string(b)
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	rec := recorded{method: req.Method, host: host, url: req.URL.String(), auth: req.Header.Get("Authorization"), header: req.Header.Clone(), body: body}
	r.mu.Lock()
	r.reqs = append(r.reqs, rec)
	r.mu.Unlock()
	return rec
}

func TestSTSUsesRegionalEndpoint(t *testing.T) {
	ep, err := sts.NewDefaultEndpointResolverV2().ResolveEndpoint(context.Background(), sts.EndpointParameters{Region: ptr("eu-west-1")})
	if err != nil {
		t.Fatal(err)
	}
	if got := ep.URI.String(); got != "https://sts.eu-west-1.amazonaws.com" {
		t.Fatalf("sts endpoint = %s", got)
	}
}

func TestSDKAWS(t *testing.T) {
	isolateAWSEnv(t)
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	rec := &recorder{}
	hc := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		r := rec.add(req)
		switch req.URL.Host {
		case "sts.eu-west-1.amazonaws.com":
			return respond(200, "text/xml", `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>AKIDTEST</AccessKeyId><SecretAccessKey>SECRETTEST</SecretAccessKey>
<SessionToken>SESSIONTEST</SessionToken><Expiration>`+expires.Format(time.RFC3339)+`</Expiration></Credentials>
</AssumeRoleWithWebIdentityResult><ResponseMetadata><RequestId>r1</RequestId></ResponseMetadata></AssumeRoleWithWebIdentityResponse>`), nil
		case "secretsmanager.eu-west-1.amazonaws.com":
			switch req.Header.Get("X-Amz-Target") {
			case "secretsmanager.GetSecretValue":
				if strings.Contains(r.body, "bin") {
					return respond(200, "application/x-amz-json-1.1", `{"Name":"bin","VersionId":"v7","SecretBinary":"AAEC"}`), nil
				}
				return respond(200, "application/x-amz-json-1.1", `{"Name":"db","VersionId":"v1","SecretString":"hello","VersionStages":["AWSCURRENT"]}`), nil
			case "secretsmanager.DescribeSecret":
				return respond(200, "application/x-amz-json-1.1", `{"Name":"db","VersionIdsToStages":{"v1":["AWSCURRENT"],"v2":["AWSPENDING"]}}`), nil
			}
		}
		return respond(404, "text/plain", "unexpected "+req.URL.String()), nil
	})}
	ctx := context.Background()
	s, err := newSDKAWS(ctx, hc)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := s.AssumeRoleWithWebIdentity(ctx, "eu-west-1", "arn:aws:iam::111122223333:role/app", "kanebitsu.ns.pod", "jwt-token")
	if err != nil {
		t.Fatal(err)
	}
	if cred.AccessKeyID != "AKIDTEST" || cred.SecretAccessKey != "SECRETTEST" || cred.SessionToken != "SESSIONTEST" || !cred.Expires.Equal(expires) {
		t.Fatalf("credential = %+v", cred)
	}
	stsReq := rec.reqs[0]
	form, _ := url.ParseQuery(stsReq.body)
	if stsReq.auth != "" || form.Get("Action") != "AssumeRoleWithWebIdentity" || form.Get("RoleArn") != "arn:aws:iam::111122223333:role/app" ||
		form.Get("WebIdentityToken") != "jwt-token" || form.Get("RoleSessionName") != "kanebitsu.ns.pod" {
		t.Fatalf("sts request: auth=%q form=%v", stsReq.auth, form)
	}

	sv, err := s.GetSecretValue(ctx, "eu-west-1", cred, "db")
	if err != nil || string(sv.Value) != "hello" || sv.VersionID != "v1" {
		t.Fatalf("GetSecretValue = %+v, %v", sv, err)
	}
	smReq := rec.reqs[len(rec.reqs)-1]
	if !strings.Contains(smReq.auth, "Credential=AKIDTEST/") || smReq.header.Get("X-Amz-Security-Token") != "SESSIONTEST" {
		t.Fatalf("secrets manager request not signed with the pod credential: auth=%q", smReq.auth)
	}
	sv, err = s.GetSecretValue(ctx, "eu-west-1", cred, "bin")
	if err != nil || string(sv.Value) != "\x00\x01\x02" || sv.VersionID != "v7" {
		t.Fatalf("binary GetSecretValue = %+v, %v", sv, err)
	}
	versions, err := s.DescribeSecret(ctx, "eu-west-1", cred, "db")
	if err != nil {
		t.Fatal(err)
	}
	if cur, pending := stages(versions); cur != "v1" || !pending {
		t.Fatalf("stages(%v) = %q, %v", versions, cur, pending)
	}
}

func TestStages(t *testing.T) {
	cases := []struct {
		in      map[string][]string
		cur     string
		pending bool
	}{
		{map[string][]string{"a": {"AWSCURRENT"}}, "a", false},
		{map[string][]string{"a": {"AWSCURRENT"}, "b": {"AWSPENDING"}}, "a", true},
		{map[string][]string{"a": {"AWSCURRENT", "AWSPENDING"}}, "a", false},
		{map[string][]string{"a": {"AWSPREVIOUS"}, "b": {"AWSCURRENT"}}, "b", false},
	}
	for _, c := range cases {
		if cur, p := stages(c.in); cur != c.cur || p != c.pending {
			t.Errorf("stages(%v) = %q, %v; want %q, %v", c.in, cur, p, c.cur, c.pending)
		}
	}
}

func TestSessionName(t *testing.T) {
	got := sessionName(api.PodIdentity{Namespace: "ns", Name: "web-7d9f/x:y"})
	if got != "kanebitsu.ns.web-7d9f-x-y" {
		t.Fatalf("sessionName = %q", got)
	}
	long := sessionName(api.PodIdentity{Namespace: strings.Repeat("n", 63), Name: strings.Repeat("p", 63)})
	if len(long) != 64 {
		t.Fatalf("long session name has %d characters", len(long))
	}
}

func TestSDKGCP(t *testing.T) {
	unsetEnv(t, gcpUniverseEnv)
	payload := []byte("gcp-secret")
	crc := crc32.Checksum(payload, crc32.MakeTable(crc32.Castagnoli))
	expire := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	badCRC := false
	rec := &recorder{}
	hc := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		r := rec.add(req)
		switch {
		case req.URL.Host == "sts.googleapis.com" && req.URL.Path == "/v1/token":
			return respond(200, "application/json", `{"access_token":"federated","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`), nil
		case req.URL.Host == "iamcredentials.googleapis.com":
			if r.auth != "Bearer federated" {
				return respond(401, "application/json", `{}`), nil
			}
			return respond(200, "application/json", fmt.Sprintf(`{"accessToken":"impersonated","expireTime":%q}`, expire.Format(time.RFC3339))), nil
		case req.URL.Host == "secretmanager.googleapis.com" && strings.HasSuffix(req.URL.Path, ":access"):
			sum := strconv.FormatUint(uint64(crc), 10)
			if badCRC {
				sum = "1"
			}
			return respond(200, "application/json", fmt.Sprintf(`{"name":"projects/123/secrets/db/versions/3","payload":{"data":%q,"dataCrc32c":%q}}`,
				base64.StdEncoding.EncodeToString(payload), sum)), nil
		case req.URL.Host == "secretmanager.googleapis.com":
			return respond(200, "application/json", `{"name":"projects/123/secrets/db/versions/3","state":"ENABLED"}`), nil
		}
		return respond(404, "text/plain", "unexpected "+req.URL.String()), nil
	})}
	g := newSDKGCP(hc)
	ctx := context.Background()

	cred, err := g.ExchangeToken(ctx, testGCPAudience, "k8s-jwt", "")
	if err != nil {
		t.Fatal(err)
	}
	if cred.Token != "federated" || cred.Expires.IsZero() {
		t.Fatalf("federated credential = %+v", cred)
	}
	form, _ := url.ParseQuery(rec.reqs[0].body)
	if form.Get("audience") != testGCPAudience || form.Get("subject_token") != "k8s-jwt" ||
		form.Get("subject_token_type") != gcpJWTSubject || form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" {
		t.Fatalf("sts form = %v", form)
	}

	cred, err = g.ExchangeToken(ctx, testGCPAudience, "k8s-jwt", "app@p1.iam.example")
	if err != nil {
		t.Fatal(err)
	}
	if cred.Token != "impersonated" || !cred.Expires.Equal(expire) {
		t.Fatalf("impersonated credential = %+v", cred)
	}
	imp := rec.reqs[len(rec.reqs)-1]
	if !strings.Contains(imp.url, "/v1/projects/-/serviceAccounts/app@p1.iam.example:generateAccessToken") {
		t.Fatalf("impersonation url = %s", imp.url)
	}

	sv, err := g.AccessSecretVersion(ctx, cred, "projects/p1/secrets/db/versions/latest")
	if err != nil || string(sv.Value) != "gcp-secret" || sv.VersionID != "projects/123/secrets/db/versions/3" {
		t.Fatalf("AccessSecretVersion = %+v, %v", sv, err)
	}
	acc := rec.reqs[len(rec.reqs)-1]
	if acc.auth != "Bearer impersonated" || !strings.Contains(acc.url, "/v1/projects/p1/secrets/db/versions/latest:access") {
		t.Fatalf("access request: auth=%q url=%s", acc.auth, acc.url)
	}
	name, err := g.GetSecretVersion(ctx, cred, "projects/p1/secrets/db/versions/latest")
	if err != nil || name != "projects/123/secrets/db/versions/3" {
		t.Fatalf("GetSecretVersion = %q, %v", name, err)
	}
	badCRC = true
	if _, err := g.AccessSecretVersion(ctx, cred, "projects/p1/secrets/db/versions/latest"); err == nil {
		t.Fatal("bad CRC32C accepted")
	}
}

func TestSDKAzure(t *testing.T) {
	unsetEnv(t, "AZURE_AUTHORITY_HOST")
	rec := &recorder{}
	var tokenForm url.Values
	hc := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		r := rec.add(req)
		switch {
		case strings.Contains(req.URL.Path, "/discovery/instance"):
			return respond(200, "application/json", `{"tenant_discovery_endpoint":"https://login.microsoftonline.com/tenant-1/v2.0/.well-known/openid-configuration","api-version":"1.1",
"metadata":[{"preferred_network":"login.microsoftonline.com","preferred_cache":"login.windows.net","aliases":["login.microsoftonline.com","login.windows.net"]}]}`), nil
		case strings.HasSuffix(req.URL.Path, "/.well-known/openid-configuration"):
			return respond(200, "application/json", `{"token_endpoint":"https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token",
"authorization_endpoint":"https://login.microsoftonline.com/tenant-1/oauth2/v2.0/authorize","issuer":"https://login.microsoftonline.com/tenant-1/v2.0"}`), nil
		case strings.HasSuffix(req.URL.Path, "/oauth2/v2.0/token"):
			tokenForm, _ = url.ParseQuery(r.body)
			return respond(200, "application/json", `{"token_type":"Bearer","expires_in":3600,"ext_expires_in":3600,"access_token":"vault-access"}`), nil
		case req.URL.Host == "v1.vault.example":
			if r.auth != "Bearer vault-access" {
				return respond(401, "application/json", `{}`, "WWW-Authenticate",
					`Bearer authorization="https://login.microsoftonline.com/tenant-1", resource="https://vault.example"`), nil
			}
			version := "abc123"
			if strings.HasSuffix(req.URL.Path, "/old1") {
				version = "old1"
			}
			return respond(200, "application/json", fmt.Sprintf(`{"value":"azure-secret-%s","id":"https://v1.vault.example/secrets/db/%s","attributes":{"enabled":true}}`, version, version)), nil
		}
		return respond(404, "text/plain", "unexpected "+req.URL.String()), nil
	})}
	z := newSDKAzure(hc)
	ctx := context.Background()
	cred, err := z.GetToken(ctx, "tenant-1", "client-1", "k8s-jwt", azureScope("https://v1.vault.example"))
	if err != nil {
		t.Fatal(err)
	}
	if cred.Token != "vault-access" || cred.Expires.IsZero() {
		t.Fatalf("credential = %+v", cred)
	}
	if tokenForm.Get("client_id") != "client-1" || tokenForm.Get("client_assertion") != "k8s-jwt" ||
		tokenForm.Get("grant_type") != "client_credentials" || !strings.Contains(tokenForm.Get("scope"), "https://vault.example/.default") {
		t.Fatalf("token form = %v", tokenForm)
	}

	sv, err := z.GetSecret(ctx, cred, "https://v1.vault.example", "db", "")
	if err != nil || string(sv.Value) != "azure-secret-abc123" || sv.VersionID != "abc123" {
		t.Fatalf("GetSecret latest = %+v, %v", sv, err)
	}
	sv, err = z.GetSecret(ctx, cred, "https://v1.vault.example", "db", "old1")
	if err != nil || string(sv.Value) != "azure-secret-old1" || sv.VersionID != "old1" {
		t.Fatalf("GetSecret pinned = %+v, %v", sv, err)
	}
	if n := len(z.clients); n != 1 {
		t.Fatalf("want one cached vault client per token, have %d", n)
	}
	other := cred
	other.Token = "other-token"
	if _, err := z.GetSecret(ctx, other, "https://v1.vault.example", "db", ""); err == nil {
		t.Fatal("a second token must not reuse the first client's cached token")
	}
	if n := len(z.clients); n != 2 {
		t.Fatalf("want a separate client for the second token, have %d", n)
	}
}

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
}

// isolateAWSEnv clears the SDK's settings and points the shared config files
// at an empty directory. It sets node credentials in the environment, which
// the agent must never use.
func isolateAWSEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS",
		"AWS_ENDPOINT_URL_SECRETS_MANAGER", "AWS_CA_BUNDLE", "AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_STS_REGIONAL_ENDPOINTS", "AWS_RETRY_MODE", "AWS_SESSION_TOKEN",
		"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
	} {
		unsetEnv(t, k)
	}
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDNODE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "node-secret")
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf issues a server certificate for name, or for 127.0.0.1 when name is
// empty.
func (ca *testCA) leaf(name string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if name == "" {
		tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// tlsServer is a local HTTPS server that presents a certificate from ca for
// whatever host name the client asks for, and records every request with the
// host it was meant for.
type tlsServer struct {
	recorder
	ca   *testCA
	url  string
	addr string
}

func newTLSServer(t *testing.T, ca *testCA, answer func(recorded) *http.Response) *tlsServer {
	t.Helper()
	s := &tlsServer{ca: ca}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := answer(s.add(r))
		defer func() {
			if cerr := resp.Body.Close(); cerr != nil {
				t.Error(cerr)
			}
		}()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		if _, werr := io.Copy(w, resp.Body); werr != nil {
			t.Error(werr)
		}
	}))
	ip, err := ca.leaf("")
	if err != nil {
		t.Fatal(err)
	}
	ts.TLS = &tls.Config{
		Certificates:   []tls.Certificate{*ip},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return ca.leaf(hello.ServerName) },
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	s.url, s.addr = ts.URL, ts.Listener.Addr().String()
	return s
}

// client sends every connection to the server, whatever host the request
// names, and trusts the server's CA.
func (s *tlsServer) client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, s.addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: s.ca.pool},
	}}
}

func (s *tlsServer) requests() []recorded {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recorded(nil), s.reqs...)
}

func (s *tlsServer) reset() {
	s.mu.Lock()
	s.reqs = nil
	s.mu.Unlock()
}

func awsAnswer(expires time.Time) func(recorded) *http.Response {
	return func(r recorded) *http.Response {
		if form, _ := url.ParseQuery(r.body); form.Get("Action") == "AssumeRoleWithWebIdentity" {
			return respond(200, "text/xml", `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>AKIDPOD</AccessKeyId><SecretAccessKey>SECRETPOD</SecretAccessKey>
<SessionToken>SESSIONPOD</SessionToken><Expiration>`+expires.Format(time.RFC3339)+`</Expiration></Credentials>
</AssumeRoleWithWebIdentityResult><ResponseMetadata><RequestId>r1</RequestId></ResponseMetadata></AssumeRoleWithWebIdentityResponse>`)
		}
		switch r.header.Get("X-Amz-Target") {
		case "secretsmanager.GetSecretValue":
			return respond(200, "application/x-amz-json-1.1", `{"Name":"db","VersionId":"v1","SecretString":"hello"}`)
		case "secretsmanager.DescribeSecret":
			return respond(200, "application/x-amz-json-1.1", `{"Name":"db","VersionIdsToStages":{"v1":["AWSCURRENT"]}}`)
		}
		return respond(404, "text/plain", "unexpected "+r.url)
	}
}

func isSTS(r recorded) bool {
	form, _ := url.ParseQuery(r.body)
	return form.Get("Action") == "AssumeRoleWithWebIdentity"
}

// wantPodSigned fails unless every request is an unsigned STS call or a
// Secrets Manager call signed with the credential STS returned for the pod.
func wantPodSigned(t *testing.T, reqs []recorded) {
	t.Helper()
	for _, r := range reqs {
		if isSTS(r) {
			if r.auth != "" {
				t.Fatalf("sts request is signed: %q", r.auth)
			}
			continue
		}
		if !strings.Contains(r.auth, "Credential=AKIDPOD/") || r.header.Get("X-Amz-Security-Token") != "SESSIONPOD" {
			t.Fatalf("secrets manager request not signed with the pod credential: auth=%q", r.auth)
		}
	}
}

func awsRoundTrip(t *testing.T, s *sdkAWS, region string) {
	t.Helper()
	ctx := context.Background()
	cred, err := s.AssumeRoleWithWebIdentity(ctx, region, "arn:aws:iam::111122223333:role/app", "kanebitsu.ns.pod", "jwt-token")
	if err != nil {
		t.Fatal(err)
	}
	if cred.AccessKeyID != "AKIDPOD" {
		t.Fatalf("credential = %+v", cred)
	}
	if sv, err := s.GetSecretValue(ctx, region, cred, "db"); err != nil || string(sv.Value) != "hello" {
		t.Fatalf("GetSecretValue = %+v, %v", sv, err)
	}
	if _, err := s.DescribeSecret(ctx, region, cred, "db"); err != nil {
		t.Fatal(err)
	}
}

func TestSDKAWSEndpointSettings(t *testing.T) {
	ca := newTestCA(t)
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	global := newTLSServer(t, ca, awsAnswer(expires))  //nolint:bodyclose // newTLSServer closes every answer body
	service := newTLSServer(t, ca, awsAnswer(expires)) //nolint:bodyclose // newTLSServer closes every answer body
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		env     map[string]string
		sts, sm *tlsServer
	}{
		{"AWS_ENDPOINT_URL", map[string]string{"AWS_ENDPOINT_URL": global.url}, global, global},
		{"AWS_ENDPOINT_URL_STS", map[string]string{"AWS_ENDPOINT_URL": global.url, "AWS_ENDPOINT_URL_STS": service.url}, service, global},
		{"AWS_ENDPOINT_URL_SECRETS_MANAGER", map[string]string{"AWS_ENDPOINT_URL": global.url, "AWS_ENDPOINT_URL_SECRETS_MANAGER": service.url}, global, service},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			isolateAWSEnv(t)
			t.Setenv("AWS_CA_BUNDLE", bundle)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			global.reset()
			service.reset()
			s, err := newSDKAWS(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			awsRoundTrip(t, s, "eu-west-1")
			var stsAt, smAt []*tlsServer
			for _, srv := range []*tlsServer{global, service} {
				for _, r := range srv.requests() {
					if isSTS(r) {
						stsAt = append(stsAt, srv)
					} else {
						smAt = append(smAt, srv)
					}
				}
				wantPodSigned(t, srv.requests())
			}
			if len(stsAt) != 1 || stsAt[0] != c.sts || len(smAt) != 2 || smAt[0] != c.sm || smAt[1] != c.sm {
				t.Fatalf("sts went to %v, secrets manager to %v", stsAt, smAt)
			}
		})
	}

	t.Run("without AWS_CA_BUNDLE", func(t *testing.T) {
		isolateAWSEnv(t)
		t.Setenv("AWS_ENDPOINT_URL", global.url)
		global.reset()
		s, err := newSDKAWS(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.AssumeRoleWithWebIdentity(context.Background(), "eu-west-1", "arn:aws:iam::111122223333:role/app", "kanebitsu.ns.pod", "jwt-token")
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			t.Fatalf("want an unknown authority error, got %v", err)
		}
		if n := len(global.requests()); n != 0 {
			t.Fatalf("%d requests got through without the CA bundle", n)
		}
	})

	t.Run("unreadable AWS_CA_BUNDLE", func(t *testing.T) {
		isolateAWSEnv(t)
		t.Setenv("AWS_CA_BUNDLE", filepath.Join(t.TempDir(), "missing.pem"))
		if _, err := newSDKAWS(context.Background(), nil); err == nil {
			t.Fatal("a missing CA bundle was accepted")
		}
	})
}

func TestSDKAWSFIPSAndDualStack(t *testing.T) {
	ca := newTestCA(t)
	srv := newTLSServer(t, ca, awsAnswer(time.Now().Add(time.Hour).UTC().Truncate(time.Second))) //nolint:bodyclose // newTLSServer closes every answer body
	ctx := context.Background()
	const region = "us-west-2"
	stsHosts, smHosts := map[string]string{}, map[string]string{}
	for _, c := range []struct {
		name       string
		fips, dual bool
	}{{"default", false, false}, {"AWS_USE_FIPS_ENDPOINT", true, false}, {"AWS_USE_DUALSTACK_ENDPOINT", false, true}, {"both", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			isolateAWSEnv(t)
			if c.fips {
				t.Setenv("AWS_USE_FIPS_ENDPOINT", "true")
			}
			if c.dual {
				t.Setenv("AWS_USE_DUALSTACK_ENDPOINT", "true")
			}
			stsEP, err := sts.NewDefaultEndpointResolverV2().ResolveEndpoint(ctx, sts.EndpointParameters{Region: ptr(region), UseFIPS: ptr(c.fips), UseDualStack: ptr(c.dual)})
			if err != nil {
				t.Fatal(err)
			}
			smEP, err := secretsmanager.NewDefaultEndpointResolverV2().ResolveEndpoint(ctx, secretsmanager.EndpointParameters{Region: ptr(region), UseFIPS: ptr(c.fips), UseDualStack: ptr(c.dual)})
			if err != nil {
				t.Fatal(err)
			}
			srv.reset()
			s, err := newSDKAWS(ctx, srv.client())
			if err != nil {
				t.Fatal(err)
			}
			awsRoundTrip(t, s, region)
			reqs := srv.requests()
			if len(reqs) != 3 || reqs[0].host != stsEP.URI.Host || reqs[1].host != smEP.URI.Host || reqs[2].host != smEP.URI.Host {
				hosts := make([]string, 0, len(reqs))
				for _, r := range reqs {
					hosts = append(hosts, r.host)
				}
				t.Fatalf("requests went to %q, want sts %s and secrets manager %s", hosts, stsEP.URI.Host, smEP.URI.Host)
			}
			wantPodSigned(t, reqs)
			stsHosts[c.name], smHosts[c.name] = stsEP.URI.Host, smEP.URI.Host
		})
	}
	distinct := map[string]bool{}
	for _, h := range stsHosts {
		distinct[h] = true
	}
	if len(distinct) != 4 || smHosts["AWS_USE_FIPS_ENDPOINT"] == smHosts["default"] {
		t.Fatalf("the settings did not change the endpoints: sts %v, secrets manager %v", stsHosts, smHosts)
	}
}

func gcpAnswer(expire time.Time) func(recorded) *http.Response {
	payload := []byte("gcp-secret")
	sum := strconv.FormatUint(uint64(crc32.Checksum(payload, crc32.MakeTable(crc32.Castagnoli))), 10)
	return func(r recorded) *http.Response {
		switch {
		case strings.HasPrefix(r.host, "sts.") && strings.HasPrefix(r.url, "/v1/token"):
			return respond(200, "application/json", `{"access_token":"federated","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		case strings.HasPrefix(r.host, "iamcredentials."):
			if r.auth != "Bearer federated" {
				return respond(401, "application/json", `{}`)
			}
			return respond(200, "application/json", fmt.Sprintf(`{"accessToken":"impersonated","expireTime":%q}`, expire.Format(time.RFC3339)))
		case strings.HasPrefix(r.host, "secretmanager.") && strings.Contains(r.url, ":access"):
			return respond(200, "application/json", fmt.Sprintf(`{"name":"projects/123/secrets/db/versions/3","payload":{"data":%q,"dataCrc32c":%q}}`,
				base64.StdEncoding.EncodeToString(payload), sum))
		case strings.HasPrefix(r.host, "secretmanager."):
			return respond(200, "application/json", `{"name":"projects/123/secrets/db/versions/3","state":"ENABLED"}`)
		}
		return respond(404, "text/plain", "unexpected "+r.host+r.url)
	}
}

func TestSDKGCPUniverseDomain(t *testing.T) {
	srv := newTLSServer(t, newTestCA(t), gcpAnswer(time.Now().Add(time.Hour).UTC().Truncate(time.Second))) //nolint:bodyclose // newTLSServer closes every answer body
	ctx := context.Background()
	run := func(t *testing.T, serviceAccount string) []recorded {
		t.Helper()
		srv.reset()
		g := newSDKGCP(srv.client())
		cred, err := g.ExchangeToken(ctx, testGCPAudience, "k8s-jwt", serviceAccount)
		if err != nil {
			t.Fatal(err)
		}
		sv, err := g.AccessSecretVersion(ctx, cred, "projects/p1/secrets/db/versions/latest")
		if err != nil || string(sv.Value) != "gcp-secret" {
			t.Fatalf("AccessSecretVersion = %+v, %v", sv, err)
		}
		if _, err := g.GetSecretVersion(ctx, cred, "projects/p1/secrets/db/versions/latest"); err != nil {
			t.Fatal(err)
		}
		reqs := srv.requests()
		if form, _ := url.ParseQuery(reqs[0].body); form.Get("subject_token") != "k8s-jwt" {
			t.Fatalf("sts form = %v", form)
		}
		want := "Bearer federated"
		if serviceAccount != "" {
			want = "Bearer impersonated"
		}
		for _, r := range reqs[len(reqs)-2:] {
			if r.auth != want {
				t.Fatalf("secret manager request auth = %q, want %q", r.auth, want)
			}
		}
		return reqs
	}
	hosts := func(reqs []recorded) []string {
		out := make([]string, 0, len(reqs))
		for _, r := range reqs {
			out = append(out, r.host)
		}
		return out
	}

	t.Run("GOOGLE_CLOUD_UNIVERSE_DOMAIN", func(t *testing.T) {
		t.Setenv(gcpUniverseEnv, "example.test")
		got := hosts(run(t, "app@p1.iam.example"))
		want := []string{"sts.example.test", "iamcredentials.example.test", "secretmanager.example.test", "secretmanager.example.test"}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("requests went to %q, want %q", got, want)
		}
	})
	t.Run("default universe", func(t *testing.T) {
		unsetEnv(t, gcpUniverseEnv)
		got := hosts(run(t, ""))
		if len(got) != 3 || !strings.HasPrefix(got[0], "sts.") || !strings.HasPrefix(got[1], "secretmanager.") {
			t.Fatalf("requests went to %q", got)
		}
		for _, h := range got {
			if strings.HasSuffix(h, ".example.test") {
				t.Fatalf("request went to %s without the universe setting", h)
			}
		}
	})
}

func azureAnswer(r recorded) *http.Response {
	switch {
	case strings.Contains(r.url, "/discovery/instance"):
		q, _ := url.ParseQuery(strings.SplitN(r.url, "?", 2)[1])
		authURL, _ := url.Parse(q.Get("authorization_endpoint"))
		h := authURL.Host
		return respond(200, "application/json", fmt.Sprintf(`{"tenant_discovery_endpoint":"https://%s/tenant-1/v2.0/.well-known/openid-configuration","api-version":"1.1",
"metadata":[{"preferred_network":%q,"preferred_cache":%q,"aliases":[%q]}]}`, h, h, h, h))
	case strings.Contains(r.url, "/.well-known/openid-configuration"):
		return respond(200, "application/json", fmt.Sprintf(`{"token_endpoint":"https://%[1]s/tenant-1/oauth2/v2.0/token",
"authorization_endpoint":"https://%[1]s/tenant-1/oauth2/v2.0/authorize","issuer":"https://%[1]s/tenant-1/v2.0"}`, r.host))
	case strings.Contains(r.url, "/oauth2/v2.0/token"):
		return respond(200, "application/json", `{"token_type":"Bearer","expires_in":3600,"ext_expires_in":3600,"access_token":"vault-access"}`)
	case strings.HasSuffix(r.host, ".vault.example.test"):
		if r.auth != "Bearer vault-access" {
			return respond(401, "application/json", `{}`, "WWW-Authenticate",
				`Bearer authorization="https://login.example.test/tenant-1", resource="https://vault.example.test"`)
		}
		return respond(200, "application/json", fmt.Sprintf(`{"value":"azure-secret","id":"https://%s/secrets/db/abc123","attributes":{"enabled":true}}`, r.host))
	}
	return respond(404, "text/plain", "unexpected "+r.host+r.url)
}

func TestSDKAzureCloudSettings(t *testing.T) {
	srv := newTLSServer(t, newTestCA(t), azureAnswer)
	ctx := context.Background()
	const vault = "https://v1.vault.example.test"
	tokenRequest := func(t *testing.T) recorded {
		t.Helper()
		srv.reset()
		z := newSDKAzure(srv.client())
		if _, err := z.GetToken(ctx, "tenant-1", "client-1", "k8s-jwt", azureScope(vault)); err != nil {
			t.Fatal(err)
		}
		for _, r := range srv.requests() {
			if strings.Contains(r.url, "/oauth2/v2.0/token") {
				form, _ := url.ParseQuery(r.body)
				if form.Get("client_id") != "client-1" || form.Get("client_assertion") != "k8s-jwt" || !slices.Contains(strings.Fields(form.Get("scope")), "https://vault.example.test/.default") {
					t.Fatalf("token form = %v", form)
				}
				return r
			}
		}
		t.Fatal("no token request")
		return recorded{}
	}

	t.Run("AZURE_AUTHORITY_HOST", func(t *testing.T) {
		t.Setenv("AZURE_AUTHORITY_HOST", "https://login.example.test/")
		if r := tokenRequest(t); r.host != "login.example.test" {
			t.Fatalf("token request went to %s", r.host)
		}
		srv.reset()
		z := newSDKAzure(srv.client())
		cred, err := z.GetToken(ctx, "tenant-1", "client-1", "k8s-jwt", azureScope(vault))
		if err != nil {
			t.Fatal(err)
		}
		sv, err := z.GetSecret(ctx, cred, vault, "db", "")
		if err != nil || string(sv.Value) != "azure-secret" || sv.VersionID != "abc123" {
			t.Fatalf("GetSecret = %+v, %v", sv, err)
		}
		reqs := srv.requests()
		if last := reqs[len(reqs)-1]; last.host != "v1.vault.example.test" || last.auth != "Bearer vault-access" {
			t.Fatalf("vault request: host=%s auth=%q", last.host, last.auth)
		}
	})
	t.Run("default authority", func(t *testing.T) {
		unsetEnv(t, "AZURE_AUTHORITY_HOST")
		if r := tokenRequest(t); r.host == "login.example.test" {
			t.Fatalf("token request went to %s without AZURE_AUTHORITY_HOST", r.host)
		}
	})
}

func TestAzureScope(t *testing.T) {
	for vault, want := range map[string]string{
		"https://v1.vault.example":           "https://vault.example/.default",
		"https://kv.vault.example.test":      "https://vault.example.test/.default",
		"https://kv.vault.example.test:8443": "https://vault.example.test/.default",
		"https://localhost":                  "https://localhost/.default",
	} {
		if got := azureScope(vault); got != want {
			t.Errorf("azureScope(%q) = %q, want %q", vault, got, want)
		}
	}
}

func TestAzureTokenScopeFollowsVault(t *testing.T) {
	cc := cloudCases()[2]
	ctx := context.Background()
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "one")
	pod := cc.pod("u1")
	other := api.SecretRef{Provider: api.ProviderAzure, ID: "https://kv1.vault.example.test/secrets/db", File: "db"}
	for _, ref := range []api.SecretRef{cc.ref, other} {
		got, err := e.a.Mount(ctx, pod, ref)
		mustBytes(t, got, err, "one")
	}
	e.clock.Advance(6 * time.Minute)
	for _, ref := range []api.SecretRef{cc.ref, other} {
		got, err := e.a.Mount(ctx, pod, ref)
		mustBytes(t, got, err, "one")
	}
	wantCalls(t, e, 2, 4)
	want := []string{"https://vault.example/.default", "https://vault.example.test/.default"}
	if strings.Join(e.cloud.scopes, " ") != strings.Join(want, " ") {
		t.Fatalf("token scopes = %q, want %q", e.cloud.scopes, want)
	}
}

var (
	_ AWS   = (*sdkAWS)(nil)
	_ GCP   = (*sdkGCP)(nil)
	_ Azure = (*sdkAzure)(nil)
)
