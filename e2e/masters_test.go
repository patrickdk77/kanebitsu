package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

const webhookCN = "kanebitsu-webhook"

type master struct {
	name       string
	stateDir   string
	kmsSock    string
	adminSock  string
	peerURL    string
	cert, key  string
	config     string
	tpmDevice  string
	tpm, kms   *proc
	apiPort    int
	apiURL     string
	api        *proc
	encryption string
	kubeconfig string
}

type admin struct {
	id     string
	key    string
	config string
	signer api.SignerKey
}

type mastersEnv struct {
	*harness
	webhookBin string
	masters    []*master
	admins     map[string]*admin
	signers    api.SignerSet

	webhookURL string
	webhookCfg string
	webhook    *proc
	whClient   *http.Client

	proxyURL string
	proxy    *tamperProxy
}

func newMastersEnv(t *testing.T, names ...string) *mastersEnv {
	t.Helper()
	requireTPMSimulator(t)
	e := &mastersEnv{harness: newHarness(t), admins: map[string]*admin{}}
	e.webhookBin = requireWebhookBinary(t)
	for _, d := range []string{"webhook", "admins"} {
		if err := os.MkdirAll(e.path(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ports := freePorts(t, 2+2*len(names))
	e.webhookURL = fmt.Sprintf("https://127.0.0.1:%d", ports[0])
	e.proxyURL = fmt.Sprintf("https://127.0.0.1:%d", ports[1])
	for i, n := range names {
		m := &master{
			name:      n,
			stateDir:  e.path("state-" + n),
			kmsSock:   e.path("run/kms-" + n + ".sock"),
			adminSock: e.path("run/admin-" + n + ".sock"),
			peerURL:   fmt.Sprintf("https://127.0.0.1:%d", ports[2+2*i]),
			apiPort:   ports[3+2*i],
		}
		m.apiURL = fmt.Sprintf("https://127.0.0.1:%d", m.apiPort)
		m.cert, m.key = e.issue("master-"+n, pqtls.Request{
			CommonName: n, Server: true, Client: true,
			IPs: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		})
		e.masters = append(e.masters, m)
	}
	tc, err := pqtls.ClientConfig(pqtls.Files{Cert: e.adminCert, Key: e.adminKey, CA: e.caFile}, "")
	if err != nil {
		t.Fatal(err)
	}
	e.whClient = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
	return e
}

var builtWebhook struct {
	once sync.Once
	path string
	err  error
}

// requireWebhookBinary builds kanebitsu-webhook next to the binaries
// requireBinaries built, so TestMain removes it with them.
func requireWebhookBinary(t *testing.T) string {
	t.Helper()
	builtWebhook.once.Do(func() {
		root, err := filepath.Abs("..")
		if err != nil {
			builtWebhook.err = err
			return
		}
		cmd := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-buildmode=pie", "-ldflags", "-s -w", //nolint:gosec // the e2e harness builds the binaries under test
			"-o", built.dir+string(filepath.Separator), "./webhook/cmd/kanebitsu-webhook")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			builtWebhook.err = fmt.Errorf("go build: %w\n%s", err, out)
			return
		}
		builtWebhook.path = filepath.Join(built.dir, "kanebitsu-webhook")
	})
	if builtWebhook.err != nil {
		t.Fatal(builtWebhook.err)
	}
	return builtWebhook.path
}

func (e *mastersEnv) master(name string) *master {
	for _, m := range e.masters {
		if m.name == name {
			return m
		}
	}
	e.t.Fatalf("no master %s", name)
	return nil
}

func (e *mastersEnv) addAdmins(ids ...string) []api.SignerKey {
	e.t.Helper()
	keys := make([]api.SignerKey, 0, len(ids))
	for _, id := range ids {
		a := &admin{id: id, key: e.path("admins/" + id + ".mldsa"), config: e.path("admins/" + id + ".yaml")}
		e.admins[id] = a
		e.writeAdminConfig(a)
		out := e.mustCLIAs(a, "", "signer", "keygen", "--type", "mldsa", "--out", a.key)
		if err := json.Unmarshal([]byte(out), &a.signer); err != nil {
			e.t.Fatalf("signer keygen for %s: %v: %q", id, err, out)
		}
		if a.signer.ID != id || a.signer.Type != api.SignerTypeMLDSA {
			e.t.Fatalf("signer keygen for %s printed %+v", id, a.signer)
		}
		var again api.SignerKey
		if err := json.Unmarshal([]byte(e.mustCLIAs(a, "", "signer", "pubkey")), &again); err != nil || again != a.signer {
			e.t.Fatalf("signer pubkey for %s: %+v %v, keygen printed %+v", id, again, err, a.signer)
		}
		keys = append(keys, a.signer)
	}
	return keys
}

func (e *mastersEnv) writeAdminConfig(a *admin) {
	e.t.Helper()
	masters := make([]string, 0, len(e.masters))
	for _, m := range e.masters {
		masters = append(masters, m.peerURL)
	}
	cfg := map[string]any{
		"cluster": cluster,
		"masters": masters,
		"tls":     map[string]string{"cert": e.adminCert, "key": e.adminKey, "ca": e.caFile},
		"webhook": map[string]string{"url": e.webhookURL, "ca": e.caFile, "cert": e.adminCert, "key": e.adminKey},
		"signer":  map[string]any{"id": a.id, "mldsa": map[string]string{"keyFile": a.key}},
	}
	if e.signers.Threshold > 0 {
		cfg["bootstrapSigners"] = e.signers
	}
	if err := os.WriteFile(a.config, mustJSON(e.t, cfg), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *mastersEnv) setSigners(ss api.SignerSet) {
	e.t.Helper()
	e.signers = ss
	for _, a := range e.admins {
		e.writeAdminConfig(a)
	}
}

func (e *mastersEnv) cliAs(a *admin, stdin string, args ...string) (string, error) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.b.cli, append([]string{"--config", a.config}, args...)...) //nolint:gosec // the e2e harness runs the CLI under test
	cmd.Env = e.env
	cmd.Dir = e.dir
	cmd.Stdin = strings.NewReader(stdin)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.CombinedOutput()
	res := strings.TrimRight(string(out), "\n")
	status := "exit 0"
	if err != nil {
		status = err.Error()
	}
	e.t.Logf("%s$ kanebitsu %s\n%s\n[%s]", a.id, strings.Join(redact(args), " "), indent(res), status)
	return res, err
}

func (e *mastersEnv) mustCLIAs(a *admin, stdin string, args ...string) string {
	e.t.Helper()
	out, err := e.cliAs(a, stdin, args...)
	if err != nil {
		e.t.Fatalf("%s: kanebitsu %s: %v\n%s", a.id, strings.Join(redact(args), " "), err, out)
	}
	return out
}

func (e *mastersEnv) writeMasterConfig(m *master) {
	e.t.Helper()
	var peers, peerNames []string
	for _, o := range e.masters {
		if o != m {
			peers = append(peers, o.peerURL)
			peerNames = append(peerNames, o.name)
		}
	}
	tangServer := func(u string) map[string]string {
		return map[string]string{"url": u, "ca": e.caFile, "cert": m.cert, "key": m.key}
	}
	cfg := map[string]any{
		"cluster":          cluster,
		"node":             m.name,
		"stateDir":         m.stateDir,
		"kmsSocket":        m.kmsSock,
		"kmsAllowUIDs":     []int{os.Getuid()},
		"adminSocket":      m.adminSock,
		"peerListen":       strings.TrimPrefix(m.peerURL, "https://"),
		"tls":              map[string]string{"cert": m.cert, "key": m.key, "ca": e.caFile},
		"peers":            peers,
		"adminNames":       []string{adminCN},
		"peerNames":        append(peerNames, webhookCN),
		"bootstrapSigners": e.signers,
		"tpm":              map[string]any{"device": m.tpmDevice},
		"tang": map[string]any{
			"wait":    "3m",
			"servers": []map[string]string{tangServer(e.webhookURL), tangServer(e.proxyURL)},
		},
		"generationStore": "file",
	}
	m.config = e.writeFile("kms-"+m.name+".yaml", mustJSON(e.t, cfg), 0o600)
}

func (e *mastersEnv) startTPMs() {
	e.t.Helper()
	for _, m := range e.masters {
		m.tpm, m.tpmDevice = e.startTPM(m.name)
	}
}

func (e *mastersEnv) startPlugin(m *master) {
	e.t.Helper()
	m.kms = e.start("kanebitsu-kms-"+m.name, e.b.kms, "--config", m.config, "--log-level", "debug")
	e.eventually(m.name+" admin socket", 30*time.Second, func() error {
		_, err := e.statusOf(m)
		return err
	}, m.kms, m.tpm)
}

func (e *mastersEnv) restartPlugin(m *master) {
	e.t.Helper()
	if err := m.kms.stop(e.t); err != nil {
		e.t.Fatalf("kanebitsu-kms on %s exited with %v on SIGTERM; log tail:\n%s", m.name, err, m.kms.tail(20))
	}
	e.startPlugin(m)
}

func (e *mastersEnv) statusOf(m *master) (api.Status, error) {
	var st api.Status
	err := e.adminGet(m, api.AdminPathStatus, &st)
	return st, err
}

func (e *mastersEnv) adminGet(m *master, path string, v any) error {
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", m.adminSock)
		},
	}}
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodGet, "http://localhost"+path, nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(resp.Body)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s %s: %s %s", m.name, path, resp.Status, b)
	}
	return json.Unmarshal(b, v)
}

func (e *mastersEnv) statusMust(m *master) api.Status {
	e.t.Helper()
	st, err := e.statusOf(m)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *mastersEnv) keyOn(m *master, id string) api.KeyStatus {
	e.t.Helper()
	for _, k := range e.statusMust(m).Keys {
		if k.ID == id {
			return k
		}
	}
	e.t.Fatalf("key %s is not in the status of %s", id, m.name)
	return api.KeyStatus{}
}

func (e *mastersEnv) chainOf(m *master) []api.SignedRecord {
	e.t.Helper()
	var cr api.ChainResponse
	if err := e.adminGet(m, api.AdminPathChain, &cr); err != nil {
		e.t.Fatal(err)
	}
	return cr.Chain
}

// waitGeneration also checks that every master holds the same chain.
func (e *mastersEnv) waitGeneration(gen uint64) {
	e.t.Helper()
	procs := make([]*proc, 0, len(e.masters))
	for _, m := range e.masters {
		procs = append(procs, m.kms)
	}
	e.eventually(fmt.Sprintf("generation %d on every master", gen), time.Minute, func() error {
		for _, m := range e.masters {
			st, err := e.statusOf(m)
			if err != nil {
				return err
			}
			if st.Generation != gen {
				return fmt.Errorf("%s is at generation %d", m.name, st.Generation)
			}
		}
		return nil
	}, procs...)
	first := e.chainOf(e.masters[0])
	for _, m := range e.masters[1:] {
		if got := e.chainOf(m); !sameChain(first, got) {
			e.t.Fatalf("%s holds a different chain than %s", m.name, e.masters[0].name)
		}
	}
}

func sameChain(a, b []api.SignedRecord) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return len(a) == len(b) && bytes.Equal(x, y)
}

func (e *mastersEnv) waitKeyLoaded(m *master, id string) api.KeyStatus {
	e.t.Helper()
	var ks api.KeyStatus
	e.eventually("key "+id+" loaded on "+m.name, time.Minute, func() error {
		st, err := e.statusOf(m)
		if err != nil {
			return err
		}
		for _, k := range st.Keys {
			if k.ID == id {
				ks = k
				if k.Loaded {
					return nil
				}
				return fmt.Errorf("not loaded: %s", k.Error)
			}
		}
		return fmt.Errorf("key %s is not in the status", id)
	}, m.kms)
	return ks
}

func (e *mastersEnv) waitKeyError(m *master, id, want string) api.KeyStatus {
	e.t.Helper()
	var ks api.KeyStatus
	e.eventually("key "+id+" on "+m.name+" fails with "+want, time.Minute, func() error {
		st, err := e.statusOf(m)
		if err != nil {
			return err
		}
		for _, k := range st.Keys {
			if k.ID == id {
				ks = k
				if k.Loaded {
					e.t.Fatalf("key %s loaded on %s: %+v", id, m.name, k)
				}
				if strings.Contains(k.Error, want) {
					return nil
				}
				return fmt.Errorf("error %q", k.Error)
			}
		}
		return fmt.Errorf("key %s is not in the status", id)
	}, m.kms)
	return ks
}

func (e *mastersEnv) signAndPush(file string, via *master, cosigners []string, pusher string) string {
	e.t.Helper()
	for _, id := range cosigners {
		out := e.mustCLIAs(e.admins[id], "", "record", "sign", file)
		if !strings.Contains(out, "signed "+file) {
			e.t.Fatalf("record sign by %s: %q", id, out)
		}
	}
	out := e.mustCLIAs(e.admins[pusher], "", "record", "push", file, "--master", via.peerURL)
	if !strings.Contains(out, "pushed generation") {
		e.t.Fatalf("record push: %q", out)
	}
	return out
}

func (e *mastersEnv) writeWebhookConfig() {
	e.t.Helper()
	cert, key := e.issue(webhookCN, pqtls.Request{
		CommonName: webhookCN, Server: true, Client: true,
		IPs: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
	})
	masters := make([]string, 0, len(e.masters))
	nodes := make([]string, 0, len(e.masters))
	for _, m := range e.masters {
		masters = append(masters, m.peerURL)
		nodes = append(nodes, m.name)
	}
	cfg := map[string]any{
		"cluster": cluster,
		"listen":  strings.TrimPrefix(e.webhookURL, "https://"),
		"tls": map[string]any{
			"cert": cert, "key": key, "ca": e.caFile,
			"clientAuth": "all", "adminNames": []string{adminCN}, "clientNames": nodes,
		},
		"keyDir":           e.path("webhook/keys"),
		"generationFile":   e.path("webhook/generation"),
		"chain":            map[string]any{"masters": masters, "tls": map[string]string{"cert": cert, "key": key, "ca": e.caFile}},
		"bootstrapSigners": e.signers,
		"approval":         "manual",
		"attest":           "required",
		"hold":             "2m",
	}
	e.webhookCfg = e.writeFile("webhook.yaml", mustJSON(e.t, cfg), 0o600)
}

func (e *mastersEnv) startWebhook() {
	e.t.Helper()
	e.webhook = e.start("kanebitsu-webhook", e.webhookBin, "-config", e.webhookCfg)
	e.eventually("webhook listening", 30*time.Second, func() error {
		_, err := e.pending()
		return err
	}, e.webhook)
}

func (e *mastersEnv) pending() ([]api.PendingUnlock, error) {
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodGet, e.webhookURL+api.WebhookPathPending, nil)
	if err != nil {
		return nil, err
	}
	resp, err := e.whClient.Do(req)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(resp.Body)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("pending: %s %s", resp.Status, b)
	}
	var out []api.PendingUnlock
	return out, json.Unmarshal(b, &out)
}

func (e *mastersEnv) pendingEntry(id string) (api.PendingUnlock, bool) {
	e.t.Helper()
	list, err := e.pending()
	if err != nil {
		e.t.Fatal(err)
	}
	for _, p := range list {
		if p.ID == id {
			return p, true
		}
	}
	return api.PendingUnlock{}, false
}

func (e *mastersEnv) waitPending(node, key string) api.PendingUnlock {
	e.t.Helper()
	var got api.PendingUnlock
	e.eventually("pending request from "+node+" for "+key, time.Minute, func() error {
		list, err := e.pending()
		if err != nil {
			return err
		}
		for _, p := range list {
			if p.Context.Node == node && p.Context.KeyID == key {
				got = p
				return nil
			}
		}
		return fmt.Errorf("%d other requests pending", len(list))
	}, e.webhook)
	return got
}

var logField = regexp.MustCompile(`(\w+)=("(?:[^"\\]|\\.)*"|\S*)`)

func (e *mastersEnv) webhookLog(msg string, match map[string]string) []map[string]string {
	e.t.Helper()
	var out []map[string]string
	for i := 1; i <= e.runs["kanebitsu-webhook"]; i++ {
		b, err := os.ReadFile(e.path(fmt.Sprintf("logs/kanebitsu-webhook-%d.log", i)))
		if err != nil {
			e.t.Fatal(err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			f := map[string]string{}
			for _, m := range logField.FindAllStringSubmatch(l, -1) {
				v := m[2]
				if strings.HasPrefix(v, `"`) {
					if u, err := strconv.Unquote(v); err == nil {
						v = u
					}
				}
				f[m[1]] = v
			}
			if f["msg"] != msg {
				continue
			}
			ok := true
			for k, v := range match {
				if f[k] != v {
					ok = false
				}
			}
			if ok {
				out = append(out, f)
			}
		}
	}
	return out
}

func (e *mastersEnv) thumbprints(a *admin, u string) (thp, kem string) {
	e.t.Helper()
	for _, l := range strings.Split(e.mustCLIAs(a, "", "webhook", "thumbprint", u), "\n") {
		if v, ok := strings.CutPrefix(l, "thp "); ok && thp == "" {
			thp = v
		}
		if v, ok := strings.CutPrefix(l, "kem "); ok {
			kem = v
		}
	}
	if thp == "" || kem == "" || kem == "none" {
		e.t.Fatalf("thumbprints of %s: thp %q kem %q", u, thp, kem)
	}
	return thp, kem
}

func (e *mastersEnv) writeKubeFilesFor(m *master) {
	e.t.Helper()
	m.encryption = e.writeFile("encryption-"+m.name+".yaml", []byte(fmt.Sprintf(`apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - kms:
          apiVersion: v2
          name: %s
          endpoint: unix://%s
          timeout: 5s
      - identity: {}
`, provider, m.kmsSock)), 0o600)
	m.kubeconfig = e.writeFile("kubeconfig-"+m.name, []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
  - name: e2e
    cluster:
      server: %s
      certificate-authority: %s
users:
  - name: e2e-admin
    user:
      token: %s
contexts:
  - name: e2e
    context:
      cluster: e2e
      user: e2e-admin
current-context: e2e
`, m.apiURL, e.caFile, apiToken)), 0o600)
}

// startAPIServerOn starts a kube-apiserver for m. Every apiserver shares
// etcd, the serving certificate, the token file and the service account
// keys, as the apiservers of one cluster do.
func (e *mastersEnv) startAPIServerOn(m *master) {
	e.t.Helper()
	m.api = e.start("kube-apiserver-"+m.name, e.b.apiserver,
		"--etcd-servers", e.etcdURL,
		"--etcd-cafile", e.etcdCA,
		"--etcd-certfile", e.etcdClientCert,
		"--etcd-keyfile", e.etcdClientKey,
		"--bind-address", "127.0.0.1",
		"--advertise-address", "127.0.0.1",
		"--endpoint-reconciler-type", "none",
		"--secure-port", fmt.Sprint(m.apiPort),
		"--tls-cert-file", e.path("pki/kube-apiserver.crt"),
		"--tls-private-key-file", e.path("pki/kube-apiserver.key"),
		"--cert-dir", e.path("apiserver-certs-"+m.name),
		"--token-auth-file", e.path("tokens.csv"),
		"--anonymous-auth=false",
		"--authorization-mode", "RBAC",
		"--service-account-issuer", "https://kubernetes.default.svc.cluster.local",
		"--service-account-key-file", e.path("sa.pub"),
		"--service-account-signing-key-file", e.path("sa.key"),
		"--service-cluster-ip-range", "198.51.100.0/24",
		"--encryption-provider-config", m.encryption,
		"--enable-priority-and-fairness=false",
		"--profiling=false",
		"-v", "2",
	)
}

func (e *mastersEnv) waitAPIReadyOn(m *master) {
	e.t.Helper()
	e.eventually("kube-apiserver readyz on "+m.name, 3*time.Minute, func() error {
		code, body, err := e.apiDoOn(m, "GET", "/readyz?verbose", nil)
		if err != nil {
			return err
		}
		if code != 200 {
			return fmt.Errorf("%d %s", code, failedChecks(body))
		}
		return nil
	}, m.api, e.etcd, m.kms)
}

func (e *mastersEnv) apiDoOn(m *master, method, path string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(e.t.Context(), method, m.apiURL+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.apiClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, errors.Join(err, resp.Body.Close())
}

func (e *mastersEnv) putSecretOn(m *master, ns, name, value string) error {
	obj := map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]string{"name": name, "namespace": ns},
		"data":     map[string][]byte{"value": []byte(value)},
	}
	code, body, err := e.apiDoOn(m, "PUT", "/api/v1/namespaces/"+ns+"/secrets/"+name, obj)
	if err != nil {
		return err
	}
	if code == 404 {
		code, body, err = e.apiDoOn(m, "POST", "/api/v1/namespaces/"+ns+"/secrets", obj)
		if err != nil {
			return err
		}
		if code == 201 {
			return nil
		}
	}
	if code != 200 {
		return fmt.Errorf("write secret %s/%s through %s: %d %s", ns, name, m.name, code, body)
	}
	return nil
}

func (e *mastersEnv) secretOn(m *master, ns, name string) (string, error) {
	code, body, err := e.apiDoOn(m, "GET", "/api/v1/namespaces/"+ns+"/secrets/"+name, nil)
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("get secret %s/%s through %s: %d %s", ns, name, m.name, code, body)
	}
	var s secret
	if err := json.Unmarshal(body, &s); err != nil {
		return "", err
	}
	return string(s.Data["value"]), nil
}

func (e *mastersEnv) kmsHealthOn(m *master) (int, string) {
	e.t.Helper()
	code, body, err := e.apiDoOn(m, "GET", "/healthz/kms-providers", nil)
	if err != nil {
		e.t.Fatalf("healthz on %s: %v", m.name, err)
	}
	return code, strings.TrimSpace(string(body))
}

func (e *mastersEnv) waitKMSHealth(m *master, healthy bool) string {
	e.t.Helper()
	var body string
	e.eventually(fmt.Sprintf("apiserver on %s reports the KMS provider healthy=%t", m.name, healthy), 90*time.Second, func() error {
		var code int
		code, body = e.kmsHealthOn(m)
		if (code == 200) != healthy {
			return fmt.Errorf("healthz/kms-providers: %d %s", code, body)
		}
		return nil
	}, m.api, m.kms)
	return body
}

func (e *mastersEnv) waitWritesUseOn(m *master, keyID string) {
	e.t.Helper()
	n := 0
	name := "probe-" + m.name
	e.eventually("writes through "+m.name+" under key "+keyID, 3*time.Minute, func() error {
		e.kmsHealthOn(m)
		n++
		if err := e.putSecretOn(m, "default", name, fmt.Sprintf("probe %d", n)); err != nil {
			return err
		}
		id, err := storedKeyID(e.etcdGet(secretKey("default", name)))
		if err != nil {
			return err
		}
		if id != keyID {
			return fmt.Errorf("probe written under %s", id)
		}
		return nil
	}, m.api, m.kms)
}

// tamperProxy forwards everything to the webhook. For a recovery request
// from the node in tamperNode it rewrites the slot in the unlock context
// after the node attested it, the way a man in the middle would.
type tamperProxy struct {
	srv *http.Server

	mu               sync.Mutex
	tamperNode, slot string
	tampered, passed int
}

func (e *mastersEnv) startTamperProxy(upstreamCert, upstreamKey string) {
	e.t.Helper()
	target, err := url.Parse(e.webhookURL)
	if err != nil {
		e.t.Fatal(err)
	}
	upstream, err := pqtls.ClientConfig(pqtls.Files{Cert: upstreamCert, Key: upstreamKey, CA: e.caFile}, "")
	if err != nil {
		e.t.Fatal(err)
	}
	cert, key := e.issue("tamper-proxy", pqtls.Request{
		CommonName: "tamper-proxy", Server: true, IPs: []net.IP{net.ParseIP("127.0.0.1")},
	})
	srvTLS, err := pqtls.ServerConfig(pqtls.Files{Cert: cert, Key: key}, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	p := &tamperProxy{}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			if pr.In.Method != http.MethodPost || !strings.HasPrefix(pr.In.URL.Path, "/rec/") {
				return
			}
			p.rewrite(pr.Out.Header)
		},
		Transport:     &http.Transport{TLSClientConfig: upstream},
		FlushInterval: -1,
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(e.t.Context(), "tcp", strings.TrimPrefix(e.proxyURL, "https://"))
	if err != nil {
		e.t.Fatal(err)
	}
	p.srv = &http.Server{Handler: rp, TLSConfig: srvTLS, ReadHeaderTimeout: 10 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- p.srv.ServeTLS(ln, "", "") }()
	e.t.Cleanup(func() {
		if cerr := p.srv.Close(); cerr != nil {
			e.t.Error(cerr)
		}
		if serr := <-serveErr; !errors.Is(serr, http.ErrServerClosed) {
			e.t.Error(serr)
		}
	})
	e.proxy = p
}

func (p *tamperProxy) setRule(node, slot string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tamperNode, p.slot = node, slot
}

func (p *tamperProxy) counts() (tampered, passed int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tampered, p.passed
}

func (p *tamperProxy) rewrite(h http.Header) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, _ := base64.StdEncoding.DecodeString(h.Get(api.WebhookHeaderUnlock))
	var uc map[string]any
	if json.Unmarshal(b, &uc) != nil || uc["node"] != p.tamperNode {
		p.passed++
		return
	}
	uc["slotId"] = p.slot
	nb, _ := json.Marshal(uc)
	h.Set(api.WebhookHeaderUnlock, base64.StdEncoding.EncodeToString(nb))
	p.tampered++
}

func (e *mastersEnv) checkLogs(names ...string) {
	e.t.Helper()
	for _, name := range names {
		for i := 1; i <= e.runs[name]; i++ {
			p := e.path(fmt.Sprintf("logs/%s-%d.log", name, i))
			b, err := readIn(filepath.Dir(p), filepath.Base(p))
			if err != nil {
				e.t.Fatal(err)
			}
			for _, l := range strings.Split(string(b), "\n") {
				if strings.Contains(l, "level=ERROR") {
					e.t.Errorf("%s: %s", p, l)
				}
			}
		}
	}
}
