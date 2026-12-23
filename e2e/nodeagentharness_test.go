package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

const (
	peerIPsEnv   = "KANEBITSU_E2E_PEER_IPS"
	defaultPeers = "192.0.2.11,192.0.2.12"
	agentNS      = "kanebitsu"
	peerService  = "kanebitsu-node-peers"
	peerCN       = "kanebitsu-node"
	roleAnno     = "eks.amazonaws.com/role-arn"
	stsAudience  = "sts.amazonaws.com"
	mountGroup   = 2000
)

// hasSysAdmin reports whether CAP_SYS_ADMIN (bit 21) is in CapEff.
func hasSysAdmin() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && caps&(1<<21) != 0
		}
	}
	return false
}

// requireNodeAgent skips unless KANEBITSU_E2E_BIN is set and the test runs as
// root with CAP_SYS_ADMIN. kanebitsu-node comes from KANEBITSU_E2E_BIN
// when it is there, so a run under test/vm needs no Go toolchain, and is
// built from the workspace otherwise. rbac.yaml comes from the workspace's
// deploy/nodeagent when the test runs in the source tree, and from
// KANEBITSU_E2E_BIN otherwise.
func requireNodeAgent(t *testing.T) (binaries, string, string, []string) {
	t.Helper()
	dir := os.Getenv(binEnv)
	if dir == "" {
		t.Skip(binEnv + " is not set; see docs/e2e.md")
	}
	if os.Geteuid() != 0 || !hasSysAdmin() {
		t.Skip("the node agent mounts tmpfs and uses fanotify permission events, which need root with CAP_SYS_ADMIN")
	}
	b := binaries{etcd: filepath.Join(dir, "etcd"), apiserver: filepath.Join(dir, "kube-apiserver")}
	for _, p := range []string{b.etcd, b.apiserver} {
		if fi, err := os.Stat(p); err != nil || fi.Mode()&0o111 == 0 {
			t.Fatalf("%s: missing or not executable (%v); see docs/e2e.md", p, err)
		}
	}
	node := filepath.Join(dir, "kanebitsu-node")
	if _, err := os.Stat(node); err != nil { //nolint:gosec // a binary in the directory KANEBITSU_E2E_BIN names
		out, err := os.MkdirTemp("", "kbna-bin")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if rerr := os.RemoveAll(out); rerr != nil {
				t.Error(rerr)
			}
		})
		root, _ := filepath.Abs("..")
		node = filepath.Join(out, "kanebitsu-node")
		cmd := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-buildmode=pie", "-ldflags", "-s -w", "-o", node, "./nodeagent/cmd/kanebitsu-node") //nolint:gosec // the e2e harness builds the node agent under test
		cmd.Dir = root
		if o, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build kanebitsu-node: %v\n%s", err, o)
		}
	}
	rbac := ""
	for _, p := range []string{filepath.Join("..", "deploy", "nodeagent", "rbac.yaml"), filepath.Join(dir, "rbac.yaml")} {
		if _, err := os.Stat(p); err == nil { //nolint:gosec // rbac.yaml in the source tree or in KANEBITSU_E2E_BIN
			rbac, _ = filepath.Abs(p)
			break
		}
	}
	if rbac == "" {
		t.Fatalf("rbac.yaml is neither in ../deploy/nodeagent nor in %s; see docs/e2e.md", dir)
	}
	raw := os.Getenv(peerIPsEnv)
	if raw == "" {
		raw = defaultPeers
	}
	ips := strings.Split(raw, ",")
	if len(ips) != 2 {
		t.Fatalf("%s must list two addresses, got %q", peerIPsEnv, raw)
	}
	local := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			local[n.IP.String()] = true
		}
	}
	for _, ip := range ips {
		if !local[ip] {
			t.Fatalf("peer address %s is not on any interface. The agents listen on two non-loopback local addresses, because EndpointSlice validation may refuse loopback ones. The VM runner in test/vm adds %s to lo; elsewhere set %s", ip, defaultPeers, peerIPsEnv)
		}
	}
	return b, node, rbac, ips
}

func (h *harness) startEnv(name string, env []string, args ...string) *proc {
	h.t.Helper()
	h.runs[name]++
	logName := fmt.Sprintf("logs/%s-%d.log", name, h.runs[name])
	logPath := h.path(logName)
	f, err := createIn(h.dir, logName)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			h.t.Error(cerr)
		}
	}()
	cmd := exec.CommandContext(context.Background(), args[0], args[1:]...) //nolint:gosec // the e2e harness runs etcd, kube-apiserver and the node agents
	cmd.Env = env
	cmd.Dir = h.dir
	cmd.Stdout = f
	cmd.Stderr = f
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		h.t.Fatalf("start %s: %v", name, err)
	}
	p := &proc{name: name, cmd: cmd, logPath: logPath, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	h.t.Cleanup(func() { p.checkStop(h.t) })
	return p
}

// startPlainAPIServer is startAPIServer without the KMS encryption config.
func (h *harness) startPlainAPIServer() {
	h.t.Helper()
	h.api = h.start("kube-apiserver", h.b.apiserver,
		"--etcd-servers", h.etcdURL,
		"--etcd-cafile", h.etcdCA,
		"--etcd-certfile", h.etcdClientCert,
		"--etcd-keyfile", h.etcdClientKey,
		"--bind-address", "127.0.0.1",
		"--advertise-address", "127.0.0.1",
		"--endpoint-reconciler-type", "none",
		"--secure-port", fmt.Sprint(h.apiPort),
		"--tls-cert-file", h.path("pki/kube-apiserver.crt"),
		"--tls-private-key-file", h.path("pki/kube-apiserver.key"),
		"--cert-dir", h.path("apiserver-certs"),
		"--token-auth-file", h.path("tokens.csv"),
		"--anonymous-auth=false",
		"--authorization-mode", "RBAC",
		"--service-account-issuer", "https://kubernetes.default.svc.cluster.local",
		"--service-account-key-file", h.path("sa.pub"),
		"--service-account-signing-key-file", h.path("sa.key"),
		"--service-cluster-ip-range", "198.51.100.0/24",
		"--enable-priority-and-fairness=false",
		"--profiling=false",
		"-v", "2",
	)
	h.eventually("kube-apiserver readyz", 2*time.Minute, func() error {
		code, body, err := h.apiDo("GET", "/readyz?verbose", nil)
		if err != nil {
			return err
		}
		if code != 200 {
			return fmt.Errorf("%d %s", code, failedChecks(body))
		}
		return nil
	}, h.api, h.etcd)
}

func (h *harness) mustCreate(path string, obj map[string]any) map[string]any {
	h.t.Helper()
	code, body, err := h.apiDo("POST", path, obj)
	if err != nil || code != 201 {
		h.t.Fatalf("POST %s: %d %s %v", path, code, body, err)
	}
	var out map[string]any
	if err = json.Unmarshal(body, &out); err != nil {
		h.t.Fatalf("POST %s: %v", path, err)
	}
	return out
}

func meta(name, ns string, extra map[string]any) map[string]any {
	m := map[string]any{"name": name}
	if ns != "" {
		m["namespace"] = ns
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

type saToken struct {
	Token               string    `json:"token"`
	ExpirationTimestamp time.Time `json:"expirationTimestamp"`
}

// tokenFor asks the apiserver for a service account token the way kubelet
// does for a CSIDriver tokenRequest. An empty audience gets the apiserver's
// own audience, as a pod's default token does.
func (h *harness) tokenFor(ns, sa, audience string) saToken {
	h.t.Helper()
	spec := map[string]any{"expirationSeconds": 3600}
	if audience != "" {
		spec["audiences"] = []string{audience}
	}
	code, body, err := h.apiDo("POST", "/api/v1/namespaces/"+ns+"/serviceaccounts/"+sa+"/token", map[string]any{
		"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
		"spec": spec,
	})
	if err != nil || code != 201 {
		h.t.Fatalf("token request %s/%s: %d %s %v", ns, sa, code, body, err)
	}
	var tr struct {
		Status saToken `json:"status"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		h.t.Fatal(err)
	}
	return tr.Status
}

// reviewToken is the fake STS's OIDC check: the apiserver's TokenReview
// with the sts.amazonaws.com audience. It returns the subject.
func (h *harness) reviewToken(token string) (string, error) {
	code, body, err := h.apiDo("POST", "/apis/authentication.k8s.io/v1/tokenreviews", map[string]any{
		"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
		"spec": map[string]any{"token": token, "audiences": []string{stsAudience}},
	})
	if err != nil {
		return "", err
	}
	if code != 200 && code != 201 {
		return "", fmt.Errorf("token review: %d %s", code, body)
	}
	var tr struct {
		Status struct {
			Authenticated bool     `json:"authenticated"`
			Audiences     []string `json:"audiences"`
			User          struct {
				Username string `json:"username"`
			} `json:"user"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", err
	}
	if !tr.Status.Authenticated || !contains(tr.Status.Audiences, stsAudience) {
		return "", errNotAuthenticated
	}
	return tr.Status.User.Username, nil
}

// apiRaw sends body as is with the given bearer token and content type.
func (h *harness) apiRaw(method, path, token, contentType string, body []byte) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(h.t.Context(), method, h.apiURL+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := h.apiClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, errors.Join(err, resp.Body.Close())
}

type manifestObject struct {
	Kind, Namespace, Name string
}

func (o manifestObject) String() string {
	if o.Namespace == "" {
		return o.Kind + " " + o.Name
	}
	return o.Kind + " " + o.Namespace + "/" + o.Name
}

var manifestCollections = map[string]struct {
	path       string
	namespaced bool
}{
	"ServiceAccount":     {"/api/v1/namespaces/%s/serviceaccounts", true},
	"Role":               {"/apis/rbac.authorization.k8s.io/v1/namespaces/%s/roles", true},
	"RoleBinding":        {"/apis/rbac.authorization.k8s.io/v1/namespaces/%s/rolebindings", true},
	"ClusterRole":        {"/apis/rbac.authorization.k8s.io/v1/clusterroles", false},
	"ClusterRoleBinding": {"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", false},
}

// applyManifest creates every object in a multi-document YAML file with the
// admin token. The apiserver decodes each document as application/yaml; the
// top-level kind line only picks the collection. Namespaced objects go to ns,
// and the apiserver refuses one whose own namespace differs.
func (h *harness) applyManifest(path, ns string) []manifestObject {
	h.t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		h.t.Fatal(err)
	}
	var docs [][]string
	cur := []string{}
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.TrimRight(l, " \t\r") == "---" {
			docs = append(docs, cur)
			cur = []string{}
			continue
		}
		cur = append(cur, l)
	}
	docs = append(docs, cur)
	var out []manifestObject
	for _, doc := range docs {
		kind := ""
		for _, l := range doc {
			if v, ok := strings.CutPrefix(l, "kind:"); ok {
				kind = strings.TrimSpace(v)
				break
			}
		}
		if kind == "" {
			continue
		}
		c, ok := manifestCollections[kind]
		if !ok {
			h.t.Fatalf("%s: kind %s has no collection in the test", path, kind)
		}
		p := c.path
		if c.namespaced {
			p = fmt.Sprintf(p, ns)
		}
		code, body, err := h.apiRaw("POST", p, apiToken, "application/yaml", []byte(strings.Join(doc, "\n")))
		if err != nil || code != 201 {
			h.t.Fatalf("%s: POST %s %s: %d %s %v", path, kind, p, code, body, err)
		}
		var created struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(body, &created); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, manifestObject{kind, created.Metadata.Namespace, created.Metadata.Name})
	}
	return out
}

func (h *harness) writeTokenKubeconfig(name, user, token string) string {
	h.t.Helper()
	return h.writeFile(name, []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
  - name: e2e
    cluster:
      server: %s
      certificate-authority: %s
users:
  - name: %s
    user:
      token: %s
contexts:
  - name: e2e
    context:
      cluster: e2e
      user: %s
current-context: e2e
`, h.apiURL, h.caFile, user, token, user)), 0o600)
}

func statusMessage(body []byte) string {
	var st struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &st) == nil && st.Message != "" {
		return st.Message
	}
	return firstLine(string(body))
}

type nodeAgent struct {
	name, ip  string
	port      int
	dir       string
	sock      string
	proxy     string
	args      []string
	env       []string
	proc      *proc
	conn      *grpc.ClientConn
	node      csi.NodeClient
	tlsClient *http.Client
}

func (a *nodeAgent) stateDir() string { return filepath.Join(a.dir, "state") }

type agentOpts struct {
	bin, kubeconfig         string
	certFile, keyFile       string
	awsCA                   string
	allowTTL, checkInterval time.Duration
	extra                   []string
}

func (h *harness) newAgent(name, ip string, port int, fake *fakeAWS, o agentOpts) *nodeAgent {
	a := &nodeAgent{name: name, ip: ip, port: port, dir: h.path(name)}
	if err := os.MkdirAll(a.dir, 0o700); err != nil {
		h.t.Fatal(err)
	}
	a.sock = filepath.Join(a.dir, "csi.sock")
	a.proxy = fake.proxy(name)
	a.args = []string{o.bin,
		"-endpoint", "unix://" + a.sock,
		"-node-name", name,
		"-state-dir", a.stateDir(),
		"-kubeconfig", o.kubeconfig,
		"-namespace", agentNS,
		"-peer-service", peerService,
		"-peer-port-name", "peer",
		"-listen", net.JoinHostPort(ip, strconv.Itoa(port)),
		"-tls-cert", o.certFile, "-tls-key", o.keyFile, "-tls-ca", h.caFile,
		"-default-region", fake.region,
		"-allow-ttl", o.allowTTL.String(),
		"-check-interval", o.checkInterval.String(),
		"-start-timeout", "10s",
		"-snapshot-timeout", "3s",
		"-log-level", "debug",
	}
	a.args = append(a.args, o.extra...)
	a.env = append(append([]string{}, h.env...),
		"HTTPS_PROXY=http://"+a.proxy,
		"NO_PROXY=127.0.0.1,localhost,192.0.2.0/24",
		"SSL_CERT_FILE="+o.awsCA,
	)
	return a
}

func (h *harness) startAgent(a *nodeAgent) {
	h.t.Helper()
	a.proc = h.startEnv(a.name, a.env, a.args...)
	conn, err := grpc.NewClient("unix://"+a.sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		h.t.Fatal(err)
	}
	a.conn = conn
	a.node = csi.NewNodeClient(conn)
	id := csi.NewIdentityClient(conn)
	h.eventually(a.name+" CSI probe", time.Minute, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		r, err := id.Probe(ctx, &csi.ProbeRequest{})
		if err != nil {
			return err
		}
		if !r.GetReady().GetValue() {
			return fmt.Errorf("not ready")
		}
		return nil
	}, a.proc)
}

func (h *harness) stopAgent(a *nodeAgent) error {
	return errors.Join(a.conn.Close(), a.proc.stop(h.t))
}

type peerEntry struct {
	ID          string    `json:"id"`
	Value       []byte    `json:"value"`
	VersionID   string    `json:"versionId"`
	ObservedAt  time.Time `json:"observedAt"`
	ConfirmedAt time.Time `json:"confirmedAt"`
	Pending     bool      `json:"pending"`
	LimitUntil  time.Time `json:"limitUntil"`
}

type peerDecision struct {
	ServiceAccount string    `json:"serviceAccount"`
	Principal      string    `json:"principal"`
	ID             string    `json:"id"`
	PodUID         string    `json:"podUid"`
	At             time.Time `json:"at"`
}

type peerSnapshot struct {
	Entries   []peerEntry    `json:"entries"`
	Decisions []peerDecision `json:"decisions"`
}

func (s peerSnapshot) entry(id string) (peerEntry, bool) {
	for _, e := range s.Entries {
		if e.ID == id {
			return e, true
		}
	}
	return peerEntry{}, false
}

func (h *harness) peerClient(certFile, keyFile string) *http.Client {
	cfg, err := pqtls.ClientConfig(pqtls.Files{Cert: certFile, Key: keyFile, CA: h.caFile}, "")
	if err != nil {
		h.t.Fatal(err)
	}
	cfg.InsecureSkipVerify = true //nolint:gosec // the test observer dials agents by IP, which their peer certificates do not name
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

// snapshot reads an agent's state through the peer API with a peer
// certificate, as another node would.
func (h *harness) snapshot(a *nodeAgent) (peerSnapshot, error) {
	var s peerSnapshot
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodGet, "https://"+net.JoinHostPort(a.ip, strconv.Itoa(a.port))+"/v1/snapshot", nil)
	if err != nil {
		return s, err
	}
	resp, err := a.tlsClient.Do(req)
	if err != nil {
		return s, err
	}
	if resp.StatusCode != 200 {
		return s, errors.Join(fmt.Errorf("snapshot: %s", resp.Status), resp.Body.Close())
	}
	return s, errors.Join(json.NewDecoder(resp.Body).Decode(&s), resp.Body.Close())
}

func (h *harness) postUpdate(a *nodeAgent, u any) {
	h.t.Helper()
	b, _ := json.Marshal(u)
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodPost, "https://"+net.JoinHostPort(a.ip, strconv.Itoa(a.port))+"/v1/update", strings.NewReader(string(b)))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.tlsClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		h.t.Fatal(err)
	}
	if resp.StatusCode/100 != 2 {
		h.t.Fatalf("peer update: %s", resp.Status)
	}
}

type testPod struct {
	name, ns, sa, uid string
	agent             *nodeAgent
	volID, target     string
	refs              []api.SecretRef
	lastOpen          time.Time
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (h *harness) newPod(name, ns, sa string, a *nodeAgent, refs []api.SecretRef) *testPod {
	uid := randHex(4) + "-" + randHex(2) + "-" + randHex(2) + "-" + randHex(2) + "-" + randHex(6)
	p := &testPod{name: name, ns: ns, sa: sa, uid: uid, agent: a, refs: refs, volID: "csi-" + randHex(16)}
	p.target = h.path(filepath.Join("kubelet/pods", uid, "volumes/kubernetes.io~csi/secrets/mount"))
	return p
}

func (h *harness) publishRequest(p *testPod) *csi.NodePublishVolumeRequest {
	sts := h.tokenFor(p.ns, p.sa, stsAudience)
	azure := h.tokenFor(p.ns, p.sa, "api://AzureADTokenExchange")
	tokens, _ := json.Marshal(map[string]saToken{stsAudience: sts, "api://AzureADTokenExchange": azure})
	refs, _ := json.Marshal(p.refs)
	return &csi.NodePublishVolumeRequest{
		VolumeId:   p.volID,
		TargetPath: p.target,
		Readonly:   true,
		VolumeCapability: &csi.VolumeCapability{
			AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{VolumeMountGroup: strconv.Itoa(mountGroup)}},
			AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER},
		},
		VolumeContext: map[string]string{
			"csi.storage.k8s.io/pod.name":            p.name,
			"csi.storage.k8s.io/pod.namespace":       p.ns,
			"csi.storage.k8s.io/pod.uid":             p.uid,
			"csi.storage.k8s.io/serviceAccount.name": p.sa,
			"csi.storage.k8s.io/ephemeral":           "true",
			"secrets":                                string(refs),
			"region":                                 "us-east-1",
		},
		Secrets: map[string]string{"csi.storage.k8s.io/serviceAccount.tokens": string(tokens)},
	}
}

func (h *harness) publish(p *testPod) error {
	req := h.publishRequest(p)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := p.agent.node.NodePublishVolume(ctx, req)
	return err
}

func (h *harness) unpublish(p *testPod) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := p.agent.node.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: p.volID, TargetPath: p.target})
	return err
}

// open reads a secret file through the pod's target path, the way an app
// re-reads it. It waits until more than the agent's 1 second repeat window
// has passed since this pod's previous open, so every call is a separate
// read for the reload rules.
func (h *harness) open(p *testPod, file string) string {
	h.t.Helper()
	if wait := time.Until(p.lastOpen.Add(1300 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := readIn(p.target, file)
		ch <- res{b, err}
	}()
	select {
	case r := <-ch:
		p.lastOpen = time.Now()
		if r.err != nil {
			h.t.Fatalf("read %s of %s: %v", file, p.name, r.err)
		}
		return string(r.b)
	case <-time.After(30 * time.Second):
		h.t.Fatalf("open of %s in %s did not return within 30s; the agent never answered the permission event", file, p.name)
	}
	return ""
}

// mountsUnder lists mount points at or below dir.
func mountsUnder(dir string) []string {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return []string{"mountinfo: " + err.Error()}
	}
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) > 4 {
			mp := unescapeOctal(fs[4])
			if mp == dir || strings.HasPrefix(mp, dir+"/") {
				out = append(out, mp)
			}
		}
	}
	if err = f.Close(); err != nil {
		out = append(out, "mountinfo: "+err.Error())
	}
	return out
}

func unescapeOctal(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// releaseMounts detaches whatever a failed run left under dir, deepest
// first, so the temp dir can be removed.
func releaseMounts(dir string) error {
	m := mountsUnder(dir)
	var errs []error
	for i := len(m) - 1; i >= 0; i-- {
		if err := syscall.Unmount(m[i], syscall.MNT_DETACH); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOENT) {
			errs = append(errs, fmt.Errorf("unmount %s: %w", m[i], err))
		}
	}
	return errors.Join(errs...)
}

func logLines(path, needle string) []string {
	b, _ := readIn(filepath.Dir(path), filepath.Base(path))
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, needle) {
			out = append(out, l)
		}
	}
	return out
}

func certPair(t *testing.T, certPEM, keyPEM []byte) tls.Certificate {
	kp, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return kp
}
