package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

const (
	binEnv      = "KANEBITSU_E2E_BIN"
	etcdVersion = "3.7.5"
	kubeVersion = "v1.38.0"

	cluster   = "e2e"
	nodeName  = "m1"
	provider  = "kanebitsu"
	kmsPrefix = "k8s:enc:kms:v2:" + provider + ":"
	adminCN   = "e2e-admin"
	apiToken  = "e2e-token"
	signerID  = "alice"
)

type binaries struct {
	etcd, apiserver, kms, cli string
}

var built struct {
	once sync.Once
	dir  string
	err  error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if built.dir != "" {
		if err := os.RemoveAll(built.dir); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
	os.Exit(code)
}

// requireBinaries skips unless KANEBITSU_E2E_BIN names the directory with
// etcd and kube-apiserver, and builds kanebitsu-kms and kanebitsu from
// this workspace with the Makefile's flags.
func requireBinaries(t *testing.T) binaries {
	t.Helper()
	dir := os.Getenv(binEnv)
	if dir == "" {
		t.Skip(binEnv + " is not set; see docs/e2e.md")
	}
	b := binaries{etcd: filepath.Join(dir, "etcd"), apiserver: filepath.Join(dir, "kube-apiserver")}
	for _, p := range []string{b.etcd, b.apiserver} {
		if fi, err := os.Stat(p); err != nil || fi.Mode()&0o111 == 0 {
			t.Fatalf("%s: missing or not executable (%v); see docs/e2e.md", p, err)
		}
	}
	built.once.Do(func() {
		built.dir, built.err = os.MkdirTemp("", "kbe2e-bin")
		if built.err != nil {
			return
		}
		root, err := filepath.Abs("..")
		if err != nil {
			built.err = err
			return
		}
		cmd := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-buildmode=pie", "-ldflags", "-s -w", //nolint:gosec // the e2e harness builds the binaries under test
			"-o", built.dir+string(filepath.Separator), "./kmsplugin/cmd/kanebitsu-kms", "./cli/cmd/kanebitsu")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			built.err = fmt.Errorf("go build: %w\n%s", err, out)
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
	b.kms = filepath.Join(built.dir, "kanebitsu-kms")
	b.cli = filepath.Join(built.dir, "kanebitsu")
	for name, p := range map[string]string{"etcd": b.etcd, "kube-apiserver": b.apiserver} {
		out, _ := exec.CommandContext(t.Context(), p, "--version").CombinedOutput() //nolint:gosec // the e2e harness logs the etcd and kube-apiserver versions
		t.Logf("%s: %s", name, strings.Join(strings.Fields(firstLine(string(out))), " "))
	}
	return b
}

func readIn(dir, name string) (b []byte, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.ReadFile(name)
}

func createIn(dir, name string) (f *os.File, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.Create(name)
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

type proc struct {
	name    string
	cmd     *exec.Cmd
	logPath string
	done    chan struct{}
	err     error
}

func (p *proc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// stop sends SIGTERM to the process group and waits for the exit.
func (p *proc) stop(t *testing.T) error {
	if p.exited() {
		return p.err
	}
	if kerr := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM); kerr != nil {
		t.Fatal(kerr)
	}
	select {
	case <-p.done:
	case <-time.After(30 * time.Second):
		if kerr := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL); kerr != nil {
			t.Fatal(kerr)
		}
		<-p.done
		t.Errorf("%s did not stop within 30s of SIGTERM", p.name)
	}
	return p.err
}

func (p *proc) checkStop(t *testing.T) {
	err := p.stop(t)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() && ws.Signal() == syscall.SIGTERM {
			return
		}
	}
	if err != nil {
		t.Errorf("%s exited with %v; log tail:\n%s", p.name, err, p.tail(20))
	}
}

func (p *proc) tail(n int) string {
	b, _ := os.ReadFile(p.logPath)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

type harness struct {
	t   *testing.T
	b   binaries
	dir string
	env []string

	caPEM, caKeyPEM []byte
	caFile          string
	adminCert       string
	adminKey        string

	etcdCA, etcdClientCert, etcdClientKey string
	etcdURL                               string
	etcdClient                            *http.Client

	apiURL     string
	apiClient  *http.Client
	kubeconfig string

	peerURL   string
	kmsSock   string
	adminSock string
	kmsYAML   string
	cliYAML   string
	ageFirst  struct{ identity, recipient string }
	agePQ     struct{ identity, recipient string }

	etcd, kms, api *proc
	runs           map[string]int
	etcdPorts      [2]int
	apiPort        int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	b := requireBinaries(t)
	dir, err := os.MkdirTemp("", "kbe2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("logs and state kept in %s", dir)
			return
		}
		if ferr := os.RemoveAll(dir); ferr != nil {
			t.Error(ferr)
		}
	})
	h := &harness{t: t, b: b, dir: dir, runs: map[string]int{}}
	for _, d := range []string{"logs", "pki", "state", "run", "home/.config", "etcd"} {
		if err := os.MkdirAll(h.path(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + h.path("home"),
		"XDG_CONFIG_HOME=" + h.path("home/.config"),
		"TMPDIR=" + os.TempDir(),
		"LANG=C",
		"AWS_CONFIG_FILE=/dev/null",
		"AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		"AWS_EC2_METADATA_DISABLED=true",
	}
	ports := freePorts(t, 4)
	h.etcdPorts = [2]int{ports[0], ports[1]}
	h.apiPort = ports[2]
	h.etcdURL = fmt.Sprintf("https://127.0.0.1:%d", ports[0])
	h.apiURL = fmt.Sprintf("https://127.0.0.1:%d", ports[2])
	h.peerURL = fmt.Sprintf("https://127.0.0.1:%d", ports[3])
	h.kmsSock = h.path("run/kms.sock")
	h.adminSock = h.path("run/admin.sock")

	h.writePKI()
	h.writeAge()
	h.writeSSH()
	h.writeKMSConfig(ports[3])
	h.writeKubeFiles()
	h.writeFile("cli.yaml", mustJSON(t, map[string]any{
		"cluster":          cluster,
		"socket":           h.adminSock,
		"signer":           map[string]any{"id": signerID, "ssh": map[string]any{"keyFile": h.path("alice")}},
		"bootstrapSigners": api.SignerSet{Threshold: 1, Keys: []api.SignerKey{h.signerKey()}},
	}), 0o600)
	h.cliYAML = h.path("cli.yaml")
	return h
}

func (h *harness) path(p string) string { return filepath.Join(h.dir, p) }

func (h *harness) writeFile(name string, b []byte, mode os.FileMode) string {
	h.t.Helper()
	p := h.path(name)
	if err := os.WriteFile(p, b, mode); err != nil {
		h.t.Fatal(err)
	}
	return p
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func freePorts(t *testing.T, n int) []int {
	t.Helper()
	out := make([]int, 0, n)
	lns := make([]net.Listener, 0, n)
	var lc net.ListenConfig
	for range n {
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		lns = append(lns, ln)
		out = append(out, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, ln := range lns {
		if cerr := ln.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}
	return out
}

func (h *harness) issue(name string, req pqtls.Request) (certFile, keyFile string) {
	h.t.Helper()
	req.Validity = 24 * time.Hour
	c, k, err := pqtls.Issue(h.caPEM, h.caKeyPEM, req)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.writeFile("pki/"+name+".crt", c, 0o600), h.writeFile("pki/"+name+".key", k, 0o600)
}

// writePKI issues every kanebitsu certificate with pqtls. etcd gets its own
// ECDSA CA: the official etcd release is built with Go 1.26, whose
// crypto/x509 has no ML-DSA, so it can neither serve nor verify ML-DSA
// certificates.
func (h *harness) writePKI() {
	t := h.t
	var err error
	h.caPEM, h.caKeyPEM, err = pqtls.NewCA("kanebitsu-e2e-ca", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h.caFile = h.writeFile("pki/ca.crt", h.caPEM, 0o600)
	h.adminCert, h.adminKey = h.issue(adminCN, pqtls.Request{CommonName: adminCN, Client: true})

	ec := newECDSACA(t, "e2e-etcd-ca")
	h.etcdCA = h.writeFile("pki/etcd-ca.crt", ec.certPEM, 0o600)
	// etcd's JSON gateway dials etcd's own gRPC port with the server
	// certificate, so with --client-cert-auth that certificate needs
	// clientAuth as well.
	srvCert, srvKey := ec.issue(t, "etcd", true, true)
	h.writeFile("pki/etcd-server.crt", srvCert, 0o600)
	h.writeFile("pki/etcd-server.key", srvKey, 0o600)
	cliCert, cliKey := ec.issue(t, "etcd-client", false, true)
	h.etcdClientCert = h.writeFile("pki/etcd-client.crt", cliCert, 0o600)
	h.etcdClientKey = h.writeFile("pki/etcd-client.key", cliKey, 0o600)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ec.certPEM)
	kp, err := tls.X509KeyPair(cliCert, cliKey)
	if err != nil {
		t.Fatal(err)
	}
	h.etcdClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{kp}},
	}}
}

type ecdsaCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
}

func newECDSACA(t *testing.T, cn string) *ecdsaCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &ecdsaCA{cert: cert, key: key, certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *ecdsaCA) issue(t *testing.T, cn string, server, client bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if server {
		tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.DNSNames = []string{"localhost"}
	}
	if client {
		tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

func (h *harness) writeAge() {
	t := h.t
	first, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	h.ageFirst.identity = h.writeFile("age-first.txt", []byte(first.String()+"\n"), 0o600)
	h.ageFirst.recipient = first.Recipient().String()
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	h.agePQ.identity = h.writeFile("age-pq.txt", []byte(pq.String()+"\n"), 0o600)
	h.agePQ.recipient = pq.Recipient().String()
}

func (h *harness) writeSSH() {
	t := h.t
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, signerID)
	if err != nil {
		t.Fatal(err)
	}
	h.writeFile("alice", pem.EncodeToMemory(block), 0o600)
}

func (h *harness) writeKMSConfig(peerPort int) {
	t := h.t
	certFile, keyFile := h.issue(nodeName, pqtls.Request{
		CommonName: nodeName, Server: true, Client: true,
		IPs: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
	})
	signer := h.signerKey()
	cfg := map[string]any{
		"cluster":          cluster,
		"node":             nodeName,
		"stateDir":         h.path("state"),
		"kmsSocket":        h.kmsSock,
		"kmsAllowUIDs":     []int{os.Getuid()},
		"adminSocket":      h.adminSock,
		"peerListen":       fmt.Sprintf("127.0.0.1:%d", peerPort),
		"tls":              map[string]string{"cert": certFile, "key": keyFile, "ca": h.caFile},
		"adminNames":       []string{adminCN},
		"peerNames":        []string{"m2"},
		"bootstrapSigners": api.SignerSet{Threshold: 1, Keys: []api.SignerKey{signer}},
		"tpm":              map[string]any{"device": h.path("no-tpm")},
		"generationStore":  "file",
	}
	h.kmsYAML = h.writeFile("kms.yaml", mustJSON(t, cfg), 0o600)
}

// signerKey reads alice's public key the way an admin builds a signer set.
func (h *harness) signerKey() api.SignerKey {
	t := h.t
	b, err := os.ReadFile(h.path("alice"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.ParsePrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey())))
	return api.SignerKey{ID: signerID, Type: api.SignerTypeSSH, Public: line}
}

func (h *harness) writeKubeFiles() {
	t := h.t
	saKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(saKey)
	pb, _ := x509.MarshalPKIXPublicKey(&saKey.PublicKey)
	h.writeFile("sa.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600)
	h.writeFile("sa.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pb}), 0o600)
	h.issue("kube-apiserver", pqtls.Request{
		CommonName: "kube-apiserver", Server: true,
		IPs:      []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames: []string{"localhost", "kubernetes", "kubernetes.default", "kubernetes.default.svc"},
	})
	h.writeFile("tokens.csv", []byte(apiToken+",e2e-admin,e2e-admin-uid,\"system:masters\"\n"), 0o600)
	h.writeFile("encryption.yaml", []byte(fmt.Sprintf(`apiVersion: apiserver.config.k8s.io/v1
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
`, provider, h.kmsSock)), 0o600)
	h.kubeconfig = h.writeFile("kubeconfig", []byte(fmt.Sprintf(`apiVersion: v1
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
`, h.apiURL, h.caFile, apiToken)), 0o600)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(h.caPEM)
	h.apiClient = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}
}

func (h *harness) start(name string, args ...string) *proc {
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
	cmd := exec.CommandContext(context.Background(), args[0], args[1:]...) //nolint:gosec // the e2e harness runs etcd, kube-apiserver and the plugins
	cmd.Env = h.env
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

// eventually calls fn until it returns nil or the timeout passes. The
// processes listed in watch must keep running meanwhile.
func (h *harness) eventually(what string, timeout time.Duration, fn func() error, watch ...*proc) {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	var err error
	for {
		if err = fn(); err == nil {
			return
		}
		for _, p := range watch {
			if p != nil && p.exited() {
				h.t.Fatalf("%s: %s exited (%v) while waiting; log tail:\n%s", what, p.name, p.err, p.tail(30))
			}
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("%s: not done after %s: %v", what, timeout, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (h *harness) startEtcd() {
	h.t.Helper()
	peer := fmt.Sprintf("http://127.0.0.1:%d", h.etcdPorts[1])
	h.etcd = h.start("etcd", h.b.etcd,
		"--name", "e2e",
		"--data-dir", h.path("etcd"),
		"--listen-client-urls", h.etcdURL,
		"--advertise-client-urls", h.etcdURL,
		"--listen-peer-urls", peer,
		"--initial-advertise-peer-urls", peer,
		"--initial-cluster", "e2e="+peer,
		"--cert-file", h.path("pki/etcd-server.crt"),
		"--key-file", h.path("pki/etcd-server.key"),
		"--trusted-ca-file", h.etcdCA,
		"--client-cert-auth",
		"--quota-backend-bytes", "536870912",
	)
	h.eventually("etcd health", time.Minute, func() error {
		req, err := http.NewRequestWithContext(h.t.Context(), http.MethodGet, h.etcdURL+"/health", nil)
		if err != nil {
			return err
		}
		resp, err := h.etcdClient.Do(req)
		if err != nil {
			return err
		}
		defer func() {
			if cerr := resp.Body.Close(); cerr != nil {
				h.t.Error(cerr)
			}
		}()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || !bytes.Contains(b, []byte(`"health":"true"`)) {
			return fmt.Errorf("%s %s", resp.Status, b)
		}
		return nil
	}, h.etcd)
}

func (h *harness) startKMS() {
	h.t.Helper()
	h.kms = h.start("kanebitsu-kms", h.b.kms, "--config", h.kmsYAML, "--log-level", "debug")
	h.eventually("plugin admin socket", 30*time.Second, func() error {
		_, err := h.statusErr()
		return err
	}, h.kms)
}

func (h *harness) restartKMS() {
	h.t.Helper()
	if err := h.kms.stop(h.t); err != nil {
		h.t.Fatalf("kanebitsu-kms exited with %v on SIGTERM; log tail:\n%s", err, h.kms.tail(20))
	}
	h.startKMS()
}

func (h *harness) startAPIServer() {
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
		"--encryption-provider-config", h.path("encryption.yaml"),
		"--enable-priority-and-fairness=false",
		"--profiling=false",
		"-v", "2",
	)
	h.eventually("kube-apiserver livez", 2*time.Minute, func() error {
		code, body, err := h.apiDo("GET", "/livez", nil)
		if err != nil {
			return err
		}
		if code != 200 {
			return fmt.Errorf("%d %s", code, body)
		}
		return nil
	}, h.api, h.etcd)
}

func (h *harness) waitAPIReady() {
	h.t.Helper()
	h.eventually("kube-apiserver readyz", 2*time.Minute, func() error {
		code, body, err := h.apiDo("GET", "/readyz?verbose", nil)
		if err != nil {
			return err
		}
		if code != 200 {
			return fmt.Errorf("%d %s", code, failedChecks(body))
		}
		return nil
	}, h.api, h.etcd, h.kms)
}

func failedChecks(body []byte) string {
	var out []string
	for _, l := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(l, "[-]") {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return strings.TrimSpace(string(body))
	}
	return strings.Join(out, "; ")
}

func (h *harness) apiDo(method, path string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(h.t.Context(), method, h.apiURL+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.apiClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, errors.Join(err, resp.Body.Close())
}

// kmsHealth is the apiserver's view of the KMS v2 provider. With only KMS
// v2 providers configured, the apiserver has one check for all of them.
func (h *harness) kmsHealth() (int, string) {
	h.t.Helper()
	code, body, err := h.apiDo("GET", "/healthz/kms-providers", nil)
	if err != nil {
		h.t.Fatalf("healthz: %v", err)
	}
	return code, strings.TrimSpace(string(body))
}

type secret struct {
	Metadata struct {
		Name            string `json:"name"`
		Namespace       string `json:"namespace"`
		ResourceVersion string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Data map[string][]byte `json:"data"`
}

func (h *harness) createNamespace(name string) {
	h.t.Helper()
	code, body, err := h.apiDo("POST", "/api/v1/namespaces", map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]string{"name": name},
	})
	if err != nil || code != 201 {
		h.t.Fatalf("create namespace %s: %d %s %v", name, code, body, err)
	}
}

func (h *harness) createSecret(ns, name, value string) error {
	code, body, err := h.apiDo("POST", "/api/v1/namespaces/"+ns+"/secrets", map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]string{"name": name},
		"data":     map[string][]byte{"value": []byte(value)},
	})
	if err != nil {
		return err
	}
	if code != 201 {
		return fmt.Errorf("create secret %s/%s: %d %s", ns, name, code, body)
	}
	return nil
}

func (h *harness) putSecret(ns, name, value string) error {
	code, body, err := h.apiDo("PUT", "/api/v1/namespaces/"+ns+"/secrets/"+name, map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]string{"name": name, "namespace": ns},
		"data":     map[string][]byte{"value": []byte(value)},
	})
	if err != nil {
		return err
	}
	if code == 404 {
		return h.createSecret(ns, name, value)
	}
	if code != 200 {
		return fmt.Errorf("update secret %s/%s: %d %s", ns, name, code, body)
	}
	return nil
}

func (h *harness) secretValue(ns, name string) (string, error) {
	code, body, err := h.apiDo("GET", "/api/v1/namespaces/"+ns+"/secrets/"+name, nil)
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("get secret %s/%s: %d %s", ns, name, code, body)
	}
	var s secret
	if err := json.Unmarshal(body, &s); err != nil {
		return "", err
	}
	return string(s.Data["value"]), nil
}

func (h *harness) etcdCall(op string, req map[string]string) ([]byte, error) {
	b, _ := json.Marshal(req)
	hreq, err := http.NewRequestWithContext(h.t.Context(), http.MethodPost, h.etcdURL+"/v3/kv/"+op, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := h.etcdClient.Do(hreq)
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(resp.Body)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("etcd %s: %s %s", op, resp.Status, out)
	}
	return out, nil
}

type etcdKV struct {
	Key   []byte `json:"key"`
	Value []byte `json:"value"`
}

func (h *harness) etcdRange(key, end []byte) []etcdKV {
	h.t.Helper()
	req := map[string]string{"key": base64.StdEncoding.EncodeToString(key)}
	if end != nil {
		req["range_end"] = base64.StdEncoding.EncodeToString(end)
	}
	out, err := h.etcdCall("range", req)
	if err != nil {
		h.t.Fatal(err)
	}
	var r struct {
		KVs []etcdKV `json:"kvs"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		h.t.Fatalf("etcd range: %v: %s", err, out)
	}
	return r.KVs
}

func (h *harness) etcdGet(key string) []byte {
	h.t.Helper()
	kvs := h.etcdRange([]byte(key), nil)
	if len(kvs) != 1 {
		h.t.Fatalf("etcd %s: %d values", key, len(kvs))
	}
	return kvs[0].Value
}

func (h *harness) etcdPut(key string, value []byte) {
	h.t.Helper()
	if _, err := h.etcdCall("put", map[string]string{
		"key":   base64.StdEncoding.EncodeToString([]byte(key)),
		"value": base64.StdEncoding.EncodeToString(value),
	}); err != nil {
		h.t.Fatal(err)
	}
}

// storedKeyID checks the KMS v2 prefix with our provider name and reads
// keyID (field 2) of the EncryptedObject protobuf that follows it.
func storedKeyID(value []byte) (string, error) {
	rest, ok := bytes.CutPrefix(value, []byte(kmsPrefix))
	if !ok {
		n := min(len(value), 32)
		return "", fmt.Errorf("value does not start with %q: %q", kmsPrefix, value[:n])
	}
	var keyID string
	for len(rest) > 0 {
		num, typ, n := protowire.ConsumeTag(rest)
		if n < 0 {
			return "", protowire.ParseError(n)
		}
		rest = rest[n:]
		if num == 2 && typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(rest)
			if m < 0 {
				return "", protowire.ParseError(m)
			}
			keyID = string(v)
		}
		m := protowire.ConsumeFieldValue(num, typ, rest)
		if m < 0 {
			return "", protowire.ParseError(m)
		}
		rest = rest[m:]
	}
	if keyID == "" {
		return "", errors.New("EncryptedObject has no keyID")
	}
	return keyID, nil
}

func (h *harness) adminHTTP() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", h.adminSock)
		},
	}}
}

func (h *harness) statusErr() (api.Status, error) {
	var st api.Status
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodGet, "http://localhost"+api.AdminPathStatus, nil)
	if err != nil {
		return st, err
	}
	resp, err := h.adminHTTP().Do(req)
	if err != nil {
		return st, err
	}
	b, err := io.ReadAll(resp.Body)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return st, err
	}
	if resp.StatusCode != 200 {
		return st, fmt.Errorf("status: %s %s", resp.Status, b)
	}
	return st, json.Unmarshal(b, &st)
}

func (h *harness) status() api.Status {
	h.t.Helper()
	st, err := h.statusErr()
	if err != nil {
		h.t.Fatal(err)
	}
	return st
}

func (h *harness) key(id string) api.KeyStatus {
	h.t.Helper()
	for _, k := range h.status().Keys {
		if k.ID == id {
			return k
		}
	}
	h.t.Fatalf("key %s is not in the status", id)
	return api.KeyStatus{}
}

func (h *harness) pendingSlot(keyID, typ string) string {
	h.t.Helper()
	st := h.status()
	for _, p := range st.Pending {
		if p.KeyID == keyID && p.Type == typ {
			return p.SlotID
		}
	}
	h.t.Fatalf("no pending %s slot for key %s: %+v", typ, keyID, st.Pending)
	return ""
}

// cli runs the kanebitsu binary in its own session, so it has no
// controlling terminal and reads passphrases from stdin.
func (h *harness) cli(stdin string, args ...string) (string, error) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	full := append([]string{"--config", h.cliYAML}, args...)
	cmd := exec.CommandContext(ctx, h.b.cli, full...) //nolint:gosec // the e2e harness runs the CLI under test
	cmd.Env = h.env
	cmd.Dir = h.dir
	cmd.Stdin = strings.NewReader(stdin)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.CombinedOutput()
	res := strings.TrimRight(string(out), "\n")
	status := "exit 0"
	if err != nil {
		status = err.Error()
	}
	h.t.Logf("$ kanebitsu %s\n%s\n[%s]", strings.Join(redact(args), " "), indent(res), status)
	return res, err
}

func (h *harness) mustCLI(stdin string, args ...string) string {
	h.t.Helper()
	out, err := h.cli(stdin, args...)
	if err != nil {
		h.t.Fatalf("kanebitsu %s: %v\n%s", strings.Join(redact(args), " "), err, out)
	}
	return out
}

func redact(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if len(a) > 120 {
			a = a[:60] + "..." + a[len(a)-20:]
		}
		out[i] = a
	}
	return out
}

func indent(s string) string {
	var b strings.Builder
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		b.WriteString("    " + sc.Text() + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (h *harness) etcdFlags() []string {
	return []string{"--endpoints", h.etcdURL, "--cacert", h.etcdCA, "--cert", h.etcdClientCert, "--key", h.etcdClientKey}
}

func (h *harness) mtlsFlags() []string {
	return []string{"--master", h.peerURL, "--tls-cert", h.adminCert, "--tls-key", h.adminKey, "--tls-ca", h.caFile}
}
