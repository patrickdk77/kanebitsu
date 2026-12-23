package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

const (
	appRole        = "arn:aws:iam::111122223333:role/team-a-app"
	batchRole      = "arn:aws:iam::111122223333:role/team-a-batch"
	secretID       = "team-a/db-password" //nolint:gosec // a test secret name, not a credential
	allowTTL       = 25 * time.Second
	checkIntv      = 10 * time.Second
	perPodAllowTTL = time.Minute
	secretFn       = "db-password"
)

func (ca *ecdsaCA) issueNames(t *testing.T, dns ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dns[0]},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

type delta struct {
	before map[callKey]int
}

// agentCluster is one node agent cluster: etcd, kube-apiserver, the fake
// AWS and two agents, node-a and node-b, that reach the apiserver as the
// ServiceAccount from deploy/nodeagent/rbac.yaml.
type agentCluster struct {
	t       *testing.T
	h       *harness
	fake    *fakeAWS
	A, B    *nodeAgent
	region  string
	v1      string
	results map[string]string
	order   []string
}

func startAgentCluster(t *testing.T, allowTTL, checkInterval time.Duration, agentArgs ...string) *agentCluster {
	t.Helper()
	b, nodeBin, rbacPath, ips := requireNodeAgent(t)
	dir, err := os.MkdirTemp("", "kbna")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		left := mountsUnder(dir)
		if rerr := releaseMounts(dir); rerr != nil {
			t.Error(rerr)
		}
		if len(left) > 0 {
			t.Errorf("mounts left under %s: %v", dir, left)
		}
		if t.Failed() {
			t.Logf("logs and state kept in %s", dir)
			return
		}
		if ferr := os.RemoveAll(dir); ferr != nil {
			t.Error(ferr)
		}
	})
	e := &agentCluster{t: t, results: map[string]string{}}
	t.Cleanup(e.report)
	h := &harness{t: t, b: b, dir: dir, runs: map[string]int{}}
	e.h = h
	for _, d := range []string{"logs", "pki", "home/.config", "etcd", "kubelet"} {
		if err := os.MkdirAll(h.path(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + h.path("home"),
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
	peerPort := ports[3]
	h.writePKI()
	h.writeKubeFiles()
	h.startEtcd()
	h.startPlainAPIServer()

	awsCA := newECDSACA(t, "e2e-fake-aws-ca")
	awsCAFile := h.writeFile("pki/fake-aws-ca.crt", awsCA.certPEM, 0o600)
	e.region = "us-east-1"
	c, k := awsCA.issueNames(t, "sts."+e.region+".amazonaws.com", "secretsmanager."+e.region+".amazonaws.com")
	fake := newFakeAWS(t, e.region, certPair(t, c, k), h.reviewToken)
	e.fake = fake
	fake.addRole(appRole, "system:serviceaccount:team-a:app")
	fake.addRole(batchRole, "system:serviceaccount:team-a:batch")
	e.v1 = fake.addSecret(secretID, "value-1", appRole, batchRole)

	for _, ns := range []string{agentNS, "team-a"} {
		h.mustCreate("/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": meta(ns, "", nil)})
	}
	for sa, role := range map[string]string{"app": appRole, "batch": batchRole} {
		h.mustCreate("/api/v1/namespaces/team-a/serviceaccounts", map[string]any{
			"apiVersion": "v1", "kind": "ServiceAccount",
			"metadata": meta(sa, "team-a", map[string]any{"annotations": map[string]string{roleAnno: role}}),
		})
	}
	h.mustCreate("/api/v1/namespaces/"+agentNS+"/services", map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": meta(peerService, agentNS, nil),
		"spec": map[string]any{"clusterIP": "None", "selector": map[string]string{"app": "kanebitsu-node"},
			"ports": []map[string]any{{"name": "peer", "port": peerPort, "protocol": "TCP"}}},
	})
	tru := true
	h.mustCreate("/apis/discovery.k8s.io/v1/namespaces/"+agentNS+"/endpointslices", map[string]any{
		"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
		"metadata":    meta(peerService+"-e2e", agentNS, map[string]any{"labels": map[string]string{"kubernetes.io/service-name": peerService}}),
		"addressType": "IPv4",
		"ports":       []map[string]any{{"name": "peer", "port": peerPort, "protocol": "TCP"}},
		"endpoints": []map[string]any{
			{"addresses": []string{ips[0]}, "nodeName": "node-a", "conditions": map[string]any{"ready": tru}},
			{"addresses": []string{ips[1]}, "nodeName": "node-b", "conditions": map[string]any{"ready": tru}},
		},
	})
	kubeconfig := e.agentKubeconfig(rbacPath)

	peerCert, peerKey := h.issue(peerCN, pqtls.Request{CommonName: peerCN, Server: true, Client: true})
	o := agentOpts{bin: nodeBin, kubeconfig: kubeconfig, certFile: peerCert, keyFile: peerKey, awsCA: awsCAFile,
		allowTTL: allowTTL, checkInterval: checkInterval, extra: agentArgs}
	e.A = h.newAgent("node-a", ips[0], peerPort, fake, o)
	e.B = h.newAgent("node-b", ips[1], peerPort, fake, o)
	observer := h.peerClient(peerCert, peerKey)
	e.A.tlsClient, e.B.tlsClient = observer, observer
	h.startAgent(e.A)
	h.startAgent(e.B)
	t.Logf("agents up: node-a %s:%d, node-b %s:%d, extra flags %v", e.A.ip, e.A.port, e.B.ip, e.B.port, agentArgs)
	return e
}

// agentKubeconfig applies rbac.yaml, mints a token for its ServiceAccount
// with TokenRequest and writes a kubeconfig that carries it.
func (e *agentCluster) agentKubeconfig(rbacPath string) string {
	h := e.h
	raw, err := os.ReadFile(filepath.Clean(rbacPath))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Logf("rbac.yaml: %s, sha256 %x", rbacPath, sha256.Sum256(raw))
	objs := h.applyManifest(rbacPath, agentNS)
	var sas []manifestObject
	for _, o := range objs {
		if o.Kind == "ServiceAccount" {
			sas = append(sas, o)
		}
	}
	if len(sas) != 1 {
		e.t.Fatalf("%s: want one ServiceAccount, applied %v", rbacPath, objs)
	}
	sa := sas[0]
	user := "system:serviceaccount:" + sa.Namespace + ":" + sa.Name
	tok := h.tokenFor(sa.Namespace, sa.Name, "")
	h.eventually("RBAC from rbac.yaml in effect for "+user, 30*time.Second, func() error {
		for _, p := range []string{
			"/api/v1/namespaces/team-a/serviceaccounts/app",
			"/apis/discovery.k8s.io/v1/namespaces/" + agentNS + "/endpointslices?labelSelector=" + url.QueryEscape("kubernetes.io/service-name="+peerService),
		} {
			code, body, apiErr := h.apiRaw("GET", p, tok.Token, "", nil)
			if apiErr != nil {
				return apiErr
			}
			if code != 200 {
				return fmt.Errorf("GET %s: %d %s", p, code, statusMessage(body))
			}
		}
		return nil
	}, h.api)
	code, body, err := h.apiRaw("GET", "/api/v1/namespaces/"+agentNS+"/secrets", tok.Token, "", nil)
	msg := statusMessage(body)
	e.check("agents use a token for the rbac.yaml ServiceAccount, which the apiserver refuses outside rbac.yaml",
		err == nil && code == 403 && strings.Contains(msg, "forbidden") && strings.Contains(msg, `"`+user+`"`),
		"applied %v; listing Secrets with the agent token: %d %q %v", objs, code, msg, err)
	return h.writeTokenKubeconfig("agent.kubeconfig", sa.Name, tok.Token)
}

func (e *agentCluster) mark() delta { return delta{e.fake.snapshotCounts()} }

// since counts calls after d; an empty field matches any value.
func (e *agentCluster) since(d delta, agent, role, action, result string) int {
	n := e.fake.count(agent, role, action, result)
	for k, v := range d.before {
		if (agent == "" || k.Agent == agent) && (role == "" || k.Role == role) && (action == "" || k.Action == action) && (result == "" || k.Result == result) {
			n -= v
		}
	}
	return n
}

func (e *agentCluster) check(name string, ok bool, detail string, args ...any) {
	e.t.Helper()
	msg := fmt.Sprintf(detail, args...)
	e.order = append(e.order, name)
	if ok {
		e.results[name] = "PASS " + msg
		e.t.Logf("PASS %s: %s", name, msg)
	} else {
		e.results[name] = "FAIL " + msg
		e.t.Errorf("FAIL %s: %s", name, msg)
	}
}

func (e *agentCluster) report() {
	if e.fake != nil {
		e.t.Logf("fake AWS calls (agent role action result count):\n%s", e.fake.table())
	}
	for _, n := range e.order {
		e.t.Logf("RESULT %s: %s", n, e.results[n])
	}
}

func (e *agentCluster) read(p *testPod) string { return e.h.open(p, secretFn) }

func (e *agentCluster) waitPeer(a *nodeAgent, version string) {
	e.t.Helper()
	e.h.eventually(a.name+" has version "+version, 10*time.Second, func() error {
		s, err := e.h.snapshot(a)
		if err != nil {
			return err
		}
		if en, ok := s.entry(secretID); !ok || en.VersionID != version {
			return fmt.Errorf("entry %+v", en)
		}
		return nil
	}, a.proc)
}

// leftovers lists mounts, state files, staging dirs and targets that remain
// after the pods were unpublished.
func (e *agentCluster) leftovers(pods ...*testPod) []string {
	var out []string
	for _, a := range []*nodeAgent{e.A, e.B} {
		out = append(out, mountsUnder(a.dir)...)
		vols, _ := os.ReadDir(filepath.Join(a.stateDir(), "volumes"))
		for _, v := range vols {
			out = append(out, a.name+" state "+v.Name())
		}
		ms, _ := os.ReadDir(filepath.Join(a.stateDir(), "mounts"))
		for _, m := range ms {
			out = append(out, a.name+" staging "+m.Name())
		}
	}
	for _, p := range pods {
		out = append(out, mountsUnder(p.target)...)
		if _, err := os.Stat(p.target); err == nil {
			out = append(out, "target "+p.target)
		}
	}
	return out
}

// finish checks the hosts the agents called, stops both agents and reads
// every log they wrote.
func (e *agentCluster) finish() {
	e.t.Helper()
	fake := e.fake
	hosts, refused := fake.hostList()
	hostsOK := true
	for hname := range hosts {
		if hname != fake.stsHost && hname != fake.smHost {
			hostsOK = false
		}
	}
	e.check("only the regional STS and Secrets Manager hosts were called, nothing refused", hostsOK && len(refused) == 0 && fake.count("", "", "", "unexpected") == 0 && fake.count("", "", "", "badtoken") == 0,
		"hosts %v refused %v", hosts, refused)
	var apiLines []string
	logs := 0
	for _, a := range []*nodeAgent{e.A, e.B} {
		err := e.h.stopAgent(a)
		var errLines []string
		for i := 1; i <= e.h.runs[a.name]; i++ {
			p := e.h.path(fmt.Sprintf("logs/%s-%d.log", a.name, i))
			errLines = append(errLines, logLines(p, `"level":"ERROR"`)...)
			b, rerr := readIn(filepath.Dir(p), filepath.Base(p))
			if rerr != nil {
				e.t.Error(rerr)
			}
			for _, l := range strings.Split(string(b), "\n") {
				if strings.Contains(strings.ToLower(l), "forbidden") || strings.Contains(l, "endpointslice cache did not sync") {
					apiLines = append(apiLines, l)
				}
			}
			logs++
		}
		e.check(a.name+" exits 0 and logs no ERROR", err == nil && len(errLines) == 0, "exit %v, ERROR lines %v", err, errLines)
	}
	e.check("no agent log has a forbidden API call or an unsynced peer list", len(apiLines) == 0,
		"%d agent logs, matching lines %v", logs, apiLines)
}

// TestNodeAgent runs two kanebitsu-node agents against a real
// apiserver and a fake AWS, and drives their CSI sockets like kubelet.
func TestNodeAgent(t *testing.T) {
	ac := startAgentCluster(t, allowTTL, checkIntv)
	h, fake, A, B, v1, region := ac.h, ac.fake, ac.A, ac.B, ac.v1, ac.region
	mark, since := ac.mark, ac.since
	check := func(name string, ok bool, detail string, args ...any) {
		t.Helper()
		ac.check(name, ok, detail, args...)
	}
	waitPeer := func(a *nodeAgent, version string) {
		t.Helper()
		ac.waitPeer(a, version)
	}

	refs := []api.SecretRef{{ID: secretID, File: secretFn}}
	read := ac.read

	// 1. Cold mount: three pods on node-a at once, one fetch.
	a1 := h.newPod("app-a1", "team-a", "app", A, refs)
	a2 := h.newPod("app-a2", "team-a", "app", A, refs)
	a3 := h.newPod("app-a3", "team-a", "app", A, refs)
	fake.setHoldGet(1500 * time.Millisecond)
	d := mark()
	var wg sync.WaitGroup
	errs := make([]error, 3)
	took := make([]time.Duration, 3)
	for i, p := range []*testPod{a1, a2, a3} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			errs[i] = h.publish(p)
			took[i] = time.Since(start)
		}()
	}
	wg.Wait()
	fake.setHoldGet(0)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("publish %d on node-a: %v\nnode-a log tail:\n%s", i, err, A.proc.tail(20))
		}
	}
	gets, stsCalls := since(d, "", "", "GetSecretValue", ""), since(d, "", "", "AssumeRoleWithWebIdentity", "")
	joined := took[0] > time.Second && took[1] > time.Second && took[2] > time.Second
	check("cold mount of 3 pods costs one fetch", gets == 1 && stsCalls == 1 && joined,
		"GetSecretValue=%d AssumeRoleWithWebIdentity=%d, publish times %v (each over 1s means all three waited on the one held fetch)", gets, stsCalls, took)

	d = mark()
	got := read(a1)
	var mode os.FileMode
	if fi, err := os.Stat(filepath.Join(a1.target, secretFn)); err == nil {
		mode = fi.Mode().Perm()
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(a1.target, secretFn), &st); err != nil {
		t.Error(err)
	}
	var sfs syscall.Statfs_t
	if err := syscall.Statfs(a1.target, &sfs); err != nil {
		t.Error(err)
	}
	check("file holds the value and first open makes no call", got == "value-1" && since(d, "", "", "", "") == 0,
		"read %q, calls %d", got, since(d, "", "", "", ""))
	check("file mode, group and read-only bind", mode == 0o440 && st.Gid == mountGroup && sfs.Flags&1 != 0,
		"mode %v gid %d statfs flags %#x", mode, st.Gid, sfs.Flags)
	read(a2)
	read(a3)

	// 2. Peer sharing: a pod on node-b mounts from the shared map.
	waitPeer(B, v1)
	b1 := h.newPod("app-b1", "team-a", "app", B, refs)
	d = mark()
	if err := h.publish(b1); err != nil {
		t.Fatalf("publish b1: %v", err)
	}
	got = read(b1)
	check("peer sharing: node-b mounts with no cloud call", got == "value-1" && since(d, "node-b", "", "", "") == 0 && since(d, "", "", "", "") == 0,
		"read %q, node-b calls %d, all calls %d", got, since(d, "node-b", "", "", ""), since(d, "", "", "", ""))

	// 3. Reload rules before a rotation, and the CheckInterval limit.
	d = mark()
	got = read(a1)
	check("attempt 1 is served from the map without a call", got == "value-1" && since(d, "", "", "", "") == 0, "read %q, calls %d", got, since(d, "", "", "", ""))
	d = mark()
	read(a1)
	firstCheck := time.Now()
	check("attempt 2 checks AWS with DescribeSecret", since(d, "node-a", appRole, "DescribeSecret", "ok") == 1 && since(d, "", "", "GetSecretValue", "") == 0,
		"DescribeSecret=%d GetSecretValue=%d", since(d, "node-a", appRole, "DescribeSecret", "ok"), since(d, "", "", "GetSecretValue", ""))
	d = mark()
	opens := 0
	for time.Since(firstCheck) < checkIntv-2*time.Second {
		read(a1)
		read(b1)
		opens += 2
	}
	check("CheckInterval limit holds on both nodes", since(d, "", "", "", "") == 0 && opens >= 6,
		"%d reloads within %v of the check, calls %d", opens, checkIntv, since(d, "", "", "", ""))
	time.Sleep(time.Until(firstCheck.Add(checkIntv + 500*time.Millisecond)))
	d = mark()
	read(a1)
	afterLimit := time.Now()
	check("a reload after CheckInterval checks again", since(d, "node-a", appRole, "DescribeSecret", "ok") == 1, "DescribeSecret=%d", since(d, "node-a", appRole, "DescribeSecret", "ok"))

	// 4. Rotation: AWSPENDING, then AWSCURRENT.
	v2 := fake.putPending(secretID, "value-2")
	time.Sleep(time.Until(afterLimit.Add(checkIntv + 500*time.Millisecond)))
	d = mark()
	got = read(a1)
	check("check during rotation sees AWSPENDING and keeps the value", got == "value-1" && since(d, "node-a", appRole, "DescribeSecret", "ok") == 1 && since(d, "", "", "GetSecretValue", "") == 0,
		"read %q DescribeSecret=%d GetSecretValue=%d", got, since(d, "node-a", appRole, "DescribeSecret", "ok"), since(d, "", "", "GetSecretValue", ""))
	s, _ := h.snapshot(A)
	e, _ := s.entry(secretID)
	check("entry is pending on node-a", e.Pending, "entry pending=%v limitUntil=%v", e.Pending, e.LimitUntil)
	d = mark()
	got = read(a1)
	check("pending: next reload 1.3s later checks again, inside CheckInterval", got == "value-1" && since(d, "node-a", appRole, "DescribeSecret", "ok") == 1,
		"read %q DescribeSecret=%d", got, since(d, "node-a", appRole, "DescribeSecret", "ok"))

	now := time.Now()
	h.postUpdate(A, map[string]any{"confirmations": []map[string]any{{
		"provider": "aws", "region": region, "account": "111122223333", "id": secretID,
		"confirmedAt": now, "pending": true, "limitUntil": now.Add(checkIntv),
	}}})
	s, _ = h.snapshot(A)
	e, _ = s.entry(secretID)
	d = mark()
	read(a1)
	check("rule 3: a confirmation after the previous read skips the check", since(d, "", "", "", "") == 0 && e.Pending && e.LimitUntil.After(time.Now()),
		"calls %d; injected peer confirmation left pending=%v limitUntil in %v", since(d, "", "", "", ""), e.Pending, time.Until(e.LimitUntil).Round(time.Second))
	d = mark()
	read(a1)
	check("pending ignores a limitUntil in the future", since(d, "node-a", appRole, "DescribeSecret", "ok") == 1,
		"DescribeSecret=%d with limitUntil %v ahead", since(d, "node-a", appRole, "DescribeSecret", "ok"), time.Until(e.LimitUntil).Round(time.Second))

	fake.promote(secretID, v2)
	d = mark()
	got = read(a1)
	check("AWSCURRENT moved: the reload fetches and rewrites before the open returns", got == "value-2" &&
		since(d, "node-a", appRole, "DescribeSecret", "ok") == 1 && since(d, "node-a", appRole, "GetSecretValue", "ok") == 1,
		"read %q DescribeSecret=%d GetSecretValue=%d", got, since(d, "node-a", appRole, "DescribeSecret", "ok"), since(d, "node-a", appRole, "GetSecretValue", "ok"))
	waitPeer(B, v2)
	d = mark()
	got = read(b1)
	gotA2, gotA3 := read(a2), read(a3)
	check("new value reaches node-b's pod and the other node-a pods with no call", got == "value-2" && gotA2 == "value-2" && gotA3 == "value-2" && since(d, "", "", "", "") == 0,
		"b1 %q a2 %q a3 %q, calls %d", got, gotA2, gotA3, since(d, "", "", "", ""))
	lastVersionCheck := time.Now()

	// 5. Revocation: the batch role loses access.
	c1 := h.newPod("batch-b1", "team-a", "batch", B, refs)
	d = mark()
	if err := h.publish(c1); err != nil {
		t.Fatalf("publish c1: %v", err)
	}
	batchRead := time.Now()
	got = read(c1)
	check("batch pod on node-b mounts with its own fetch", got == "value-2" && since(d, "node-b", batchRole, "AssumeRoleWithWebIdentity", "ok") == 1 && since(d, "node-b", batchRole, "GetSecretValue", "ok") == 1,
		"read %q STS=%d GetSecretValue=%d", got, since(d, "node-b", batchRole, "AssumeRoleWithWebIdentity", "ok"), since(d, "node-b", batchRole, "GetSecretValue", "ok"))
	fake.revoke(batchRole)
	v3 := fake.putCurrent(secretID, "value-3")
	time.Sleep(time.Until(lastVersionCheck.Add(checkIntv + 500*time.Millisecond)))
	reloadUntil := func(p *testPod, want string) int {
		for i := 1; i <= 6; i++ {
			if read(p) == want {
				return i
			}
		}
		t.Fatalf("%s never read %q; log tail:\n%s", p.name, want, p.agent.proc.tail(20))
		return 0
	}
	n := reloadUntil(a1, "value-3")
	waitPeer(B, v3)
	d = mark()
	got = read(c1)
	check("inside AllowTTL the revoked identity still gets the shared value (documented)", got == "value-3" && since(d, "", "", "", "") == 0 && time.Since(batchRead) < allowTTL,
		"a1 needed %d opens; c1 read %q %v after its last fetch, calls %d", n, got, time.Since(batchRead).Round(time.Second), since(d, "", "", "", ""))

	time.Sleep(time.Until(batchRead.Add(allowTTL + time.Second)))
	v4 := fake.putCurrent(secretID, "value-4")
	reloadUntil(a1, "value-4")
	v4Check := time.Now()
	waitPeer(B, v4)
	d = mark()
	got = read(c1)
	got2 := read(c1)
	gotB := read(b1)
	check("after AllowTTL the revoked role stops getting new values", got == "value-3" && got2 == "value-3" &&
		since(d, "node-b", batchRole, "GetSecretValue", "denied") >= 1 && since(d, "", batchRole, "", "ok") == 0,
		"c1 read %q then %q, denied GetSecretValue=%d, granted batch calls %d", got, got2, since(d, "node-b", batchRole, "GetSecretValue", "denied"), since(d, "", batchRole, "", "ok"))
	check("the app identity on node-b still gets the new value with no call", gotB == "value-4" && since(d, "node-b", appRole, "", "") == 0,
		"b1 read %q, node-b app calls %d", gotB, since(d, "node-b", appRole, "", ""))
	c2 := h.newPod("batch-a2", "team-a", "batch", A, refs)
	d = mark()
	perr := h.publish(c2)
	check("a new pod with the revoked role fails to publish", perr != nil && since(d, "node-a", batchRole, "AssumeRoleWithWebIdentity", "denied") == 1 && len(mountsUnder(c2.target)) == 0,
		"publish err %v, STS denied=%d, mounts left %v", perr, since(d, "node-a", batchRole, "AssumeRoleWithWebIdentity", "denied"), mountsUnder(c2.target))

	// 6. Restart node-b: the restored files are marked again.
	if err := h.stopAgent(B); err != nil {
		check("node-b exits 0 on SIGTERM", false, "%v", err)
	}
	got = read(b1)
	check("files stay readable while node-b is down", got == "value-4", "read %q", got)
	time.Sleep(time.Until(v4Check.Add(checkIntv + 500*time.Millisecond)))
	v5 := fake.putCurrent(secretID, "value-5")
	reloadUntil(a1, "value-5")
	h.startAgent(B)
	waitPeer(B, v5)
	restored := logLines(B.proc.logPath, `"volume restored"`)
	d = mark()
	got = read(b1)
	gotC := read(c1)
	check("restart re-marks the files: the first open after restart rewrites from the peer snapshot", got == "value-5" && len(restored) == 2 && since(d, "", "", "", "") == 0,
		"b1 read %q, %d volumes restored, calls %d", got, len(restored), since(d, "", "", "", ""))
	check("restored revoked pod stays on its old value without a call (no token until republish)", gotC == "value-3" && since(d, "", "", "", "") == 0,
		"c1 read %q, calls %d", gotC, since(d, "", "", "", ""))
	d = mark()
	rerr := h.publish(b1)
	check("republish after restart only swaps the token", rerr == nil && since(d, "", "", "", "") == 0, "err %v calls %d", rerr, since(d, "", "", "", ""))

	// 7. Unpublish cleans up.
	var unerrs []string
	for _, p := range []*testPod{a1, a2, a3, b1, c1} {
		if err := h.unpublish(p); err != nil {
			unerrs = append(unerrs, p.name+": "+err.Error())
		}
	}
	leftovers := ac.leftovers(a1, a2, a3, b1, c1, c2)
	check("NodeUnpublishVolume removes mounts, staging dirs, targets and state", len(unerrs) == 0 && len(leftovers) == 0,
		"errors %v, leftovers %v", unerrs, leftovers)

	// 8. Invariants over the whole run.
	perSession := map[string]int{}
	for k, v := range fake.snapshotCounts() {
		if k.Action == "AssumeRoleWithWebIdentity" && k.Result == "ok" {
			perSession[k.Agent+" "+k.Role] += v
		}
	}
	appA := perSession["node-a "+appRole]
	check("STS sessions: node-a app at most one per pod that called AWS (a1, plus the pod that ran the cold fetch), node-b batch once, no others",
		len(perSession) == 2 && appA >= 1 && appA <= 2 && perSession["node-b "+batchRole] == 1,
		"sessions per agent and role %v", perSession)
	ac.finish()
}

// TestNodeAgentPerPodAllow runs both agents with -per-pod-allow, which keys allow
// decisions and shared fetches by pod UID as well.
func TestNodeAgentPerPodAllow(t *testing.T) {
	e := startAgentCluster(t, perPodAllowTTL, checkIntv, "-per-pod-allow")
	h, fake, A, B := e.h, e.fake, e.A, e.B
	refs := []api.SecretRef{{ID: secretID, File: secretFn}}
	appCalls := func(d delta, agent string) (sts, gets int) {
		return e.since(d, agent, appRole, "AssumeRoleWithWebIdentity", "ok"), e.since(d, agent, appRole, "GetSecretValue", "ok")
	}

	// 1. Two pods of one identity mount at once on node-a.
	p1 := h.newPod("app-a1", "team-a", "app", A, refs)
	p2 := h.newPod("app-a2", "team-a", "app", A, refs)
	fake.setHoldGet(1500 * time.Millisecond)
	d := e.mark()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	took := make([]time.Duration, 2)
	for i, p := range []*testPod{p1, p2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			errs[i] = h.publish(p)
			took[i] = time.Since(start)
		}()
	}
	wg.Wait()
	fake.setHoldGet(0)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("publish %d on node-a: %v\nnode-a log tail:\n%s", i, err, A.proc.tail(20))
		}
	}
	sts, gets := appCalls(d, "node-a")
	all := e.since(d, "", "", "", "")
	got1, got2 := e.read(p1), e.read(p2)
	e.check("per-pod-allow: two pods of one identity mounting at once on node-a each make their own fetch",
		sts == 2 && gets == 2 && all == 4 && got1 == "value-1" && got2 == "value-1",
		"AssumeRoleWithWebIdentity=%d GetSecretValue=%d, all calls %d, publish times %v, read %q and %q", sts, gets, all, took, got1, got2)

	// 2. node-b holds the value and both pods' decisions, and a pod of the
	// same identity there still fetches.
	e.waitPeer(B, e.v1)
	var uids []string
	h.eventually("node-b holds the decisions of app-a1 and app-a2", 10*time.Second, func() error {
		s, err := h.snapshot(B)
		if err != nil {
			return err
		}
		uids = uids[:0]
		for _, dc := range s.Decisions {
			if dc.ServiceAccount == "app" {
				uids = append(uids, dc.PodUID)
			}
		}
		if !contains(uids, p1.uid) || !contains(uids, p2.uid) {
			return fmt.Errorf("decisions of the app service account carry pod UIDs %v", uids)
		}
		return nil
	}, B.proc)
	p3 := h.newPod("app-b1", "team-a", "app", B, refs)
	d = e.mark()
	if err := h.publish(p3); err != nil {
		t.Fatalf("publish app-b1 on node-b: %v\nnode-b log tail:\n%s", err, B.proc.tail(20))
	}
	sts, gets = appCalls(d, "node-b")
	all = e.since(d, "", "", "", "")
	got := e.read(p3)
	e.check("per-pod-allow: a pod of the same identity on node-b makes its own fetch while node-b holds the value and both decisions",
		sts == 1 && gets == 1 && all == 2 && got == "value-1",
		"node-b AssumeRoleWithWebIdentity=%d GetSecretValue=%d, all calls %d, read %q; node-b held decisions for pod UIDs %v", sts, gets, all, got, uids)

	// 3. One pod repeats its own reload.
	d = e.mark()
	var reads []string
	for i := 0; i < 6; i++ {
		reads = append(reads, e.read(p1))
	}
	sameValue := true
	for _, v := range reads {
		sameValue = sameValue && v == "value-1"
	}
	e.check("per-pod-allow: a pod repeating its own reload makes no fetch",
		sameValue && e.since(d, "", "", "GetSecretValue", "") == 0 && e.since(d, "", "", "AssumeRoleWithWebIdentity", "") == 0,
		"app-a1 read %q; GetSecretValue=%d AssumeRoleWithWebIdentity=%d DescribeSecret=%d", reads,
		e.since(d, "", "", "GetSecretValue", ""), e.since(d, "", "", "AssumeRoleWithWebIdentity", ""), e.since(d, "", "", "DescribeSecret", ""))

	// 4. app-a2's own check finds a new version. app-a1 and app-b1 take it on
	// their next reload through their own decisions.
	s, err := h.snapshot(A)
	if err != nil {
		t.Fatal(err)
	}
	en, _ := s.entry(secretID)
	v2 := fake.putCurrent(secretID, "value-2")
	time.Sleep(time.Until(en.LimitUntil.Add(500 * time.Millisecond)))
	d = e.mark()
	n := 0
	for got = ""; got != "value-2" && n < 4; n++ {
		got = e.read(p2)
	}
	if got != "value-2" {
		t.Fatalf("app-a2 never read value-2 in %d opens; node-a log tail:\n%s", n, A.proc.tail(20))
	}
	p2Gets := e.since(d, "node-a", appRole, "GetSecretValue", "ok")
	e.waitPeer(B, v2)
	d = e.mark()
	got1, got3 := e.read(p1), e.read(p3)
	e.check("per-pod-allow: after app-a2 fetched a new version, app-a1 and app-b1 reload it on their own decisions with no call",
		got1 == "value-2" && got3 == "value-2" && e.since(d, "", "", "", "") == 0,
		"app-a2 needed %d opens and %d GetSecretValue; app-a1 read %q, app-b1 read %q, calls %d", n, p2Gets, got1, got3, e.since(d, "", "", "", ""))

	// 5. Unpublish cleans up.
	var unerrs []string
	for _, p := range []*testPod{p1, p2, p3} {
		if err := h.unpublish(p); err != nil {
			unerrs = append(unerrs, p.name+": "+err.Error())
		}
	}
	left := e.leftovers(p1, p2, p3)
	e.check("per-pod-allow: NodeUnpublishVolume removes mounts, staging dirs, targets and state", len(unerrs) == 0 && len(left) == 0,
		"errors %v, leftovers %v", unerrs, left)
	e.finish()
}
