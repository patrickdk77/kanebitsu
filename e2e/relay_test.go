package e2e

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

var requestHashForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

func stagedKey(st api.Status, known ...string) string {
	for _, k := range st.Keys {
		if k.State == api.KeyStaged && !slices.Contains(known, k.ID) {
			return k.ID
		}
	}
	return ""
}

func pendingSlotOf(st api.Status, keyID, typ string) string {
	for _, p := range st.Pending {
		if p.KeyID == keyID && p.Type == typ {
			return p.SlotID
		}
	}
	return ""
}

// TestTwoMastersWebhookRelay runs two masters, each with a simulated TPM, a
// plugin and a kube-apiserver, plus the webhook. Admins hold ML-DSA keys in
// a 2-of-3 signer set, so every record goes through --out, record sign and
// record push. A key under 2 of [tang, age] opens on each master through one
// webhook request, approved by two admins, one of whom relays the age share
// sealed to that master's TPM.
func TestTwoMastersWebhookRelay(t *testing.T) {
	e := newMastersEnv(t, "m1", "m2")
	m1, m2 := e.master("m1"), e.master("m2")
	keys := e.addAdmins("alice", "bob", "carol", "dave")
	e.setSigners(api.SignerSet{Threshold: 2, Keys: keys[:3]})
	alice, bob, carol, dave := e.admins["alice"], e.admins["bob"], e.admins["carol"], e.admins["dave"]
	signersFile := e.writeFile("signers.json", mustJSON(t, e.signers), 0o600)

	e.startEtcd()
	e.startTPMs()
	for _, m := range e.masters {
		e.writeMasterConfig(m)
		e.writeKubeFilesFor(m)
	}
	e.writeWebhookConfig()
	for _, m := range e.masters {
		e.startPlugin(m)
	}
	e.startWebhook()
	e.startTamperProxy(m1.cert, m1.key)

	// Record 1 needs two of the three signers. A file with one signature
	// is refused at push time.
	rec := func(n int) string { return e.path(fmt.Sprintf("record-%d.json", n)) }
	out := e.mustCLIAs(alice, "", "--master", m1.peerURL, "init", "--policy", "1 of [tpm:m1, age:"+e.ageFirst.recipient+"]",
		"--signers", signersFile, "--out", rec(1))
	if !strings.Contains(out, "1 of 2 signatures") {
		t.Fatalf("init --out: %q", out)
	}
	if cliOut, err := e.cliAs(carol, "", "record", "push", rec(1), "--master", m1.peerURL); err == nil || !strings.Contains(cliOut, "1 of 2 valid signatures") {
		t.Fatalf("push with one signature: %v %q", err, cliOut)
	}
	if st := e.statusMust(m1); st.Generation != 0 {
		t.Fatalf("a refused push changed m1: %+v", st)
	}
	e.signAndPush(rec(1), m1, []string{"bob"}, "carol")
	e.waitGeneration(1)
	k1 := e.statusMust(m1).Active
	if ks := e.waitKeyLoaded(m1, k1); !slices.Equal(ks.UnlockedVia, []string{"tpm-m1"}) {
		t.Fatalf("key 1 on m1: %+v", ks)
	}
	if ks := e.keyOn(m2, k1); ks.Loaded {
		t.Fatalf("key 1 loaded on m2 without a slot for it: %+v", ks)
	}
	t.Logf("RESULT record 1 pushed to m1 with 2 of 3 signatures, forwarded to m2; key %s opened by m1's TPM", k1)

	// m2 joins: its node info comes from its own TPM, and a tpm:m2 slot
	// for key 1 reaches m2 through m1's forward.
	e.mustCLIAs(alice, "", "node", "add", "m2", "--from", m2.peerURL, "--out", rec(2))
	e.signAndPush(rec(2), m1, []string{"carol"}, "bob")
	e.waitGeneration(2)
	e.mustCLIAs(bob, "", "slot", "add", k1, "--parent", "r", "tpm:m2", "--out", rec(3))
	e.signAndPush(rec(3), m1, []string{"alice"}, "alice")
	e.waitGeneration(3)
	if ks := e.waitKeyLoaded(m2, k1); !slices.Equal(ks.UnlockedVia, []string{"tpm-m2"}) {
		t.Fatalf("key 1 on m2: %+v", ks)
	}
	t.Logf("RESULT m2 added and key %s opened by m2's TPM after m1 forwarded generation 3", k1)

	// Both masters serve an apiserver. Secrets written through one read
	// back through the other.
	for _, m := range e.masters {
		e.startAPIServerOn(m)
	}
	for _, m := range e.masters {
		e.waitAPIReadyOn(m)
	}
	if code, body, err := e.apiDoOn(m1, "POST", "/api/v1/namespaces", map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]string{"name": "e2e"},
	}); err != nil || code != 201 {
		t.Fatalf("create namespace: %d %s %v", code, body, err)
	}
	for i, s := range secrets {
		if err := e.putSecretOn(e.masters[i%2], s.ns, s.name, s.value); err != nil {
			t.Fatal(err)
		}
	}
	e.checkStored(k1)
	e.checkSecretsOnEvery()
	t.Logf("RESULT both apiservers write and read every secret under key %s", k1)

	// Key 2 needs the webhook and an admin's age share.
	thp, kem := e.thumbprints(alice, e.webhookURL)
	tangLeaf := func(base string) string { return "tang:" + base + "/?thp=" + thp + "&kem=" + kem + "&attest=tpm" }
	e.mustCLIAs(alice, "", "key", "stage", "--policy", "2 of ["+tangLeaf(e.webhookURL)+", age:"+e.agePQ.recipient+"]", "--out", rec(4))
	e.signAndPush(rec(4), m1, []string{"bob"}, "alice")
	e.waitGeneration(4)
	k2 := stagedKey(e.statusMust(m1))
	if k2 == "" {
		t.Fatalf("no staged key: %+v", e.statusMust(m1))
	}
	ageSlot := pendingSlotOf(e.statusMust(m1), k2, api.SlotTypeAge)
	if ageSlot == "" {
		t.Fatalf("key 2 lists no pending age slot: %+v", e.statusMust(m1))
	}

	r1 := e.waitPending("m1", k2)
	r2 := e.waitPending("m2", k2)
	tangSlot := r1.Context.SlotID
	for _, r := range []api.PendingUnlock{r1, r2} {
		if !r.Attested || !slices.Equal(r.Context.Operator, []string{ageSlot}) || !requestHashForm.MatchString(r.RequestHash) ||
			r.Context.SlotID != tangSlot || len(r.Approval) != 0 || len(r.Signers) != 0 {
			t.Fatalf("pending request %+v", r)
		}
	}
	out = e.mustCLIAs(bob, "", "webhook", "pending")
	if !strings.Contains(out, r1.ID) || !strings.Contains(out, r2.ID) {
		t.Fatalf("webhook pending: %q", out)
	}
	for _, m := range e.masters {
		if ks := e.keyOn(m, k2); ks.Loaded {
			t.Fatalf("key 2 loaded on %s before any approval: %+v", m.name, ks)
		}
	}

	// Three CLI processes sign the body the webhook stored for m1's
	// request. Alice relays the age share, dave is not a signer and is
	// refused, and bob's signature makes two.
	out = e.mustCLIAs(alice, "", "webhook", "approve", r1.ID, "--identity", e.agePQ.identity)
	if !strings.Contains(out, "with input for "+ageSlot+" sealed to node m1") {
		t.Fatalf("approve with the age identity: %q", out)
	}
	p, ok := e.pendingEntry(r1.ID)
	if !ok || !slices.Equal(p.Signers, []string{"alice"}) || len(p.Approval) == 0 {
		t.Fatalf("after alice: %+v %v", p, ok)
	}
	stored := p.Approval
	if cliOut, err := e.cliAs(dave, "", "webhook", "approve", r1.ID); err == nil {
		t.Fatalf("dave's approval went through: %q", cliOut)
	}
	if p, ok := e.pendingEntry(r1.ID); !ok || !slices.Equal(p.Signers, []string{"alice"}) || !bytes.Equal(p.Approval, stored) {
		t.Fatalf("after dave: %+v %v", p, ok)
	}
	if ks := e.keyOn(m1, k2); ks.Loaded {
		t.Fatalf("key 2 loaded on m1 with one signature: %+v", ks)
	}
	if cliOut, err := e.cliAs(carol, "", "key", "activate", k2, "--out", rec(5)); err == nil || !strings.Contains(cliOut, "(m1)") || !strings.Contains(cliOut, "(m2)") {
		t.Fatalf("activate while key 2 is locked on both masters: %v %q", err, cliOut)
	}
	e.mustCLIAs(bob, "", "webhook", "approve", r1.ID)
	if _, ok := e.pendingEntry(r1.ID); ok {
		t.Fatal("m1's request is still pending after two signatures")
	}
	ks := e.waitKeyLoaded(m1, k2)
	if !sameSet(ks.UnlockedVia, []string{tangSlot, ageSlot}) {
		t.Fatalf("key 2 on m1: %+v", ks)
	}
	if n := len(e.webhookLog("recovery pending", map[string]string{"node": "m1", "key": k2})); n != 1 {
		t.Errorf("m1 sent %d webhook requests for key 2, want 1", n)
	}
	if n := len(e.webhookLog("recovery answered", map[string]string{"node": "m1", "key": k2, "inputs": "1"})); n != 1 {
		t.Errorf("webhook answered m1 with one relayed input %d times, want 1", n)
	}
	if n := len(e.webhookLog("approval refused", map[string]string{"id": r1.ID})); n != 1 {
		t.Errorf("webhook refused %d approvals for %s, want 1 (dave)", n, r1.ID)
	}
	t.Logf("RESULT key %s opened on m1 through one webhook request; alice relayed %s, dave was refused, bob made 2 of 3", k2, ageSlot)

	// m1 alone has it loaded, so activation is still refused.
	if cliOut, err := e.cliAs(carol, "", "key", "activate", k2, "--out", rec(5)); err == nil || !strings.Contains(cliOut, "(m2)") || strings.Contains(cliOut, "(m1)") {
		t.Fatalf("activate while key 2 is locked on m2: %v %q", err, cliOut)
	}

	// m2's request: bob signs first without inputs, and carol's signature
	// carries the relayed share.
	out = e.mustCLIAs(bob, "", "webhook", "approve", r2.ID)
	if strings.Contains(out, "with input") {
		t.Fatalf("bob relayed without an identity: %q", out)
	}
	out = e.mustCLIAs(carol, "", "webhook", "approve", r2.ID, "--identity", e.agePQ.identity)
	if !strings.Contains(out, "with input for "+ageSlot+" sealed to node m2") {
		t.Fatalf("carol's approval: %q", out)
	}
	if ks := e.waitKeyLoaded(m2, k2); !sameSet(ks.UnlockedVia, []string{tangSlot, ageSlot}) {
		t.Fatalf("key 2 on m2: %+v", ks)
	}
	if n := len(e.webhookLog("recovery pending", map[string]string{"node": "m2", "key": k2})); n != 1 {
		t.Errorf("m2 sent %d webhook requests for key 2, want 1", n)
	}
	t.Logf("RESULT key %s opened on m2 through one webhook request; bob signed, carol relayed the share", k2)

	// Activation is pushed to m2 and reaches m1 through m2's forward.
	e.mustCLIAs(carol, "", "key", "activate", k2, "--out", rec(5))
	e.signAndPush(rec(5), m2, []string{"alice"}, "bob")
	e.waitGeneration(5)
	for _, m := range e.masters {
		st := e.statusMust(m)
		if st.Active != k2 || e.keyOn(m, k1).State != api.KeyRetiring {
			t.Fatalf("after activate on %s: %+v", m.name, st)
		}
	}
	for _, m := range e.masters {
		e.waitWritesUseOn(m, k2)
	}
	out = e.mustCLIAs(alice, "", "rewrite", "--kubeconfig", m2.kubeconfig)
	if !strings.Contains(out, "secrets") {
		t.Fatalf("rewrite output %q", out)
	}
	e.checkStored(k2)
	e.checkSecretsOnEvery()
	t.Logf("RESULT generation 5 pushed to m2 and forwarded to m1; every secret is under key %s and reads through both apiservers", k2)

	// After a restart m1 opens key 1 with its TPM but key 2 only through
	// the webhook. Its apiserver stays unhealthy until two admins approve
	// the one new request.
	e.restartPlugin(m1)
	if ks := e.waitKeyLoaded(m1, k1); !slices.Equal(ks.UnlockedVia, []string{"tpm-m1"}) {
		t.Fatalf("key 1 on m1 after the restart: %+v", ks)
	}
	r3 := e.waitPending("m1", k2)
	if r3.RequestHash == r1.RequestHash || !slices.Equal(r3.Context.Operator, []string{ageSlot}) {
		t.Fatalf("request after the restart %+v", r3)
	}
	body := e.waitKMSHealth(m1, false)
	if !strings.Contains(body, k2) {
		t.Errorf("healthz on m1 while key 2 is locked: %s", body)
	}
	if ks := e.keyOn(m1, k2); ks.Loaded {
		t.Fatalf("key 2 loaded on m1 without an approval: %+v", ks)
	}
	out = e.mustCLIAs(carol, "", "webhook", "approve", r3.ID, "--identity", e.agePQ.identity)
	if !strings.Contains(out, "with input for "+ageSlot+" sealed to node m1") {
		t.Fatalf("carol's approval after the restart: %q", out)
	}
	e.mustCLIAs(alice, "", "webhook", "approve", r3.ID)
	if ks := e.waitKeyLoaded(m1, k2); !sameSet(ks.UnlockedVia, []string{tangSlot, ageSlot}) {
		t.Fatalf("key 2 on m1 after the restart: %+v", ks)
	}
	if n := len(e.webhookLog("recovery pending", map[string]string{"node": "m1", "key": k2})); n != 2 {
		t.Errorf("m1 sent %d webhook requests for key 2 over two runs, want 2", n)
	}
	if n := len(e.webhookLog("recovery answered", map[string]string{"node": "m1", "key": k2, "inputs": "1"})); n != 2 {
		t.Errorf("webhook answered m1 with one relayed input %d times over two runs, want 2", n)
	}
	if n := strings.Count(readLog(t, e.path("logs/kanebitsu-kms-m1-2.log")), `msg="accepted relayed operator input"`); n != 1 {
		t.Errorf("m1 accepted %d relayed inputs after the restart, want 1", n)
	}
	e.waitKMSHealth(m1, true)
	e.checkSecretsOnEvery()
	t.Logf("RESULT after a restart m1 opened key %s through one webhook request, relayed by carol", k2)

	// Key 3 reaches the webhook through a proxy that rewrites the slot in
	// m1's unlock context after m1 attested it. The webhook refuses that
	// request, while m2's request through the same proxy is held and
	// opens the key once approved.
	e.proxy.setRule("m1", ageSlot)
	e.mustCLIAs(bob, "", "key", "stage", "--policy", "2 of ["+tangLeaf(e.proxyURL)+", age:"+e.agePQ.recipient+"]", "--out", rec(6))
	e.signAndPush(rec(6), m1, []string{"carol"}, "carol")
	e.waitGeneration(6)
	k3 := stagedKey(e.statusMust(m1), k2)
	if k3 == "" {
		t.Fatalf("no staged key 3: %+v", e.statusMust(m1))
	}
	e.waitKeyError(m1, k3, api.ErrDenied.Error())
	refused := e.webhookLog("recovery refused", map[string]string{"node": "m1", "key": k3})
	if len(refused) == 0 || refused[0]["slot"] != ageSlot || !strings.Contains(refused[0]["err"], "attestation") {
		t.Fatalf("webhook log for m1's rewritten request: %+v", refused)
	}
	if len(refused) != 1 {
		t.Errorf("webhook refused %d requests from m1 for key 3, want 1", len(refused))
	}
	r4 := e.waitPending("m2", k3)
	if !r4.Attested || r4.Context.SlotID != tangSlot {
		t.Fatalf("m2's request through the proxy: %+v", r4)
	}
	list, err := e.pending()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.Context.Node == "m1" {
			t.Fatalf("a request from m1 is pending: %+v", p)
		}
	}
	e.mustCLIAs(alice, "", "webhook", "approve", r4.ID, "--identity", e.agePQ.identity)
	e.mustCLIAs(carol, "", "webhook", "approve", r4.ID)
	if ks := e.waitKeyLoaded(m2, k3); !sameSet(ks.UnlockedVia, []string{tangSlot, ageSlot}) {
		t.Fatalf("key 3 on m2: %+v", ks)
	}
	if ks := e.keyOn(m1, k3); ks.Loaded {
		t.Fatalf("key 3 loaded on m1: %+v", ks)
	}
	if tampered, passed := e.proxy.counts(); tampered != len(refused) || passed != 1 {
		t.Errorf("proxy rewrote %d and passed %d recovery requests; the webhook refused %d", tampered, passed, len(refused))
	}
	t.Logf("RESULT a request whose attestation covers %s but names %s was refused (%s); m2 opened key %s through the same proxy",
		tangSlot, ageSlot, refused[0]["err"], k3)

	if t.Failed() {
		return
	}
	if list, err := e.pending(); err != nil || len(list) != 0 {
		t.Errorf("requests left pending at the end: %+v %v", list, err)
	}
	for _, m := range e.masters {
		m.api.checkStop(t)
	}
	for _, m := range e.masters {
		if err := m.kms.stop(t); err != nil {
			t.Errorf("kanebitsu-kms on %s exit: %v; log tail:\n%s", m.name, err, m.kms.tail(20))
		}
	}
	e.webhook.checkStop(t)
	e.etcd.checkStop(t)
	e.checkLogs("kanebitsu-kms-m1", "kanebitsu-kms-m2", "kanebitsu-webhook")
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

func readLog(t *testing.T, p string) string {
	t.Helper()
	b, err := readIn(filepath.Dir(p), filepath.Base(p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (e *mastersEnv) checkSecretsOnEvery() {
	e.t.Helper()
	for _, m := range e.masters {
		for _, s := range secrets {
			var got string
			e.eventually(fmt.Sprintf("read %s/%s through %s", s.ns, s.name, m.name), 30*time.Second, func() error {
				var err error
				got, err = e.secretOn(m, s.ns, s.name)
				return err
			}, m.api, m.kms)
			if got != s.value {
				e.t.Fatalf("%s/%s reads %q through %s, want %q", s.ns, s.name, got, m.name, s.value)
			}
		}
	}
}
