package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

var secrets = []struct{ ns, name, value string }{
	{"default", "s1", "first secret value"},
	{"default", "s2", "second secret value"},
	{"default", "s3", "third secret value"},
	{"e2e", "s4", "fourth secret value"},
	{"e2e", "s5", "fifth secret value"},
}

func secretKey(ns, name string) string { return "/registry/secrets/" + ns + "/" + name }

// checkStored reads every test Secret straight from etcd and checks that it
// is a KMS v2 envelope from our provider under one of the wanted key IDs,
// with no plaintext in it.
func (h *harness) checkStored(want ...string) {
	h.t.Helper()
	for _, s := range secrets {
		v := h.etcdGet(secretKey(s.ns, s.name))
		id, err := storedKeyID(v)
		if err != nil {
			h.t.Fatalf("%s/%s in etcd: %v", s.ns, s.name, err)
		}
		if !slices.Contains(want, id) {
			h.t.Fatalf("%s/%s in etcd is under key %s, want %v", s.ns, s.name, id, want)
		}
		if bytes.Contains(v, []byte(s.value)) {
			h.t.Fatalf("%s/%s: plaintext in etcd", s.ns, s.name)
		}
	}
}

func (h *harness) checkSecretsReadable() {
	h.t.Helper()
	for _, s := range secrets {
		got, err := h.secretValue(s.ns, s.name)
		if err != nil {
			h.t.Fatal(err)
		}
		if got != s.value {
			h.t.Fatalf("%s/%s reads %q, want %q", s.ns, s.name, got, s.value)
		}
	}
}

func (h *harness) waitUnhealthy(why string) string {
	h.t.Helper()
	var body string
	h.eventually("apiserver reports the KMS provider unhealthy "+why, 90*time.Second, func() error {
		var code int
		code, body = h.kmsHealth()
		if code == 200 {
			return fmt.Errorf("healthz/kms-providers: %d %s", code, body)
		}
		return nil
	}, h.api, h.kms)
	h.t.Logf("healthz/kms-providers while locked: %s", body)
	return body
}

func (h *harness) waitHealthy() {
	h.t.Helper()
	h.eventually("apiserver reports the KMS provider healthy", 90*time.Second, func() error {
		if code, body := h.kmsHealth(); code != 200 {
			return fmt.Errorf("healthz/kms-providers: %d %s", code, body)
		}
		return nil
	}, h.api, h.kms)
}

// waitWritesUse waits until a new write lands under keyID. The apiserver
// learns a new key ID from Status on its next health probe and then rotates
// its write DEK.
func (h *harness) waitWritesUse(keyID string) {
	h.t.Helper()
	n := 0
	h.eventually("new writes under key "+keyID, 3*time.Minute, func() error {
		h.kmsHealth()
		n++
		if err := h.putSecret("default", "probe", fmt.Sprintf("probe %d", n)); err != nil {
			return err
		}
		id, err := storedKeyID(h.etcdGet(secretKey("default", "probe")))
		if err != nil {
			return err
		}
		if id != keyID {
			return fmt.Errorf("probe written under %s", id)
		}
		return nil
	}, h.api, h.kms)
}

func (h *harness) scanEtcd(want string) (string, error) {
	h.t.Helper()
	return h.cli("", append([]string{"scan-etcd"}, append(h.etcdFlags(), "--want", want)...)...)
}

func TestKeyringLifecycle(t *testing.T) {
	h := newHarness(t)
	h.startEtcd()
	h.startKMS()
	if st := h.status(); st.Generation != 0 || len(st.Keys) != 0 || st.Node != nodeName || st.Cluster != cluster {
		t.Fatalf("fresh plugin status %+v", st)
	}

	var signer api.SignerKey
	if err := json.Unmarshal([]byte(h.mustCLI("", "signer", "pubkey")), &signer); err != nil {
		t.Fatal(err)
	}
	if signer != h.signerKey() {
		t.Fatalf("signer pubkey %+v, want %+v", signer, h.signerKey())
	}
	signers := h.writeFile("signers.json", mustJSON(t, api.SignerSet{Threshold: 1, Keys: []api.SignerKey{signer}}), 0o600)

	// Record 1: a key that a password or a post-quantum age identity opens.
	out := h.mustCLI("pw-one\npw-one\n", "init", "--policy", "1 of [password:ops, age:"+h.ageFirst.recipient+"]", "--signers", signers)
	if !strings.Contains(out, "pushed generation 1") {
		t.Fatalf("init output %q", out)
	}
	st := h.status()
	if st.Generation != 1 || len(st.Keys) != 1 || st.Active == "" {
		t.Fatalf("status after init %+v", st)
	}
	k1 := st.Active
	if ks := h.key(k1); ks.Loaded || ks.State != api.KeyActive {
		t.Fatalf("key 1 after init %+v", ks)
	}

	// A wrong passphrase leaves the key locked and the CLI exits non-zero.
	pw1 := h.pendingSlot(k1, api.SlotTypePassword)
	if cliOut, err := h.cli("wrong\n", "unlock", "--key", k1, "--slot", pw1); err == nil || !strings.Contains(cliOut, "not loaded") {
		t.Fatalf("unlock with a wrong passphrase: %v %q", err, cliOut)
	}
	if h.key(k1).Loaded {
		t.Fatal("a wrong passphrase loaded the key")
	}
	h.mustCLI("pw-one\n", "unlock", "--key", k1, "--slot", pw1)
	if ks := h.key(k1); !ks.Loaded || !slices.Equal(ks.UnlockedVia, []string{pw1}) {
		t.Fatalf("key 1 after the password %+v", ks)
	}

	out = h.mustCLI("", append(h.mtlsFlags(), "status")...)
	if !strings.Contains(out, k1) || !strings.Contains(out, "generation 1") {
		t.Fatalf("status over ML-DSA mTLS: %q", out)
	}

	h.startAPIServer()
	h.waitAPIReady()
	h.createNamespace("e2e")
	for _, s := range secrets {
		if err := h.createSecret(s.ns, s.name, s.value); err != nil {
			t.Fatal(err)
		}
	}
	h.checkStored(k1)
	h.checkSecretsReadable()
	if cliOut, err := h.scanEtcd(k1); err != nil || !strings.Contains(cliOut, "every object is on --want") {
		t.Errorf("scan-etcd --want %s: %v\n%s", k1, err, cliOut)
	}

	// Restart 1: the plugin comes back locked, the apiserver notices, and a
	// password unlock brings it back.
	h.restartKMS()
	if ks := h.key(k1); ks.Loaded {
		t.Fatalf("key 1 loaded after a restart without operator input: %+v", ks)
	}
	h.waitUnhealthy("after restart 1")
	h.mustCLI("pw-one\n", "unlock", "--key", k1, "--slot", pw1)
	if !h.key(k1).Loaded {
		t.Fatal("key 1 not loaded after the password")
	}
	h.waitHealthy()
	h.checkSecretsReadable()

	// Rotation: stage key 2 under a password and a post-quantum age
	// recipient, open it with the age identity, activate it.
	out = h.mustCLI("pw-two\npw-two\n", "key", "stage", "--policy", "1 of [password:ops2, age:"+h.agePQ.recipient+"]")
	if !strings.Contains(out, "pushed generation 2") {
		t.Fatalf("stage output %q", out)
	}
	var k2 string
	for _, k := range h.status().Keys {
		if k.State == api.KeyStaged {
			k2 = k.ID
		}
	}
	if k2 == "" || k2 == k1 {
		t.Fatalf("no staged key: %+v", h.status())
	}
	if cliOut, err := h.cli("", "key", "activate", k2); err == nil {
		t.Fatalf("activate of a key that is not loaded went through: %q", cliOut)
	}
	age2 := h.pendingSlot(k2, api.SlotTypeAge)
	h.mustCLI("", "unlock", "--key", k2, "--slot", age2, "--identity", h.agePQ.identity)
	if ks := h.key(k2); !ks.Loaded || !slices.Equal(ks.UnlockedVia, []string{age2}) {
		t.Fatalf("key 2 after the age identity %+v", ks)
	}
	out = h.mustCLI("", "key", "activate", k2)
	if !strings.Contains(out, "pushed generation 3") {
		t.Fatalf("activate output %q", out)
	}
	if st := h.status(); st.Active != k2 || h.key(k1).State != api.KeyRetiring {
		t.Fatalf("after activate: %+v", st)
	}

	oldS1 := h.etcdGet(secretKey("default", "s1"))
	if id, err := storedKeyID(oldS1); err != nil || id != k1 {
		t.Fatalf("s1 before the rewrite: %s %v", id, err)
	}
	h.waitWritesUse(k2)

	out = h.mustCLI("", "rewrite", "--kubeconfig", h.kubeconfig)
	if !strings.Contains(out, "secrets") {
		t.Fatalf("rewrite output %q", out)
	}
	h.checkStored(k2)
	h.checkSecretsReadable()
	if cliOut, err := h.scanEtcd(k2); err != nil || !strings.Contains(cliOut, "every object is on --want") {
		t.Errorf("scan-etcd --want %s after the rewrite: %v\n%s", k2, err, cliOut)
	}

	// The plugin retires the old key when another one is activated, so an
	// explicit retire has nothing left to do and is refused.
	if cliOut, err := h.cli("", "key", "retire", k1); err == nil || !strings.Contains(cliOut, "retiring") {
		t.Fatalf("retire of a retiring key: %v %q", err, cliOut)
	}
	out = h.mustCLI("", "key", "archive", k1)
	if !strings.Contains(out, "pushed generation 4") {
		t.Fatalf("archive output %q", out)
	}
	if ks := h.key(k1); ks.State != api.KeyArchived || !ks.Loaded {
		t.Fatalf("key 1 after archive %+v", ks)
	}

	// Restart 2, plugin and apiserver, so no DEK stays cached in the
	// apiserver. Key 2 opens with the age identity and key 1 opens from its
	// archive.
	h.api.checkStop(t)
	h.restartKMS()
	if ks := h.key(k2); ks.Loaded {
		t.Fatalf("key 2 loaded after a restart without operator input: %+v", ks)
	}
	if ks := h.key(k1); ks.Loaded {
		t.Fatalf("archived key 1 loaded while key 2 is locked: %+v", ks)
	}
	h.startAPIServer()
	h.waitUnhealthy("after restart 2")
	h.mustCLI("", "unlock", "--key", k2, "--slot", age2, "--identity", h.agePQ.identity)
	if ks := h.key(k1); !ks.Loaded || ks.State != api.KeyArchived || !slices.Equal(ks.UnlockedVia, []string{"archive:" + k2}) {
		t.Fatalf("archived key 1 after key 2 opened: %+v", ks)
	}
	h.waitAPIReady()

	// Put back s1 as it was before the rewrite, under the archived key, and
	// read it through the apiserver.
	h.etcdPut(secretKey("default", "s1"), oldS1)
	if out, err := h.scanEtcd(k2); err == nil || !strings.Contains(out, secretKey("default", "s1")) || !strings.Contains(out, k1) {
		t.Errorf("scan-etcd --want %s with s1 under the archived key: %v\n%s", k2, err, out)
	}
	h.eventually("read s1 written under the archived key", 30*time.Second, func() error {
		got, err := h.secretValue("default", "s1")
		if err != nil {
			return err
		}
		if got != secrets[0].value {
			return fmt.Errorf("s1 reads %q", got)
		}
		return nil
	}, h.api, h.kms)

	h.mustCLI("", "rewrite", "--kubeconfig", h.kubeconfig)
	h.checkStored(k2)
	if out, err := h.scanEtcd(k2); err != nil || !strings.Contains(out, "every object is on --want") {
		t.Errorf("scan-etcd --want %s after the second rewrite: %v\n%s", k2, err, out)
	}
	if t.Failed() {
		return
	}
	h.api.checkStop(t)
	if err := h.kms.stop(t); err != nil {
		t.Errorf("kanebitsu-kms exit: %v; log tail:\n%s", err, h.kms.tail(20))
	}
	h.etcd.checkStop(t)
	for i := 1; i <= h.runs["kanebitsu-kms"]; i++ {
		p := h.path(fmt.Sprintf("logs/kanebitsu-kms-%d.log", i))
		b, err := readIn(filepath.Dir(p), filepath.Base(p))
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "level=ERROR") {
				t.Errorf("%s: %s", p, l)
			}
		}
	}
}
