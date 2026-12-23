package app

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/sshsigner"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

func TestConfigAndFlags(t *testing.T) {
	dir := isolate(t)
	alice := newAdmin(t, "alice")
	cfgDir := filepath.Join(dir, ".config", "kanebitsu")
	if ferr := os.MkdirAll(cfgDir, 0o700); ferr != nil {
		t.Fatal(ferr)
	}
	cfg := `masters: [https://m1.example:7443, "https://m2.example:7443"]
tls: {cert: ~/admin.crt, key: ~/admin.key, ca: /etc/ca.pem}
webhook: {url: https://unlock.example, ca: ~/wh.pem}
signer:
  id: alice-yubikey
  ssh: {keyFile: ` + alice.keyFile + `}
bootstrapSigners:
  threshold: 1
  keys: [{id: alice, type: ssh, public: "` + alice.key.Public + `"}]
identities: [~/age.txt]
`
	if ferr := os.WriteFile(filepath.Join(cfgDir, "cli.yaml"), []byte(cfg), 0o600); ferr != nil {
		t.Fatal(ferr)
	}

	r := runCLI(t, Deps{}, "signer", "pubkey")
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.err)
	}
	var k api.SignerKey
	if err := json.Unmarshal([]byte(r.out), &k); err != nil {
		t.Fatal(err)
	}
	if k.ID != "alice-yubikey" || k.Type != api.SignerTypeSSH || k.Public != alice.key.Public {
		t.Fatalf("signer key %+v", k)
	}
	c := r.app.cfg
	if !reflect.DeepEqual(c.Masters, []string{"https://m1.example:7443", "https://m2.example:7443"}) {
		t.Fatalf("masters %v", c.Masters)
	}
	if c.TLS.Cert != filepath.Join(dir, "admin.crt") || c.TLS.CA != "/etc/ca.pem" || c.Webhook.CA != filepath.Join(dir, "wh.pem") {
		t.Fatalf("paths %+v %+v", c.TLS, c.Webhook)
	}
	if c.BootstrapSigners == nil || c.BootstrapSigners.Keys[0].ID != "alice" {
		t.Fatalf("bootstrap %+v", c.BootstrapSigners)
	}
	if !reflect.DeepEqual(c.Identities, []string{filepath.Join(dir, "age.txt")}) {
		t.Fatalf("identities %v", c.Identities)
	}

	bob := newAdmin(t, "bob")
	r = runCLI(t, Deps{}, "--master", "https://a.example:1,https://b.example:2", "--master", "c.example:3", "--signer-id", "bob",
		"--signer-ssh-key-file", bob.keyFile, "--identity", "/x,/y", "--webhook", "https://wh.example", "signer", "pubkey")
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.err)
	}
	c = r.app.cfg
	if !reflect.DeepEqual(c.Masters, []string{"https://a.example:1", "https://b.example:2", "c.example:3"}) || c.Webhook.URL != "https://wh.example" {
		t.Fatalf("flags did not override: %+v", c)
	}
	if !reflect.DeepEqual(c.Identities, []string{"/x", "/y"}) || c.Signer.SSH.KeyFile != bob.keyFile || c.Signer.ID != "bob" {
		t.Fatalf("flags did not override: %+v %+v", c.Identities, c.Signer)
	}
	if jerr := json.Unmarshal([]byte(r.out), &k); jerr != nil {
		t.Fatal(jerr)
	}
	if k.ID != "bob" || k.Public != bob.key.Public {
		t.Fatalf("signer key %+v", k)
	}

	if ferr := os.WriteFile(filepath.Join(cfgDir, "cli.yaml"), []byte("mastres: [x]\n"), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	if r := runCLI(t, Deps{}, "signer", "pubkey"); r.code == 0 || !strings.Contains(r.err, "mastres") {
		t.Fatalf("unknown key accepted: %d %s", r.code, r.err)
	}
	if r := runCLI(t, Deps{}, "--config", filepath.Join(dir, "missing.yaml"), "signer", "pubkey"); r.code == 0 {
		t.Fatal("missing explicit config accepted")
	}
	if ferr := os.Remove(filepath.Join(cfgDir, "cli.yaml")); ferr != nil {
		t.Fatal(ferr)
	}
	if r := runCLI(t, Deps{}, "signer", "pubkey"); r.code == 0 || !strings.Contains(r.err, "no signer configured") {
		t.Fatalf("got %d %s", r.code, r.err)
	}
}

func TestCommandParsing(t *testing.T) {
	isolate(t)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"key", "activate"}, "accepts 1 arg"},
		{[]string{"key", "retire", "a", "b"}, "accepts 1 arg"},
		{[]string{"init", "--signers", "x"}, `"policy" not set`},
		{[]string{"key", "stage"}, `"policy" not set`},
		{[]string{"slot", "add", "k1", "tpm:m2"}, `"parent" not set`},
		{[]string{"slot", "remove", "k1"}, "accepts 2 arg"},
		{[]string{"node", "add", "m4"}, `"from" not set`},
		{[]string{"record", "sign"}, "accepts 1 arg"},
		{[]string{"record", "show", "a", "b"}, "at most 1 arg"},
		{[]string{"webhook", "approve"}, "accepts 1 arg"},
		{[]string{"webhook", "approve", "x", "--ttl", "soon"}, "invalid argument"},
		{[]string{"status", "extra"}, "unknown command"},
		{[]string{"frobnicate"}, "unknown command"},
		{[]string{"status"}, "no master configured"},
		{[]string{"scan-etcd"}, "--endpoints is required"},
		{[]string{"webhook", "pending"}, "no webhook URL"},
	}
	for _, c := range cases {
		r := runCLI(t, Deps{}, c.args...)
		if r.code == 0 || !strings.Contains(r.err, c.want) {
			t.Errorf("%v: code %d, stderr %q, want %q", c.args, r.code, r.err, c.want)
		}
	}
	r := runCLI(t, Deps{}, "--help")
	for _, sub := range []string{"status", "init", "key", "slot", "node", "signers", "record", "unlock", "rewrite", "scan-etcd", "webhook", "signer", "pki"} {
		if !strings.Contains(r.out, "  "+sub+" ") {
			t.Errorf("help lacks %s", sub)
		}
	}
}

func TestStageSignPushThresholdOne(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	p := newFakePlugin(t, "m1", ss, genesis(t, ss, alice))
	prompt := &fakePrompt{answers: []string{"hunter2", "hunter2"}}
	r := runCLI(t, Deps{Prompt: prompt}, "--master", p.url, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice",
		"key", "stage", "--policy", "1 of [tpm:m1, password:ops]")
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.err)
	}
	if !strings.Contains(r.out, "pushed generation 2") {
		t.Fatalf("out %q", r.out)
	}
	if len(p.proposals) != 1 || p.proposals[0].Action != api.ProposeStage || string(p.proposals[0].Passphrases["ops"]) != "hunter2" {
		t.Fatalf("proposals %+v", p.proposals)
	}
	if p.proposals[0].Policy != "1 of [tpm:m1, password:ops]" {
		t.Fatalf("policy %q", p.proposals[0].Policy)
	}
	if len(p.pushes) != 1 || len(p.chain) != 2 {
		t.Fatalf("pushes %d chain %d", len(p.pushes), len(p.chain))
	}
	if len(prompt.prompts) != 2 || !strings.Contains(prompt.prompts[0], "password:ops") {
		t.Fatalf("prompts %q", prompt.prompts)
	}

	prompt = &fakePrompt{answers: []string{"a", "b"}}
	r = runCLI(t, Deps{Prompt: prompt}, "--master", p.url, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice",
		"key", "stage", "--policy", "1 of [password:ops]")
	if r.code == 0 || !strings.Contains(r.err, "do not match") || len(p.proposals) != 1 {
		t.Fatalf("mismatched passphrases: %d %s, proposals %d", r.code, r.err, len(p.proposals))
	}
}

func TestOutSignPushTwoOfThree(t *testing.T) {
	isolate(t)
	alice, bob, carol := newAdmin(t, "alice"), newAdmin(t, "bob"), newAdmin(t, "carol")
	ss := signerSet(2, alice, bob, carol)
	p := newFakePlugin(t, "m1", ss, genesis(t, ss, alice, carol))
	bootstrap := writeSignerSet(t, ss)
	as := func(a admin) []string {
		return []string{"--master", p.url, "--signer-ssh-key-file", a.keyFile, "--signer-id", a.id, "--bootstrap-signers", bootstrap}
	}
	with := func(a admin, args ...string) []string { return append(as(a), args...) }

	r := runCLI(t, Deps{}, with(alice, "key", "retire", "k20261221-00000001")...)
	if r.code == 0 || !strings.Contains(r.err, "threshold is 2") {
		t.Fatalf("no --out with threshold 2: %d %s", r.code, r.err)
	}
	if n, _, _ := p.counts(); n != 0 {
		t.Fatalf("proposed before the threshold check: %d", n)
	}

	file := filepath.Join(t.TempDir(), "next.json")
	r = runCLI(t, Deps{}, with(alice, "signers", "set", writeSignerSet(t, signerSet(2, alice, bob)), "--out", file)...)
	if r.code != 0 || !strings.Contains(r.out, "1 of 2 signatures") {
		t.Fatalf("propose --out: %d %s %s", r.code, r.out, r.err)
	}
	if props, pushes, _ := p.counts(); props != 1 || pushes != 0 {
		t.Fatalf("propose --out: proposals %d pushes %d", props, pushes)
	}

	r = runCLI(t, Deps{}, with(carol, "record", "push", file)...)
	if r.code == 0 || !strings.Contains(r.err, "1 of 2 valid signatures") {
		t.Fatalf("push with one signature: %d %s", r.code, r.err)
	}

	r = runCLI(t, Deps{}, with(alice, "record", "sign", file)...)
	if r.code != 0 {
		t.Fatalf("re-sign: %d %s", r.code, r.err)
	}
	sr, _ := readSigned(file)
	if len(sr.Signatures) != 1 {
		t.Fatalf("signing twice as alice added a signature: %d", len(sr.Signatures))
	}

	r = runCLI(t, Deps{}, with(bob, "record", "sign", file)...)
	if r.code != 0 || !strings.Contains(r.out, "alice, bob") {
		t.Fatalf("record sign: %d %s %s", r.code, r.out, r.err)
	}
	r = runCLI(t, Deps{}, with(carol, "record", "push", file)...)
	if r.code != 0 || !strings.Contains(r.out, "pushed generation 2") {
		t.Fatalf("record push: %d %s %s", r.code, r.out, r.err)
	}
	if _, pushes, _ := p.counts(); pushes != 1 || len(p.chain) != 2 {
		t.Fatalf("pushes %d chain %d", pushes, len(p.chain))
	}
	var rec api.Record
	if jerr := json.Unmarshal(p.chain[1].Body, &rec); jerr != nil {
		t.Fatal(jerr)
	}
	if len(rec.Signers.Keys) != 2 || rec.Generation != 2 {
		t.Fatalf("pushed record %+v", rec)
	}

	r = runCLI(t, Deps{}, with(carol, "record", "push", file)...)
	if r.code == 0 || !strings.Contains(r.err, "generation 2, the chain needs 3") {
		t.Fatalf("stale push: %d %s", r.code, r.err)
	}

	r = runCLI(t, Deps{}, "--master", p.url, "record", "verify")
	if r.code != 0 || !strings.Contains(r.out, "chain ok: 2 records") || !strings.Contains(r.out, "record 1's own signer set") {
		t.Fatalf("verify: %q", r.out)
	}
	other := newAdmin(t, "mallory")
	r = runCLI(t, Deps{}, with(carol, "--bootstrap-signers", writeSignerSet(t, signerSet(1, other)), "record", "verify")...)
	if r.code == 0 {
		t.Fatalf("verify against the wrong bootstrap set passed: %s", r.out)
	}

	r = runCLI(t, Deps{}, with(carol, "record", "show", "--chain")...)
	if r.code != 0 || !strings.Contains(r.out, "# generation 1") || !strings.Contains(r.out, "# generation 2") || !strings.Contains(r.out, "signed by alice, bob") {
		t.Fatalf("show --chain: %s %s", r.out, r.err)
	}
	r = runCLI(t, Deps{}, with(carol, "record", "show")...)
	if strings.Contains(r.out, "# generation 1") || !strings.Contains(r.out, `"generation": 2`) {
		t.Fatalf("show: %s", r.out)
	}
	r = runCLI(t, Deps{}, "record", "show", file)
	if r.code != 0 || !strings.Contains(r.out, "# generation 2") {
		t.Fatalf("show FILE: %s %s", r.out, r.err)
	}
}

func writeSignerSet(t *testing.T, ss api.SignerSet) string {
	t.Helper()
	data, _ := json.Marshal(ss)
	path := filepath.Join(t.TempDir(), "signers.json")
	if ferr := os.WriteFile(path, data, 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	return path
}

func TestInitUsesSignersFile(t *testing.T) {
	isolate(t)
	alice, bob := newAdmin(t, "alice"), newAdmin(t, "bob")
	ss := signerSet(1, alice, bob)
	trustSigners(t, ss)
	p := newFakePlugin(t, "m1", ss)
	prompt := &fakePrompt{answers: []string{"pw", "pw"}}
	r := runCLI(t, Deps{Prompt: prompt}, "--master", p.url, "--signer-ssh-key-file", bob.keyFile, "--signer-id", "bob",
		"init", "--policy", "1 of [tpm:m1, password:break-glass]", "--signers", writeSignerSet(t, ss))
	if r.code != 0 || !strings.Contains(r.out, "pushed generation 1") {
		t.Fatalf("init: %d %s %s", r.code, r.out, r.err)
	}
	req := p.proposals[0]
	if req.Action != api.ProposeInit || req.Signers == nil || len(req.Signers.Keys) != 2 || string(req.Passphrases["break-glass"]) != "pw" {
		t.Fatalf("init request %+v", req)
	}
	if len(p.chain) != 1 {
		t.Fatalf("chain %d", len(p.chain))
	}

	bad := signerSet(3, alice, bob)
	r = runCLI(t, Deps{}, "--master", p.url, "--signer-ssh-key-file", bob.keyFile, "init", "--policy", "1 of [tpm:m1]", "--signers", writeSignerSet(t, bad))
	if r.code == 0 || !strings.Contains(r.err, "threshold 3") {
		t.Fatalf("bad signer set: %d %s", r.code, r.err)
	}
}

func TestProposalRequests(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	newNode := api.NodeInfo{Name: "m4", TPMWrapPub: "wrap4", TPMAKPub: "ak4"}
	nodePlugin := newFakePlugin(t, "m4", ss)
	nodePlugin.nodeInfo = newNode
	cases := []struct {
		args   []string
		prompt []string
		want   api.ProposeRequest
	}{
		{[]string{"key", "retire", "STAGED"}, nil, api.ProposeRequest{Action: api.ProposeRetire, KeyID: "STAGED"}},
		{[]string{"key", "archive", "STAGED"}, nil, api.ProposeRequest{Action: api.ProposeArchive, KeyID: "STAGED"}},
		{[]string{"key", "drop", "STAGED"}, nil, api.ProposeRequest{Action: api.ProposeDrop, KeyID: "STAGED"}},
		{[]string{"slot", "add", "ACTIVE", "--parent", "r.0", "tang:https://u.example/?thp=x"}, nil,
			api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: "ACTIVE", ParentNode: "r.0", Slot: "tang:https://u.example/?thp=x"}},
		{[]string{"slot", "add", "ACTIVE", "--parent", "r.1", "password:backup"}, []string{"s3", "s3"},
			api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: "ACTIVE", ParentNode: "r.1", Slot: "password:backup", Passphrases: map[string][]byte{"backup": []byte("s3")}}},
		{[]string{"slot", "add", "ACTIVE", "--parent", "r", "gcpkms:projects/p/locations/l/keyRings/r/cryptoKeys/k"}, nil,
			api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: "ACTIVE", ParentNode: "r", Slot: "gcpkms:projects/p/locations/l/keyRings/r/cryptoKeys/k"}},
		{[]string{"slot", "remove", "ACTIVE", "tpm-m2"}, nil, api.ProposeRequest{Action: api.ProposeRemoveSlot, KeyID: "ACTIVE", SlotID: "tpm-m2"}},
		{[]string{"node", "add", "m4", "--from", nodePlugin.url}, nil, api.ProposeRequest{Action: api.ProposeAddNode, Node: &newNode}},
		{[]string{"node", "remove", "m3"}, nil, api.ProposeRequest{Action: api.ProposeRemoveNode, Node: &api.NodeInfo{Name: "m3"}}},
		{[]string{"signers", "set", writeSignerSet(t, ss)}, nil, api.ProposeRequest{Action: api.ProposeSetSigners, Signers: &ss}},
	}
	for _, c := range cases {
		forgetGenerations(t)
		g := genesis(t, ss, alice)
		active, staged := recordKeys(t, g)
		ids := strings.NewReplacer("ACTIVE", active, "STAGED", staged)
		p := newFakePlugin(t, "m1", ss, g)
		args := []string{"--master", p.url, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice"}
		for _, a := range c.args {
			args = append(args, ids.Replace(a))
		}
		want := c.want
		want.KeyID = ids.Replace(want.KeyID)
		r := runCLI(t, Deps{Prompt: &fakePrompt{answers: c.prompt}}, args...)
		if r.code != 0 {
			t.Errorf("%v: %d %s", c.args, r.code, r.err)
			continue
		}
		if len(p.proposals) != 1 || !reflect.DeepEqual(p.proposals[0], want) {
			t.Errorf("%v: got %+v, want %+v", c.args, p.proposals, want)
		}
		if len(p.pushes) != 1 {
			t.Errorf("%v: %d pushes", c.args, len(p.pushes))
		}
	}

	nodePlugin.nodeInfo.Name = "m5"
	forgetGenerations(t)
	p := newFakePlugin(t, "m1", ss, genesis(t, ss, alice))
	r := runCLI(t, Deps{}, "--master", p.url, "--signer-ssh-key-file", alice.keyFile, "node", "add", "m4", "--from", nodePlugin.url)
	if r.code == 0 || !strings.Contains(r.err, `"m5"`) || len(p.proposals) != 0 {
		t.Fatalf("node name mismatch: %d %s", r.code, r.err)
	}
}

func TestProposalChecksParent(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	g := genesis(t, ss, alice)
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case api.AdminPathChain:
			writeJSON(t, w, api.ChainResponse{Chain: []api.SignedRecord{g}})
		case api.AdminPathPropose:
			body, _ := json.Marshal(api.Record{Format: 1, Cluster: "prod", Generation: 2, Parent: "00", Signers: ss})
			writeJSON(t, w, api.ProposeResponse{Signed: api.SignedRecord{Body: body}})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.Error(w, "no", 500)
		}
	}))
	defer evil.Close()
	r := runCLI(t, Deps{}, "--master", evil.URL, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice", "key", "drop", "k1")
	if r.code == 0 || !strings.Contains(r.err, "does not match the newest record") {
		t.Fatalf("bad parent accepted: %d %s", r.code, r.err)
	}
}

func TestActivateNeedsKeyOnEveryMaster(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	g := genesis(t, ss, alice)
	active, _ := recordKeys(t, g)
	var rec api.Record
	if jerr := json.Unmarshal(g.Body, &rec); jerr != nil {
		t.Fatal(jerr)
	}
	rec.Generation, rec.Parent = 2, fakeKeyring{}.BodyHash(g.Body)
	added := newTestKey(t, "prod", rec.Nodes, "tpm:m1", api.KeyStaged)
	rec.Keys = append(rec.Keys, added)
	staged := added.ID
	second := signedRecord(t, rec, alice)
	masters := make([]*fakePlugin, 0, 3)
	for _, n := range []string{"m1", "m2", "m3"} {
		p := newFakePlugin(t, n, ss, g, second)
		p.status.Keys = []api.KeyStatus{
			{ID: active, State: api.KeyActive, Loaded: true},
			{ID: staged, State: api.KeyStaged, Loaded: true, UnlockedVia: []string{"tpm-" + n}},
		}
		masters = append(masters, p)
	}
	masters[2].status.Keys[1].Loaded = false
	masters[2].status.Keys[1].Error = "tpm-m3: slot belongs to another node"
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	args := []string{"--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice"}
	for _, m := range masters {
		args = append(args, "--master", m.url)
	}
	r := runCLI(t, Deps{}, append(args, "--master", deadURL, "key", "activate", staged)...)
	if r.code == 0 {
		t.Fatal("activate went ahead with a master missing the key")
	}
	if !strings.Contains(r.out, masters[2].url+" (m3): not loaded: tpm-m3") || !strings.Contains(r.out, deadURL) {
		t.Fatalf("missing master list: %q", r.out)
	}
	if strings.Contains(r.out, masters[0].url) || strings.Contains(r.out, masters[1].url) {
		t.Fatalf("listed masters that have the key: %q", r.out)
	}
	if !strings.Contains(r.err, "not loaded on 2 of 4 masters") {
		t.Fatalf("stderr %q", r.err)
	}
	for _, m := range masters {
		if n, _, _ := m.counts(); n != 0 {
			t.Fatalf("%s got a proposal", m.node)
		}
	}

	masters[2].status.Keys[1].Loaded = true
	r = runCLI(t, Deps{}, append(args, "key", "activate", staged)...)
	if r.code != 0 || !strings.Contains(r.out, "pushed generation 3 to "+masters[0].url) {
		t.Fatalf("activate: %d %s %s", r.code, r.out, r.err)
	}
	if masters[0].proposals[0].Action != api.ProposeActivate || masters[0].proposals[0].KeyID != staged {
		t.Fatalf("proposal %+v", masters[0].proposals[0])
	}
}

func TestUnlockOperatorSlots(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	g := genesis(t, ss, alice)
	key, _ := recordKeys(t, g)
	var rec api.Record
	if jerr := json.Unmarshal(g.Body, &rec); jerr != nil {
		t.Fatal(jerr)
	}
	ageSlot := leafOf(keyByID(&rec, key), "age-0")
	pending := []api.PendingSlot{
		{KeyID: key, SlotID: "password-ops", Type: api.SlotTypePassword, Params: map[string]string{"name": "ops"}},
		{KeyID: key, SlotID: "tang-0", Type: api.SlotTypeTang, Params: map[string]string{"url": "https://u.example"}},
		{KeyID: key, SlotID: "age-0", Type: api.SlotTypeAge, Params: map[string]string{"recipient": "age1forged"}, Wrapped: []byte("forged-by-the-master")},
	}
	mk := func(node string) *fakePlugin {
		p := newFakePlugin(t, node, ss, g)
		p.status.Keys = []api.KeyStatus{{ID: key, State: api.KeyActive}}
		p.status.Pending = pending
		p.onUnlock = func(f *fakePlugin, req api.UnlockRequest) {
			if len(f.unlocks) == 2 {
				f.status.Keys[0].Loaded = true
				f.status.Keys[0].UnlockedVia = []string{"password-ops", "age-0"}
				f.status.Active = key
				f.status.Pending = nil
			}
		}
		return p
	}
	m1, m2 := mk("m1"), mk("m2")
	idFile := filepath.Join(t.TempDir(), "me.age")
	var ageCalls []api.SlotRequest
	ageDecrypt := func(ids []string, req api.SlotRequest, wrapped []byte) ([]byte, error) {
		if !reflect.DeepEqual(ids, []string{idFile}) {
			t.Errorf("identities %v", ids)
		}
		ageCalls = append(ageCalls, req)
		if !bytes.Equal(wrapped, ageSlot.Wrapped) || req.Cluster != "prod" || req.KeyID != key || req.SlotID != "age-0" || req.Params["recipient"] != "age1pq1testrecipient" {
			t.Errorf("age request %+v %q, want the slot from the verified record", req, wrapped)
		}
		return []byte("age-secret"), nil
	}
	prompt := &fakePrompt{answers: []string{"hunter2"}}
	r := runCLI(t, Deps{Prompt: prompt, AgeDecrypt: ageDecrypt}, "--master", m1.url, "--master", m2.url, "unlock", "--identity", idFile)
	if r.code != 0 {
		t.Fatalf("unlock: %d %s %s", r.code, r.out, r.err)
	}
	if len(prompt.prompts) != 1 {
		t.Fatalf("prompted %d times: %q", len(prompt.prompts), prompt.prompts)
	}
	if len(ageCalls) != 1 {
		t.Fatalf("age decrypt calls %d", len(ageCalls))
	}
	for _, m := range []*fakePlugin{m1, m2} {
		if len(m.unlocks) != 2 {
			t.Fatalf("%s: unlocks %+v", m.node, m.unlocks)
		}
		pw, age := m.unlocks[0], m.unlocks[1]
		if pw.KeyID != key || pw.SlotID != "password-ops" || string(pw.Passphrase) != "hunter2" || pw.Secret != nil {
			t.Fatalf("%s: password unlock %+v", m.node, pw)
		}
		if age.KeyID != key || age.SlotID != "age-0" || string(age.Secret) != "age-secret" || age.Passphrase != nil {
			t.Fatalf("%s: age unlock %+v", m.node, age)
		}
	}
	if !strings.Contains(r.out, m2.url+": "+key+" loaded via password-ops,age-0") {
		t.Fatalf("out %q", r.out)
	}
}

func TestUnlockVerifiesTheChain(t *testing.T) {
	isolate(t)
	alice, mallory := newAdmin(t, "alice"), newAdmin(t, "mallory")
	ss := signerSet(1, alice)
	g := genesis(t, ss, alice)
	key, _ := recordKeys(t, g)
	idFile := filepath.Join(t.TempDir(), "me.age")
	var decrypts int
	deps := func() Deps {
		decrypts = 0
		return Deps{
			Prompt: &fakePrompt{answers: []string{"hunter2"}},
			AgeDecrypt: func([]string, api.SlotRequest, []byte) ([]byte, error) {
				decrypts++
				return []byte("age-secret"), nil
			},
		}
	}
	slot := func(id string) api.PendingSlot {
		return api.PendingSlot{KeyID: key, SlotID: id, Type: api.SlotTypeAge, Params: map[string]string{"recipient": "age1testrecipient"}, Wrapped: []byte("wrapped")}
	}
	mk := func(chain []api.SignedRecord, mod func(f *fakePlugin)) *fakePlugin {
		p := newFakePlugin(t, "m1", ss, chain...)
		p.status.Keys = []api.KeyStatus{{ID: key, State: api.KeyActive}}
		p.status.Pending = []api.PendingSlot{slot("age-0")}
		if mod != nil {
			mod(p)
		}
		return p
	}
	devRec := genesisRecord(t, ss)
	devRec.Cluster = "dev"
	for _, tc := range []struct {
		name, want string
		trust      func()
		p          *fakePlugin
	}{
		{"no bootstrap signers", "needs bootstrapSigners", func() {}, mk([]api.SignedRecord{g}, nil)},
		{"no cluster in the config", "no cluster in the config", func() { writeDefaultConfig(t, map[string]any{"bootstrapSigners": ss}) }, mk([]api.SignedRecord{g}, nil)},
		{"a chain from other signers", "verify the chain", func() { trustSigners(t, signerSet(1, mallory)) }, mk([]api.SignedRecord{g}, nil)},
		{"a chain for another cluster", `the verified chain is for cluster "dev", the config names "prod"`, func() { trustSigners(t, ss) },
			mk([]api.SignedRecord{signedRecord(t, devRec, alice)}, func(f *fakePlugin) { f.status.Cluster = "dev" })},
		{"a status for another cluster", `the master reports cluster "dev", its verified chain is for "prod"`, func() { trustSigners(t, ss) },
			mk([]api.SignedRecord{g}, func(f *fakePlugin) { f.status.Cluster = "dev" })},
		{"no chain", "no verified chain", func() { trustSigners(t, ss) }, mk(nil, nil)},
	} {
		tc.trust()
		forgetGenerations(t)
		r := runCLI(t, deps(), "--master", tc.p.url, "unlock", "--identity", idFile)
		if r.code == 0 || !strings.Contains(r.err, tc.want) || decrypts != 0 || len(tc.p.unlocks) != 0 {
			t.Errorf("%s: %d %q %s, %d decrypts, %d unlocks", tc.name, r.code, r.out, r.err, decrypts, len(tc.p.unlocks))
		}
	}

	trustSigners(t, ss)
	p := mk([]api.SignedRecord{g}, func(f *fakePlugin) { f.status.Pending = []api.PendingSlot{slot("age-7")} })
	r := runCLI(t, deps(), "--master", p.url, "unlock", "--identity", idFile)
	if decrypts != 0 || len(p.unlocks) != 0 || !strings.Contains(r.out, "age slot skipped: key "+key+" has no slot age-7 in the verified record") {
		t.Fatalf("a slot the record lacks: %d %q %s, %d decrypts", r.code, r.out, r.err, decrypts)
	}
	p = mk([]api.SignedRecord{g}, func(f *fakePlugin) {
		f.status.Pending = []api.PendingSlot{{KeyID: key, SlotID: "password-ops", Type: api.SlotTypeAge, Wrapped: []byte("wrapped")}}
	})
	r = runCLI(t, deps(), "--master", p.url, "unlock", "--identity", idFile)
	if decrypts != 0 || len(p.unlocks) != 0 || !strings.Contains(r.out, "the verified record holds a password slot password-ops") {
		t.Fatalf("a password slot listed as age: %d %q %s, %d decrypts", r.code, r.out, r.err, decrypts)
	}
}

func TestUnlockReportsKeyError(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	p := newFakePlugin(t, "m1", ss, genesis(t, ss, alice))
	p.status.Keys = []api.KeyStatus{{ID: "k1", State: api.KeyActive}, {ID: "k2", State: api.KeyStaged, Error: "tang: connection refused"}}
	p.status.Pending = []api.PendingSlot{{KeyID: "k1", SlotID: "password-ops", Type: api.SlotTypePassword, Params: map[string]string{"name": "ops"}}}
	p.onUnlock = func(f *fakePlugin, req api.UnlockRequest) {
		if string(req.Passphrase) == "right" {
			f.status.Keys[0] = api.KeyStatus{ID: "k1", State: api.KeyActive, Loaded: true, UnlockedVia: []string{"password-ops"}}
			f.status.Pending = nil
			return
		}
		f.status.Keys[0].Error = "policy not met: password-ops: wrong passphrase"
	}

	r := runCLI(t, Deps{Prompt: &fakePrompt{answers: []string{"wrong"}}}, "--master", p.url, "unlock")
	if r.code == 0 || !strings.Contains(r.out, p.url+": k1 not loaded: policy not met: password-ops: wrong passphrase\n") ||
		!strings.Contains(r.err, "k1 is not loaded: policy not met: password-ops: wrong passphrase") {
		t.Fatalf("wrong passphrase: %d %q %q", r.code, r.out, r.err)
	}
	if strings.Contains(r.err, "k2") || !strings.Contains(r.out, p.url+": k2 not loaded: tang: connection refused\n") {
		t.Fatalf("untouched key k2: %q %q", r.out, r.err)
	}

	r = runCLI(t, Deps{Prompt: &fakePrompt{answers: []string{"right"}}}, "--master", p.url, "unlock")
	if r.code != 0 || !strings.Contains(r.out, "k1 loaded via password-ops") || !strings.Contains(r.out, "k2 not loaded: tang: connection refused") {
		t.Fatalf("right passphrase with another key still locked: %d %q %q", r.code, r.out, r.err)
	}
	r = runCLI(t, Deps{}, "--master", p.url, "unlock", "--key", "k2")
	if r.code == 0 || !strings.Contains(r.err, "k2 is not loaded: tang: connection refused") {
		t.Fatalf("--key on a key with an error: %d %q", r.code, r.err)
	}
}

func TestUnlockOverSocketWithFilter(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	p := newFakePlugin(t, "m1", ss, genesis(t, ss, alice))
	p.status.Keys = []api.KeyStatus{{ID: "k1", State: api.KeyActive}, {ID: "k2", State: api.KeyStaged}}
	p.status.Pending = []api.PendingSlot{
		{KeyID: "k1", SlotID: "password-a", Type: api.SlotTypePassword, Params: map[string]string{"name": "a"}},
		{KeyID: "k2", SlotID: "password-b", Type: api.SlotTypePassword, Params: map[string]string{"name": "b"}},
	}
	sock := p.serveUnix(t)
	prompt := &fakePrompt{answers: []string{"bee"}}
	r := runCLI(t, Deps{Prompt: prompt}, "--socket", sock, "unlock", "--key", "k2", "--slot", "password-b")
	if r.code == 0 || !strings.Contains(r.err, "k2 is not loaded") {
		t.Fatalf("expected k2 still unloaded: %d %s", r.code, r.err)
	}
	if len(p.unlocks) != 1 || p.unlocks[0].SlotID != "password-b" || string(p.unlocks[0].Passphrase) != "bee" {
		t.Fatalf("unlocks %+v", p.unlocks)
	}
	if !strings.Contains(prompt.prompts[0], "k2/password-b (password:b)") {
		t.Fatalf("prompt %q", prompt.prompts[0])
	}
	p.status.Keys[1].Loaded = true
	p.status.Pending = p.status.Pending[:1]
	r = runCLI(t, Deps{}, "--socket", sock, "unlock", "--key", "k2")
	if r.code != 0 || !strings.Contains(r.out, "k2 loaded via") || len(p.unlocks) != 1 {
		t.Fatalf("already loaded key: %d %s %s", r.code, r.out, r.err)
	}
	r = runCLI(t, Deps{}, "--socket", sock, "unlock", "--slot", "nope")
	if r.code == 0 || !strings.Contains(r.err, "no pending operator slot matches") {
		t.Fatalf("filter with no match: %d %s", r.code, r.err)
	}
	r = runCLI(t, Deps{}, "--socket", sock, "status")
	if r.code != 0 || !strings.Contains(r.out, sock+": node m1, cluster prod") || !strings.Contains(r.out, "password-a") {
		t.Fatalf("status over socket: %d %s %s", r.code, r.out, r.err)
	}
}

func TestStatusAll(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	m1 := newFakePlugin(t, "m1", ss, genesis(t, ss, alice))
	m1.status.Active = "k1"
	m1.status.Keys = []api.KeyStatus{{ID: "k1", State: api.KeyActive, Loaded: true, UnlockedVia: []string{"tpm-m1", "awskms-1"}}}
	m2 := newFakePlugin(t, "m2", ss, genesis(t, ss, alice))
	r := runCLI(t, Deps{}, "--master", m1.url, "--master", m2.url, "status")
	if r.code != 0 || !strings.Contains(r.out, "tpm-m1,awskms-1") || strings.Contains(r.out, "node m2") {
		t.Fatalf("status: %s %s", r.out, r.err)
	}
	r = runCLI(t, Deps{}, "--master", m1.url, "--master", m2.url, "status", "--all")
	if r.code != 0 || !strings.Contains(r.out, "node m1") || !strings.Contains(r.out, "node m2") {
		t.Fatalf("status --all: %s %s", r.out, r.err)
	}
	m1.status.Keys = append(m1.status.Keys, api.KeyStatus{ID: "k2", State: api.KeyStaged, Error: "tang-0: unlock denied\nage-0: slot backend unavailable"},
		api.KeyStatus{ID: "k3", State: api.KeyStaged})
	r = runCLI(t, Deps{}, "--master", m1.url, "status")
	lines := strings.Split(r.out, "\n")
	if r.code != 0 || len(lines) != 6 || !strings.Contains(r.out, "tang-0: unlock denied; age-0: slot backend unavailable") || !strings.HasPrefix(lines[4], "  k3 ") {
		t.Fatalf("status with a two-line error: %q %s", r.out, r.err)
	}
}

func TestWebhookCommands(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	recv := time.Date(2026, 12, 21, 6, 58, 30, 123456789, time.FixedZone("EST", -5*3600))
	var got []api.SignedApproval
	wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == api.WebhookPathPending:
			writeJSON(t, w, []api.PendingUnlock{
				{ID: "p-1", Context: api.UnlockContext{Cluster: "prod", Node: "m2", KeyID: "k1", SlotID: "tang-0"}, Attested: true, Received: now, Remote: "198.51.100.2:5555"},
				{ID: "p-2", Context: api.UnlockContext{Cluster: "prod", Node: "m3", KeyID: "k1", SlotID: "tang-0"}, Received: recv, Signers: []string{"bob", "carol"}, RequestHash: strings.Repeat("2b", 32)},
				{ID: "p-3", Context: api.UnlockContext{Cluster: "staging", Node: "s1", KeyID: "k1", SlotID: "tang-0"}, Attested: true, Received: now, RequestHash: strings.Repeat("3c", 32)},
			})
		case r.Method == http.MethodPost && r.URL.Path == api.WebhookPathApprove:
			var sa api.SignedApproval
			if jerr := json.NewDecoder(r.Body).Decode(&sa); jerr != nil {
				t.Error(jerr)
			}
			got = append(got, sa)
		default:
			http.Error(w, "no", 404)
		}
	}))
	defer wh.Close()
	base := []string{"--webhook", wh.URL, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice"}
	r := runCLI(t, Deps{}, append(base, "webhook", "pending")...)
	if r.code != 0 || !strings.Contains(r.out, "p-1") || !strings.Contains(r.out, "tang-0") || !strings.Contains(r.out, "true") ||
		!strings.Contains(r.out, "SIGNERS") || !strings.Contains(r.out, "bob,carol") || !strings.Contains(r.out, "198.51.100.2:5555  -") {
		t.Fatalf("pending: %s %s", r.out, r.err)
	}
	d := Deps{Now: func() time.Time { return now }}
	r = runCLI(t, d, append(base, "webhook", "approve", "p-1", "--deny", "--ttl", "5m")...)
	if r.code != 0 || len(got) != 1 {
		t.Fatalf("approve: %d %s, %d posts", r.code, r.err, len(got))
	}
	var ap api.Approval
	if jerr := json.Unmarshal(got[0].Body, &ap); jerr != nil {
		t.Fatal(jerr)
	}
	if ap.ID != "p-1" || ap.Decision != api.DecisionDeny || !ap.Expires.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("approval %+v", ap)
	}
	if len(got[0].Signatures) != 1 || got[0].Signatures[0].SignerID != "alice" {
		t.Fatalf("signatures %+v", got[0].Signatures)
	}
	if err := sshsigner.Verify(alice.key.Public, api.NamespaceApproval, got[0].Body, got[0].Signatures[0].Sig); err != nil {
		t.Fatalf("approval signature: %v", err)
	}
	r = runCLI(t, d, append(base, "webhook", "approve", "p-2")...)
	if jerr := json.Unmarshal(got[1].Body, &ap); jerr != nil {
		t.Fatal(jerr)
	}
	if r.code != 0 || ap.Decision != api.DecisionApprove || !ap.Expires.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("default approve: %s %+v", r.err, ap)
	}
	if want := `{"id":"p-2","decision":"approve","expires":"2026-12-21T12:10:00Z","cluster":"prod","requestHash":"` + strings.Repeat("2b", 32) + `"}`; string(got[1].Body) != want {
		t.Fatalf("approval body %s, want %s", got[1].Body, want)
	}
	r = runCLI(t, d, append(base, "webhook", "approve", "p-9")...)
	if r.code == 0 || !strings.Contains(r.err, "p-9 is not pending") || len(got) != 2 {
		t.Fatalf("approve unknown id: %d %s, %d posts", r.code, r.err, len(got))
	}
	r = runCLI(t, d, append(base, "webhook", "approve", "p-3")...)
	if r.code == 0 || !strings.Contains(r.err, `names cluster "staging", the config names "prod"`) || len(got) != 2 {
		t.Fatalf("approve an entry of another cluster: %d %s, %d posts", r.code, r.err, len(got))
	}
	writeDefaultConfig(t, map[string]any{})
	r = runCLI(t, d, append(base, "webhook", "approve", "p-1")...)
	if r.code == 0 || !strings.Contains(r.err, `names cluster "prod", the config names ""`) || len(got) != 2 {
		t.Fatalf("approve with no cluster in the config: %d %s, %d posts", r.code, r.err, len(got))
	}
	writeDefaultConfig(t, map[string]any{"cluster": "prod"})

	var tpURL string
	d.Thumbprints = func(ctx context.Context, c tangslot.Config, url string) ([]string, error) {
		tpURL = url
		if c.HTTPClient == nil {
			t.Error("no http client")
		}
		return []string{"thp-a", "thp-b"}, nil
	}
	var kemURL string
	d.KEMThumbprint = func(ctx context.Context, c tangslot.Config, url string) (string, error) {
		kemURL = url
		return "kem-sha256", nil
	}
	r = runCLI(t, d, "webhook", "thumbprint", "https://tang.example")
	if r.code != 0 || r.out != "thp thp-a\nthp thp-b\nkem kem-sha256\n" || tpURL != "https://tang.example" || kemURL != tpURL {
		t.Fatalf("thumbprint: %q %s %q", r.out, r.err, tpURL)
	}
	d.KEMThumbprint = func(context.Context, tangslot.Config, string) (string, error) { return "", nil }
	r = runCLI(t, d, "webhook", "thumbprint", "http://stock-tang.example")
	if r.code != 0 || !strings.HasSuffix(r.out, "kem none\n") {
		t.Fatalf("stock tang thumbprint: %q %s", r.out, r.err)
	}
}

func TestWebhookApproveAcrossAdmins(t *testing.T) {
	isolate(t)
	alice, bob, carol := newAdmin(t, "alice"), newAdmin(t, "bob"), newAdmin(t, "carol")
	ss := signerSet(2, alice, bob, carol)
	var mu sync.Mutex
	var stored []byte
	var signers []string
	var posts []api.SignedApproval
	hideStored, decided := false, ""
	wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == api.WebhookPathPending:
			if decided != "" {
				writeJSON(t, w, []api.PendingUnlock{})
				return
			}
			p := api.PendingUnlock{ID: "p-7", Context: api.UnlockContext{Cluster: "prod", Node: "m2", KeyID: "k1", SlotID: "tang-0"}, Signers: signers}
			if !hideStored {
				p.Approval = stored
			}
			writeJSON(t, w, []api.PendingUnlock{p})
		case r.Method == http.MethodPost && r.URL.Path == api.WebhookPathApprove:
			var sa api.SignedApproval
			if jerr := json.NewDecoder(r.Body).Decode(&sa); jerr != nil {
				t.Error(jerr)
			}
			posts = append(posts, sa)
			if stored == nil {
				stored = sa.Body
			} else if !bytes.Equal(stored, sa.Body) {
				http.Error(w, "approval body differs from the one already accepted for p-7", http.StatusConflict)
				return
			}
			for _, sig := range sa.Signatures {
				for _, k := range ss.Keys {
					if k.ID == sig.SignerID && !slices.Contains(signers, k.ID) && sshsigner.Verify(k.Public, api.NamespaceApproval, sa.Body, sig.Sig) == nil {
						signers = append(signers, k.ID)
					}
				}
			}
			if len(signers) >= ss.Threshold {
				var ap api.Approval
				if jerr := json.Unmarshal(sa.Body, &ap); jerr != nil {
					t.Error(jerr)
				}
				decided = ap.Decision
				writeJSON(t, w, map[string]string{})
				return
			}
			w.WriteHeader(http.StatusAccepted)
		default:
			http.Error(w, "no", 404)
		}
	}))
	defer wh.Close()
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	run := func(a admin, now time.Time, extra ...string) result {
		d := Deps{Now: func() time.Time { return now }}
		return runCLI(t, d, append([]string{"--webhook", wh.URL, "--signer-ssh-key-file", a.keyFile, "--signer-id", a.id, "webhook", "approve", "p-7"}, extra...)...)
	}

	if r := run(alice, t0, "--ttl", "15m"); r.code != 0 || decided != "" || len(signers) != 1 {
		t.Fatalf("alice: %d %s, decided %q", r.code, r.err, decided)
	}
	if want := `{"id":"p-7","decision":"approve","expires":"2026-12-21T12:15:00Z","cluster":"prod"}`; string(stored) != want {
		t.Fatalf("first body %s, want %s", stored, want)
	}
	if r := run(carol, t0.Add(time.Minute), "--ttl", "5m"); r.code == 0 || !strings.Contains(r.err, "expires at 2026-12-21T12:15:00Z, after the --ttl limit of 2026-12-21T12:06:00Z") || len(posts) != 1 {
		t.Fatalf("carol with a --ttl shorter than the stored body: %d %s, %d posts", r.code, r.err, len(posts))
	}
	if r := run(carol, t0.Add(time.Minute), "--deny"); r.code == 0 || !strings.Contains(r.err, `already holds a "approve" decision signed by alice`) || len(posts) != 1 {
		t.Fatalf("carol denies after alice approved: %d %s, %d posts", r.code, r.err, len(posts))
	}
	hideStored = true
	if r := run(carol, t0.Add(time.Minute)); r.code == 0 || !strings.Contains(r.err, "differs") || len(signers) != 1 {
		t.Fatalf("fresh body after the first one: %d %s", r.code, r.err)
	}
	hideStored = false
	if r := run(bob, t0.Add(3*time.Minute), "--ttl", "1h"); r.code != 0 || decided != api.DecisionApprove || !slices.Equal(signers, []string{"alice", "bob"}) {
		t.Fatalf("bob: %d %s, decided %q, signers %v", r.code, r.err, decided, signers)
	}
	last := posts[len(posts)-1]
	if !bytes.Equal(last.Body, stored) || len(last.Signatures) != 1 || last.Signatures[0].SignerID != "bob" {
		t.Fatalf("bob posted %s with %d signatures", last.Body, len(last.Signatures))
	}
	if err := sshsigner.Verify(bob.key.Public, api.NamespaceApproval, stored, last.Signatures[0].Sig); err != nil {
		t.Fatalf("bob's signature over the stored body: %v", err)
	}
	if r := run(carol, t0); r.code == 0 || !strings.Contains(r.err, "not pending") {
		t.Fatalf("approve after the decision: %d %s", r.code, r.err)
	}

	decided, stored, signers = "", []byte(`{"id":"p-8","decision":"approve","expires":"2026-12-21T12:15:00Z"}`), []string{"alice"}
	n := len(posts)
	if r := run(bob, t0); r.code == 0 || !strings.Contains(r.err, `approval body for "p-8"`) || len(posts) != n {
		t.Fatalf("stored body for another id: %d %s", r.code, r.err)
	}
	for _, body := range []string{
		`{"id":"p-7","decision":"approve","expires":"2026-12-21T12:15:00Z","cluster":"dev"}`,
		`{"id":"p-7","decision":"approve","expires":"2026-12-21T12:15:00Z","cluster":"prod","requestHash":"` + strings.Repeat("0", 64) + `"}`,
		`{"id":"p-7","decision":"approve","expires":"2026-12-21T12:15:00Z"}`,
	} {
		stored = []byte(body)
		if r := run(bob, t0); r.code == 0 || !strings.Contains(r.err, "the pending entry names cluster \"prod\"") || len(posts) != n {
			t.Errorf("stored body %s: %d %s", body, r.code, r.err)
		}
	}
}

func TestSignerPubkeyCloud(t *testing.T) {
	isolate(t)
	der := []byte{0x30, 0x59, 0x01}
	type call struct{ id, key, alg, region string }
	var calls []call
	mk := func(ctx context.Context, id, key, alg, region string) (api.Signer, PublicKeyFunc, error) {
		calls = append(calls, call{id, key, alg, region})
		return idSigner(id), func(context.Context) ([]byte, error) { return der, nil }, nil
	}
	d := Deps{NewAWSKMSSigner: mk, NewGCPKMSSigner: mk, NewAzureKVSigner: mk}
	arn := "arn:aws:kms:eu-west-1:111122223333:key/abcd"
	gcp := "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	az := "https://v.vault.example/keys/admin/0123"
	cases := []struct {
		args []string
		want api.SignerKey
		call call
	}{
		{[]string{"--signer-awskms-key-arn", arn, "--signer-awskms-alg", "ECDSA_SHA_256"},
			api.SignerKey{ID: arn, Type: api.SignerTypeAWSKMS, Public: base64.StdEncoding.EncodeToString(der), KeyARN: arn, Alg: "ECDSA_SHA_256"},
			call{arn, arn, "ECDSA_SHA_256", "eu-west-1"}},
		{[]string{"--signer-id", "ops", "--signer-gcpkms-key-name", gcp, "--signer-gcpkms-alg", "EC_SIGN_P256_SHA256"},
			api.SignerKey{ID: "ops", Type: api.SignerTypeGCPKMS, Public: base64.StdEncoding.EncodeToString(der), KeyName: gcp, Alg: "EC_SIGN_P256_SHA256"},
			call{"ops", gcp, "EC_SIGN_P256_SHA256", ""}},
		{[]string{"--signer-azurekv-key-id", az, "--signer-azurekv-alg", "ES256"},
			api.SignerKey{ID: az, Type: api.SignerTypeAzureKV, Public: base64.StdEncoding.EncodeToString(der), KeyName: az, Alg: "ES256"},
			call{az, az, "ES256", ""}},
	}
	for _, c := range cases {
		calls = nil
		r := runCLI(t, d, append(c.args, "signer", "pubkey")...)
		if r.code != 0 {
			t.Fatalf("%v: %s", c.args, r.err)
		}
		var k api.SignerKey
		if jerr := json.Unmarshal([]byte(r.out), &k); jerr != nil {
			t.Fatal(jerr)
		}
		if k != c.want {
			t.Errorf("%v: got %+v, want %+v", c.args, k, c.want)
		}
		if len(calls) != 1 || calls[0] != c.call {
			t.Errorf("%v: factory calls %+v", c.args, calls)
		}
	}

	dir := isolate(t)
	if ferr := os.MkdirAll(filepath.Join(dir, ".config", "kanebitsu"), 0o700); ferr != nil {
		t.Fatal(ferr)
	}
	if ferr := os.WriteFile(filepath.Join(dir, ".config", "kanebitsu", "cli.yaml"), []byte(
		"signer:\n  gcpkms: {keyName: "+gcp+", alg: EC_SIGN_P384_SHA384}\n"), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	r := runCLI(t, d, "signer", "pubkey")
	var k api.SignerKey
	if jerr := json.Unmarshal([]byte(r.out), &k); jerr != nil {
		t.Fatal(jerr)
	}
	if r.code != 0 || k.Type != api.SignerTypeGCPKMS || k.Alg != "EC_SIGN_P384_SHA384" || k.KeyName != gcp {
		t.Fatalf("gcpkms from config: %s %+v", r.err, k)
	}
}

type idSigner string

func (s idSigner) ID() string { return string(s) }
func (s idSigner) Sign(context.Context, string, []byte) ([]byte, error) {
	return []byte("sig"), nil
}

func TestMLDSASigner(t *testing.T) {
	dir := isolate(t)
	pub := []byte("ml-dsa-65 public key bytes")
	var gotFile, gotID string
	d := Deps{
		NewMLDSASigner: func(id, keyFile string) (api.Signer, PublicKeyFunc, error) {
			gotFile, gotID = keyFile, id
			return idSigner("inner"), func(context.Context) ([]byte, error) { return pub, nil }, nil
		},
	}
	r := runCLI(t, d, "--signer-mldsa-key-file", "~/admin.mldsa", "signer", "pubkey")
	if r.code != 0 {
		t.Fatalf("pubkey: %s", r.err)
	}
	var k api.SignerKey
	if jerr := json.Unmarshal([]byte(r.out), &k); jerr != nil {
		t.Fatal(jerr)
	}
	want := api.SignerKey{ID: Fingerprint(pub), Type: api.SignerTypeMLDSA, Public: base64.StdEncoding.EncodeToString(pub), Alg: "ML-DSA-65"}
	if k != want || gotFile != filepath.Join(dir, "admin.mldsa") || gotID != "" {
		t.Fatalf("got %+v from %q, want %+v", k, gotFile, want)
	}
	if !strings.HasPrefix(k.ID, "SHA256:") {
		t.Fatalf("default id %q", k.ID)
	}

	if ferr := os.MkdirAll(filepath.Join(dir, ".config", "kanebitsu"), 0o700); ferr != nil {
		t.Fatal(ferr)
	}
	if ferr := os.WriteFile(filepath.Join(dir, ".config", "kanebitsu", "cli.yaml"), []byte("signer:\n  id: alice-pq\n  mldsa: {keyFile: /keys/a}\n"), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	r = runCLI(t, d, "signer", "pubkey")
	if jerr := json.Unmarshal([]byte(r.out), &k); jerr != nil {
		t.Fatal(jerr)
	}
	if r.code != 0 || k.ID != "alice-pq" || gotID != "alice-pq" || gotFile != "/keys/a" {
		t.Fatalf("mldsa from config: %s %+v", r.err, k)
	}

	alice := newAdmin(t, "alice")
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ss := api.SignerSet{Threshold: 1, Keys: []api.SignerKey{{ID: "alice-pq", Type: api.SignerTypeMLDSA, Alg: MLDSAAlg, Public: base64.StdEncoding.EncodeToString(pq.PublicKey().Bytes())}}}
	writeDefaultConfig(t, map[string]any{"cluster": "prod", "bootstrapSigners": signerSet(1, alice),
		"signer": map[string]any{"id": "alice-pq", "mldsa": map[string]string{"keyFile": "/keys/a"}}})
	g := genesis(t, ss, alice)
	_, staged := recordKeys(t, g)
	p := newFakePlugin(t, "m1", ss, g)
	signed := 0
	kr := countingKeyring{fakeKeyring: fakeKeyring{}, signed: &signed}
	r = runCLI(t, Deps{Keyring: kr, NewMLDSASigner: d.NewMLDSASigner}, "--master", p.url, "key", "retire", staged, "--out", filepath.Join(dir, "next.json"))
	if r.code != 0 || signed != 1 {
		t.Fatalf("propose with mldsa: %d %s, signed %d", r.code, r.err, signed)
	}
	sr, _ := readSigned(filepath.Join(dir, "next.json"))
	if len(sr.Signatures) != 1 || sr.Signatures[0].SignerID != "alice-pq" || string(sr.Signatures[0].Sig) != "sig" {
		t.Fatalf("signatures %+v", sr.Signatures)
	}
}

type countingKeyring struct {
	fakeKeyring
	signed *int
}

func (c countingKeyring) SignRecord(ctx context.Context, s api.Signer, body []byte) (api.Signature, error) {
	*c.signed++
	return c.fakeKeyring.SignRecord(ctx, s, body)
}

func TestSignerKeygen(t *testing.T) {
	dir := isolate(t)
	pub := []byte("generated public key")
	var gotPath string
	d := Deps{GenerateMLDSAKey: func(path string) (string, error) {
		gotPath = path
		return base64.StdEncoding.EncodeToString(pub), os.WriteFile(path, []byte("secret"), 0o600)
	}}
	out := filepath.Join(dir, "admin.mldsa")
	r := runCLI(t, d, "--signer-id", "bob-pq", "signer", "keygen", "--type", "mldsa", "--out", out)
	if r.code != 0 || gotPath != out {
		t.Fatalf("keygen: %d %s %q", r.code, r.err, gotPath)
	}
	var k api.SignerKey
	if jerr := json.Unmarshal([]byte(r.out), &k); jerr != nil {
		t.Fatal(jerr)
	}
	if k != (api.SignerKey{ID: "bob-pq", Type: api.SignerTypeMLDSA, Public: base64.StdEncoding.EncodeToString(pub), Alg: "ML-DSA-65"}) {
		t.Fatalf("key %+v", k)
	}
	gotPath = ""
	r = runCLI(t, d, "signer", "keygen", "--out", out)
	if r.code == 0 || !strings.Contains(r.err, "already exists") || gotPath != "" {
		t.Fatalf("overwrite: %d %s", r.code, r.err)
	}
	r = runCLI(t, d, "signer", "keygen", "--type", "ssh", "--out", filepath.Join(dir, "x"))
	if r.code == 0 || !strings.Contains(r.err, "only mldsa") {
		t.Fatalf("ssh keygen: %d %s", r.code, r.err)
	}
	r = runCLI(t, d, "signer", "keygen", "--type", "MLDSA", "--out", filepath.Join(dir, "y"))
	if jerr := json.Unmarshal([]byte(r.out), &k); jerr != nil {
		t.Fatal(jerr)
	}
	if r.code != 0 || k.ID != Fingerprint(pub) {
		t.Fatalf("default id: %d %s %+v", r.code, r.err, k)
	}
}
