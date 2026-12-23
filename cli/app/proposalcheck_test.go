package app

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/patrickdk77/kanebitsu/api"
)

type fixtureIDs struct{ active, staged string }

type tamper struct {
	name string
	f    func(r *api.Record, ids fixtureIDs)
}

func keyByID(r *api.Record, id string) *api.KeyEntry {
	if i := keyIndex(r.Keys, id); i >= 0 {
		return &r.Keys[i]
	}
	return nil
}

func lastKey(r *api.Record) *api.KeyEntry { return &r.Keys[len(r.Keys)-1] }

func leafOf(k *api.KeyEntry, slotID string) *api.SlotEntry {
	if _, leaf := findSlotParent(k.Policy, slotID); leaf != nil {
		return leaf.Slot
	}
	return nil
}

var commonTampers = []tamper{
	{"an extra slot", func(r *api.Record, ids fixtureIDs) {
		g := findPolicyNode(keyByID(r, ids.active).Policy, "r.1")
		g.Children = append(g.Children, api.PolicyNode{ID: "r.1.9", Slot: &api.SlotEntry{
			ID: "age-9", Type: api.SlotTypeAge, Params: map[string]string{"recipient": "age1evil"}, Wrapped: []byte("x")}})
	}},
	{"a lowered threshold", func(r *api.Record, ids fixtureIDs) { keyByID(r, ids.active).Policy.Threshold = 1 }},
	{"a changed signer set", func(r *api.Record, _ fixtureIDs) {
		r.Signers.Keys[0].ID = "mallory"
	}},
	{"an extra node", func(r *api.Record, _ fixtureIDs) {
		r.Nodes = append(r.Nodes, api.NodeInfo{Name: "evil", TPMWrapPub: "we", TPMAKPub: "ae"})
	}},
	{"a wrong parent", func(r *api.Record, _ fixtureIDs) { r.Parent = strings.Repeat("0", 64) }},
	{"a changed cluster", func(r *api.Record, _ fixtureIDs) { r.Cluster = "other" }},
	{"a skipped generation", func(r *api.Record, _ fixtureIDs) { r.Generation++ }},
}

func TestProposalMatchesAction(t *testing.T) {
	isolate(t)
	alice, bob := newAdmin(t, "alice"), newAdmin(t, "bob")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	newNode := api.NodeInfo{Name: "m4", TPMWrapPub: "w4", TPMAKPub: "a4", TPMKEMPub: "k4"}
	nodePlugin := newFakePlugin(t, "m4", ss)
	nodePlugin.nodeInfo = newNode
	twoAdmins := writeSignerSet(t, signerSet(1, alice, bob))

	actions := []struct {
		name   string
		args   []string
		prompt []string
		says   string
		extra  []tamper
	}{
		{"stage", []string{"key", "stage", "--policy", "2 of [tpm:m3, tang:https://t.example/?thp=x, 1 of [age:age1pq1abc, password:ops]]"}, []string{"pw", "pw"},
			"stage key k", []tamper{
				{"a new key with another thp", func(r *api.Record, _ fixtureIDs) { leafOf(lastKey(r), "tang-0").Params["thp"] = "evil" }},
				{"a new key with a lowered threshold", func(r *api.Record, _ fixtureIDs) { lastKey(r).Policy.Threshold = 1 }},
				{"a new key with another node's tpm key", func(r *api.Record, _ fixtureIDs) { leafOf(lastKey(r), "tpm-m3").Params["pub"] = "w1" }},
				{"a new key without the ML-KEM half", func(r *api.Record, _ fixtureIDs) { delete(leafOf(lastKey(r), "tpm-m3").Params, "kem") }},
				{"a new key with an extra slot", func(r *api.Record, _ fixtureIDs) {
					p := lastKey(r).Policy
					p.Children = append(p.Children, api.PolicyNode{ID: "r.3", Slot: &api.SlotEntry{ID: "age-9", Type: api.SlotTypeAge, Params: map[string]string{"recipient": "age1evil"}, Wrapped: []byte("x")}})
				}},
				{"a new key that is active", func(r *api.Record, _ fixtureIDs) { lastKey(r).State = api.KeyActive }},
				{"a second new key", func(r *api.Record, _ fixtureIDs) {
					k := *lastKey(r)
					k.ID = "k20261221-0000beef"
					r.Keys = append(r.Keys, k)
				}},
			}},
		{"activate", []string{"key", "activate", "STAGED"}, nil, "activate key", []tamper{
			{"the old active key dropped", func(r *api.Record, ids fixtureIDs) {
				r.Keys = append(r.Keys[:0:0], *keyByID(r, ids.staged))
			}},
			{"the old active key archived", func(r *api.Record, ids fixtureIDs) {
				k := keyByID(r, ids.active)
				k.State, k.Policy, k.Archive = api.KeyArchived, nil, &api.Archived{WrappedBy: ids.staged, Sealed: []byte("s")}
			}},
		}},
		{"retire", []string{"key", "retire", "STAGED"}, nil, "retire key", []tamper{
			{"the active key retired too", func(r *api.Record, ids fixtureIDs) { keyByID(r, ids.active).State = api.KeyRetiring }},
		}},
		{"archive", []string{"key", "archive", "STAGED"}, nil, "archive key", []tamper{
			{"an archive under the wrong key", func(r *api.Record, ids fixtureIDs) { keyByID(r, ids.staged).Archive.WrappedBy = "k20261221-0000beef" }},
			{"an archive that keeps the policy", func(r *api.Record, ids fixtureIDs) {
				keyByID(r, ids.staged).Policy = keyByID(r, ids.active).Policy
			}},
		}},
		{"drop", []string{"key", "drop", "STAGED"}, nil, "drop key", []tamper{
			{"the active key dropped too", func(r *api.Record, _ fixtureIDs) { r.Keys = nil }},
		}},
		{"add-slot", []string{"slot", "add", "ACTIVE", "--parent", "r.1", "age:age1pq1new"}, nil, "add slot age-1", []tamper{
			{"a slot for another recipient", func(r *api.Record, ids fixtureIDs) {
				leafOf(keyByID(r, ids.active), "age-1").Params["recipient"] = "age1evil"
			}},
			{"a slot under another group", func(r *api.Record, ids fixtureIDs) {
				p := keyByID(r, ids.active).Policy
				g1, g0 := findPolicyNode(p, "r.1"), findPolicyNode(p, "r.0")
				n := g1.Children[len(g1.Children)-1]
				g1.Children = g1.Children[:len(g1.Children)-1]
				n.ID = "r.0.3"
				g0.Children = append(g0.Children, n)
			}},
			{"a raised group threshold", func(r *api.Record, ids fixtureIDs) {
				findPolicyNode(keyByID(r, ids.active).Policy, "r.1").Threshold = 2
			}},
		}},
		{"remove-slot", []string{"slot", "remove", "ACTIVE", "tpm-m2"}, nil, "remove slot tpm-m2", []tamper{
			{"a second slot removed", func(r *api.Record, ids fixtureIDs) {
				g := findPolicyNode(keyByID(r, ids.active).Policy, "r.0")
				g.Children = g.Children[:1]
			}},
		}},
		{"add-node", []string{"node", "add", "m4", "--from", nodePlugin.url}, nil, "add node m4", []tamper{
			{"the new node with other keys", func(r *api.Record, _ fixtureIDs) { r.Nodes[len(r.Nodes)-1].TPMKEMPub = "evil" }},
		}},
		{"remove-node", []string{"node", "remove", "m3"}, nil, "remove node m3", []tamper{
			{"another node removed", func(r *api.Record, _ fixtureIDs) { r.Nodes = r.Nodes[:1] }},
		}},
		{"set-signers", []string{"signers", "set", twoAdmins}, nil, "signers 1 of [alice (ssh " + sshFP(t, alice.key) + ")] become 1 of [alice (ssh " + sshFP(t, alice.key) + "), bob (ssh " + sshFP(t, bob.key) + ")]", []tamper{
			{"another threshold", func(r *api.Record, _ fixtureIDs) { r.Signers.Threshold = 2 }},
		}},
	}

	run := func(args []string, prompt []string, tm *tamper) (result, *fakePlugin) {
		forgetGenerations(t)
		g := genesis(t, ss, alice)
		active, staged := recordKeys(t, g)
		ids := fixtureIDs{active, staged}
		p := newFakePlugin(t, "m1", ss, g)
		p.status.Keys = []api.KeyStatus{{ID: active, State: api.KeyActive, Loaded: true}, {ID: staged, State: api.KeyStaged, Loaded: true}}
		if tm != nil {
			p.tamper = func(r *api.Record) { tm.f(r, ids) }
		}
		rep := strings.NewReplacer("ACTIVE", active, "STAGED", staged)
		full := make([]string, 0, 6+len(args))
		full = append(full, "--master", p.url, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice")
		for _, a := range args {
			full = append(full, rep.Replace(a))
		}
		return runCLI(t, Deps{Prompt: &fakePrompt{answers: prompt}}, full...), p
	}

	for _, ac := range actions {
		r, p := run(ac.args, ac.prompt, nil)
		if r.code != 0 || !strings.Contains(r.out, "generation 2 of cluster prod:\n  ") || !strings.Contains(r.out, ac.says) || len(p.pushes) != 1 {
			t.Errorf("%s: correct proposal: %d %q %s, %d pushes", ac.name, r.code, r.out, r.err, len(p.pushes))
		}
		for _, tm := range append(append([]tamper{}, commonTampers...), ac.extra...) {
			r, p := run(ac.args, ac.prompt, &tm)
			if r.code == 0 || !strings.Contains(r.err, "proposal from") || len(p.pushes) != 0 || strings.Contains(r.out, "pushed") {
				t.Errorf("%s with %s: %d %q %s, %d pushes", ac.name, tm.name, r.code, r.out, r.err, len(p.pushes))
			}
			if len(p.proposals) != 1 {
				t.Errorf("%s with %s: %d proposals", ac.name, tm.name, len(p.proposals))
			}
		}
	}
}

func TestInitProposalMatchesRequest(t *testing.T) {
	isolate(t)
	alice, bob := newAdmin(t, "alice"), newAdmin(t, "bob")
	ss := signerSet(1, alice, bob)
	trustSigners(t, ss)
	policy := "2 of [tpm:m1, tang:https://t.example/?thp=x&attest=none]"
	run := func(f func(r *api.Record)) (result, *fakePlugin) {
		p := newFakePlugin(t, "m1", ss)
		p.tamper = f
		return runCLI(t, Deps{}, "--master", p.url, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice",
			"init", "--policy", policy, "--signers", writeSignerSet(t, ss)), p
	}
	r, p := run(nil)
	if r.code != 0 || !strings.Contains(r.out, "init cluster prod with node m1") || !strings.Contains(r.out, "active key k") || len(p.pushes) != 1 {
		t.Fatalf("init: %d %q %s", r.code, r.out, r.err)
	}
	for _, tm := range []struct {
		name string
		f    func(r *api.Record)
	}{
		{"an extra node", func(r *api.Record) {
			r.Nodes = append(r.Nodes, api.NodeInfo{Name: "evil", TPMWrapPub: "we", TPMAKPub: "ae"})
		}},
		{"another signer set", func(r *api.Record) { r.Signers.Keys = r.Signers.Keys[:1] }},
		{"a lowered threshold", func(r *api.Record) { r.Keys[0].Policy.Threshold = 1 }},
		{"a staged first key", func(r *api.Record) { r.Keys[0].State = api.KeyStaged }},
		{"a second key", func(r *api.Record) {
			k := r.Keys[0]
			k.ID, k.State = "k20261221-0000beef", api.KeyStaged
			r.Keys = append(r.Keys, k)
		}},
		{"a parent", func(r *api.Record) { r.Parent = strings.Repeat("0", 64) }},
		{"another attest mode", func(r *api.Record) { leafOf(&r.Keys[0], "tang-0").Params["attest"] = "tpm" }},
	} {
		r, p := run(tm.f)
		if r.code == 0 || !strings.Contains(r.err, "proposal from") || len(p.pushes) != 0 {
			t.Errorf("init with %s: %d %q %s", tm.name, r.code, r.out, r.err)
		}
	}
}

func TestRecordSignChecksTheChange(t *testing.T) {
	isolate(t)
	alice, bob, carol := newAdmin(t, "alice"), newAdmin(t, "bob"), newAdmin(t, "carol")
	ss := signerSet(2, alice, bob, carol)
	trustSigners(t, ss)
	g := genesis(t, ss, alice, bob)
	active, _ := recordKeys(t, g)
	p := newFakePlugin(t, "m1", ss, g)
	as := func(a admin, args ...string) []string {
		return append([]string{"--master", p.url, "--signer-ssh-key-file", a.keyFile, "--signer-id", a.id}, args...)
	}
	file := filepath.Join(t.TempDir(), "next.json")
	r := runCLI(t, Deps{}, as(alice, "slot", "add", active, "--parent", "r.1", "age:age1pq1new", "--out", file)...)
	if r.code != 0 || !strings.Contains(r.out, "add slot age-1") {
		t.Fatalf("propose: %d %q %s", r.code, r.out, r.err)
	}
	r = runCLI(t, Deps{}, as(bob, "record", "sign", file)...)
	if r.code != 0 || !strings.Contains(r.out, "key "+active+": add slot age-1 (age:age1pq1new) as node r.1.2, so group r.1 becomes 1 of 3") {
		t.Fatalf("record sign: %d %q %s", r.code, r.out, r.err)
	}

	chainFile := filepath.Join(t.TempDir(), "chain.json")
	if ferr := os.WriteFile(chainFile, must(json.Marshal(api.ChainResponse{Chain: p.chain})), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	r = runCLI(t, Deps{}, "--signer-ssh-key-file", carol.keyFile, "--signer-id", "carol", "record", "sign", "--chain", chainFile, file)
	if r.code != 0 || !strings.Contains(r.out, "add slot age-1") {
		t.Fatalf("record sign --chain: %d %q %s", r.code, r.out, r.err)
	}
	r = runCLI(t, Deps{}, "--signer-ssh-key-file", carol.keyFile, "--signer-id", "carol", "record", "sign", file)
	if r.code == 0 || !strings.Contains(r.err, "no master configured") {
		t.Fatalf("record sign without a chain: %d %s", r.code, r.err)
	}

	sr, _ := readSigned(file)
	var first api.Record
	if jerr := json.Unmarshal(g.Body, &first); jerr != nil {
		t.Fatal(jerr)
	}
	for _, tm := range []struct {
		name, want string
		f          func(r *api.Record)
	}{
		{"two changes", "changes more than add-node", func(r *api.Record) {
			r.Nodes = append(r.Nodes, api.NodeInfo{Name: "evil", TPMWrapPub: "we", TPMAKPub: "ae"})
		}},
		{"a lowered threshold", "", func(r *api.Record) { keyByID(r, active).Policy.Threshold = 1 }},
		{"no change", "changes nothing", func(r *api.Record) { r.Keys = first.Keys }},
	} {
		var rec api.Record
		if jerr := json.Unmarshal(sr.Body, &rec); jerr != nil {
			t.Fatal(jerr)
		}
		tm.f(&rec)
		bad := api.SignedRecord{Body: must(json.Marshal(rec)), Signatures: sr.Signatures}
		badFile := filepath.Join(t.TempDir(), "bad.json")
		if werr := writeSigned(badFile, bad); werr != nil {
			t.Fatal(werr)
		}
		r := runCLI(t, Deps{}, as(carol, "record", "sign", badFile)...)
		if r.code == 0 || !strings.Contains(r.err, "refused") || !strings.Contains(r.err, tm.want) {
			t.Errorf("record sign with %s: %d %q %s", tm.name, r.code, r.out, r.err)
		}
		if got, _ := readSigned(badFile); len(got.Signatures) != len(sr.Signatures) {
			t.Errorf("record sign with %s wrote a signature", tm.name)
		}
	}
}

func sshFP(t *testing.T, k api.SignerKey) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Public))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub.Marshal())
	return hex.EncodeToString(sum[:8])
}

func TestSignerChangeShowsKeys(t *testing.T) {
	isolate(t)
	alice, bob, carol, mallory := newAdmin(t, "alice"), newAdmin(t, "bob"), newAdmin(t, "carol"), newAdmin(t, "mallory")
	ss := signerSet(2, alice, bob, carol)
	trustSigners(t, ss)
	p := newFakePlugin(t, "m1", ss, genesis(t, ss, alice, bob))
	swapped := signerSet(2, alice, bob, carol)
	swapped.Keys[1].Public = mallory.key.Public
	file := filepath.Join(t.TempDir(), "next.json")
	r := runCLI(t, Deps{}, "--master", p.url, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice", "signers", "set", writeSignerSet(t, swapped), "--out", file)
	if r.code != 0 {
		t.Fatalf("propose: %d %s", r.code, r.err)
	}
	r = runCLI(t, Deps{}, "--master", p.url, "--signer-ssh-key-file", carol.keyFile, "--signer-id", "carol", "record", "sign", file)
	want := "signer bob changes key: bob (ssh " + sshFP(t, bob.key) + ") becomes bob (ssh " + sshFP(t, mallory.key) + ")"
	if r.code != 0 || !strings.Contains(r.out, want) || !strings.Contains(r.out, "become 2 of [alice (ssh "+sshFP(t, alice.key)+"), bob (ssh "+sshFP(t, mallory.key)+"), carol (ssh "+sshFP(t, carol.key)+")]") {
		t.Fatalf("record sign of a swapped key: %d %q %s, want %q", r.code, r.out, r.err, want)
	}
	if strings.Contains(r.out, "signer alice changes key") || strings.Contains(r.out, "signer carol changes key") {
		t.Fatalf("unchanged signers reported as changed: %q", r.out)
	}

	raw := []byte("cloud public key")
	sum := sha256.Sum256(raw)
	fp := hex.EncodeToString(sum[:8])
	for k, want := range map[api.SignerKey]string{
		{ID: "ops", Type: api.SignerTypeAWSKMS, Public: base64.StdEncoding.EncodeToString(raw), KeyARN: "arn:aws:kms:us-east-1:111122223333:key/abcd", Alg: "ML_DSA_SHAKE_256"}: "ops (awskms " + fp + " arn:aws:kms:us-east-1:111122223333:key/abcd)",
		{ID: "gcp", Type: api.SignerTypeGCPKMS, Public: base64.StdEncoding.EncodeToString(raw), KeyName: "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"}:  "gcp (gcpkms " + fp + " projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1)",
		{ID: "pq", Type: api.SignerTypeMLDSA, Public: base64.StdEncoding.EncodeToString(raw), Alg: "ML-DSA-65"}:                                                                 "pq (mldsa " + fp + ")",
	} {
		if got := describeSigners(api.SignerSet{Threshold: 1, Keys: []api.SignerKey{k}}); got != "1 of ["+want+"]" {
			t.Errorf("%s: %q, want %q", k.ID, got, "1 of ["+want+"]")
		}
	}
}

func TestAddSlotFollowsNextIndex(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	rec := genesisRecord(t, ss)
	active := rec.Keys[0].ID
	findPolicyNode(rec.Keys[0].Policy, "r.1").NextIndex = 5
	g := signedRecord(t, rec, alice)
	run := func(tm func(r *api.Record)) (result, *fakePlugin) {
		forgetGenerations(t)
		p := newFakePlugin(t, "m1", ss, g)
		p.tamper = tm
		return runCLI(t, Deps{}, "--master", p.url, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice",
			"slot", "add", active, "--parent", "r.1", "age:age1pq1new"), p
	}
	r, p := run(nil)
	if r.code != 0 || !strings.Contains(r.out, "as node r.1.5") || len(p.pushes) != 1 {
		t.Fatalf("add slot under a group with nextIndex 5: %d %q %s", r.code, r.out, r.err)
	}
	for name, tm := range map[string]func(r *api.Record){
		"a reused index": func(r *api.Record) {
			g := findPolicyNode(keyByID(r, active).Policy, "r.1")
			g.Children[len(g.Children)-1].ID = "r.1.2"
			g.NextIndex = 3
		},
		"a lowered nextIndex": func(r *api.Record) { findPolicyNode(keyByID(r, active).Policy, "r.1").NextIndex = 5 },
	} {
		r, p := run(tm)
		if r.code == 0 || !strings.Contains(r.err, "proposal from") || len(p.pushes) != 0 {
			t.Errorf("%s: %d %q %s", name, r.code, r.out, r.err)
		}
	}
}

func TestProposalsVerifyTheChain(t *testing.T) {
	isolate(t)
	alice, mallory := newAdmin(t, "alice"), newAdmin(t, "mallory")
	ss := signerSet(1, alice)
	g1 := genesis(t, ss, alice)
	g2 := nextRecord(t, g1, alice)
	_, staged := recordKeys(t, g1)
	master := newFakePlugin(t, "m1", ss, g1, g2)
	signer := []string{"--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice"}
	propose := func(extra ...string) result {
		return runCLI(t, Deps{}, append(append([]string{"--master", master.url}, signer...), append([]string{"key", "retire", staged}, extra...)...)...)
	}
	refused := func(name, want string, r result) {
		t.Helper()
		if r.code == 0 || !strings.Contains(r.err, want) || len(master.proposals) != 0 || len(master.pushes) != 0 {
			t.Errorf("%s: %d %q %s, %d proposals, %d pushes", name, r.code, r.out, r.err, len(master.proposals), len(master.pushes))
		}
	}

	trustSigners(t, ss)
	if r := runCLI(t, Deps{}, "--master", master.url, "record", "verify"); r.code != 0 {
		t.Fatalf("verify: %d %s", r.code, r.err)
	}
	older := "the chain of cluster prod ends at generation 1, but generation 2 was verified on this machine before"
	master.setChain(g1)
	refused("a truncated chain", older, propose())

	file := filepath.Join(t.TempDir(), "next.json")
	var rec api.Record
	if jerr := json.Unmarshal(g2.Body, &rec); jerr != nil {
		t.Fatal(jerr)
	}
	if werr := writeSigned(file, signedRecord(t, rec)); werr != nil {
		t.Fatal(werr)
	}
	r := runCLI(t, Deps{}, append(append([]string{"--master", master.url}, signer...), "record", "sign", file)...)
	if got, _ := readSigned(file); r.code == 0 || !strings.Contains(r.err, older) || len(got.Signatures) != 0 {
		t.Errorf("record sign on a truncated chain: %d %s, %d signatures", r.code, r.err, len(got.Signatures))
	}
	chainFile := filepath.Join(t.TempDir(), "chain.json")
	if ferr := os.WriteFile(chainFile, must(json.Marshal(api.ChainResponse{Chain: []api.SignedRecord{g1}})), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	r = runCLI(t, Deps{}, slices.Concat(signer, []string{"record", "sign", "--chain", chainFile, file})...)
	if got, _ := readSigned(file); r.code == 0 || !strings.Contains(r.err, older) || len(got.Signatures) != 0 {
		t.Errorf("record sign --chain on a truncated chain: %d %s, %d signatures", r.code, r.err, len(got.Signatures))
	}
	if werr := writeSigned(file, signedRecord(t, rec, alice)); werr != nil {
		t.Fatal(werr)
	}
	refused("record push on a truncated chain", older, runCLI(t, Deps{}, append(append([]string{"--master", master.url}, signer...), "record", "push", file)...))

	master.setChain()
	refused("init on an emptied chain", "the chain of cluster prod is empty, but generation 2 was verified on this machine before",
		runCLI(t, Deps{}, append(append([]string{"--master", master.url}, signer...), "init", "--policy", "tpm:m1", "--signers", writeSignerSet(t, ss))...))

	master.setChain(g1, g2)
	writeDefaultConfig(t, map[string]any{"cluster": "prod"})
	refused("no bootstrap signers", "no bootstrapSigners", propose())
	writeDefaultConfig(t, map[string]any{"bootstrapSigners": ss})
	refused("no cluster", "no cluster in the config", propose())
	trustSigners(t, signerSet(1, mallory))
	refused("a chain from other signers", "verify the chain", propose())
	writeDefaultConfig(t, map[string]any{"cluster": "dev", "bootstrapSigners": ss})
	refused("a chain for another cluster", `the verified chain is for cluster "prod", the config names "dev"`, propose())

	trustSigners(t, ss)
	forgetGenerations(t)
	other := newFakePlugin(t, "m1", ss)
	other.tamper = func(r *api.Record) { r.Cluster = "dev" }
	r = runCLI(t, Deps{}, append(append([]string{"--master", other.url}, signer...), "init", "--policy", "tpm:m1", "--signers", writeSignerSet(t, ss))...)
	if r.code == 0 || !strings.Contains(r.err, `the record is for cluster "dev", the config names "prod"`) || len(other.pushes) != 0 {
		t.Errorf("init proposal for another cluster: %d %s", r.code, r.err)
	}
}

func TestProposalsRefuseX25519Age(t *testing.T) {
	isolate(t)
	alice, bob := newAdmin(t, "alice"), newAdmin(t, "bob")
	ss := signerSet(1, alice, bob)
	trustSigners(t, ss)
	const x25519 = "age152mrkrlg83nvnt2yjwmnae777u9pcxerk4s9hsadlwh8axt7muks3fu3v9"
	const want = "X25519 age recipients (age1...) are not post-quantum: use an age1pq1 recipient"
	signer := func(a admin) []string {
		return []string{"--signer-ssh-key-file", a.keyFile, "--signer-id", a.id}
	}

	p0 := newFakePlugin(t, "m1", ss)
	args := append(append([]string{"--master", p0.url}, signer(alice)...), "init", "--policy", "1 of [tpm:m1, age:"+x25519+"]", "--signers", writeSignerSet(t, ss))
	if r := runCLI(t, Deps{}, args...); r.code == 0 || !strings.Contains(r.err, want) || len(p0.proposals) != 0 {
		t.Errorf("init: %d %q %s, %d proposals", r.code, r.out, r.err, len(p0.proposals))
	}

	g := genesis(t, ss, alice)
	active, _ := recordKeys(t, g)
	p := newFakePlugin(t, "m1", ss, g)
	as := func(a admin, args ...string) []string {
		return append(append([]string{"--master", p.url}, signer(a)...), args...)
	}
	for name, args := range map[string][]string{
		"stage":    {"key", "stage", "--policy", "1 of [tpm:m1, age:" + x25519 + "]"},
		"add-slot": {"slot", "add", active, "--parent", "r.1", "age:" + x25519},
	} {
		args = append(args, "--out", filepath.Join(t.TempDir(), name+".json"))
		if r := runCLI(t, Deps{}, as(alice, args...)...); r.code == 0 || !strings.Contains(r.err, want) || len(p.proposals) != 0 {
			t.Errorf("%s: %d %q %s, %d proposals", name, r.code, r.out, r.err, len(p.proposals))
		}
	}

	file := filepath.Join(t.TempDir(), "next.json")
	if r := runCLI(t, Deps{}, as(alice, "slot", "add", active, "--parent", "r.1", "age:age1pq1new", "--out", file)...); r.code != 0 {
		t.Fatalf("propose: %d %q %s", r.code, r.out, r.err)
	}
	sr, err := readSigned(file)
	if err != nil {
		t.Fatal(err)
	}
	var rec api.Record
	if jerr := json.Unmarshal(sr.Body, &rec); jerr != nil {
		t.Fatal(jerr)
	}
	leafOf(keyByID(&rec, active), "age-1").Params["recipient"] = x25519
	bad := filepath.Join(t.TempDir(), "x25519.json")
	if werr := writeSigned(bad, api.SignedRecord{Body: must(json.Marshal(rec)), Signatures: sr.Signatures}); werr != nil {
		t.Fatal(werr)
	}
	if r := runCLI(t, Deps{}, as(bob, "record", "sign", bad)...); r.code == 0 || !strings.Contains(r.err, want) {
		t.Errorf("record sign of an X25519 age slot: %d %q %s", r.code, r.out, r.err)
	}
}
