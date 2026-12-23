package app

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/sshsigner"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/slots/soft"
	"github.com/patrickdk77/kanebitsu/slots/tpm"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

type relayWebhook struct {
	t       *testing.T
	mu      sync.Mutex
	pending []any
	posts   []api.SignedApproval
	strays  []string
	srv     *httptest.Server
}

func newRelayWebhook(t *testing.T, pending ...any) *relayWebhook {
	w := &relayWebhook{t: t, pending: pending}
	w.srv = httptest.NewServer(w)
	t.Cleanup(w.srv.Close)
	return w
}

func (w *relayWebhook) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == api.WebhookPathPending:
		writeJSON(w.t, rw, w.pending)
	case r.Method == http.MethodPost && r.URL.Path == api.WebhookPathApprove:
		var sa api.SignedApproval
		if err := json.NewDecoder(r.Body).Decode(&sa); err != nil {
			http.Error(rw, err.Error(), 400)
			return
		}
		w.posts = append(w.posts, sa)
		rw.WriteHeader(http.StatusNoContent)
	default:
		w.strays = append(w.strays, r.Method+" "+r.URL.Path)
		http.Error(rw, "not here", 404)
	}
}

func (w *relayWebhook) state() ([]api.SignedApproval, []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]api.SignedApproval{}, w.posts...), append([]string{}, w.strays...)
}

func fakeTangRequest(t *testing.T, uc api.UnlockContext) string {
	t.Helper()
	b, _ := json.Marshal(uc)
	return tangslot.RequestHash(base64.StdEncoding.EncodeToString(b), []byte(`{"kty":"EC","crv":"P-521","x":"blinded"}`))
}

func attackerNode(t *testing.T, name string) (api.NodeInfo, *rsa.PrivateKey) {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(der)
	return api.NodeInfo{Name: name, TPMWrapPub: pub, TPMAKPub: pub, TPMKEMPub: base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())}, rk
}

func simulatedNode(t *testing.T, dir, name string) (*tpm.TPM, api.NodeInfo) {
	t.Helper()
	sim, err := simulator.Get()
	if err != nil {
		t.Skipf("TPM simulator unavailable: %v", err)
	}
	t.Cleanup(func() {
		if cerr := sim.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	node, err := tpm.OpenTransport(tpm.Config{StateDir: filepath.Join(dir, name), Node: name}, transport.FromReadWriter(sim))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := node.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	info, err := node.NodeInfo()
	if err != nil || info.TPMKEMPub == "" {
		t.Fatalf("node info %+v: %v", info, err)
	}
	return node, info
}

func TestWebhookRelaySealsToTheNodeTPM(t *testing.T) {
	dir := isolate(t)
	ctx := context.Background()
	node, m2 := simulatedNode(t, dir, "m2")

	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(dir, "admin.age")
	if ferr := os.WriteFile(idFile, []byte(id.String()+"\n"), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	otherFile := filepath.Join(dir, "other.age")
	if ferr := os.WriteFile(otherFile, []byte(other.String()+"\n"), 0o600); ferr != nil {
		t.Fatal(ferr)
	}

	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	nodes := []api.NodeInfo{{Name: "m1", TPMWrapPub: "w1", TPMAKPub: "a1"}, m2}
	reg := api.SlotRegistry{api.SlotTypeTang: testSlot(api.SlotTypeTang), api.SlotTypeAge: soft.NewAgeSlot()}
	spec, err := keyring.ParsePolicy("2 of [tang:https://unlock.example/?thp=abc, age:" + id.Recipient().String() + "]")
	if err != nil {
		t.Fatal(err)
	}
	u, entry, err := keyring.NewKey(ctx, reg, "prod", nodes, spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	u.Wipe()
	entry.State = api.KeyActive
	ageID := entry.Policy.Children[1].Slot.ID
	rec := api.Record{Format: api.RecordFormat, Cluster: "prod", Generation: 1, Signers: ss, Nodes: nodes, Keys: []api.KeyEntry{entry}}
	master := newFakePlugin(t, "m1", ss, signedRecord(t, rec, alice))

	uc := api.UnlockContext{Cluster: "prod", Node: "m2", KeyID: entry.ID, SlotID: "tang-0", Operator: []string{ageID}}
	hash := fakeTangRequest(t, uc)
	evil, evilKey := attackerNode(t, "m2")
	evilRec := rec
	evilRec.Nodes = []api.NodeInfo{evil}
	pending := struct {
		api.PendingUnlock
		NodeInfo api.NodeInfo       `json:"nodeInfo"`
		Chain    []api.SignedRecord `json:"chain"`
	}{
		PendingUnlock: api.PendingUnlock{ID: "p-1", Context: uc, Attested: true, RequestHash: hash},
		NodeInfo:      evil,
		Chain:         []api.SignedRecord{signedRecord(t, evilRec, alice)},
	}
	wh := newRelayWebhook(t, pending)

	r := runCLI(t, Deps{Keyring: realKeyring{}}, "--master", master.url, "--webhook", wh.srv.URL,
		"--bootstrap-signers", writeSignerSet(t, ss), "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice",
		"--identity", otherFile, "--identity", idFile, "webhook", "approve", "p-1")
	if r.code != 0 || !strings.Contains(r.out, "p-1: approve sent as alice, with input for "+ageID+" sealed to node m2") {
		t.Fatalf("approve: %d %q %s", r.code, r.out, r.err)
	}
	posts, strays := wh.state()
	if len(strays) != 0 {
		t.Fatalf("the CLI asked the webhook for %v", strays)
	}
	if len(posts) != 1 || len(posts[0].Signatures) != 1 || len(posts[0].Inputs) != 1 || posts[0].Inputs[0].SlotID != ageID {
		t.Fatalf("posts %+v", posts)
	}
	if err = sshsigner.Verify(alice.key.Public, api.NamespaceApproval, posts[0].Body, posts[0].Signatures[0].Sig); err != nil {
		t.Fatalf("approval signature: %v", err)
	}
	sealed := posts[0].Inputs[0].Sealed
	if sealed[0] != 0x02 {
		t.Fatalf("sealed input has version %#x, want the 0x02 hybrid", sealed[0])
	}

	open := func(slotID string) ([]byte, error) {
		return node.Slot().Unwrap(ctx, api.SlotRequest{Cluster: "prod", KeyID: entry.ID, SlotID: slotID, Params: map[string]string{"node": "m2"}}, sealed, nil)
	}
	share, err := open("relay-v1/" + ageID + "/" + hash)
	if err != nil {
		t.Fatalf("the node TPM cannot open the input: %v", err)
	}
	want, err := soft.AgeDecrypt([]string{idFile}, api.SlotRequest{Cluster: "prod", KeyID: entry.ID, SlotID: ageID, Params: entry.Policy.Children[1].Slot.Params}, entry.Policy.Children[1].Slot.Wrapped)
	if err != nil || string(share) != string(want) {
		t.Fatalf("opened share differs from the age slot's secret: %v", err)
	}
	k, err := keyring.Unlock(ctx, reg, "prod", entry, map[string]*api.OperatorInput{ageID: {Secret: share}})
	if err != nil {
		t.Fatalf("unlock with the relayed share: %v", err)
	}
	k.Wipe()

	otherHash := fakeTangRequest(t, api.UnlockContext{Cluster: "prod", Node: "m2", KeyID: entry.ID, SlotID: "tang-0"})
	for _, slotID := range []string{"relay-v1/" + ageID + "/" + otherHash, "relay-v1/tang-0/" + hash, ageID} {
		if _, err := open(slotID); err == nil {
			t.Errorf("input opened under slot id %s", slotID)
		}
	}
	label := sha256.Sum256(api.SlotRequest{Cluster: "prod", KeyID: entry.ID, SlotID: "relay-v1/" + ageID + "/" + hash}.AAD())
	if _, err := rsa.DecryptOAEP(sha256.New(), nil, evilKey, sealed[1:257], append(label[:], 0)); err == nil {
		t.Fatal("the key the webhook offered opens the RSA half")
	}
}

func TestWebhookRelaySealsPasswordToTheNodeTPM(t *testing.T) {
	dir := isolate(t)
	ctx := context.Background()
	node, m2 := simulatedNode(t, dir, "m2")

	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	nodes := []api.NodeInfo{{Name: "m1", TPMWrapPub: "w1", TPMAKPub: "a1"}, m2}
	reg := api.SlotRegistry{api.SlotTypeTang: testSlot(api.SlotTypeTang), api.SlotTypePassword: soft.NewPasswordSlot()}
	spec, err := keyring.ParsePolicy("2 of [tang:https://unlock.example/?thp=abc, password:ops]")
	if err != nil {
		t.Fatal(err)
	}
	const passphrase = "correct horse battery staple"
	u, entry, err := keyring.NewKey(ctx, reg, "prod", nodes, spec, map[string]*api.OperatorInput{"ops": {Passphrase: []byte(passphrase)}})
	if err != nil {
		t.Fatal(err)
	}
	u.Wipe()
	entry.State = api.KeyActive
	pwSlot := entry.Policy.Children[1].Slot
	if pwSlot.Type != api.SlotTypePassword {
		t.Fatalf("slot 1 is %s", pwSlot.Type)
	}
	rec := api.Record{Format: api.RecordFormat, Cluster: "prod", Generation: 1, Signers: ss, Nodes: nodes, Keys: []api.KeyEntry{entry}}
	master := newFakePlugin(t, "m1", ss, signedRecord(t, rec, alice))

	uc := api.UnlockContext{Cluster: "prod", Node: "m2", KeyID: entry.ID, SlotID: "tang-0", Operator: []string{pwSlot.ID}}
	hash := fakeTangRequest(t, uc)
	wh := newRelayWebhook(t, api.PendingUnlock{ID: "p-1", Context: uc, Attested: true, RequestHash: hash})

	prompt := &fakePrompt{answers: []string{passphrase}}
	r := runCLI(t, Deps{Keyring: realKeyring{}, Prompt: prompt}, "--master", master.url, "--webhook", wh.srv.URL,
		"--bootstrap-signers", writeSignerSet(t, ss), "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice",
		"webhook", "approve", "p-1", "--password-slot", pwSlot.ID)
	if r.code != 0 || !strings.Contains(r.out, "p-1: approve sent as alice, with input for "+pwSlot.ID+" sealed to node m2") {
		t.Fatalf("approve: %d %q %s", r.code, r.out, r.err)
	}
	if want := "Passphrase for " + entry.ID + "/" + pwSlot.ID + " (password:ops): "; len(prompt.prompts) != 1 || prompt.prompts[0] != want {
		t.Fatalf("prompts %q, want %q", prompt.prompts, want)
	}
	posts, strays := wh.state()
	if len(strays) != 0 {
		t.Fatalf("the CLI asked the webhook for %v", strays)
	}
	if len(posts) != 1 || len(posts[0].Inputs) != 1 || posts[0].Inputs[0].SlotID != pwSlot.ID {
		t.Fatalf("posts %+v", posts)
	}
	sealed := posts[0].Inputs[0].Sealed
	if sealed[0] != 0x02 {
		t.Fatalf("sealed input has version %#x, want the 0x02 hybrid", sealed[0])
	}
	if bytes.Contains(sealed, []byte(passphrase)) {
		t.Fatal("the sealed input holds the passphrase in the clear")
	}

	open := func(slotID string) ([]byte, error) {
		return node.Slot().Unwrap(ctx, api.SlotRequest{Cluster: "prod", KeyID: entry.ID, SlotID: slotID, Params: map[string]string{"node": "m2"}}, sealed, nil)
	}
	got, err := open("relay-v1/" + pwSlot.ID + "/" + hash)
	if err != nil {
		t.Fatalf("the node TPM cannot open the input: %v", err)
	}
	if string(got) != passphrase {
		t.Fatalf("the node opened %q, want the passphrase", got)
	}
	k, err := keyring.Unlock(ctx, reg, "prod", entry, map[string]*api.OperatorInput{pwSlot.ID: {Passphrase: got}})
	if err != nil {
		t.Fatalf("unlock with the relayed passphrase: %v", err)
	}
	k.Wipe()

	otherHash := fakeTangRequest(t, api.UnlockContext{Cluster: "prod", Node: "m2", KeyID: entry.ID, SlotID: "tang-0"})
	for _, slotID := range []string{"relay-v1/" + pwSlot.ID + "/" + otherHash, "relay-v1/tang-0/" + hash, pwSlot.ID} {
		if _, err := open(slotID); err == nil {
			t.Errorf("input opened under slot id %s", slotID)
		}
	}
}

var errStdoutFull = errors.New("no space left on device")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errStdoutFull }

func TestUnlockFinishesWhenStdoutFails(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	g := genesis(t, ss, alice)
	key, _ := recordKeys(t, g)
	mk := func(node string) *fakePlugin {
		p := newFakePlugin(t, node, ss, g)
		p.status.Keys = []api.KeyStatus{{ID: key, State: api.KeyActive}}
		p.status.Pending = []api.PendingSlot{{KeyID: key, SlotID: "password-ops", Type: api.SlotTypePassword, Params: map[string]string{"name": "ops"}}}
		p.onUnlock = func(f *fakePlugin, _ api.UnlockRequest) {
			f.status.Keys[0].Loaded = true
			f.status.Keys[0].UnlockedVia = []string{"password-ops"}
			f.status.Pending = nil
		}
		return p
	}
	m1, m2 := mk("m1"), mk("m2")
	a := New(Deps{Stdout: failingWriter{}, Stderr: io.Discard, Keyring: fakeKeyring{}, Prompt: &fakePrompt{answers: []string{"hunter2"}}})
	err := a.Run(context.Background(), []string{"--master", m1.url, "--master", m2.url, "unlock"})
	if !errors.Is(err, errStdoutFull) {
		t.Fatalf("unlock returned %v, want the stdout write error", err)
	}
	for _, m := range []*fakePlugin{m1, m2} {
		if len(m.unlocks) != 1 || m.unlocks[0].SlotID != "password-ops" {
			t.Fatalf("%s: unlocks %+v, want the passphrase sent", m.node, m.unlocks)
		}
	}
}

func TestWebhookApprovePostsWhenStdoutFails(t *testing.T) {
	dir := isolate(t)
	ctx := context.Background()
	_, m2 := simulatedNode(t, dir, "m2")

	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	nodes := []api.NodeInfo{{Name: "m1", TPMWrapPub: "w1", TPMAKPub: "a1"}, m2}
	reg := api.SlotRegistry{api.SlotTypeTang: testSlot(api.SlotTypeTang), api.SlotTypePassword: soft.NewPasswordSlot()}
	spec, err := keyring.ParsePolicy("2 of [tang:https://unlock.example/?thp=abc, password:ops, password:dr]")
	if err != nil {
		t.Fatal(err)
	}
	const passphrase = "correct horse battery staple"
	u, entry, err := keyring.NewKey(ctx, reg, "prod", nodes, spec, map[string]*api.OperatorInput{"ops": {Passphrase: []byte(passphrase)}, "dr": {Passphrase: []byte(passphrase)}})
	if err != nil {
		t.Fatal(err)
	}
	u.Wipe()
	entry.State = api.KeyActive
	ops, dr := entry.Policy.Children[1].Slot, entry.Policy.Children[2].Slot
	rec := api.Record{Format: api.RecordFormat, Cluster: "prod", Generation: 1, Signers: ss, Nodes: nodes, Keys: []api.KeyEntry{entry}}
	master := newFakePlugin(t, "m1", ss, signedRecord(t, rec, alice))

	uc := api.UnlockContext{Cluster: "prod", Node: "m2", KeyID: entry.ID, SlotID: "tang-0", Operator: []string{ops.ID, dr.ID}}
	hash := fakeTangRequest(t, uc)
	wh := newRelayWebhook(t, api.PendingUnlock{ID: "p-1", Context: uc, Attested: true, RequestHash: hash})

	a := New(Deps{Stdout: failingWriter{}, Stderr: io.Discard, Keyring: realKeyring{}, Prompt: &fakePrompt{answers: []string{passphrase}}})
	err = a.Run(ctx, []string{"--master", master.url, "--webhook", wh.srv.URL,
		"--bootstrap-signers", writeSignerSet(t, ss), "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice",
		"webhook", "approve", "p-1", "--password-slot", ops.ID})
	if !errors.Is(err, errStdoutFull) {
		t.Fatalf("approve returned %v, want the stdout write error", err)
	}
	posts, _ := wh.state()
	if len(posts) != 1 || len(posts[0].Inputs) != 1 || posts[0].Inputs[0].SlotID != ops.ID {
		t.Fatalf("posts %+v, want one approval carrying the %s input", posts, ops.ID)
	}
}

type sealCall struct {
	req    api.SlotRequest
	secret string
}

func TestWebhookRelayRules(t *testing.T) {
	isolate(t)
	alice, mallory := newAdmin(t, "alice"), newAdmin(t, "mallory")
	ss := signerSet(1, alice)
	g := genesis(t, ss, alice)
	active, _ := recordKeys(t, g)
	master := newFakePlugin(t, "m1", ss, g)
	bootstrap := writeSignerSet(t, ss)
	idFile := filepath.Join(t.TempDir(), "admin.age")
	if ferr := os.WriteFile(idFile, []byte("AGE-SECRET-KEY-TEST\n"), 0o600); ferr != nil {
		t.Fatal(ferr)
	}

	var mu sync.Mutex
	var decrypts []string
	var seals []sealCall
	deps := func() Deps {
		mu.Lock()
		decrypts, seals = nil, nil
		mu.Unlock()
		return Deps{
			Now: func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) },
			AgeDecrypt: func(ids []string, req api.SlotRequest, wrapped []byte) ([]byte, error) {
				mu.Lock()
				defer mu.Unlock()
				decrypts = append(decrypts, req.SlotID)
				if len(ids) != 1 || ids[0] != idFile || req.Cluster != "prod" || req.KeyID != active || !bytes.HasPrefix(wrapped, []byte(req.SlotID+":")) {
					t.Errorf("age decrypt %v %+v %q", ids, req, wrapped)
				}
				if req.Params["recipient"] != "age1pq1testrecipient" {
					return nil, errors.New("no identity matched any of the recipients")
				}
				return []byte("share-" + req.SlotID), nil
			},
			RelaySeal: sealFunc(func(req api.SlotRequest, secret []byte) ([]byte, error) {
				mu.Lock()
				defer mu.Unlock()
				seals = append(seals, sealCall{req, string(secret)})
				return append([]byte{0x02}, secret...), nil
			}),
		}
	}
	uc := api.UnlockContext{Cluster: "prod", Node: "m3", KeyID: active, SlotID: "tang-0", Operator: []string{"password-ops", "age-0", "age-0"}}
	hash := fakeTangRequest(t, uc)
	entry := func(mod func(p *api.PendingUnlock)) api.PendingUnlock {
		p := api.PendingUnlock{ID: "p-1", Context: uc, RequestHash: hash}
		p.Context.Operator = append([]string{}, uc.Operator...)
		if mod != nil {
			mod(&p)
		}
		return p
	}
	approve := func(wh *relayWebhook, d Deps, extra ...string) result {
		args := []string{"--master", master.url, "--webhook", wh.srv.URL, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice"}
		return runCLI(t, d, slices.Concat(args, []string{"webhook", "approve", "p-1"}, extra)...)
	}
	wh := newRelayWebhook(t, entry(nil))
	r := approve(wh, deps(), "--bootstrap-signers", bootstrap, "--identity", idFile)
	posts, _ := wh.state()
	if r.code != 0 || len(posts) != 1 || len(posts[0].Inputs) != 1 || posts[0].Inputs[0].SlotID != "age-0" {
		t.Fatalf("relay: %d %q %s %+v", r.code, r.out, r.err, posts)
	}
	if !strings.Contains(r.out, "p-1: password-ops skipped: a password slot is relayed only with --password-slot password-ops") || len(seals) != 1 || len(decrypts) != 1 {
		t.Fatalf("relay output %q, %d decrypts, %d seals", r.out, len(decrypts), len(seals))
	}
	sc := seals[0]
	if sc.req.Cluster != "prod" || sc.req.KeyID != active || sc.req.SlotID != "relay-v1/age-0/"+hash || sc.secret != "share-age-0" ||
		len(sc.req.Params) != 3 || sc.req.Params["node"] != "m3" || sc.req.Params["pub"] != "w3" || sc.req.Params["kem"] != "k3" {
		t.Fatalf("seal call %+v", sc)
	}
	if string(posts[0].Inputs[0].Sealed) != "\x02share-age-0" {
		t.Fatalf("sealed %q", posts[0].Inputs[0].Sealed)
	}

	stored := []byte(`{"id":"p-1","decision":"approve","expires":"2026-12-21T12:10:00Z","cluster":"prod","requestHash":"` + hash + `"}`)
	wh = newRelayWebhook(t, entry(func(p *api.PendingUnlock) { p.Approval, p.Signers = stored, []string{"bob"} }))
	r = approve(wh, deps(), "--bootstrap-signers", bootstrap, "--identity", idFile)
	posts, _ = wh.state()
	if r.code != 0 || len(posts) != 1 || string(posts[0].Body) != string(stored) || len(posts[0].Inputs) != 1 {
		t.Fatalf("stored body with inputs: %d %s %+v", r.code, r.err, posts)
	}

	chainFile := filepath.Join(t.TempDir(), "chain.json")
	if ferr := os.WriteFile(chainFile, must(json.Marshal(api.ChainResponse{Chain: master.chain})), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	wh = newRelayWebhook(t, entry(nil))
	r = runCLI(t, deps(), "--webhook", wh.srv.URL, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice",
		"--bootstrap-signers", bootstrap, "--identity", idFile, "webhook", "approve", "p-1", "--chain", chainFile)
	if posts, _ = wh.state(); r.code != 0 || len(posts) != 1 || len(posts[0].Inputs) != 1 {
		t.Fatalf("--chain: %d %s", r.code, r.err)
	}

	withPrompt := func(answers ...string) (Deps, *fakePrompt) {
		d := deps()
		p := &fakePrompt{answers: answers}
		d.Prompt = p
		return d, p
	}
	wantPrompt := "Passphrase for " + active + "/password-ops (password:ops): "
	wh = newRelayWebhook(t, entry(nil))
	pd, prompt := withPrompt("typed passphrase")
	r = approve(wh, pd, "--bootstrap-signers", bootstrap, "--identity", idFile, "--password-slot", "password-ops")
	posts, _ = wh.state()
	if r.code != 0 || len(posts) != 1 || len(posts[0].Inputs) != 2 || posts[0].Inputs[0].SlotID != "password-ops" || posts[0].Inputs[1].SlotID != "age-0" ||
		!strings.Contains(r.out, "with input for password-ops, age-0 sealed to node m3") {
		t.Fatalf("password relay: %d %q %s %+v", r.code, r.out, r.err, posts)
	}
	if len(prompt.prompts) != 1 || prompt.prompts[0] != wantPrompt || len(seals) != 2 || len(decrypts) != 1 {
		t.Fatalf("password relay: prompts %q, %d seals, %d decrypts", prompt.prompts, len(seals), len(decrypts))
	}
	sc = seals[0]
	if sc.req.Cluster != "prod" || sc.req.KeyID != active || sc.req.SlotID != "relay-v1/password-ops/"+hash || sc.secret != "typed passphrase" ||
		len(sc.req.Params) != 3 || sc.req.Params["node"] != "m3" || sc.req.Params["pub"] != "w3" || sc.req.Params["kem"] != "k3" {
		t.Fatalf("password seal call %+v", sc)
	}
	if string(posts[0].Inputs[0].Sealed) != "\x02typed passphrase" {
		t.Fatalf("sealed %q", posts[0].Inputs[0].Sealed)
	}

	wh = newRelayWebhook(t, entry(nil))
	pd, prompt = withPrompt("typed passphrase")
	r = approve(wh, pd, "--bootstrap-signers", bootstrap, "--password-slot", "password-ops")
	posts, _ = wh.state()
	if r.code != 0 || len(posts) != 1 || len(posts[0].Inputs) != 1 || posts[0].Inputs[0].SlotID != "password-ops" ||
		!strings.Contains(r.out, "p-1: age-0 skipped: no --identity given") || len(decrypts) != 0 || len(prompt.prompts) != 1 {
		t.Fatalf("password relay without identities: %d %q %s, %d decrypts, posts %+v", r.code, r.out, r.err, len(decrypts), posts)
	}

	wh = newRelayWebhook(t, entry(nil))
	pd, _ = withPrompt("")
	r = approve(wh, pd, "--bootstrap-signers", bootstrap, "--identity", idFile, "--password-slot", "password-ops")
	posts, _ = wh.state()
	if r.code != 0 || len(posts) != 1 || len(posts[0].Inputs) != 1 || posts[0].Inputs[0].SlotID != "age-0" ||
		!strings.Contains(r.out, "p-1: password-ops skipped: empty passphrase") || len(seals) != 1 {
		t.Fatalf("empty passphrase: %d %q %s, %d seals, posts %+v", r.code, r.out, r.err, len(seals), posts)
	}

	wh = newRelayWebhook(t, entry(nil))
	pd, _ = withPrompt()
	r = approve(wh, pd, "--bootstrap-signers", bootstrap, "--password-slot", "password-ops")
	if posts, _ = wh.state(); r.code == 0 || !strings.Contains(r.err, "passphrase for password-ops") || len(posts) != 0 || len(seals) != 0 {
		t.Fatalf("failed prompt: %d %s, %d posts", r.code, r.err, len(posts))
	}

	for _, tc := range []struct {
		name  string
		p     api.PendingUnlock
		extra []string
	}{
		{"no plain approval: deny", entry(nil), []string{"--bootstrap-signers", bootstrap, "--identity", idFile, "--deny"}},
		{"no plain approval: no identity", entry(nil), []string{"--bootstrap-signers", bootstrap}},
		{"no plain approval: no operator slots", entry(func(p *api.PendingUnlock) { p.Context.Operator = nil }), []string{"--identity", idFile}},
		{"no plain approval: deny with --password-slot", entry(nil), []string{"--bootstrap-signers", bootstrap, "--password-slot", "password-ops", "--deny"}},
	} {
		wh = newRelayWebhook(t, tc.p)
		d := deps()
		r = approve(wh, d, tc.extra...)
		posts, _ = wh.state()
		if r.code != 0 || len(posts) != 1 || len(posts[0].Inputs) != 0 || len(decrypts) != 0 {
			t.Errorf("%s: %d %s, %d decrypts, posts %+v", tc.name, r.code, r.err, len(decrypts), posts)
		}
	}

	for _, tc := range []struct {
		name, want string
		p          api.PendingUnlock
		extra      []string
	}{
		{"no bootstrap signers", "needs bootstrapSigners", entry(nil), nil},
		{"a chain from other signers", "verify the chain", entry(nil), []string{"--bootstrap-signers", writeSignerSet(t, signerSet(1, mallory))}},
		{"a node without ML-KEM", "post-quantum", entry(func(p *api.PendingUnlock) { p.Context.Node = "m2" }), []string{"--bootstrap-signers", bootstrap}},
		{"an unknown node", "node m9 is not in the verified record", entry(func(p *api.PendingUnlock) { p.Context.Node = "m9" }), []string{"--bootstrap-signers", bootstrap}},
		{"another cluster", `the pending entry names cluster "dev", the config names "prod"`, entry(func(p *api.PendingUnlock) { p.Context.Cluster = "dev" }), []string{"--bootstrap-signers", bootstrap}},
		{"no cluster", `p-1 names cluster "", the verified chain is for "prod"`, entry(func(p *api.PendingUnlock) { p.Context.Cluster = "" }), []string{"--bootstrap-signers", bootstrap}},
		{"no request hash", "no valid request hash", entry(func(p *api.PendingUnlock) { p.RequestHash = "" }), []string{"--bootstrap-signers", bootstrap}},
		{"an upper-case request hash", "no valid request hash", entry(func(p *api.PendingUnlock) { p.RequestHash = strings.ToUpper(hash) }), []string{"--bootstrap-signers", bootstrap}},
		{"an unknown operator slot", "has no slot age-7", entry(func(p *api.PendingUnlock) { p.Context.Operator = []string{"age-0", "age-7"} }), []string{"--bootstrap-signers", bootstrap}},
		{"a non-tang request slot", "no tang slot age-0", entry(func(p *api.PendingUnlock) { p.Context.SlotID = "age-0" }), []string{"--bootstrap-signers", bootstrap}},
		{"an unknown key", "has no policy in the verified record", entry(func(p *api.PendingUnlock) { p.Context.KeyID = "k20261221-0000beef" }), []string{"--bootstrap-signers", bootstrap}},
		{"a password slot the entry does not list", "--password-slot password-ops: p-1 does not list it as an operator slot", entry(func(p *api.PendingUnlock) { p.Context.Operator = nil }), []string{"--bootstrap-signers", bootstrap, "--password-slot", "password-ops"}},
		{"an age slot named as a password slot", "--password-slot age-0: in key " + active + " it is of type age, not password", entry(nil), []string{"--bootstrap-signers", bootstrap, "--password-slot", "age-0"}},
	} {
		wh = newRelayWebhook(t, tc.p)
		d, prompt := withPrompt("typed passphrase")
		r = approve(wh, d, append(tc.extra, "--identity", idFile)...)
		posts, _ = wh.state()
		if r.code == 0 || !strings.Contains(r.err, tc.want) || len(posts) != 0 || len(seals) != 0 || len(decrypts) != 0 || len(prompt.prompts) != 0 {
			t.Errorf("%s: %d %q %s, %d posts, %d seals, %d prompts", tc.name, r.code, r.out, r.err, len(posts), len(seals), len(prompt.prompts))
		}
	}

	wh = newRelayWebhook(t, entry(nil))
	d := deps()
	d.AgeDecrypt = func([]string, api.SlotRequest, []byte) ([]byte, error) {
		return nil, errors.New("no identity matched any of the recipients")
	}
	r = approve(wh, d, "--bootstrap-signers", bootstrap, "--identity", idFile)
	if posts, _ = wh.state(); r.code != 0 || !strings.Contains(r.out, "p-1: age-0 skipped: no identity matched") || len(posts) != 1 || len(posts[0].Inputs) != 0 || len(seals) != 0 {
		t.Fatalf("no matching identity: %d %q %s", r.code, r.out, r.err)
	}

	wh = newRelayWebhook(t, entry(nil))
	d = deps()
	d.RelaySeal = sealFunc(func(req api.SlotRequest, secret []byte) ([]byte, error) { return append([]byte{0x01}, secret...), nil })
	r = approve(wh, d, "--bootstrap-signers", bootstrap, "--identity", idFile)
	if posts, _ = wh.state(); r.code == 0 || !strings.Contains(r.err, "not the hybrid format") || len(posts) != 0 {
		t.Fatalf("classical seal: %d %s", r.code, r.err)
	}

	g1 := master.chain[0]
	master.setChain(g1, nextRecord(t, g1, alice))
	wh = newRelayWebhook(t, entry(nil))
	r = approve(wh, deps(), "--bootstrap-signers", bootstrap, "--identity", idFile)
	if posts, _ = wh.state(); r.code != 0 || len(posts) != 1 || len(posts[0].Inputs) != 1 {
		t.Fatalf("newer chain: %d %s", r.code, r.err)
	}
	master.setChain(g1)
	wh = newRelayWebhook(t, entry(nil))
	r = approve(wh, deps(), "--bootstrap-signers", bootstrap, "--identity", idFile)
	if posts, _ = wh.state(); r.code == 0 || !strings.Contains(r.err, "the chain of cluster prod ends at generation 1, but generation 2 was verified") ||
		len(posts) != 0 || len(seals) != 0 || len(decrypts) != 0 {
		t.Fatalf("older chain: %d %s, %d posts, %d seals, %d decrypts", r.code, r.err, len(posts), len(seals), len(decrypts))
	}
}

type sealFunc func(req api.SlotRequest, secret []byte) ([]byte, error)

func (sealFunc) Type() string { return api.SlotTypeTPM }

func (f sealFunc) Wrap(_ context.Context, req api.SlotRequest, secret []byte, _ *api.OperatorInput) ([]byte, error) {
	return f(req, secret)
}

func (sealFunc) Unwrap(context.Context, api.SlotRequest, []byte, *api.OperatorInput) ([]byte, error) {
	return nil, api.ErrNotThisNode
}
