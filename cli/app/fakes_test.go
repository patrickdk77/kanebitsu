package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/sshsigner"
	"github.com/patrickdk77/kanebitsu/keyring"
)

type fakeKeyring struct{}

func (fakeKeyring) ParsePolicy(expr string) (*keyring.PolicySpec, error) {
	return keyring.ParsePolicy(expr)
}

func (fakeKeyring) ParseSlot(expr string) (*keyring.SlotSpec, error) { return keyring.ParseSlot(expr) }

func (fakeKeyring) EncodeRecord(r *api.Record) ([]byte, error) { return json.Marshal(r) }

func (fakeKeyring) DecodeRecord(body []byte) (*api.Record, error) {
	var r api.Record
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (fakeKeyring) BodyHash(body []byte) string {
	h := sha256.Sum256(body)
	return hex.EncodeToString(h[:])
}

func (fakeKeyring) SignRecord(ctx context.Context, s api.Signer, body []byte) (api.Signature, error) {
	sig, err := s.Sign(ctx, api.NamespaceRecord, body)
	return api.Signature{SignerID: s.ID(), Sig: sig}, err
}

func (fakeKeyring) SignApproval(ctx context.Context, s api.Signer, body []byte) (api.Signature, error) {
	sig, err := s.Sign(ctx, api.NamespaceApproval, body)
	return api.Signature{SignerID: s.ID(), Sig: sig}, err
}

func (k fakeKeyring) VerifyChain(bootstrap api.SignerSet, chain []api.SignedRecord, gen api.GenerationStore) (*api.Record, error) {
	trust := bootstrap
	var last *api.Record
	for i, sr := range chain {
		if n := validSigs(trust, api.NamespaceRecord, sr); n < trust.Threshold {
			return nil, fmt.Errorf("record %d: %d of %d signatures", i+1, n, trust.Threshold)
		}
		r, err := k.DecodeRecord(sr.Body)
		if err != nil {
			return nil, err
		}
		if r.Generation != uint64(i+1) {
			return nil, fmt.Errorf("record %d has generation %d", i+1, r.Generation)
		}
		if i > 0 && r.Parent != k.BodyHash(chain[i-1].Body) {
			return nil, fmt.Errorf("record %d: wrong parent", i+1)
		}
		trust, last = r.Signers, r
	}
	if last == nil {
		return nil, errors.New("empty chain")
	}
	if err := gen.Store(last.Generation); err != nil {
		return nil, err
	}
	return last, nil
}

func (fakeKeyring) VerifySignature(key api.SignerKey, ns string, msg, sig []byte) error {
	if key.Type != api.SignerTypeSSH {
		return fmt.Errorf("fake verifies ssh only")
	}
	return sshsigner.Verify(key.Public, ns, msg, sig)
}

func validSigs(trust api.SignerSet, ns string, sr api.SignedRecord) int {
	seen := map[string]bool{}
	for _, sig := range sr.Signatures {
		for _, k := range trust.Keys {
			if k.ID == sig.SignerID && !seen[k.ID] && sshsigner.Verify(k.Public, ns, sr.Body, sig.Sig) == nil {
				seen[k.ID] = true
			}
		}
	}
	return len(seen)
}

type admin struct {
	id      string
	keyFile string
	signer  *sshsigner.Signer
	key     api.SignerKey
}

func newAdmin(t *testing.T, id string) admin {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, id)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), id)
	if err = os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := sshsigner.FromKeyFile(id, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := s.SignerKey(context.Background())
	return admin{id: id, keyFile: path, signer: s, key: k}
}

func signerSet(threshold int, admins ...admin) api.SignerSet {
	ss := api.SignerSet{Threshold: threshold}
	for _, a := range admins {
		ss.Keys = append(ss.Keys, a.key)
	}
	return ss
}

func signedRecord(t *testing.T, r api.Record, by ...admin) api.SignedRecord {
	t.Helper()
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sr := api.SignedRecord{Body: body}
	for _, a := range by {
		sig, err := a.signer.Sign(context.Background(), api.NamespaceRecord, body)
		if err != nil {
			t.Fatal(err)
		}
		sr.Signatures = append(sr.Signatures, api.Signature{SignerID: a.id, Sig: sig})
	}
	return sr
}

var fixtureKeys sync.Map

type testSlot string

func (s testSlot) Type() string { return string(s) }

func (testSlot) Wrap(_ context.Context, req api.SlotRequest, secret []byte, _ *api.OperatorInput) ([]byte, error) {
	return append([]byte(req.SlotID+":"), secret...), nil
}

func (testSlot) Unwrap(_ context.Context, req api.SlotRequest, wrapped []byte, _ *api.OperatorInput) ([]byte, error) {
	rest, ok := bytes.CutPrefix(wrapped, []byte(req.SlotID+":"))
	if !ok {
		return nil, errors.New("test slot: wrapped for another slot")
	}
	return bytes.Clone(rest), nil
}

func testRegistry() api.SlotRegistry {
	reg := api.SlotRegistry{}
	for _, typ := range policySlotTypes {
		reg[typ] = testSlot(typ)
	}
	return reg
}

func newTestKey(t *testing.T, cluster string, nodes []api.NodeInfo, policy string, state api.KeyState) api.KeyEntry {
	t.Helper()
	spec, err := keyring.ParsePolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	u, entry, err := keyring.NewKey(context.Background(), testRegistry(), cluster, nodes, spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	fixtureKeys.Store(entry.ID, u)
	entry.State = state
	return entry
}

const (
	genesisPolicy = "2 of [1 of [tpm:m1, tpm:m2, tpm:m3], 1 of [password:ops, age:age1pq1testrecipient], tang:https://unlock.example/?thp=abc]"
	stagedPolicy  = "1 of [tpm:m1, awskms:arn:aws:kms:us-east-1:111122223333:key/abcd]"
)

func testNodes() []api.NodeInfo {
	return []api.NodeInfo{
		{Name: "m1", TPMWrapPub: "w1", TPMAKPub: "a1"},
		{Name: "m2", TPMWrapPub: "w2", TPMAKPub: "a2"},
		{Name: "m3", TPMWrapPub: "w3", TPMAKPub: "a3", TPMKEMPub: "k3"},
	}
}

func genesisRecord(t *testing.T, ss api.SignerSet) api.Record {
	nodes := testNodes()
	return api.Record{
		Format: api.RecordFormat, Cluster: "prod", Generation: 1, Created: time.Unix(1766300000, 0).UTC(),
		Signers: ss, Nodes: nodes,
		Keys: []api.KeyEntry{newTestKey(t, "prod", nodes, genesisPolicy, api.KeyActive), newTestKey(t, "prod", nodes, stagedPolicy, api.KeyStaged)},
	}
}

func genesis(t *testing.T, ss api.SignerSet, by ...admin) api.SignedRecord {
	return signedRecord(t, genesisRecord(t, ss), by...)
}

func recordKeys(t *testing.T, sr api.SignedRecord) (active, staged string) {
	t.Helper()
	var r api.Record
	if err := json.Unmarshal(sr.Body, &r); err != nil {
		t.Fatal(err)
	}
	for _, k := range r.Keys {
		switch k.State {
		case api.KeyActive:
			active = k.ID
		case api.KeyStaged:
			staged = k.ID
		}
	}
	return active, staged
}

type fakePlugin struct {
	t         *testing.T
	mu        sync.Mutex
	node      string
	bootstrap api.SignerSet
	chain     []api.SignedRecord
	status    api.Status
	nodeInfo  api.NodeInfo
	proposals []api.ProposeRequest
	pushes    [][]api.SignedRecord
	unlocks   []api.UnlockRequest
	onUnlock  func(f *fakePlugin, req api.UnlockRequest)
	tamper    func(r *api.Record)
	srv       *httptest.Server
	url       string
}

func newFakePlugin(t *testing.T, node string, bootstrap api.SignerSet, chain ...api.SignedRecord) *fakePlugin {
	f := &fakePlugin{t: t, node: node, bootstrap: bootstrap, chain: chain}
	f.status = api.Status{Node: node, Cluster: "prod", Generation: uint64(len(chain))}
	f.srv = httptest.NewServer(f)
	f.url = f.srv.URL
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePlugin) serveUnix(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "admin.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f, ReadHeaderTimeout: 10 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	t.Cleanup(func() {
		if cerr := srv.Close(); cerr != nil {
			t.Error(cerr)
		}
		if serr := <-serveErr; !errors.Is(serr, http.ErrServerClosed) {
			t.Error(serr)
		}
	})
	return path
}

func (f *fakePlugin) counts() (proposals, pushes, unlocks int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.proposals), len(f.pushes), len(f.unlocks)
}

func writeJSON(t testing.TB, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Error(err)
	}
}

func (f *fakePlugin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == api.AdminPathStatus:
		writeJSON(f.t, w, f.status)
	case r.Method == http.MethodGet && r.URL.Path == api.AdminPathNodeInfo:
		writeJSON(f.t, w, f.nodeInfo)
	case r.Method == http.MethodGet && r.URL.Path == api.AdminPathChain:
		writeJSON(f.t, w, api.ChainResponse{Chain: f.chain})
	case r.Method == http.MethodPost && r.URL.Path == api.AdminPathPropose:
		var req api.ProposeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.proposals = append(f.proposals, req)
		rec, err := f.next(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		body, _ := json.Marshal(rec)
		writeJSON(f.t, w, api.ProposeResponse{Record: *rec, Signed: api.SignedRecord{Body: body}})
	case r.Method == http.MethodPost && r.URL.Path == api.AdminPathChain:
		var push api.ChainPush
		if err := json.NewDecoder(r.Body).Decode(&push); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := f.accept(push.Records); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		f.pushes = append(f.pushes, push.Records)
		f.chain = push.Records
		f.status.Generation = uint64(len(f.chain))
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && r.URL.Path == api.AdminPathUnlock:
		var req api.UnlockRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.unlocks = append(f.unlocks, req)
		if f.onUnlock != nil {
			f.onUnlock(f, req)
		}
		writeJSON(f.t, w, api.UnlockResponse{Status: f.status})
	default:
		http.Error(w, "not found", 404)
	}
}

func (f *fakePlugin) next(req api.ProposeRequest) (*api.Record, error) {
	rec, err := f.propose(req)
	if err != nil {
		return nil, err
	}
	if f.tamper != nil {
		f.tamper(rec)
	}
	return rec, nil
}

func (f *fakePlugin) propose(req api.ProposeRequest) (*api.Record, error) {
	ctx := context.Background()
	if req.Action == api.ProposeInit {
		if len(f.chain) != 0 {
			return nil, errors.New("chain not empty")
		}
		nodes := []api.NodeInfo{{Name: f.node, TPMWrapPub: "w-" + f.node, TPMAKPub: "a-" + f.node}}
		spec, err := keyring.ParsePolicy(req.Policy)
		if err != nil {
			return nil, err
		}
		u, entry, err := keyring.NewKey(ctx, testRegistry(), "prod", nodes, spec, nil)
		if err != nil {
			return nil, err
		}
		fixtureKeys.Store(entry.ID, u)
		entry.State = api.KeyActive
		return &api.Record{Format: api.RecordFormat, Cluster: "prod", Generation: 1, Created: time.Unix(1766300000, 0).UTC(),
			Signers: *req.Signers, Nodes: nodes, Keys: []api.KeyEntry{entry}}, nil
	}
	if len(f.chain) == 0 {
		return nil, errors.New("chain empty")
	}
	var rec api.Record
	if err := json.Unmarshal(f.chain[len(f.chain)-1].Body, &rec); err != nil {
		return nil, err
	}
	rec.Parent = fakeKeyring{}.BodyHash(f.chain[len(f.chain)-1].Body)
	rec.Generation++
	rec.Created = rec.Created.Add(time.Hour)
	i := slices.IndexFunc(rec.Keys, func(k api.KeyEntry) bool { return k.ID == req.KeyID })
	a := slices.IndexFunc(rec.Keys, func(k api.KeyEntry) bool { return k.State == api.KeyActive })
	needKey := func() error {
		if i < 0 {
			return fmt.Errorf("unknown key %q", req.KeyID)
		}
		return nil
	}
	switch req.Action {
	case api.ProposeStage:
		spec, err := keyring.ParsePolicy(req.Policy)
		if err != nil {
			return nil, err
		}
		u, entry, err := keyring.NewKey(ctx, testRegistry(), rec.Cluster, rec.Nodes, spec, nil)
		if err != nil {
			return nil, err
		}
		fixtureKeys.Store(entry.ID, u)
		entry.State = api.KeyStaged
		rec.Keys = append(rec.Keys, entry)
	case api.ProposeActivate:
		if err := needKey(); err != nil {
			return nil, err
		}
		if a >= 0 {
			rec.Keys[a].State = api.KeyRetiring
		}
		rec.Keys[i].State = api.KeyActive
	case api.ProposeRetire:
		if err := needKey(); err != nil {
			return nil, err
		}
		rec.Keys[i].State = api.KeyRetiring
	case api.ProposeArchive:
		if err := needKey(); err != nil {
			return nil, err
		}
		rec.Keys[i].State, rec.Keys[i].Policy = api.KeyArchived, nil
		rec.Keys[i].Archive = &api.Archived{WrappedBy: rec.Keys[a].ID, Sealed: []byte("sealed under " + rec.Keys[a].ID)}
	case api.ProposeDrop:
		if err := needKey(); err != nil {
			return nil, err
		}
		rec.Keys = slices.Delete(rec.Keys, i, i+1)
	case api.ProposeAddSlot:
		if err := needKey(); err != nil {
			return nil, err
		}
		u, ok := fixtureKeys.Load(req.KeyID)
		if !ok {
			return nil, fmt.Errorf("key %s is not loaded", req.KeyID)
		}
		spec, err := keyring.ParseSlot(req.Slot)
		if err != nil {
			return nil, err
		}
		if err := u.(*keyring.Unlocked).AddSlot(ctx, testRegistry(), rec.Cluster, rec.Nodes, &rec.Keys[i], req.ParentNode, *spec, nil); err != nil {
			return nil, err
		}
	case api.ProposeRemoveSlot:
		if err := needKey(); err != nil {
			return nil, err
		}
		if err := keyring.RemoveSlot(&rec.Keys[i], req.SlotID); err != nil {
			return nil, err
		}
	case api.ProposeAddNode:
		rec.Nodes = append(rec.Nodes, *req.Node)
	case api.ProposeRemoveNode:
		n := slices.IndexFunc(rec.Nodes, func(n api.NodeInfo) bool { return n.Name == req.Node.Name })
		if n < 0 {
			return nil, fmt.Errorf("unknown node %q", req.Node.Name)
		}
		rec.Nodes = slices.Delete(rec.Nodes, n, n+1)
	case api.ProposeSetSigners:
		rec.Signers = *req.Signers
	}
	return &rec, nil
}

func (f *fakePlugin) accept(recs []api.SignedRecord) error {
	if len(recs) != len(f.chain)+1 {
		return fmt.Errorf("push has %d records, chain has %d", len(recs), len(f.chain))
	}
	for i := range f.chain {
		if !bytes.Equal(recs[i].Body, f.chain[i].Body) {
			return fmt.Errorf("record %d differs", i+1)
		}
	}
	trust := f.bootstrap
	if len(f.chain) > 0 {
		var parent api.Record
		if err := json.Unmarshal(f.chain[len(f.chain)-1].Body, &parent); err != nil {
			return err
		}
		trust = parent.Signers
	}
	if n := validSigs(trust, api.NamespaceRecord, recs[len(recs)-1]); n < trust.Threshold {
		return fmt.Errorf("%d of %d signatures", n, trust.Threshold)
	}
	return nil
}

type fakePrompt struct {
	mu      sync.Mutex
	answers []string
	prompts []string
}

func (p *fakePrompt) Password(prompt string) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prompts = append(p.prompts, prompt)
	if len(p.answers) == 0 {
		return nil, errors.New("no more answers")
	}
	a := p.answers[0]
	p.answers = p.answers[1:]
	return []byte(a), nil
}

type result struct {
	out, err string
	code     int
	app      *App
}

func runCLI(t *testing.T, d Deps, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	d.Stdout, d.Stderr = &out, &errb
	if d.Keyring == nil {
		d.Keyring = fakeKeyring{}
	}
	if d.Prompt == nil {
		d.Prompt = &fakePrompt{}
	}
	a := New(d)
	code := 0
	if err := a.Run(context.Background(), args); err != nil {
		fmt.Fprintf(&errb, "kanebitsu: %v\n", err)
		code = 1
		var ee *exitError
		if errors.As(err, &ee) {
			code = ee.code
		}
	}
	return result{out: out.String(), err: errb.String(), code: code, app: a}
}

func isolate(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, ".config"))
	t.Setenv("SSH_AUTH_SOCK", "")
	writeDefaultConfig(t, map[string]any{"cluster": "prod"})
	return dir
}

func writeDefaultConfig(t *testing.T, cfg map[string]any) {
	t.Helper()
	path := DefaultConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func forgetGenerations(t *testing.T) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(filepath.Dir(DefaultConfigPath()), "generations")); err != nil {
		t.Fatal(err)
	}
}

func trustSigners(t *testing.T, ss api.SignerSet) {
	t.Helper()
	writeDefaultConfig(t, map[string]any{"cluster": "prod", "bootstrapSigners": ss})
}
