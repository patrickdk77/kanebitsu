package kmsplugin

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/patrickdk77/kanebitsu/api"
)

const testCluster = "test-cluster"

var testSigners = api.SignerSet{Threshold: 1, Keys: []api.SignerKey{{ID: "admin1", Type: api.SignerTypeSSH, Public: "ssh-ed25519 AAAAtest admin1"}}}

type unlockCall struct {
	key   string
	types []string
	ops   []string
	cache *LeafCache
}

// fakeWorld is the state behind the fake keyring. A key listed in needAll
// opens only when every one of its slots opens; any other key opens with
// its first slot that does. relayInputs, when set, answers a tang call made
// under a relay context with inputs sealed to relayHash.
type fakeWorld struct {
	mu          sync.Mutex
	material    map[string][]byte
	secrets     map[string][]byte
	working     map[string]bool
	blockOn     map[string]chan struct{}
	needAll     map[string]bool
	calls       []unlockCall
	handed      []*fakeKey
	onCall      func(unlockCall)
	backendHits map[string]int
	failWith    map[string]error
	relayHash   string
	relayInputs func(keyID string, operator []string) []api.SealedInput
}

func newWorld() *fakeWorld {
	return &fakeWorld{
		material:    map[string][]byte{},
		secrets:     map[string][]byte{},
		working:     map[string]bool{},
		blockOn:     map[string]chan struct{}{},
		needAll:     map[string]bool{},
		backendHits: map[string]int{},
		failWith:    map[string]error{},
	}
}

func (w *fakeWorld) hits(typ string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.backendHits[typ]
}

func (w *fakeWorld) keyring(node string) *fakeKeyring { return &fakeKeyring{w: w, node: node} }

func (w *fakeWorld) callsFor(id string) []unlockCall {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []unlockCall
	for _, c := range w.calls {
		if c.key == id {
			out = append(out, c)
		}
	}
	return out
}

func (w *fakeWorld) handedOut(id string) []*fakeKey {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []*fakeKey
	for _, k := range w.handed {
		if k.id == id {
			out = append(out, k)
		}
	}
	return out
}

func (w *fakeWorld) newKey(id string, k []byte, used []string) *fakeKey {
	fk := &fakeKey{id: id, k: bytes.Clone(k), used: used}
	w.mu.Lock()
	w.handed = append(w.handed, fk)
	w.mu.Unlock()
	return fk
}

func (w *fakeWorld) sealWith(id string, plaintext, aad []byte) []byte {
	w.mu.Lock()
	k := w.material[id]
	w.mu.Unlock()
	fk := &fakeKey{id: id, k: bytes.Clone(k)}
	ct, err := fk.Seal(plaintext, aad)
	if err != nil {
		panic(err)
	}
	return ct
}

func fakeCheck(k []byte, id string) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte("check\x00" + id))
	return m.Sum(nil)
}

func fakeSig(signer string, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(signer))
	h.Write([]byte{0})
	h.Write(body)
	return h.Sum(nil)
}

func archiveAAD(cluster, id string) []byte { return []byte("archive\x00" + cluster + "\x00" + id) }

var errFakeWiped = errors.New("fake key wiped")

type fakeKey struct {
	id    string
	used  []string
	mu    sync.Mutex
	k     []byte
	wiped bool
}

func (k *fakeKey) ID() string     { return k.id }
func (k *fakeKey) Used() []string { return k.used }

func (k *fakeKey) aead() (cipher.AEAD, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.wiped {
		return nil, errFakeWiped
	}
	b, err := aes.NewCipher(k.k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (k *fakeKey) Seal(plaintext, aad []byte) ([]byte, error) {
	a, err := k.aead()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce)
	return a.Seal(nonce, nonce, plaintext, aad), nil
}

func (k *fakeKey) Open(ct, aad []byte) ([]byte, error) {
	a, err := k.aead()
	if err != nil {
		return nil, err
	}
	if len(ct) < a.NonceSize() {
		return nil, errors.New("short ciphertext")
	}
	return a.Open(nil, ct[:a.NonceSize()], ct[a.NonceSize():], aad)
}

func (k *fakeKey) Wipe() {
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.k)
	k.wiped = true
}

func (k *fakeKey) isWiped() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.wiped
}

func (k *fakeKey) material() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	return bytes.Clone(k.k)
}

type fakeKeyring struct {
	w    *fakeWorld
	node string
}

func (f *fakeKeyring) EncodeRecord(r *api.Record) ([]byte, error) { return json.Marshal(r) }

func (f *fakeKeyring) DecodeRecord(body []byte) (*api.Record, error) {
	var r api.Record
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (f *fakeKeyring) BodyHash(body []byte) string {
	h := sha256.Sum256(body)
	return hex.EncodeToString(h[:])
}

func (f *fakeKeyring) ValidateRecord(r *api.Record) error {
	if r.Format != api.RecordFormat || r.Cluster == "" || r.Generation < 1 {
		return errors.New("fake: bad record header")
	}
	if r.Signers.Threshold < 1 || r.Signers.Threshold > len(r.Signers.Keys) {
		return errors.New("fake: bad signer set")
	}
	ids := map[string]bool{}
	active := 0
	for _, k := range r.Keys {
		if ids[k.ID] {
			return fmt.Errorf("fake: duplicate key %s", k.ID)
		}
		ids[k.ID] = true
		if k.State == api.KeyActive {
			active++
		}
		if (k.State == api.KeyArchived) != (k.Policy == nil) {
			return fmt.Errorf("fake: key %s policy does not match state %s", k.ID, k.State)
		}
	}
	if active > 1 {
		return errors.New("fake: more than one active key")
	}
	return nil
}

func (f *fakeKeyring) RemoveSlot(entry *api.KeyEntry, slotID string) error {
	if entry.Policy == nil || entry.Policy.Slot != nil {
		return errors.New("fake: cannot remove the only slot")
	}
	found, err := fakeRemove(entry.Policy, slotID)
	if err == nil && !found {
		err = fmt.Errorf("fake: no slot %s", slotID)
	}
	return err
}

func fakeRemove(n *api.PolicyNode, slotID string) (bool, error) {
	for i := range n.Children {
		c := &n.Children[i]
		if c.Slot != nil && c.Slot.ID == slotID {
			if len(n.Children)-1 < max(n.Threshold, 1) {
				return false, fmt.Errorf("fake: group %s needs %d children", n.ID, n.Threshold)
			}
			n.Children = slices.Delete(n.Children, i, i+1)
			return true, nil
		}
		if c.Slot == nil {
			if found, err := fakeRemove(c, slotID); found || err != nil {
				return found, err
			}
		}
	}
	return false, nil
}

func (f *fakeKeyring) ValidateSignerSet(ss api.SignerSet) error {
	if ss.Threshold < 1 || ss.Threshold > len(ss.Keys) {
		return fmt.Errorf("threshold %d with %d keys", ss.Threshold, len(ss.Keys))
	}
	for _, k := range ss.Keys {
		if k.Type != api.SignerTypeSSH && k.Alg == "" {
			return fmt.Errorf("signer %s: unsupported %s signing algorithm %q", k.ID, k.Type, k.Alg)
		}
	}
	return nil
}

func (f *fakeKeyring) VerifyChain(boot api.SignerSet, chain []api.SignedRecord, gen api.GenerationStore) (*api.Record, error) {
	if len(chain) == 0 {
		return nil, errors.New("empty chain")
	}
	trust := boot
	var prev *api.Record
	var prevBody []byte
	for i, sr := range chain {
		r, err := f.DecodeRecord(sr.Body)
		if err != nil {
			return nil, err
		}
		if r.Generation != uint64(i+1) {
			return nil, fmt.Errorf("record %d has generation %d", i+1, r.Generation)
		}
		if i == 0 && r.Parent != "" {
			return nil, errors.New("record 1 has a parent")
		}
		if i > 0 && r.Parent != f.BodyHash(prevBody) {
			return nil, fmt.Errorf("record %d has the wrong parent", i+1)
		}
		if prev != nil && (r.Cluster != prev.Cluster || r.Format != prev.Format) {
			return nil, fmt.Errorf("record %d changes cluster or format", i+1)
		}
		valid := map[string]bool{}
		for _, s := range sr.Signatures {
			for _, k := range trust.Keys {
				if k.ID == s.SignerID && bytes.Equal(s.Sig, fakeSig(k.ID, sr.Body)) {
					valid[k.ID] = true
				}
			}
		}
		if trust.Threshold < 1 || len(valid) < trust.Threshold {
			return nil, fmt.Errorf("record %d has %d valid signatures, needs %d", i+1, len(valid), trust.Threshold)
		}
		trust, prev, prevBody = r.Signers, r, sr.Body
	}
	if gen == nil {
		return prev, nil
	}
	stored, err := gen.Load()
	if err != nil {
		return nil, err
	}
	if stored > prev.Generation {
		return nil, fmt.Errorf("generation %d, stored %d: %w", prev.Generation, stored, api.ErrRollback)
	}
	if err := gen.Store(prev.Generation); err != nil {
		return nil, err
	}
	return prev, nil
}

func leaves(n *api.PolicyNode, fn func(*api.SlotEntry)) {
	if n == nil {
		return
	}
	if n.Slot != nil {
		fn(n.Slot)
	}
	for i := range n.Children {
		leaves(&n.Children[i], fn)
	}
}

func fakeSlotRequest(cluster string, entry api.KeyEntry, s *api.SlotEntry) api.SlotRequest {
	return api.SlotRequest{Cluster: cluster, KeyID: entry.ID, SlotID: s.ID, Params: s.Params}
}

type relayCtxKey struct{}

type relayCtx struct {
	ids     []string
	deliver func(string, []api.SealedInput)
}

func (f *fakeKeyring) Unlock(ctx context.Context, types []string, cluster string, entry api.KeyEntry, ops map[string]*api.OperatorInput, cache *LeafCache) (Key, error) {
	has := map[string]bool{}
	leaves(entry.Policy, func(s *api.SlotEntry) {
		if _, ok := cache.Get(s.Type, fakeSlotRequest(cluster, entry, s), s.Wrapped); !ok {
			has[s.Type] = true
		}
	})
	f.w.mu.Lock()
	call := unlockCall{key: entry.ID, types: slices.Clone(types), cache: cache}
	for id := range ops {
		call.ops = append(call.ops, id)
	}
	slices.Sort(call.ops)
	f.w.calls = append(f.w.calls, call)
	var waits []chan struct{}
	for _, t := range types {
		if ch := f.w.blockOn[t]; ch != nil && has[t] {
			waits = append(waits, ch)
		}
	}
	onCall := f.w.onCall
	f.w.mu.Unlock()
	if onCall != nil {
		onCall(call)
	}
	for _, ch := range waits {
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.w.mu.Lock()
	all := f.w.needAll[entry.ID]
	f.w.mu.Unlock()
	var used []string
	failed := false
	var failErr error
	leaves(entry.Policy, func(s *api.SlotEntry) {
		if !all && len(used) > 0 {
			return
		}
		req := fakeSlotRequest(cluster, entry, s)
		if _, ok := cache.Get(s.Type, req, s.Wrapped); ok {
			used = append(used, s.ID)
			return
		}
		ok := false
		if slices.Contains(types, s.Type) {
			ok = f.backend(ctx, entry.ID, s, ops)
		}
		if ok {
			cache.Put(s.Type, req, s.Wrapped, []byte("leaf:"+s.ID))
			used = append(used, s.ID)
		} else {
			failed = true
			if slices.Contains(types, s.Type) && failErr == nil {
				f.w.mu.Lock()
				failErr = f.w.failWith[s.Type]
				f.w.mu.Unlock()
			}
		}
	})
	if len(used) == 0 || all && failed {
		if failErr != nil {
			return nil, fmt.Errorf("fake: %s did not open with %v: %w", entry.ID, types, failErr)
		}
		return nil, fmt.Errorf("fake: %s did not open with %v", entry.ID, types)
	}
	f.w.mu.Lock()
	k := f.w.material[entry.ID]
	f.w.mu.Unlock()
	if k == nil {
		return nil, errors.New("fake: no material")
	}
	if !bytes.Equal(entry.Check, fakeCheck(k, entry.ID)) {
		return nil, errors.New("fake: check value mismatch")
	}
	return f.w.newKey(entry.ID, k, used), nil
}

// backend plays the slot backend for one leaf and reports whether it
// returned the leaf secret.
func (f *fakeKeyring) backend(ctx context.Context, keyID string, s *api.SlotEntry, ops map[string]*api.OperatorInput) bool {
	f.w.mu.Lock()
	f.w.backendHits[s.Type]++
	want := f.w.secrets[s.ID]
	working := f.w.working[s.Type]
	inputs, hash := f.w.relayInputs, f.w.relayHash
	f.w.mu.Unlock()
	switch s.Type {
	case api.SlotTypeTPM:
		return s.Params["node"] == f.node
	case api.SlotTypePassword, api.SlotTypeAge:
		op := ops[s.ID]
		return op != nil && want != nil && (bytes.Equal(op.Passphrase, want) || bytes.Equal(op.Secret, want))
	case api.SlotTypeTang:
		if rc, _ := ctx.Value(relayCtxKey{}).(*relayCtx); rc != nil && working && inputs != nil {
			rc.deliver(hash, inputs(keyID, rc.ids))
		}
		return working
	default:
		return working
	}
}

// fakeRelay stands in for the tang relay. Its sealed inputs are the AAD of
// the relay slot request and the node name in front of the secret, so an
// input opens only for the request, key, slot and node it was sealed to.
type fakeRelay struct {
	mu     sync.Mutex
	asked  [][]string
	opened []string
}

func (r *fakeRelay) WithRelay(ctx context.Context, ids []string, deliver func(string, []api.SealedInput)) context.Context {
	r.mu.Lock()
	r.asked = append(r.asked, slices.Clone(ids))
	r.mu.Unlock()
	return context.WithValue(ctx, relayCtxKey{}, &relayCtx{ids: slices.Clone(ids), deliver: deliver})
}

func fakeSealPrefix(req api.SlotRequest) []byte {
	return slices.Concat(req.AAD(), []byte{0, 0xff}, []byte(req.Params["node"]), []byte{0})
}

func fakeSeal(node, keyID, slotID, requestHash string, secret []byte) api.SealedInput {
	req := api.SlotRequest{Cluster: testCluster, KeyID: keyID, SlotID: relaySlotID(slotID, requestHash), Params: map[string]string{"node": node}}
	return api.SealedInput{SlotID: slotID, Sealed: slices.Concat(fakeSealPrefix(req), secret)}
}

func (r *fakeRelay) Open(ctx context.Context, req api.SlotRequest, sealed []byte) ([]byte, error) {
	r.mu.Lock()
	r.opened = append(r.opened, req.SlotID)
	r.mu.Unlock()
	p := fakeSealPrefix(req)
	if !bytes.HasPrefix(sealed, p) {
		return nil, errors.New("fake relay: input is sealed to another request, key, slot or node")
	}
	return bytes.Clone(sealed[len(p):]), nil
}

func (r *fakeRelay) askedFor() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.asked)
}

func (f *fakeKeyring) PendingOperatorSlots(entry api.KeyEntry) []api.PendingSlot {
	var out []api.PendingSlot
	leaves(entry.Policy, func(s *api.SlotEntry) {
		if s.Type == api.SlotTypePassword || s.Type == api.SlotTypeAge {
			out = append(out, api.PendingSlot{KeyID: entry.ID, SlotID: s.ID, Type: s.Type, Params: s.Params, Wrapped: s.Wrapped})
		}
	})
	return out
}

func (f *fakeKeyring) addLeaf(n *api.PolicyNode, leaf string, nodes []api.NodeInfo, pass map[string][]byte) error {
	typ, val, ok := strings.Cut(strings.TrimSpace(leaf), ":")
	if !ok {
		return fmt.Errorf("bad leaf %q", leaf)
	}
	var s api.SlotEntry
	switch typ {
	case api.SlotTypeTPM:
		if !slices.ContainsFunc(nodes, func(ni api.NodeInfo) bool { return ni.Name == val }) {
			return fmt.Errorf("node %s is not in the record", val)
		}
		s = api.SlotEntry{ID: "tpm-" + val, Type: typ, Params: map[string]string{"node": val}}
	case api.SlotTypePassword:
		pw := pass[val]
		if len(pw) == 0 {
			return fmt.Errorf("no passphrase for %s", val)
		}
		s = api.SlotEntry{ID: "password-" + val, Type: typ, Params: map[string]string{"name": val}}
		f.w.mu.Lock()
		f.w.secrets[s.ID] = bytes.Clone(pw)
		f.w.mu.Unlock()
	default:
		s = api.SlotEntry{ID: fmt.Sprintf("%s-%d", typ, len(n.Children)), Type: typ, Params: map[string]string{"value": val}}
	}
	s.Wrapped = []byte("wrapped:" + s.ID)
	n.Children = append(n.Children, api.PolicyNode{ID: fmt.Sprintf("%s.%d", n.ID, len(n.Children)), Slot: &s})
	return nil
}

func randomID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return "k20261221-" + hex.EncodeToString(b)
}

func (f *fakeKeyring) NewKey(ctx context.Context, cluster string, nodes []api.NodeInfo, policy string, pass map[string][]byte) (Key, api.KeyEntry, error) {
	return f.newEntry(randomID(), api.KeyStaged, nodes, pass, strings.Split(policy, ",")...)
}

func (f *fakeKeyring) newEntry(id string, state api.KeyState, nodes []api.NodeInfo, pass map[string][]byte, leafs ...string) (Key, api.KeyEntry, error) {
	k := make([]byte, 32)
	rand.Read(k)
	root := &api.PolicyNode{ID: "r", Threshold: 1}
	for _, l := range leafs {
		if err := f.addLeaf(root, l, nodes, pass); err != nil {
			return nil, api.KeyEntry{}, err
		}
	}
	f.w.mu.Lock()
	f.w.material[id] = bytes.Clone(k)
	f.w.mu.Unlock()
	return f.w.newKey(id, k, nil), api.KeyEntry{ID: id, State: state, Check: fakeCheck(k, id), Policy: root}, nil
}

func findNode(n *api.PolicyNode, id string) *api.PolicyNode {
	if n.ID == id {
		return n
	}
	for i := range n.Children {
		if m := findNode(&n.Children[i], id); m != nil {
			return m
		}
	}
	return nil
}

func (f *fakeKeyring) AddSlot(ctx context.Context, k Key, cluster string, nodes []api.NodeInfo, entry *api.KeyEntry, parentNode, slot string, pass map[string][]byte) error {
	fk, ok := k.(*fakeKey)
	if !ok || fk.id != entry.ID || fk.isWiped() {
		return errors.New("fake: wrong or wiped key")
	}
	parent := findNode(entry.Policy, parentNode)
	if parent == nil || parent.Slot != nil {
		return fmt.Errorf("no group %s", parentNode)
	}
	return f.addLeaf(parent, slot, nodes, pass)
}

func (f *fakeKeyring) Archive(active Key, cluster string, old Key) (*api.Archived, error) {
	ok, _ := old.(*fakeKey)
	if ok == nil || ok.isWiped() {
		return nil, errors.New("fake: old key wiped")
	}
	sealed, err := active.Seal(ok.material(), archiveAAD(cluster, old.ID()))
	if err != nil {
		return nil, err
	}
	return &api.Archived{WrappedBy: active.ID(), Sealed: sealed}, nil
}

func (f *fakeKeyring) Unarchive(active Key, cluster string, entry api.KeyEntry) (Key, error) {
	if entry.Archive == nil || entry.Archive.WrappedBy != active.ID() {
		return nil, errors.New("fake: wrong wrapping key")
	}
	k, err := active.Open(entry.Archive.Sealed, archiveAAD(cluster, entry.ID))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(entry.Check, fakeCheck(k, entry.ID)) {
		return nil, errors.New("fake: check value mismatch")
	}
	return f.w.newKey(entry.ID, k, nil), nil
}

// entry builds a key entry whose password leaves use the passphrase
// "pw-NAME".
func (f *fakeKeyring) entry(id string, state api.KeyState, nodes []api.NodeInfo, leafs ...string) api.KeyEntry {
	pass := map[string][]byte{}
	for _, l := range leafs {
		if name, ok := strings.CutPrefix(strings.TrimSpace(l), "password:"); ok {
			pass[name] = []byte("pw-" + name)
		}
	}
	k, e, err := f.newEntry(id, state, nodes, pass, leafs...)
	if err != nil {
		panic(err)
	}
	k.Wipe()
	return e
}

func (f *fakeKeyring) archived(old, wrapper api.KeyEntry) api.KeyEntry {
	f.w.mu.Lock()
	wk := &fakeKey{id: wrapper.ID, k: bytes.Clone(f.w.material[wrapper.ID])}
	ok := &fakeKey{id: old.ID, k: bytes.Clone(f.w.material[old.ID])}
	f.w.mu.Unlock()
	a, err := f.Archive(wk, testCluster, ok)
	if err != nil {
		panic(err)
	}
	return api.KeyEntry{ID: old.ID, State: api.KeyArchived, Check: old.Check, Archive: a}
}

type memGen struct {
	mu      sync.Mutex
	gen     uint64
	onStore func(g uint64)
}

func (m *memGen) Load() (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen, nil
}

func (m *memGen) hook(f func(g uint64)) {
	m.mu.Lock()
	m.onStore = f
	m.mu.Unlock()
}

func (m *memGen) Store(g uint64) error {
	m.mu.Lock()
	hook := m.onStore
	m.mu.Unlock()
	if hook != nil {
		hook(g)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen > g {
		return api.ErrRollback
	}
	m.gen = g
	return nil
}

func (m *memGen) set(g uint64) {
	m.mu.Lock()
	m.gen = g
	m.mu.Unlock()
}

type fakeNode struct{ name string }

func (n fakeNode) NodeInfo() (api.NodeInfo, error) {
	return api.NodeInfo{Name: n.name, TPMWrapPub: "wrap-" + n.name, TPMAKPub: "ak-" + n.name, TPMKEMPub: "kem-" + n.name}, nil
}

func nodes(names ...string) []api.NodeInfo {
	out := make([]api.NodeInfo, 0, len(names))
	for _, n := range names {
		ni, _ := fakeNode{n}.NodeInfo()
		out = append(out, ni)
	}
	return out
}
