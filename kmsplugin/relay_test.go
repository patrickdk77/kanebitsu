package kmsplugin

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/patrickdk77/kanebitsu/api"
)

const testHash = "5f0c6a1e9d3b7c2a4e8f1b6d0c9a3e7f2b5d8c1a6e4f9b3d7c0a2e5f8b1d4c6a"

func TestLeafCache(t *testing.T) {
	req := api.SlotRequest{Cluster: testCluster, KeyID: "k1", SlotID: "tang-0", Params: map[string]string{"url": "https://u.example"}}
	wrapped := []byte("wrapped")
	var nilCache *LeafCache
	nilCache.Put("tang", req, wrapped, []byte("s"))
	if _, ok := nilCache.Get("tang", req, wrapped); ok || nilCache.HasType("tang") || nilCache.Len() != 0 {
		t.Fatal("a nil cache cached something")
	}
	nilCache.Forget("tang-0")
	nilCache.Wipe()

	c := &LeafCache{}
	secret := []byte("leaf secret")
	c.Put("tang", req, wrapped, secret)
	clear(secret)
	got, ok := c.Get("tang", req, wrapped)
	if !ok || string(got) != "leaf secret" {
		t.Fatalf("get %q %v", got, ok)
	}
	clear(got)
	if again, _ := c.Get("tang", req, wrapped); string(again) != "leaf secret" {
		t.Fatal("Get handed out the cached bytes instead of a copy")
	}
	if !c.HasType("tang") || c.HasType("age") {
		t.Fatal("HasType")
	}
	other := req
	other.Params = map[string]string{"url": "https://v.example"}
	for name, miss := range map[string]func() bool{
		"wrapped bytes": func() bool { _, ok := c.Get("tang", req, []byte("other")); return !ok },
		"params":        func() bool { _, ok := c.Get("tang", other, wrapped); return !ok },
		"type":          func() bool { _, ok := c.Get("age", req, wrapped); return !ok },
		"key":           func() bool { r := req; r.KeyID = "k2"; _, ok := c.Get("tang", r, wrapped); return !ok },
	} {
		if !miss() {
			t.Errorf("a slot with other %s hit the cache", name)
		}
	}

	entry := api.KeyEntry{ID: "k1", Policy: &api.PolicyNode{ID: "r", Threshold: 1, Children: []api.PolicyNode{
		{ID: "r.0", Slot: &api.SlotEntry{ID: "tang-0", Type: "tang", Params: req.Params, Wrapped: wrapped}},
		{ID: "r.1", Slot: &api.SlotEntry{ID: "age-1", Type: "age", Wrapped: []byte("a")}},
	}}}
	ageReq := api.SlotRequest{Cluster: testCluster, KeyID: "k1", SlotID: "age-1"}
	c.Put("age", ageReq, []byte("a"), []byte("age secret"))
	c.prune(testCluster, entry)
	if c.Len() != 2 {
		t.Fatalf("prune dropped slots that did not change: %d left", c.Len())
	}
	entry.Policy.Children[1].Slot.Wrapped = []byte("rewrapped")
	c.prune(testCluster, entry)
	if _, ok := c.Get("age", ageReq, []byte("a")); ok || c.Len() != 1 {
		t.Fatal("prune kept a slot whose wrapped bytes changed")
	}
	c.Forget("tang-0")
	if c.Len() != 0 {
		t.Fatal("Forget")
	}
	c.Put("tang", req, wrapped, []byte("s"))
	c.Wipe()
	c.Put("tang", req, wrapped, []byte("s"))
	if c.Len() != 0 {
		t.Fatal("a wiped cache took a secret")
	}
}

func TestSetInputForgetsCachedLeaf(t *testing.T) {
	ks := &keyState{}
	c := ks.leafCacheLocked()
	c.Put("age", api.SlotRequest{SlotID: "age-1"}, nil, []byte("old"))
	ks.setInputLocked("age-1", &api.OperatorInput{Secret: []byte("new")})
	if c.Len() != 0 || string(ks.ops["age-1"].Secret) != "new" {
		t.Fatal("new operator input left the cached secret of its slot")
	}
}

// relayWorld builds a key that needs both its tang and its age slot, the
// way 2 of [tang, age] does, with the fake tang approving and handing back
// inputs.
func relayWorld(inputs func(keyID string, operator []string) []api.SealedInput) (*fakeWorld, *fakeKeyring, api.KeyEntry) {
	w := newWorld()
	f := w.keyring("m1")
	e := f.entry("k20261221-0000000a", api.KeyActive, nodes("m1"), "tang:https://unlock.example/", "age:age1admin")
	w.needAll[e.ID] = true
	w.working[api.SlotTypeTang] = true
	w.secrets["age-1"] = []byte("age secret")
	w.relayHash = testHash
	w.relayInputs = inputs
	return w, f, e
}

func TestRelayedInputOpensKeyWithOneTangRequest(t *testing.T) {
	for _, order := range [][]string{nil, {api.SlotTypeAge, api.SlotTypeTang}} {
		t.Run(strings.Join(order, ","), func(t *testing.T) {
			w, f, e := relayWorld(func(keyID string, operator []string) []api.SealedInput {
				if !slices.Equal(operator, []string{"age-1"}) {
					return nil
				}
				return []api.SealedInput{fakeSeal("m1", keyID, "age-1", testHash, []byte("age secret"))}
			})
			env := newEnv(t, f, newChain(f).add(nodes("m1"), e), func(c *Config) {
				if order != nil {
					c.UnlockOrder = order
				}
			})
			relay := &fakeRelay{}
			env.p.relay = relay
			env.init()
			env.waitLoaded(e.ID)

			if n := w.hits(api.SlotTypeTang); n != 1 {
				t.Fatalf("tang backend asked %d times, want 1", n)
			}
			asked := relay.askedFor()
			if len(asked) == 0 || slices.ContainsFunc(asked, func(ids []string) bool { return !slices.Equal(ids, []string{"age-1"}) }) {
				t.Fatalf("operator slots named on tang requests: %v", asked)
			}
			if via := env.keyStatus(e.ID).UnlockedVia; !slices.Equal(via, []string{"tang-0", "age-1"}) {
				t.Fatalf("unlocked via %v", via)
			}
			if !slices.Equal(relay.opened, []string{"relay-v1/age-1/" + testHash}) {
				t.Fatalf("relay opened %v", relay.opened)
			}
			if n := len(env.logs.lines("accepted relayed operator input")); n != 1 {
				t.Fatalf("%d accepted inputs logged", n)
			}
			calls := w.callsFor(e.ID)
			if order != nil && !slices.Equal(calls[len(calls)-1].types, []string{api.SlotTypeAge}) {
				t.Fatalf("the retry after the inputs arrived used %v", calls[len(calls)-1].types)
			}
			checkCacheWiped(t, env, e.ID)
		})
	}
}

func checkCacheWiped(t *testing.T, env *env, id string) {
	t.Helper()
	calls := env.w.callsFor(id)
	if len(calls) == 0 {
		t.Fatal("no unlock calls")
	}
	for _, c := range calls {
		if c.cache == nil || c.cache.Len() != 0 {
			t.Fatalf("leaf cache not wiped after the key opened: %v", c.cache)
		}
	}
	env.p.mu.RLock()
	defer env.p.mu.RUnlock()
	if ks := env.p.keys[id]; ks == nil || ks.cache != nil || ks.ops != nil {
		t.Fatal("key state still holds a cache or operator input after the key opened")
	}
}

func TestRelayedInputBoundElsewhereIsRefused(t *testing.T) {
	secret := []byte("age secret")
	w, f, e := relayWorld(func(keyID string, operator []string) []api.SealedInput {
		otherSlot := fakeSeal("m1", keyID, "age-9", testHash, secret)
		otherSlot.SlotID = "age-1"
		return []api.SealedInput{
			fakeSeal("m1", keyID, "age-1", strings.Repeat("0", 64), secret),
			otherSlot,
			fakeSeal("m1", "k20261221-0000000b", "age-1", testHash, secret),
			fakeSeal("m2", keyID, "age-1", testHash, secret),
			fakeSeal("m1", keyID, "tang-0", testHash, secret),
		}
	})
	env := newEnv(t, f, newChain(f).add(nodes("m1"), e), nil)
	relay := &fakeRelay{}
	env.p.relay = relay
	env.init()
	env.waitFor("automatic unlock to give up", func() bool { return env.keyStatus(e.ID).Error != "" })

	if env.loaded(e.ID) {
		t.Fatal("key opened with inputs sealed to another request, slot, key or node")
	}
	if n := len(env.logs.lines(`msg="refused relayed operator input"`)); n != 4 {
		t.Fatalf("%d inputs refused at open, want 4; log:\n%s", n, env.logs.String())
	}
	if n := len(env.logs.lines("refused relayed operator input for a slot the request did not name")); n != 1 {
		t.Fatalf("%d inputs for unnamed slots refused, want 1", n)
	}
	if len(env.logs.lines("accepted relayed operator input")) != 0 {
		t.Fatal("a bad input was accepted")
	}
	if st := env.p.Status(); len(st.Pending) != 1 || st.Pending[0].SlotID != "age-1" {
		t.Fatalf("pending %+v", st.Pending)
	}

	st, err := env.p.Unlock(t.Context(), api.UnlockRequest{KeyID: e.ID, SlotID: "age-1", Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	if !env.loaded(e.ID) || len(st.Pending) != 0 {
		t.Fatalf("operator input did not open the key: %+v", st)
	}
	if n := w.hits(api.SlotTypeTang); n != 1 {
		t.Fatalf("tang backend asked %d times, want 1: the retry should use the cached tang secret", n)
	}
	checkCacheWiped(t, env, e.ID)
}

func TestLeafCacheFollowsTheRecord(t *testing.T) {
	w, f, e := relayWorld(nil)
	b := newChain(f)
	env := newEnv(t, f, b.add(nodes("m1"), e), nil)
	env.init()
	env.waitFor("automatic unlock to give up", func() bool { return env.keyStatus(e.ID).Error != "" })
	if w.hits(api.SlotTypeTang) != 1 {
		t.Fatal("tang not asked")
	}

	more := e
	more.Policy = clonePolicy(e.Policy)
	more.Policy.Children = append(more.Policy.Children, api.PolicyNode{ID: "r.2", Slot: &api.SlotEntry{ID: "age-2", Type: api.SlotTypeAge, Wrapped: []byte("wrapped:age-2")}})
	gen := len(w.callsFor(e.ID))
	if _, err := env.p.Push(b.add(nodes("m1"), more)); err != nil {
		t.Fatal(err)
	}
	env.waitFor("retry after the record changed", func() bool { return len(w.callsFor(e.ID)) > gen && !env.running(e.ID) })
	if n := w.hits(api.SlotTypeTang); n != 1 {
		t.Fatalf("tang asked %d times after an unrelated change to the key, want 1", n)
	}

	moved := more
	moved.Policy = clonePolicy(more.Policy)
	moved.Policy.Children[0].Slot.Wrapped = []byte("rewrapped tang")
	gen = len(w.callsFor(e.ID))
	if _, err := env.p.Push(b.add(nodes("m1"), moved)); err != nil {
		t.Fatal(err)
	}
	env.waitFor("retry after the tang slot changed", func() bool { return len(w.callsFor(e.ID)) > gen && !env.running(e.ID) })
	if n := w.hits(api.SlotTypeTang); n != 2 {
		t.Fatalf("tang asked %d times after its slot changed, want 2", n)
	}

	calls := w.callsFor(e.ID)
	cache := calls[len(calls)-1].cache
	if cache.Len() != 1 {
		t.Fatalf("%d cached secrets, want the tang secret", cache.Len())
	}
	noTang := moved
	noTang.Policy = clonePolicy(moved.Policy)
	noTang.Policy.Children = noTang.Policy.Children[1:]
	gen = len(w.callsFor(e.ID))
	if _, err := env.p.Push(b.add(nodes("m1"), noTang)); err != nil {
		t.Fatal(err)
	}
	env.waitFor("retry after the tang slot left", func() bool { return len(w.callsFor(e.ID)) > gen && !env.running(e.ID) })
	if cache.Len() != 0 {
		t.Fatal("leaf cache kept the secret of a slot that left the key")
	}
	gen = len(w.callsFor(e.ID))
	if _, err := env.p.Push(b.add(nodes("m1"), moved)); err != nil {
		t.Fatal(err)
	}
	env.waitFor("retry after the tang slot came back", func() bool { return len(w.callsFor(e.ID)) > gen && !env.running(e.ID) })
	if cache.Len() != 1 || w.hits(api.SlotTypeTang) != 3 {
		t.Fatalf("after the tang slot came back: %d cached, tang asked %d times", cache.Len(), w.hits(api.SlotTypeTang))
	}
	if _, err := env.p.Push(b.add(nodes("m1"))); err != nil {
		t.Fatal(err)
	}
	if cache.Len() != 0 {
		t.Fatal("leaf cache not wiped when the key left the record")
	}
}

func (e *env) running(id string) bool {
	e.p.mu.RLock()
	defer e.p.mu.RUnlock()
	ks := e.p.keys[id]
	return ks != nil && ks.bgCancel != nil
}

func clonePolicy(n *api.PolicyNode) *api.PolicyNode {
	out := *n
	out.Children = nil
	for _, c := range n.Children {
		cc := c
		if c.Slot != nil {
			s := *c.Slot
			cc.Slot = &s
		}
		out.Children = append(out.Children, cc)
	}
	return &out
}

func TestRelayIDs(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	withTang := f.entry("k20261221-0000000a", api.KeyActive, ns, "tang:https://unlock.example/", "age:age1a", "password:ops")
	noTang := f.entry("k20261221-0000000b", api.KeyStaged, ns, "tpm:m1", "age:age1a")
	env := newEnv(t, f, nil, func(c *Config) { c.UnlockOrder = []string{api.SlotTypeTang, api.SlotTypeAge} })
	if got := env.p.relayIDs(withTang); !slices.Equal(got, []string{"age-1"}) {
		t.Fatalf("relay IDs %v, want the age slot only, because password is not in unlockOrder", got)
	}
	if got := env.p.relayIDs(noTang); got != nil {
		t.Fatalf("relay IDs %v for a key without a tang slot", got)
	}
}

func TestArchivePushIsChecked(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1", "m2")
	k1 := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	k0 := f.entry("k20261221-00000009", api.KeyRetiring, ns, "tpm:m1")
	k2 := f.entry("k20261221-0000000c", api.KeyStaged, ns, "tpm:m2")
	b := newChain(f)
	env := newEnv(t, f, b.add(ns, k1, k0, k2), nil)
	env.init()
	env.waitLoaded(k1.ID, k0.ID)
	before := env.storedChain()
	gen, _ := env.gens.Load()

	bad := f.archived(k0, k1)
	bad.Archive.Sealed = bytes.Clone(bad.Archive.Sealed)
	bad.Archive.Sealed[len(bad.Archive.Sealed)-1] ^= 1
	refused := b.clone()
	_, err := env.p.Push(refused.add(ns, k1, bad, k2))
	var he *httpError
	if err == nil || !errors.As(err, &he) || he.code != http.StatusBadRequest || !strings.Contains(err.Error(), k0.ID) || !strings.Contains(err.Error(), k1.ID) {
		t.Fatalf("push with a bad archive blob: %v", err)
	}
	if g, _ := env.gens.Load(); g != gen || !sameChain(env.storedChain(), before) {
		t.Fatal("a refused push moved the generation store or the stored chain")
	}
	if st := env.keyStatus(k0.ID); st.State != api.KeyRetiring || !st.Loaded {
		t.Fatalf("k0 after the refused push: %+v", st)
	}

	wrongKey := f.archived(k0, k1)
	wrongKey.Check = k2.Check
	if _, err := env.p.Push(b.clone().add(ns, k1, wrongKey, k2)); err == nil {
		t.Fatal("push accepted an archive blob that fails the check value")
	}

	if _, err := env.p.Push(b.add(ns, k1, f.archived(k0, k2), k2)); err != nil {
		t.Fatalf("push with an archive under a key not loaded here: %v", err)
	}
	if len(env.logs.lines("archive blob not checked on push")) != 1 {
		t.Fatal("unchecked archive blob not logged")
	}

	if _, err := env.p.Push(b.add(ns, k1, f.archived(k0, k1), k2)); err != nil {
		t.Fatalf("push with a good archive blob: %v", err)
	}
	if st := env.keyStatus(k0.ID); st.State != api.KeyArchived || !st.Loaded {
		t.Fatalf("k0 after archiving: %+v", st)
	}
	if _, err := env.p.Push(b.add(ns, k1, f.archived(k0, k1), k2)); err != nil {
		t.Fatalf("push that rewraps the archive under the same key: %v", err)
	}
}

func TestAnsweredWebhookIsNotAskedAgainInOneAttempt(t *testing.T) {
	for _, answer := range []error{api.ErrDenied, api.ErrUnavailable} {
		t.Run(answer.Error(), func(t *testing.T) {
			w, f, e := relayWorld(nil)
			w.working[api.SlotTypeTang] = false
			w.failWith[api.SlotTypeTang] = answer
			env := newEnv(t, f, newChain(f).add(nodes("m1"), e), nil)
			env.init()
			env.waitFor("the automatic attempt to end", func() bool {
				return len(w.callsFor(e.ID)) >= 2 && !env.running(e.ID)
			})
			if n := w.hits(api.SlotTypeTang); n != 1 {
				t.Fatalf("tang backend asked %d times in one attempt after it answered %v, want 1", n, answer)
			}
			calls := w.callsFor(e.ID)
			if last := calls[len(calls)-1].types; slices.Contains(last, api.SlotTypeTang) || !slices.Contains(last, api.SlotTypeAge) {
				t.Fatalf("the pass after the webhook answered used %v, want age without tang", last)
			}
			if st := env.keyStatus(e.ID); !strings.Contains(st.Error, answer.Error()) {
				t.Fatalf("key status error %q does not report the webhook's answer %q", st.Error, answer.Error())
			}
		})
	}
}
