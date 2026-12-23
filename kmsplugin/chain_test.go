package kmsplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/patrickdk77/kanebitsu/api"
)

func sameChain(a, b []api.SignedRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].Body, b[i].Body) {
			return false
		}
	}
	return true
}

func TestPushThatDoesNotExtendIsRefused(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	k1 := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	b := newChain(f)
	b.add(ns, k1)
	fork := b.clone()
	stored := b.add(ns, k1, f.entry("k20261221-0000000b", api.KeyStaged, ns, "tpm:m1"))
	diverging := fork.add(nodes("m1", "m2"), k1)

	e := newEnv(t, f, stored, nil)
	e.init()
	c := e.serveAdmin()
	push := func(records []api.SignedRecord) (int, string) {
		return doJSON(t, c, "POST", unixBase+api.AdminPathChain, api.ChainPush{Records: records}, nil)
	}

	if code, body := push(diverging); code != http.StatusConflict {
		t.Fatalf("diverging full chain: %d %s", code, body)
	}
	if code, body := push(diverging[1:]); code != http.StatusConflict {
		t.Fatalf("diverging record 2: %d %s", code, body)
	}
	ahead := b.clone()
	ahead.add(ns, k1)
	gap := ahead.add(ns)
	if code, body := push(gap[3:]); code != http.StatusConflict {
		t.Fatalf("push with a gap: %d %s", code, body)
	}
	if code, body := push(nil); code != http.StatusBadRequest {
		t.Fatalf("empty push: %d %s", code, body)
	}

	next := b.clone()
	ext := next.add(ns, k1)
	bad := []api.SignedRecord{{Body: ext[2].Body, Signatures: []api.Signature{{SignerID: "admin1", Sig: []byte("forged")}}}}
	if code, body := push(bad); code != http.StatusBadRequest {
		t.Fatalf("badly signed extension: %d %s", code, body)
	}
	if !sameChain(e.storedChain(), stored) || e.p.Status().Generation != 2 {
		t.Fatal("a refused push changed the stored chain")
	}

	if code, body := push(stored); code != 200 {
		t.Fatalf("push of the stored chain: %d %s", code, body)
	}

	var st api.Status
	if code, body := doJSON(t, c, "POST", unixBase+api.AdminPathChain, api.ChainPush{Records: ext[2:]}, &st); code != 200 || st.Generation != 3 {
		t.Fatalf("valid extension: %d %s", code, body)
	}
	if !sameChain(e.storedChain(), ext) {
		t.Fatal("stored chain is not the extended chain")
	}
	if g, _ := e.gens.Load(); g != 3 {
		t.Fatalf("generation store holds %d", g)
	}
	if code, body := push(stored); code != 200 {
		t.Fatalf("push of an older prefix: %d %s", code, body)
	}
	if e.p.Status().Generation != 3 {
		t.Fatal("older prefix moved the chain back")
	}
}

func TestPushRollbackAndOtherClusterRefused(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	k1 := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	b := newChain(f)
	stored := b.add(ns, k1)
	e := newEnv(t, f, stored, nil)
	e.init()

	ext := b.add(ns, k1)
	e.gens.set(5)
	_, err := e.p.Push(ext)
	var he *httpError
	if !errors.As(err, &he) || he.code != http.StatusConflict {
		t.Fatalf("rollback push: %v", err)
	}

	e.gens.set(1)
	ob := newChain(f)
	r := ob.record(ns, k1)
	r.Cluster = "other-cluster"
	foreign := ob.addRecord(r)
	_, err = e.p.Push(append(append([]api.SignedRecord{}, stored...), foreign...))
	if err == nil {
		t.Fatal("push from another cluster was accepted")
	}
	if g, _ := e.gens.Load(); g != 1 {
		t.Fatalf("refused push moved the generation store to %d", g)
	}

	empty := newEnv(t, f, nil, nil)
	empty.init()
	whole := newChain(f)
	r = whole.record(ns, k1)
	r.Cluster = "other-cluster"
	_, err = empty.p.Push(whole.addRecord(r))
	if err == nil || !strings.Contains(err.Error(), `chain belongs to cluster "other-cluster"`) {
		t.Fatalf("a whole chain for another cluster: %v", err)
	}
	if g, _ := empty.gens.Load(); g != 0 || empty.p.Status().Generation != 0 || len(empty.storedChain()) != 0 {
		t.Fatalf("a chain for another cluster moved the store to %d, generation %d, %d records on disk", g, empty.p.Status().Generation, len(empty.storedChain()))
	}
}

func TestGenerationStoredAfterTheChain(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	k1 := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	b := newChain(f)
	e := newEnv(t, f, b.add(ns, k1), nil)
	e.init()
	var onDisk []int
	e.gens.hook(func(g uint64) { onDisk = append(onDisk, len(e.storedChain())) })
	if _, err := e.p.Push(b.add(ns, k1)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(onDisk, []int{2}) {
		t.Fatalf("chain.json held %v records when the generation store moved to 2", onDisk)
	}

	e.gens.hook(nil)
	if err := os.Remove(e.p.chainPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.p.chainPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := e.p.Push(b.add(ns, k1))
	var he *httpError
	if !errors.As(err, &he) || he.code != http.StatusInternalServerError {
		t.Fatalf("push with an unwritable chain.json: %v", err)
	}
	if g, _ := e.gens.Load(); g != 2 {
		t.Fatalf("a chain that never reached the disk moved the generation store to %d", g)
	}
	if err = os.Remove(e.p.chainPath()); err != nil {
		t.Fatal(err)
	}

	ahead := newEnv(t, f, b.add(ns, k1), nil)
	ahead.gens.set(2)
	ahead.init()
	if g, _ := ahead.gens.Load(); g != 4 || ahead.p.Status().Generation != 4 {
		t.Fatalf("chain.json ahead of the store: store %d, generation %d", g, ahead.p.Status().Generation)
	}
}

func TestRefusedStoredChainIsNotServed(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	k1 := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	b := newChain(f)
	b.add(ns, k1)
	old := b.add(ns, k1)
	full := b.add(ns, k1)
	e := newEnv(t, f, old, nil)
	e.gens.set(3)
	e.init()
	if len(e.logs.lines("stored chain does not verify")) == 0 {
		t.Fatalf("the older stored chain was not refused:\n%s", e.logs.String())
	}
	c := e.serveAdmin()
	code, body := doJSON(t, c, "POST", unixBase+api.AdminPathChain, api.ChainPush{Records: old}, nil)
	if code != http.StatusConflict || !strings.Contains(body, "chain ends at 2, store holds 3") {
		t.Errorf("push of the refused chain: %d %s", code, body)
	}
	var cr api.ChainResponse
	if code, body := doJSON(t, c, "GET", unixBase+api.AdminPathChain, nil, &cr); code != 200 || len(cr.Chain) != 0 {
		t.Fatalf("GET /v1/chain after the refusal: %d %.80s, %d records", code, body, len(cr.Chain))
	}
	var st api.Status
	if code, body := doJSON(t, c, "POST", unixBase+api.AdminPathChain, api.ChainPush{Records: full}, &st); code != 200 || st.Generation != 3 {
		t.Fatalf("push of the full chain: %d %s", code, body)
	}
	if code, body := doJSON(t, c, "GET", unixBase+api.AdminPathChain, nil, &cr); code != 200 || !sameChain(cr.Chain, full) {
		t.Fatalf("GET /v1/chain after the full push: %d %s", code, body)
	}
}

func TestPeerForwardingAndStartupPull(t *testing.T) {
	w := newWorld()
	fa, fb, fc, fd := w.keyring("m1"), w.keyring("m2"), w.keyring("m3"), w.keyring("m4")
	ns := nodes("m1", "m2", "m3", "m4")
	k1 := f1entry(fa, ns)
	b := newChain(fa)
	r1 := b.add(ns, k1)
	fork := b.clone()

	dir := shortDir(t)
	pki := newPKI(t, dir, "test-ca")
	peerCfg := func(name string, peers ...string) func(*Config) {
		files := pki.files(t, name)
		return func(c *Config) {
			c.TLS = files
			c.PeerListen = "127.0.0.1:0"
			c.PeerNames = []string{"m1", "m2", "m3", "m4"}
			c.Peers = peers
		}
	}

	a := newEnv(t, fa, r1, peerCfg("m1", "https://127.0.0.1:1"))
	bEnv := newEnv(t, fb, r1, peerCfg("m2"))
	urlA := a.servePeer()
	urlB := bEnv.servePeer()
	a.p.cfg.Peers = []string{urlB}
	bEnv.p.cfg.Peers = []string{urlA}
	a.init()
	bEnv.init()
	a.waitLoaded(k1.ID)
	bEnv.waitLoaded(k1.ID)

	k2 := fa.entry("k20261221-0000000b", api.KeyStaged, ns, "tpm:m1", "tpm:m2")
	r2 := b.add(ns, k1, k2)
	ca := a.serveAdmin()
	if code, body := doJSON(t, ca, "POST", unixBase+api.AdminPathChain, api.ChainPush{Records: r2[1:]}, nil); code != 200 {
		t.Fatalf("push to A: %d %s", code, body)
	}
	bEnv.waitFor("B to store generation 2", func() bool { return bEnv.p.Status().Generation == 2 })
	bEnv.waitLoaded(k2.ID)
	if !sameChain(bEnv.storedChain(), r2) {
		t.Fatal("B did not store the forwarded chain")
	}
	if got := bEnv.keyStatus(k2.ID).UnlockedVia; len(got) != 1 || got[0] != "tpm-m2" {
		t.Fatalf("B unlocked k2 via %v", got)
	}

	diverging := fork.add(ns)
	if _, err := bEnv.p.Push(diverging); err == nil {
		t.Fatal("B accepted a diverging chain")
	}

	cEnv := newEnv(t, fc, nil, peerCfg("m3", urlA))
	var cDisk []int
	cEnv.gens.hook(func(g uint64) { cDisk = append(cDisk, len(cEnv.storedChain())) })
	cEnv.init()
	if !sameChain(cEnv.storedChain(), r2) || cEnv.p.Status().Generation != 2 {
		t.Fatal("C did not adopt A's chain at start")
	}
	if !slices.Equal(cDisk, []int{2}) {
		t.Fatalf("C's chain.json held %v records when its generation store moved", cDisk)
	}
	if len(cEnv.logs.lines("adopted chain from peer")) == 0 {
		t.Fatal("adoption not logged")
	}

	dEnv := newEnv(t, fd, diverging, peerCfg("m4", urlA))
	dEnv.init()
	if !sameChain(dEnv.storedChain(), diverging) {
		t.Fatal("D replaced its stored chain with one that does not extend it")
	}
	if len(dEnv.logs.lines("peer chain does not extend the stored chain")) == 0 {
		t.Fatalf("D did not log the refusal:\n%s", dEnv.logs.String())
	}
}

func f1entry(f *fakeKeyring, ns []api.NodeInfo) api.KeyEntry {
	return f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1", "tpm:m2", "tpm:m3", "tpm:m4")
}

func TestStoredChainSurvivesRestart(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	b := newChain(f)
	k1 := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	r1 := b.add(ns, k1)
	e := newEnv(t, f, r1, nil)
	e.init()
	r2 := b.add(ns, k1)
	if _, err := e.p.Push(r2); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(api.ChainResponse{Chain: r2})
	if err != nil {
		t.Fatal(err)
	}
	var back api.ChainResponse
	if err = json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !sameChain(e.storedChain(), back.Chain) {
		t.Fatal("chain file does not round-trip")
	}

	e2 := newEnv(t, f, e.storedChain(), nil)
	if err := e2.p.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e2.p.Status().Generation != 2 {
		t.Fatal("restart lost the chain")
	}
}
