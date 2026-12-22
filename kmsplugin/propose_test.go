package kmsplugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/patrickdk77/kanebitsu/api"
)

type proposeEnv struct {
	*env
	c     *http.Client
	chain []api.SignedRecord
	b     *chainBuilder
}

func newProposeEnv(t *testing.T) (*proposeEnv, map[string]api.KeyEntry) {
	t.Helper()
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1", "m2")
	k := map[string]api.KeyEntry{
		"k1": f.entry("k20261221-00000001", api.KeyActive, ns, "tpm:m1"),
		"k2": f.entry("k20261221-00000002", api.KeyStaged, ns, "tpm:m1", "tpm:m2"),
		"k3": f.entry("k20261221-00000003", api.KeyRetiring, ns, "tpm:m1"),
		"k4": f.entry("k20261221-00000004", api.KeyStaged, ns, "password:ops"),
	}
	old := f.entry("k20261221-00000005", api.KeyRetiring, ns, "tpm:m1")
	k["k5"] = f.archived(old, k["k3"])
	b := newChain(f)
	chain := b.add(ns, k["k1"], k["k2"], k["k3"], k["k4"], k["k5"])
	e := newEnv(t, f, chain, nil)
	e.init()
	e.waitLoaded(k["k1"].ID, k["k2"].ID, k["k3"].ID, k["k5"].ID)
	return &proposeEnv{env: e, c: e.serveAdmin(), chain: chain, b: b}, k
}

func (pe *proposeEnv) propose(req api.ProposeRequest) (*api.ProposeResponse, int, string) {
	pe.t.Helper()
	var resp api.ProposeResponse
	code, body := doJSON(pe.t, pe.c, "POST", unixBase+api.AdminPathPropose, req, &resp)
	if code != 200 {
		return nil, code, body
	}
	r := resp.Record
	if r.Generation != 2 || r.Parent != pe.f.BodyHash(pe.chain[0].Body) || !r.Created.Equal(fixedTime) {
		pe.t.Fatalf("%s: header gen=%d parent=%s created=%v", req.Action, r.Generation, r.Parent, r.Created)
	}
	if len(resp.Signed.Signatures) != 0 {
		pe.t.Fatalf("%s: proposal is signed", req.Action)
	}
	want, _ := json.Marshal(r)
	if !bytes.Equal(resp.Signed.Body, want) {
		pe.t.Fatalf("%s: signed body does not encode the returned record", req.Action)
	}
	if !sameChain(pe.storedChain(), pe.chain) || pe.p.Status().Generation != 1 {
		pe.t.Fatalf("%s: proposing changed the stored chain", req.Action)
	}
	return &resp, code, body
}

func (pe *proposeEnv) mustPropose(req api.ProposeRequest) api.Record {
	pe.t.Helper()
	resp, code, body := pe.propose(req)
	if resp == nil {
		pe.t.Fatalf("%s: %d %s", req.Action, code, body)
	}
	return resp.Record
}

func (pe *proposeEnv) refused(req api.ProposeRequest, want int, substr string) {
	pe.t.Helper()
	_, code, body := pe.propose(req)
	if code != want || !strings.Contains(body, substr) {
		pe.t.Fatalf("%s %s: got %d %q, want %d containing %q", req.Action, req.KeyID, code, body, want, substr)
	}
}

func keyOf(r api.Record, id string) *api.KeyEntry {
	for i := range r.Keys {
		if r.Keys[i].ID == id {
			return &r.Keys[i]
		}
	}
	return nil
}

func states(r api.Record) map[string]api.KeyState {
	out := map[string]api.KeyState{}
	for _, k := range r.Keys {
		out[k.ID] = k.State
	}
	return out
}

func TestProposeActions(t *testing.T) {
	pe, k := newProposeEnv(t)
	id := func(n string) string { return k[n].ID }

	r := pe.mustPropose(api.ProposeRequest{Action: api.ProposeStage, Policy: "tpm:m1, tpm:m2, password:new", Passphrases: map[string][]byte{"new": []byte("pw-new")}})
	if len(r.Keys) != 6 {
		t.Fatalf("stage: %d keys", len(r.Keys))
	}
	nk := r.Keys[5]
	if nk.State != api.KeyStaged || !strings.HasPrefix(nk.ID, "k20261221-") || len(nk.Policy.Children) != 3 || nk.Policy.Children[2].Slot.ID != "password-new" {
		t.Fatalf("staged key %+v", nk)
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeStage, Policy: "password:new"}, 400, "no passphrase")
	pe.refused(api.ProposeRequest{Action: api.ProposeStage}, 400, "needs a policy")

	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeActivate, KeyID: id("k2")})
	if s := states(r); s[id("k2")] != api.KeyActive || s[id("k1")] != api.KeyRetiring || s[id("k3")] != api.KeyRetiring {
		t.Fatalf("activate: %v", s)
	}
	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeActivate, KeyID: id("k3")})
	if s := states(r); s[id("k3")] != api.KeyActive || s[id("k1")] != api.KeyRetiring {
		t.Fatalf("activate a retiring key: %v", s)
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeActivate, KeyID: id("k1")}, 409, "already active")
	pe.refused(api.ProposeRequest{Action: api.ProposeActivate, KeyID: id("k5")}, 409, "cannot be activated")
	pe.refused(api.ProposeRequest{Action: api.ProposeActivate, KeyID: "k20261221-ffffffff"}, 404, "unknown key")

	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeRetire, KeyID: id("k2")})
	if s := states(r); s[id("k2")] != api.KeyRetiring || s[id("k1")] != api.KeyActive {
		t.Fatalf("retire: %v", s)
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeRetire, KeyID: id("k1")}, 409, "is active")
	pe.refused(api.ProposeRequest{Action: api.ProposeRetire, KeyID: id("k3")}, 409, "already retiring")

	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeArchive, KeyID: id("k3")})
	a := keyOf(r, id("k3"))
	if a.State != api.KeyArchived || a.Policy != nil || a.Archive == nil || a.Archive.WrappedBy != id("k1") || !bytes.Equal(a.Check, k["k3"].Check) {
		t.Fatalf("archive: %+v", a)
	}
	wrapper := &fakeKey{id: id("k1"), k: bytes.Clone(pe.w.material[id("k1")])}
	if _, err := pe.f.Unarchive(wrapper, testCluster, *a); err != nil {
		t.Fatalf("proposed archive does not open under the active key: %v", err)
	}
	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeArchive, KeyID: id("k5")})
	if a := keyOf(r, id("k5")); a.Archive.WrappedBy != id("k1") {
		t.Fatalf("re-archive under the active key: %+v", a.Archive)
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeArchive, KeyID: id("k1")}, 409, "is active")
	pe.refused(api.ProposeRequest{Action: api.ProposeArchive, KeyID: id("k4")}, 409, "not loaded")

	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeDrop, KeyID: id("k2")})
	if keyOf(r, id("k2")) != nil || len(r.Keys) != 4 {
		t.Fatalf("drop: %v", states(r))
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeDrop, KeyID: id("k1")}, 409, "is active")
	pe.refused(api.ProposeRequest{Action: api.ProposeDrop, KeyID: id("k3")}, 409, "still wraps archived key "+id("k5"))

	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: id("k1"), ParentNode: "r", Slot: "tpm:m2"})
	if p := keyOf(r, id("k1")).Policy; len(p.Children) != 2 || p.Children[1].ID != "r.1" || p.Children[1].Slot.ID != "tpm-m2" {
		t.Fatalf("add-slot: %+v", p)
	}
	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: id("k1"), Slot: "password:spare", Passphrases: map[string][]byte{"spare": []byte("pw")}})
	if p := keyOf(r, id("k1")).Policy; len(p.Children) != 2 || p.Children[1].Slot.ID != "password-spare" {
		t.Fatalf("add-slot with a default parent: %+v", p)
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: id("k4"), Slot: "tpm:m2"}, 409, "not loaded")
	pe.refused(api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: id("k5"), Slot: "tpm:m2"}, 409, "archived")
	pe.refused(api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: id("k1"), Slot: "tpm:m7"}, 400, "not in the record")

	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeRemoveSlot, KeyID: id("k2"), SlotID: "tpm-m1"})
	if p := keyOf(r, id("k2")).Policy; len(p.Children) != 1 || p.Children[0].ID != "r.1" || p.Children[0].Slot.ID != "tpm-m2" {
		t.Fatalf("remove-slot renumbered or removed the wrong leaf: %+v", p)
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeRemoveSlot, KeyID: id("k1"), SlotID: "tpm-m1"}, 409, "needs")
	pe.refused(api.ProposeRequest{Action: api.ProposeRemoveSlot, KeyID: id("k1"), SlotID: "nope"}, 404, "no slot")

	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeAddNode, Node: &api.NodeInfo{Name: "m3", TPMWrapPub: "wrap-m3", TPMAKPub: "ak-m3", TPMKEMPub: "kem-m3"}})
	if len(r.Nodes) != 3 || r.Nodes[2] != (api.NodeInfo{Name: "m3", TPMWrapPub: "wrap-m3", TPMAKPub: "ak-m3", TPMKEMPub: "kem-m3"}) {
		t.Fatalf("add-node: %+v", r.Nodes)
	}
	for _, kk := range r.Keys {
		if kk.Policy != nil && slices.ContainsFunc(kk.Policy.Children, func(n api.PolicyNode) bool { return n.Slot != nil && n.Slot.ID == "tpm-m3" }) {
			t.Fatal("add-node added a tpm slot")
		}
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeAddNode, Node: &api.NodeInfo{Name: "m1"}}, 409, "already")
	pe.refused(api.ProposeRequest{Action: api.ProposeAddNode}, 400, "node info")

	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeRemoveNode, Node: &api.NodeInfo{Name: "m2"}})
	if len(r.Nodes) != 1 || r.Nodes[0].Name != "m1" {
		t.Fatalf("remove-node: %+v", r.Nodes)
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeRemoveNode, Node: &api.NodeInfo{Name: "m9"}}, 404, "not in the record")

	ns := api.SignerSet{Threshold: 2, Keys: []api.SignerKey{
		{ID: "admin1", Type: api.SignerTypeSSH, Public: "ssh-ed25519 AAAAtest admin1"},
		{ID: "admin2", Type: api.SignerTypeAWSKMS, Public: "MFkwEwYHKoZIzj0CAQ", KeyARN: "arn:aws:kms:us-east-1:111122223333:key/abcd", Alg: "ECDSA_SHA_256"},
	}}
	r = pe.mustPropose(api.ProposeRequest{Action: api.ProposeSetSigners, Signers: &ns})
	if r.Signers.Threshold != 2 || len(r.Signers.Keys) != 2 || r.Signers.Keys[1].ID != "admin2" {
		t.Fatalf("set-signers: %+v", r.Signers)
	}
	bad := api.SignerSet{Threshold: 3, Keys: ns.Keys}
	pe.refused(api.ProposeRequest{Action: api.ProposeSetSigners, Signers: &bad}, 400, "threshold")

	pe.refused(api.ProposeRequest{Action: "rename"}, 400, "unknown action")
	pe.refused(api.ProposeRequest{Action: api.ProposeInit, Policy: "tpm:m1", Signers: &testSigners}, 409, "empty chain")
}

func TestActivationRefusedWhenKeyNotLoaded(t *testing.T) {
	pe, k := newProposeEnv(t)
	if pe.keyStatus(k["k4"].ID).Loaded {
		t.Fatal("k4 should not be loaded")
	}
	pe.refused(api.ProposeRequest{Action: api.ProposeActivate, KeyID: k["k4"].ID}, 409, "is not loaded on node m1")

	if _, err := pe.p.Unlock(t.Context(), api.UnlockRequest{KeyID: k["k4"].ID, SlotID: "password-ops", Passphrase: []byte("pw-ops")}); err != nil {
		t.Fatal(err)
	}
	r := pe.mustPropose(api.ProposeRequest{Action: api.ProposeActivate, KeyID: k["k4"].ID})
	if s := states(r); s[k["k4"].ID] != api.KeyActive || s[k["k1"].ID] != api.KeyRetiring {
		t.Fatalf("activate after unlock: %v", s)
	}
}

func TestProposeStageThenPush(t *testing.T) {
	pe, _ := newProposeEnv(t)
	r := pe.mustPropose(api.ProposeRequest{Action: api.ProposeStage, Policy: "tpm:m1"})
	resp, _, _ := pe.propose(api.ProposeRequest{Action: api.ProposeStage, Policy: "tpm:m1"})
	if resp.Record.Keys[5].ID == r.Keys[5].ID {
		t.Fatal("two stage proposals made the same key ID")
	}
	var st api.Status
	if code, body := doJSON(t, pe.c, "POST", unixBase+api.AdminPathChain, api.ChainPush{Records: []api.SignedRecord{sign(resp.Signed.Body)}}, &st); code != 200 || st.Generation != 2 {
		t.Fatalf("push of the signed proposal: %d %s", code, body)
	}
	newID := resp.Record.Keys[5].ID
	pe.waitLoaded(newID)
}

func TestProposeInitThenPush(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	e := newEnv(t, f, nil, nil)
	e.init()
	c := e.serveAdmin()
	if st := e.p.Status(); st.Generation != 0 || len(st.Keys) != 0 {
		t.Fatalf("empty status %+v", st)
	}

	if code, _ := doJSON(t, c, "POST", unixBase+api.AdminPathPropose, api.ProposeRequest{Action: api.ProposeStage, Policy: "tpm:m1"}, nil); code != 409 {
		t.Fatalf("stage on an empty chain: %d", code)
	}
	if code, _ := doJSON(t, c, "POST", unixBase+api.AdminPathPropose, api.ProposeRequest{Action: api.ProposeInit, Policy: "tpm:m1"}, nil); code != 400 {
		t.Fatalf("init without signers: %d", code)
	}

	var resp api.ProposeResponse
	req := api.ProposeRequest{Action: api.ProposeInit, Policy: "tpm:m1, password:ops", Signers: &testSigners, Passphrases: map[string][]byte{"ops": []byte("pw-ops")}}
	if code, body := doJSON(t, c, "POST", unixBase+api.AdminPathPropose, req, &resp); code != 200 {
		t.Fatalf("init: %d %s", code, body)
	}
	r := resp.Record
	if r.Generation != 1 || r.Parent != "" || r.Cluster != testCluster || r.Format != api.RecordFormat {
		t.Fatalf("init header %+v", r)
	}
	if len(r.Nodes) != 1 || r.Nodes[0].Name != "m1" || r.Nodes[0].TPMWrapPub != "wrap-m1" || r.Nodes[0].TPMKEMPub != "kem-m1" {
		t.Fatalf("init nodes %+v", r.Nodes)
	}
	if len(r.Keys) != 1 || r.Keys[0].State != api.KeyActive || r.Signers.Keys[0].ID != "admin1" {
		t.Fatalf("init keys %+v signers %+v", r.Keys, r.Signers)
	}
	if len(e.storedChain()) != 0 {
		t.Fatal("init stored something")
	}

	if _, err := e.p.Push([]api.SignedRecord{sign(resp.Signed.Body)}); err != nil {
		t.Fatal(err)
	}
	e.waitLoaded(r.Keys[0].ID)
	if st := e.p.Status(); st.Active != r.Keys[0].ID || st.Generation != 1 {
		t.Fatalf("status after init push %+v", st)
	}
	if code, _ := doJSON(t, c, "POST", unixBase+api.AdminPathPropose, req, nil); code != 409 {
		t.Fatalf("second init: %d", code)
	}
}

type brokenNode struct{}

func (brokenNode) NodeInfo() (api.NodeInfo, error) { return api.NodeInfo{}, errors.New("tpm gone") }

func TestProposeInitWithoutTPM(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	e := newEnv(t, f, nil, nil)
	e.p.node = nil
	e.init()
	c := e.serveAdmin()

	var resp api.ProposeResponse
	req := api.ProposeRequest{Action: api.ProposeInit, Policy: "password:ops", Signers: &testSigners, Passphrases: map[string][]byte{"ops": []byte("pw-ops")}}
	if code, body := doJSON(t, c, "POST", unixBase+api.AdminPathPropose, req, &resp); code != 200 {
		t.Fatalf("init without a TPM: %d %s", code, body)
	}
	if want := []api.NodeInfo{{Name: "m1"}}; !slices.Equal(resp.Record.Nodes, want) {
		t.Fatalf("nodes %+v, want %+v", resp.Record.Nodes, want)
	}
	if _, err := e.p.Push([]api.SignedRecord{sign(resp.Signed.Body)}); err != nil {
		t.Fatal(err)
	}
	if st := e.p.Status(); st.Generation != 1 || len(st.Keys) != 1 {
		t.Fatalf("status %+v", st)
	}

	e2 := newEnv(t, w.keyring("m1"), nil, nil)
	e2.p.node = brokenNode{}
	e2.init()
	if code, body := doJSON(t, e2.serveAdmin(), "POST", unixBase+api.AdminPathPropose, req, nil); code != 503 || !strings.Contains(body, "tpm gone") {
		t.Fatalf("init with a broken TPM: %d %s", code, body)
	}
}
