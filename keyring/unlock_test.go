package keyring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/patrickdk77/kanebitsu/api"
)

type fakeSlot struct {
	typ   string
	node  string
	mu    sync.Mutex
	fail  map[string]error
	calls []string
}

func (f *fakeSlot) Type() string { return f.typ }

func (f *fakeSlot) Wrap(_ context.Context, req api.SlotRequest, secret []byte, op *api.OperatorInput) ([]byte, error) {
	if f.typ == api.SlotTypeTPM && req.Params["pub"] == "" {
		return nil, errors.New("no pub")
	}
	var tag []byte
	if f.typ == api.SlotTypePassword {
		if op == nil || len(op.Passphrase) == 0 {
			return nil, api.ErrOperatorRequired
		}
		h := sha256.Sum256(op.Passphrase)
		tag = h[:]
	}
	aad := req.AAD()
	n := len(aad)
	if n > math.MaxUint16 {
		return nil, errors.New("aad too long")
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(n))
	out = append(out, aad...)
	out = append(out, tag...)
	return append(out, secret...), nil
}

func fakeOpen(req api.SlotRequest, wrapped []byte, tagLen int) ([]byte, error) {
	if len(wrapped) < 2 {
		return nil, errors.New("short")
	}
	n := int(binary.BigEndian.Uint16(wrapped))
	if len(wrapped) < 2+n+tagLen || !bytes.Equal(wrapped[2:2+n], req.AAD()) {
		return nil, errors.New("aad mismatch")
	}
	return wrapped[2+n:], nil
}

func (f *fakeSlot) Unwrap(_ context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req.SlotID)
	failErr := f.fail[req.SlotID]
	f.mu.Unlock()
	if failErr != nil {
		return nil, failErr
	}
	switch f.typ {
	case api.SlotTypeTPM:
		if req.Params["node"] != f.node {
			return nil, api.ErrNotThisNode
		}
	case api.SlotTypeAge:
		if op == nil || op.Secret == nil {
			return nil, api.ErrOperatorRequired
		}
		return bytes.Clone(op.Secret), nil
	case api.SlotTypePassword:
		if op == nil || len(op.Passphrase) == 0 {
			return nil, api.ErrOperatorRequired
		}
		body, err := fakeOpen(req, wrapped, 32)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(op.Passphrase)
		if !bytes.Equal(body[:32], h[:]) {
			return nil, errors.New("wrong passphrase")
		}
		return bytes.Clone(body[32:]), nil
	}
	body, err := fakeOpen(req, wrapped, 0)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(body), nil
}

func (f *fakeSlot) setFail(slotID string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail == nil {
		f.fail = map[string]error{}
	}
	f.fail[slotID] = err
}

func (f *fakeSlot) takeCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

type fakeReg struct {
	api.SlotRegistry
	slots map[string]*fakeSlot
}

func newFakeReg(node string) *fakeReg {
	r := &fakeReg{SlotRegistry: api.SlotRegistry{}, slots: map[string]*fakeSlot{}}
	for _, typ := range []string{api.SlotTypeTPM, api.SlotTypeAWSKMS, api.SlotTypeTang, api.SlotTypeAge, api.SlotTypePassword, api.SlotTypeGCPKMS, api.SlotTypeAzureKV} {
		s := &fakeSlot{typ: typ, node: node}
		r.slots[typ] = s
		r.SlotRegistry[typ] = s
	}
	return r
}

func (r *fakeReg) fail(typ, slotID string, err error) { r.slots[typ].setFail(slotID, err) }

func findSlot(t *testing.T, entry api.KeyEntry, id string) *api.SlotEntry {
	t.Helper()
	var out *api.SlotEntry
	walkLeaves(entry.Policy, func(n *api.PolicyNode) {
		if n.Slot.ID == id {
			out = n.Slot
		}
	})
	if out == nil {
		t.Fatalf("no slot %s", id)
	}
	return out
}

func ageSecret(t *testing.T, cluster string, entry api.KeyEntry, slotID string) []byte {
	t.Helper()
	s := findSlot(t, entry, slotID)
	b, err := fakeOpen(api.SlotRequest{Cluster: cluster, KeyID: entry.ID, SlotID: s.ID}, s.Wrapped, 0)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustNewKey(t *testing.T, reg api.SlotRegistry, expr string, nodes []api.NodeInfo, ops map[string]*api.OperatorInput) (*Unlocked, api.KeyEntry) {
	t.Helper()
	p, err := ParsePolicy(expr)
	if err != nil {
		t.Fatal(err)
	}
	u, e, err := NewKey(context.Background(), reg, "c1", nodes, p, ops)
	if err != nil {
		t.Fatal(err)
	}
	return u, e
}

func sameKey(t *testing.T, a, b *Unlocked) {
	t.Helper()
	ct, err := a.Seal([]byte("payload"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := b.Open(ct, []byte("aad"))
	if err != nil || string(pt) != "payload" {
		t.Fatalf("keys differ: %v", err)
	}
	if !bytes.Equal(a.k, b.k) {
		t.Fatal("K differs")
	}
}

func TestNewKeyEntry(t *testing.T) {
	reg := newFakeReg("m1")
	u, e := mustNewKey(t, reg.SlotRegistry, "tpm:m1", testNodes("m1"), nil)
	if e.State != api.KeyStaged || u.KeyID() != e.ID || len(e.Check) != 32 {
		t.Fatalf("entry %+v", e)
	}
	if len(e.ID) != len("k20261221-3fa9c1d2") || e.ID[0] != 'k' || e.ID[9] != '-' {
		t.Fatalf("key id %q", e.ID)
	}
	if !bytes.Equal(e.Check, checkValue(u.k, e.ID)) {
		t.Fatal("check value")
	}
	if e.Policy.ID != "r" || e.Policy.Slot.ID != "tpm-m1" || len(e.Policy.Slot.Wrapped) == 0 {
		t.Fatalf("policy %+v", e.Policy)
	}
	if !bytes.Equal(u.k, rootKey(u.root)) {
		t.Fatal("K is not HKDF of the root secret")
	}
	if !bytes.Equal(ageSecret(t, "c1", e, "tpm-m1"), scalarBytes(u.root)) {
		t.Fatal("a root leaf must wrap the root secret")
	}
	if err := ValidatePolicy(&e); err != nil {
		t.Fatal(err)
	}
}

func TestUnlockThresholdOne(t *testing.T) {
	reg := newFakeReg("m2")
	nk, e := mustNewKey(t, reg.SlotRegistry, "1 of [tpm:m1, tpm:m2, tpm:m3]", testNodes("m1", "m2", "m3"), nil)
	shares := map[string][]byte{}
	for _, id := range []string{"tpm-m1", "tpm-m2", "tpm-m3"} {
		shares[id] = ageSecret(t, "c1", e, id)
	}
	if !bytes.Equal(shares["tpm-m1"], scalarBytes(nk.root)) || !bytes.Equal(shares["tpm-m3"], scalarBytes(nk.root)) {
		t.Fatal("t=1 children must get the group secret itself")
	}
	u, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u)
	rep := u.Report()
	if !reflect.DeepEqual(rep.Used, []string{"tpm-m2"}) || rep.KeyID != e.ID {
		t.Fatalf("report %+v", rep)
	}
	if rep.Errors["tpm-m1"] != api.ErrNotThisNode.Error() {
		t.Fatalf("errors %v", rep.Errors)
	}
	if calls := reg.slots["tpm"].takeCalls(); !reflect.DeepEqual(calls, []string{"tpm-m1", "tpm-m2"}) {
		t.Fatalf("calls %v", calls)
	}
}

func TestUnlockTwoOfThree(t *testing.T) {
	reg := newFakeReg("m1")
	nk, e := mustNewKey(t, reg.SlotRegistry, "2 of [awskms:a, gcpkms:projects/p/locations/l/keyRings/r/cryptoKeys/k, azurekv:https://v.vault.example/keys/k/1]", nil, nil)

	u, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u)
	if got := u.Report().Used; !reflect.DeepEqual(got, []string{"awskms-0", "gcpkms-0"}) {
		t.Fatalf("used %v", got)
	}
	if c := reg.slots["azurekv"].takeCalls(); len(c) != 0 {
		t.Fatalf("third child tried after the threshold: %v", c)
	}

	reg.fail("awskms", "awskms-0", api.ErrUnavailable)
	u, err = Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u)
	if got := u.Report().Used; !reflect.DeepEqual(got, []string{"gcpkms-0", "azurekv-0"}) {
		t.Fatalf("used %v", got)
	}

	reg.fail("azurekv", "azurekv-0", api.ErrDenied)
	_, err = Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	var ue *UnlockError
	if !errors.As(err, &ue) || !errors.Is(err, api.ErrUnavailable) || !errors.Is(err, api.ErrDenied) {
		t.Fatalf("got %v", err)
	}
	if ue.Report.Errors["r"] == "" || len(ue.Report.Used) != 0 {
		t.Fatalf("report %+v", ue.Report)
	}
}

func TestUnlockNestedGroups(t *testing.T) {
	nodes := testNodes("m1", "m2", "m3")
	reg := newFakeReg("m2")
	nk, e := mustNewKey(t, reg.SlotRegistry, specExample, nodes, nil)

	u, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u)
	if got := u.Report().Used; !reflect.DeepEqual(got, []string{"tpm-m2", "tang-0"}) {
		t.Fatalf("used %v", got)
	}
	if _, ok := u.groups["r.0"]; !ok {
		t.Fatal("r.0 secret not kept")
	}
	if _, ok := u.groups["r.0.0"]; !ok {
		t.Fatal("r.0.0 secret not kept")
	}

	other := newFakeReg("m9")
	other.fail("awskms", "awskms-0", api.ErrUnavailable)
	_, err = Unlock(context.Background(), other.SlotRegistry, "c1", e, nil)
	var ue *UnlockError
	if !errors.As(err, &ue) {
		t.Fatalf("got %v", err)
	}
	pending := make([]string, 0, len(ue.Pending))
	for _, p := range ue.Pending {
		pending = append(pending, p.SlotID)
		if len(p.Wrapped) == 0 || p.KeyID != e.ID || p.Type != "age" {
			t.Fatalf("pending %+v", p)
		}
	}
	if !reflect.DeepEqual(pending, []string{"age-0", "age-1", "age-2"}) || !errors.Is(err, api.ErrOperatorRequired) {
		t.Fatalf("pending %v, err %v", pending, err)
	}

	ops := map[string]*api.OperatorInput{
		"age-1": {Secret: ageSecret(t, "c1", e, "age-1")},
		"age-2": {Secret: ageSecret(t, "c1", e, "age-2")},
	}
	u, err = Unlock(context.Background(), other.SlotRegistry, "c1", e, ops)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u)
	rep := u.Report()
	if !reflect.DeepEqual(rep.Used, []string{"age-1", "age-2"}) {
		t.Fatalf("used %v (tang opened but r.0 failed, so it must not count)", rep.Used)
	}
	if rep.Errors["r.0"] == "" || rep.Errors["age-0"] == "" {
		t.Fatalf("errors %v", rep.Errors)
	}
}

func TestUnlockOperatorRequired(t *testing.T) {
	reg := newFakeReg("m1")
	nodes := testNodes("m1")
	p, _ := ParsePolicy("2 of [tpm:m1, password:admin, age:age1pq1x]")
	if _, _, err := NewKey(context.Background(), reg.SlotRegistry, "c1", nodes, p, nil); !errors.Is(err, api.ErrOperatorRequired) {
		t.Fatalf("NewKey without a passphrase: %v", err)
	}
	nk, e, err := NewKey(context.Background(), reg.SlotRegistry, "c1", nodes, p, map[string]*api.OperatorInput{"admin": {Passphrase: []byte("pw")}})
	if err != nil {
		t.Fatal(err)
	}
	static := PendingOperatorSlots(e)
	if len(static) != 2 || static[0].SlotID != "password-admin" || static[1].SlotID != "age-0" || len(static[0].Wrapped) == 0 {
		t.Fatalf("PendingOperatorSlots %+v", static)
	}

	reg.fail("tpm", "tpm-m1", api.ErrUnavailable)
	_, err = Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	var ue *UnlockError
	if !errors.As(err, &ue) || !errors.Is(err, api.ErrOperatorRequired) || len(ue.Pending) != 2 {
		t.Fatalf("got %v", err)
	}
	reg.fail("tpm", "tpm-m1", nil)

	_, err = Unlock(context.Background(), reg.SlotRegistry, "c1", e, map[string]*api.OperatorInput{"password-admin": {Passphrase: []byte("nope")}})
	if err == nil {
		t.Fatal("wrong passphrase and no age secret unlocked")
	}

	u, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, map[string]*api.OperatorInput{"password-admin": {Passphrase: []byte("pw")}})
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u)
	if got := u.Report().Used; !reflect.DeepEqual(got, []string{"tpm-m1", "password-admin"}) {
		t.Fatalf("used %v", got)
	}
}

func TestUnlockCheckMismatch(t *testing.T) {
	reg := newFakeReg("m1")
	_, e := mustNewKey(t, reg.SlotRegistry, "1 of [tpm:m1]", testNodes("m1"), nil)
	e.Check = bytes.Clone(e.Check)
	e.Check[0] ^= 1
	_, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	if !errors.Is(err, ErrCheckMismatch) {
		t.Fatalf("got %v", err)
	}
}

func TestUnlockWrongOperatorSecret(t *testing.T) {
	reg := newFakeReg("m9")
	_, e := mustNewKey(t, reg.SlotRegistry, "1 of [2 of [age:age1pq1a, age:age1pq1b, tpm:m1], age:age1pq1c]", testNodes("m1"), nil)
	wrong := scalarBytes(randomScalar())
	ops := map[string]*api.OperatorInput{
		"age-0": {Secret: wrong},
		"age-1": {Secret: ageSecret(t, "c1", e, "age-1")},
	}
	_, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, ops)
	var ue *UnlockError
	if !errors.As(err, &ue) || ue.Report.Errors["r.0"] == "" {
		t.Fatalf("bad share in a t=2 group: %v", err)
	}

	ops = map[string]*api.OperatorInput{"age-2": {Secret: wrong}}
	if _, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, ops); !errors.Is(err, ErrCheckMismatch) {
		t.Fatalf("bad share at a t=1 root: %v", err)
	}

	ops = map[string]*api.OperatorInput{"age-2": {Secret: []byte("short")}}
	if _, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, ops); err == nil {
		t.Fatal("malformed share accepted")
	}
	nonCanonical := bytes.Repeat([]byte{0xff}, 32)
	ops = map[string]*api.OperatorInput{"age-2": {Secret: nonCanonical}}
	if _, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, ops); err == nil {
		t.Fatal("non-canonical share accepted")
	}
}

func TestUnlockFailures(t *testing.T) {
	reg := newFakeReg("m1")
	_, e := mustNewKey(t, reg.SlotRegistry, "1 of [tpm:m1, awskms:a]", testNodes("m1"), nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Unlock(ctx, reg.SlotRegistry, "c1", e, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context: %v", err)
	}
	if _, err := Unlock(context.Background(), api.SlotRegistry{}, "c1", e, nil); err == nil {
		t.Fatal("empty registry unlocked")
	}
	if _, err := Unlock(context.Background(), reg.SlotRegistry, "c2", e, nil); err == nil {
		t.Fatal("wrong cluster AAD unlocked")
	}
	arch := api.KeyEntry{ID: e.ID, State: api.KeyArchived, Check: e.Check}
	if _, err := Unlock(context.Background(), reg.SlotRegistry, "c1", arch, nil); err == nil {
		t.Fatal("archived entry unlocked")
	}
	broken := e
	broken.Policy = &api.PolicyNode{ID: "r", Threshold: 3, Children: e.Policy.Children}
	if _, err := Unlock(context.Background(), reg.SlotRegistry, "c1", broken, nil); err == nil {
		t.Fatal("threshold above child count accepted")
	}
}

func TestAddSlotUnderUnvisitedGroup(t *testing.T) {
	nodes := testNodes("m1")
	reg := newFakeReg("m1")
	nk, e := mustNewKey(t, reg.SlotRegistry, "1 of [tpm:m1, 2 of [awskms:a, awskms:b, awskms:c]]", nodes, nil)

	u, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := u.groups["r.1"]; ok {
		t.Fatal("r.1 should not have been visited")
	}
	before := FormatPolicy(e.Policy)
	wrappedBefore := bytes.Clone(findSlot(t, e, "awskms-1").Wrapped)
	if err = u.AddSlot(context.Background(), reg.SlotRegistry, "c1", nodes, &e, "r.1", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "d"}}, nil); err != nil {
		t.Fatal(err)
	}
	if got := FormatPolicy(e.Policy); got != "1 of [tpm:m1, 2 of [awskms:a, awskms:b, awskms:c, awskms:d]]" {
		t.Fatalf("policy after add %s (before %s)", got, before)
	}
	added := e.Policy.Children[1].Children[3]
	if added.ID != "r.1.3" || added.Slot.ID != "awskms-3" {
		t.Fatalf("added %+v", added)
	}
	if !bytes.Equal(wrappedBefore, findSlot(t, e, "awskms-1").Wrapped) {
		t.Fatal("existing share changed")
	}
	if err = ValidatePolicy(&e); err != nil {
		t.Fatal(err)
	}

	other := newFakeReg("m9")
	other.fail("awskms", "awskms-0", api.ErrUnavailable)
	other.fail("awskms", "awskms-1", api.ErrUnavailable)
	u2, err := Unlock(context.Background(), other.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u2)
	if got := u2.Report().Used; !reflect.DeepEqual(got, []string{"awskms-2", "awskms-3"}) {
		t.Fatalf("used %v", got)
	}

	if err = u2.AddSlot(context.Background(), reg.SlotRegistry, "c1", nodes, &e, "r.1", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "e"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err = nk.AddSlot(context.Background(), reg.SlotRegistry, "c1", nodes, &e, "r.1", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "f"}}, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"awskms-0", "awskms-1", "awskms-2", "awskms-3"} {
		other.fail("awskms", id, api.ErrUnavailable)
	}
	u3, err := Unlock(context.Background(), other.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u3)
	if got := u3.Report().Used; !reflect.DeepEqual(got, []string{"awskms-4", "awskms-5"}) {
		t.Fatalf("used %v", got)
	}
}

func TestAddSlotNestedThresholdOne(t *testing.T) {
	nodes := testNodes("m1", "m2", "m3")
	reg := newFakeReg("m9")
	nk, e := mustNewKey(t, reg.SlotRegistry, "1 of [2 of [1 of [tpm:m1, tpm:m2], tang:https://t.example/?thp=x], awskms:a]", nodes[:2], nil)
	u, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Report().Used; !reflect.DeepEqual(got, []string{"awskms-0"}) {
		t.Fatalf("used %v", got)
	}
	if err = u.AddSlot(context.Background(), reg.SlotRegistry, "c1", nodes[:2], &e, "r.0.0", SlotSpec{Type: "tpm", Name: "m3"}, nil); err == nil {
		t.Fatal("tpm slot for a node missing from the record accepted")
	}
	spec, _ := ParseSlot("tpm:m3")
	if err = u.AddSlot(context.Background(), reg.SlotRegistry, "c1", nodes, &e, "r.0.0", *spec, nil); err != nil {
		t.Fatal(err)
	}
	if s := findSlot(t, e, "tpm-m3"); s.Params["pub"] != "pub-m3" {
		t.Fatalf("slot %+v", s)
	}
	m3 := newFakeReg("m3")
	m3.fail("awskms", "awskms-0", api.ErrUnavailable)
	u2, err := Unlock(context.Background(), m3.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u2)
	if got := u2.Report().Used; !reflect.DeepEqual(got, []string{"tpm-m3", "tang-0"}) {
		t.Fatalf("used %v", got)
	}
}

func TestTPMLeafKEMParam(t *testing.T) {
	nodes := testNodes("m1", "m2", "m3", "m4")
	nodes[0].TPMKEMPub = "kem-m1"
	nodes[2].TPMKEMPub = "kem-m3"
	reg := newFakeReg("m1")
	nk, e := mustNewKey(t, reg.SlotRegistry, "1 of [tpm:m1, tpm:m2]", nodes, nil)
	if got, want := findSlot(t, e, "tpm-m1").Params, map[string]string{"node": "m1", "pub": "pub-m1", "kem": "kem-m1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tpm-m1 params %v", got)
	}
	if got, want := findSlot(t, e, "tpm-m2").Params, map[string]string{"node": "m2", "pub": "pub-m2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tpm-m2 params %v", got)
	}
	spec, _ := ParseSlot("tpm:m3")
	if err := nk.AddSlot(context.Background(), reg.SlotRegistry, "c1", nodes, &e, "r", *spec, nil); err != nil {
		t.Fatal(err)
	}
	if got := findSlot(t, e, "tpm-m3").Params; got["kem"] != "kem-m3" || got["pub"] != "pub-m3" {
		t.Fatalf("tpm-m3 params %v", got)
	}
	stale := SlotSpec{Type: api.SlotTypeTPM, Params: map[string]string{"node": "m4", "pub": "old", "kem": "old"}}
	if err := nk.AddSlot(context.Background(), reg.SlotRegistry, "c1", nodes, &e, "r", stale, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := findSlot(t, e, "tpm-m4").Params, map[string]string{"node": "m4", "pub": "pub-m4"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tpm-m4 params %v", got)
	}
	if err := ValidatePolicy(&e); err != nil {
		t.Fatal(err)
	}
	u, err := Unlock(context.Background(), newFakeReg("m3").SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u)
}

func TestAddSlotErrors(t *testing.T) {
	nodes := testNodes("m1")
	reg := newFakeReg("m1")
	u, e := mustNewKey(t, reg.SlotRegistry, "1 of [tpm:m1, 2 of [password:a, awskms:x]]", nodes, map[string]*api.OperatorInput{"password-a": {Passphrase: []byte("p")}})
	ctx := context.Background()
	cases := map[string]struct {
		parent string
		spec   SlotSpec
		op     *api.OperatorInput
	}{
		"unknown parent":    {"r.7", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "y"}}, nil},
		"parent is a slot":  {"r.0", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "y"}}, nil},
		"duplicate tpm":     {"r", SlotSpec{Type: "tpm", Name: "m1"}, nil},
		"duplicate pass":    {"r.1", SlotSpec{Type: "password", Name: "a"}, &api.OperatorInput{Passphrase: []byte("q")}},
		"password no input": {"r.1", SlotSpec{Type: "password", Name: "b"}, nil},
		"unknown type":      {"r", SlotSpec{Type: "gpg"}, nil},
	}
	for name, c := range cases {
		if err := u.AddSlot(ctx, reg.SlotRegistry, "c1", nodes, &e, c.parent, c.spec, c.op); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got := FormatPolicy(e.Policy); got != "1 of [tpm:m1, 2 of [password:a, awskms:x]]" {
		t.Fatalf("failed adds changed the policy: %s", got)
	}
	if err := u.AddSlot(ctx, reg.SlotRegistry, "c1", nodes, &e, "r.1", SlotSpec{Type: "password", Name: "b"}, &api.OperatorInput{Passphrase: []byte("q")}); err != nil {
		t.Fatal(err)
	}
	otherU, otherE := mustNewKey(t, reg.SlotRegistry, "1 of [tpm:m1]", nodes, nil)
	if err := otherU.AddSlot(ctx, reg.SlotRegistry, "c1", nodes, &e, "r", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "z"}}, nil); err == nil {
		t.Fatal("AddSlot with another key's entry accepted")
	}
	otherU.Wipe()
	if err := otherU.AddSlot(ctx, reg.SlotRegistry, "c1", nodes, &otherE, "r", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "z"}}, nil); err == nil {
		t.Fatal("AddSlot after Wipe accepted")
	}
}

func TestRemoveSlotKeepsIDs(t *testing.T) {
	reg := newFakeReg("m1")
	nk, e := mustNewKey(t, reg.SlotRegistry, "2 of [awskms:a, awskms:b, awskms:c, awskms:d]", nil, nil)
	if err := RemoveSlot(&e, "awskms-1"); err != nil {
		t.Fatal(err)
	}
	if e.Policy.Children[1].ID != "r.2" {
		t.Fatalf("ids renumbered: %s", e.Policy.Children[1].ID)
	}
	reg.fail("awskms", "awskms-0", api.ErrUnavailable)
	u, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u)
	if err := nk.AddSlot(context.Background(), reg.SlotRegistry, "c1", nil, &e, "r", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "e"}}, nil); err != nil {
		t.Fatal(err)
	}
	if last := e.Policy.Children[len(e.Policy.Children)-1]; last.ID != "r.4" || last.Slot.ID != "awskms-4" {
		t.Fatalf("new child %+v", last)
	}
	if err := RemoveSlot(&e, "awskms-9"); err == nil {
		t.Fatal("unknown slot removed")
	}
	for _, id := range []string{"awskms-0", "awskms-2"} {
		if err := RemoveSlot(&e, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveSlot(&e, "awskms-3"); err == nil {
		t.Fatal("removal below the threshold accepted")
	}
	_, single := mustNewKey(t, reg.SlotRegistry, "awskms:a", nil, nil)
	if err := RemoveSlot(&single, "awskms-0"); err == nil {
		t.Fatal("removal of the only slot accepted")
	}
}

func TestRemovedTopIndexIsNotReused(t *testing.T) {
	reg := newFakeReg("m1")
	nk, e := mustNewKey(t, reg.SlotRegistry, "2 of [awskms:a, awskms:b, awskms:c]", nil, nil)
	removed := e.Policy.Children[2]
	if err := RemoveSlot(&e, removed.Slot.ID); err != nil {
		t.Fatal(err)
	}
	afterRemove := e.Policy.NextIndex
	if err := nk.AddSlot(context.Background(), reg.SlotRegistry, "c1", nil, &e, "r", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "d"}}, nil); err != nil {
		t.Fatal(err)
	}
	added := e.Policy.Children[len(e.Policy.Children)-1]
	share := func(n api.PolicyNode) []byte { return n.Slot.Wrapped[len(n.Slot.Wrapped)-32:] }
	if bytes.Equal(share(added), share(removed)) {
		t.Fatalf("the re-added slot at node %s holds the share of removed node %s", added.ID, removed.ID)
	}
	if afterRemove != 3 || added.ID != "r.3" || e.Policy.NextIndex != 4 {
		t.Fatalf("nextIndex %d after removal, re-added node %s, nextIndex %d after it, want 3, r.3, 4", afterRemove, added.ID, e.Policy.NextIndex)
	}
	if err := ValidatePolicy(&e); err != nil {
		t.Fatal(err)
	}
	reg.fail("awskms", "awskms-0", api.ErrUnavailable)
	u, err := Unlock(context.Background(), reg.SlotRegistry, "c1", e, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameKey(t, nk, u)

	if err := RemoveSlot(&e, added.Slot.ID); err != nil {
		t.Fatal(err)
	}
	e.Policy.NextIndex = 0
	if err := nk.AddSlot(context.Background(), reg.SlotRegistry, "c1", nil, &e, "r", SlotSpec{Type: "awskms", Params: map[string]string{"keyArn": "f"}}, nil); err != nil {
		t.Fatal(err)
	}
	if last := e.Policy.Children[len(e.Policy.Children)-1]; last.ID != "r.2" {
		t.Fatalf("record without nextIndex: new node %s, want r.2", last.ID)
	}

	for name, n := range map[string]int{"negative": -1, "too large": 1 << 32} {
		bad := e
		policy := *e.Policy
		policy.NextIndex = n
		bad.Policy = &policy
		if err := ValidatePolicy(&bad); err == nil {
			t.Errorf("%s nextIndex accepted", name)
		}
	}
	leaf := e
	policy := *e.Policy
	policy.Children = append([]api.PolicyNode{}, e.Policy.Children...)
	policy.Children[0].NextIndex = 1
	leaf.Policy = &policy
	if err := ValidatePolicy(&leaf); err == nil {
		t.Error("nextIndex on a leaf accepted")
	}
}

func TestSealOpen(t *testing.T) {
	reg := newFakeReg("m1")
	u, _ := mustNewKey(t, reg.SlotRegistry, "tpm:m1", testNodes("m1"), nil)
	v, _ := mustNewKey(t, reg.SlotRegistry, "tpm:m1", testNodes("m1"), nil)
	ct, err := u.Seal([]byte("secret"), []byte("aad-1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != 12+len("secret")+16 {
		t.Fatalf("ciphertext length %d", len(ct))
	}
	ct2, _ := u.Seal([]byte("secret"), []byte("aad-1"))
	if bytes.Equal(ct[:12], ct2[:12]) {
		t.Fatal("nonce reused")
	}
	if pt, err := u.Open(ct, []byte("aad-1")); err != nil || string(pt) != "secret" {
		t.Fatalf("open: %v", err)
	}
	if _, err := u.Open(ct, []byte("aad-2")); err == nil {
		t.Fatal("wrong AAD opened")
	}
	if _, err := u.Open(ct, nil); err == nil {
		t.Fatal("missing AAD opened")
	}
	if _, err := v.Open(ct, []byte("aad-1")); err == nil {
		t.Fatal("other key opened")
	}
	bad := bytes.Clone(ct)
	bad[len(bad)-1] ^= 1
	if _, err := u.Open(bad, []byte("aad-1")); err == nil {
		t.Fatal("tampered ciphertext opened")
	}
	if _, err := u.Open(ct[:20], []byte("aad-1")); err == nil {
		t.Fatal("short ciphertext opened")
	}
	k := u.k
	root := u.root
	u.Wipe()
	if !bytes.Equal(k, make([]byte, 32)) || !root.Equal(suite.Scalar().Zero()) {
		t.Fatal("Wipe left key material")
	}
	if _, err := u.Seal([]byte("x"), nil); err == nil {
		t.Fatal("Seal after Wipe")
	}
	if _, err := u.Open(ct, []byte("aad-1")); err == nil {
		t.Fatal("Open after Wipe")
	}
}

func TestArchiveRoundTrip(t *testing.T) {
	reg := newFakeReg("m1")
	nodes := testNodes("m1")
	active, activeE := mustNewKey(t, reg.SlotRegistry, "tpm:m1", nodes, nil)
	old, oldE := mustNewKey(t, reg.SlotRegistry, "1 of [tpm:m1, awskms:a]", nodes, nil)
	ct, _ := old.Seal([]byte("dek seed"), []byte("aad"))

	arch, err := Archive(active, "c1", old)
	if err != nil {
		t.Fatal(err)
	}
	if arch.WrappedBy != active.KeyID() {
		t.Fatalf("wrappedBy %s", arch.WrappedBy)
	}
	activeE.State = api.KeyActive
	archived := api.KeyEntry{ID: oldE.ID, State: api.KeyArchived, Check: oldE.Check, Archive: arch}
	rec := testRecord(1, "", signerSet(1, newSSHSigner(t, "a")))
	rec.Nodes = nodes
	rec.Keys = []api.KeyEntry{activeE, archived}
	if err = ValidateRecord(rec); err != nil {
		t.Fatal(err)
	}

	got, err := Unarchive(active, "c1", archived)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyID() != oldE.ID {
		t.Fatalf("key id %s", got.KeyID())
	}
	if pt, err := got.Open(ct, []byte("aad")); err != nil || string(pt) != "dek seed" {
		t.Fatalf("open with unarchived key: %v", err)
	}
	if err := got.AddSlot(context.Background(), reg.SlotRegistry, "c1", nodes, &archived, "r", SlotSpec{Type: "tpm", Name: "m1"}, nil); err == nil {
		t.Fatal("AddSlot on an unarchived key accepted")
	}

	if _, err := Unarchive(active, "c2", archived); err == nil {
		t.Fatal("wrong cluster unarchived")
	}
	if _, err := Unarchive(old, "c1", archived); err == nil {
		t.Fatal("wrong wrapping key unarchived")
	}
	renamed := archived
	renamed.ID = "k20990101-00000000"
	if _, err := Unarchive(active, "c1", renamed); err == nil {
		t.Fatal("archive opened under another key id")
	}
	badCheck := archived
	badCheck.Check = bytes.Clone(archived.Check)
	badCheck.Check[3] ^= 1
	if _, err := Unarchive(active, "c1", badCheck); !errors.Is(err, ErrCheckMismatch) {
		t.Fatalf("check mismatch: %v", err)
	}
	if _, err := Archive(active, "c1", active); err == nil {
		t.Fatal("key archived under itself")
	}
}

func TestValidateRecord(t *testing.T) {
	reg := newFakeReg("m1")
	_, e1 := mustNewKey(t, reg.SlotRegistry, "awskms:a", nil, nil)
	_, e2 := mustNewKey(t, reg.SlotRegistry, "awskms:b", nil, nil)
	base := func() *api.Record {
		r := testRecord(1, "", signerSet(1, newSSHSigner(t, "a")))
		a, b := e1, e2
		a.State = api.KeyActive
		r.Keys = []api.KeyEntry{a, b}
		body, _ := json.Marshal(r)
		var c api.Record
		if err := json.Unmarshal(body, &c); err != nil {
			t.Fatal(err)
		}
		return &c
	}
	if err := ValidateRecord(base()); err != nil {
		t.Fatal(err)
	}
	mods := map[string]func(r *api.Record){
		"two active":      func(r *api.Record) { r.Keys[1].State = api.KeyActive },
		"duplicate key":   func(r *api.Record) { r.Keys[1].ID = r.Keys[0].ID },
		"unknown state":   func(r *api.Record) { r.Keys[1].State = "lost" },
		"archived+policy": func(r *api.Record) { r.Keys[1].State = api.KeyArchived },
		"short check":     func(r *api.Record) { r.Keys[1].Check = r.Keys[1].Check[:8] },
		"no cluster":      func(r *api.Record) { r.Cluster = "" },
		"duplicate node":  func(r *api.Record) { r.Nodes = testNodes("m1", "m1") },
		"bad child id": func(r *api.Record) {
			r.Keys[0].Policy = &api.PolicyNode{ID: "r", Threshold: 1, Children: []api.PolicyNode{{ID: "r.01", Slot: r.Keys[0].Policy.Slot}}}
		},
		"unknown slot":     func(r *api.Record) { r.Keys[0].Policy.Slot = &api.SlotEntry{ID: "x", Type: "gpg"} },
		"generation zero":  func(r *api.Record) { r.Generation = 0 },
		"policy root id":   func(r *api.Record) { r.Keys[0].Policy = &api.PolicyNode{ID: "x", Slot: r.Keys[0].Policy.Slot} },
		"active + archive": func(r *api.Record) { r.Keys[0].Archive = &api.Archived{WrappedBy: "k", Sealed: []byte{1}} },
	}
	for name, mod := range mods {
		r := base()
		mod(r)
		if err := ValidateRecord(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGroupPolyDerivation(t *testing.T) {
	s := randomScalar()
	a, err := groupPoly(s, "r.1", 3)
	if err != nil {
		t.Fatal(err)
	}
	b, err := groupPoly(s, "r.1", 3)
	if err != nil {
		t.Fatal(err)
	}
	c, err := groupPoly(s, "r.2", 3)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Equal(b) {
		t.Fatal("derivation is not deterministic")
	}
	if a.Equal(c) {
		t.Fatal("sibling groups with one secret share a polynomial")
	}
	if !a.Secret().Equal(s) {
		t.Fatal("constant term is not the group secret")
	}
	one, err := groupPoly(s, "r", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !one.Eval(5).V.Equal(s) {
		t.Fatal("t=1 share is not the secret")
	}
}

func TestFileGenerationStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gen")
	gs := NewFileGenerationStore(path)
	if g, err := gs.Load(); err != nil || g != 0 {
		t.Fatalf("missing file: %d %v", g, err)
	}
	for _, g := range []uint64{1, 3, 3, 7} {
		if err := gs.Store(g); err != nil {
			t.Fatalf("store %d: %v", g, err)
		}
	}
	if err := gs.Store(6); !errors.Is(err, api.ErrRollback) {
		t.Fatalf("store backwards: %v", err)
	}
	again := NewFileGenerationStore(path)
	if g, err := again.Load(); err != nil || g != 7 {
		t.Fatalf("reload: %d %v", g, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := root.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	b, err := root.ReadFile("gen")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "7\n" {
		t.Fatalf("file holds %q", b)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files left: %v", entries)
	}
	if err = root.WriteFile("gen", []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := again.Load(); err == nil {
		t.Fatal("corrupt file loaded")
	}
	if err := again.Store(9); err == nil {
		t.Fatal("corrupt file overwritten")
	}
	bad := NewFileGenerationStore(filepath.Join(dir, "missing-dir", "gen"))
	if err := bad.Store(1); err == nil {
		t.Fatal("store into a missing directory succeeded")
	}
}
