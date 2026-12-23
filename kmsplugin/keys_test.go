package kmsplugin

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	kmsapi "k8s.io/kms/apis/v2"

	"github.com/patrickdk77/kanebitsu/api"
)

func TestUnlockOrderPasses(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	w.working[api.SlotTypeAWSKMS] = true
	w.working[api.SlotTypeTang] = true
	ns := nodes("m1", "m9")
	k := f.entry("k20261221-0000000a", api.KeyActive, ns, "tang:https://unlock.example/", "tpm:m9", "awskms:arn:aws:kms:us-east-1:111122223333:key/abcd", "age:age1aaa")
	e := newEnv(t, f, newChain(f).add(ns, k), nil)
	e.init()
	e.waitLoaded(k.ID)

	calls := w.callsFor(k.ID)
	got := make([][]string, 0, len(calls))
	for _, c := range calls {
		got = append(got, c.types)
	}
	want := [][]string{{"tpm"}, {"tpm", "awskms"}}
	if len(got) != len(want) || !slices.Equal(got[0], want[0]) || !slices.Equal(got[1], want[1]) {
		t.Fatalf("unlock passes %v, want %v", got, want)
	}
	if via := e.keyStatus(k.ID).UnlockedVia; !slices.Equal(via, []string{"awskms-2"}) {
		t.Fatalf("unlocked via %v", via)
	}
	info := e.logs.lines(`msg="unlocked key"`)
	if len(info) != 1 || !strings.Contains(info[0], "level=INFO") || !strings.Contains(info[0], "key="+k.ID) || !strings.Contains(info[0], "awskms-2") {
		t.Fatalf("unlock info log: %q", info)
	}
	if warn := e.logs.lines("key unlocked without any tpm slot"); len(warn) != 1 || !strings.Contains(warn[0], "level=WARN") {
		t.Fatalf("no-tpm warning: %q", warn)
	}
}

func TestUnlockWithTPMLogsNoWarning(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	k := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	e := newEnv(t, f, newChain(f).add(ns, k), nil)
	e.init()
	e.waitLoaded(k.ID)
	info := e.logs.lines(`msg="unlocked key"`)
	if len(info) != 1 || !strings.Contains(info[0], "slots=[tpm-m1]") {
		t.Fatalf("unlock log: %q", info)
	}
	if len(e.logs.lines("without any tpm slot")) != 0 {
		t.Fatal("warned about a key that opened with a tpm slot")
	}
	if calls := w.callsFor(k.ID); len(calls) != 1 {
		t.Fatalf("%d unlock calls for a key the TPM opens", len(calls))
	}
}

func TestOperatorUnlockPassword(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1", "m9")
	k := f.entry("k20261221-0000000a", api.KeyActive, ns, "password:ops", "tpm:m9")
	e := newEnv(t, f, newChain(f).add(ns, k), nil)
	e.init()
	e.waitFor("automatic attempt to fail", func() bool { return e.keyStatus(k.ID).Error != "" })
	c := e.serveAdmin()

	var st api.Status
	doJSON(t, c, "GET", unixBase+api.AdminPathStatus, nil, &st)
	if len(st.Pending) != 1 || st.Pending[0].SlotID != "password-ops" || string(st.Pending[0].Wrapped) != "wrapped:password-ops" || st.Pending[0].KeyID != k.ID {
		t.Fatalf("pending %+v", st.Pending)
	}

	var ur api.UnlockResponse
	if code, body := doJSON(t, c, "POST", unixBase+api.AdminPathUnlock, api.UnlockRequest{KeyID: k.ID, SlotID: "password-ops", Passphrase: []byte("wrong")}, &ur); code != 200 {
		t.Fatalf("unlock: %d %s", code, body)
	}
	if ks := ur.Status.Keys[0]; ks.Loaded || ks.Error == "" {
		t.Fatalf("wrong passphrase: %+v", ks)
	}
	if code, _ := doJSON(t, c, "POST", unixBase+api.AdminPathUnlock, api.UnlockRequest{KeyID: k.ID, SlotID: "no-such-slot", Passphrase: []byte("x")}, nil); code != 400 {
		t.Fatalf("unknown slot: %d", code)
	}
	ur = api.UnlockResponse{}
	if code, body := doJSON(t, c, "POST", unixBase+api.AdminPathUnlock, api.UnlockRequest{KeyID: k.ID, SlotID: "password-ops", Passphrase: []byte("pw-ops")}, &ur); code != 200 {
		t.Fatalf("unlock: %d %s", code, body)
	}
	if ks := ur.Status.Keys[0]; !ks.Loaded || ks.Error != "" || !slices.Equal(ks.UnlockedVia, []string{"password-ops"}) {
		t.Fatalf("right passphrase: %+v", ks)
	}
	if len(ur.Status.Pending) != 0 || ur.Status.Active != k.ID {
		t.Fatalf("status after unlock: %+v", ur.Status)
	}
	calls := w.callsFor(k.ID)
	if last := calls[len(calls)-1]; !slices.Equal(last.ops, []string{"password-ops"}) {
		t.Fatalf("last unlock call ops %v", last.ops)
	}
}

func TestOperatorUnlockLeavesTangToTheRunningAttempt(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	w.blockOn[api.SlotTypeTang] = hold
	reached := make(chan struct{}, 4)
	w.onCall = func(c unlockCall) {
		if slices.Contains(c.types, api.SlotTypeTang) {
			reached <- struct{}{}
		}
	}
	ns := nodes("m1")
	k := f.entry("k20261221-0000000a", api.KeyActive, ns, "tang:https://unlock.example/", "password:ops")
	e := newEnv(t, f, newChain(f).add(ns, k), nil)
	e.init()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("automatic attempt never reached tang")
	}

	st, err := e.p.Unlock(context.Background(), api.UnlockRequest{KeyID: k.ID, SlotID: "password-ops", Passphrase: []byte("pw-ops")})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Keys[0].Loaded {
		t.Fatalf("key not loaded: %+v", st.Keys[0])
	}
	calls := w.callsFor(k.ID)
	if op := calls[1]; slices.Contains(op.types, api.SlotTypeTang) {
		t.Fatalf("operator retry included tang while the automatic attempt waited: %v", op.types)
	}
	e.waitFor("automatic attempt to end", func() bool {
		e.p.mu.RLock()
		defer e.p.mu.RUnlock()
		return e.p.keys[k.ID].bgCancel == nil
	})
	if ks := e.keyStatus(k.ID); ks.Error != "" || !ks.Loaded {
		t.Fatalf("status after the canceled attempt: %+v", ks)
	}
}

func TestOperatorUnlockSkipsTangAfterTheAttemptEnded(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	k := f.entry("k20261221-0000000a", api.KeyActive, ns, "tang:https://unlock.example/", "password:ops")
	e := newEnv(t, f, newChain(f).add(ns, k), nil)
	e.init()
	e.waitFor("automatic attempt to fail and end", func() bool {
		e.p.mu.RLock()
		defer e.p.mu.RUnlock()
		ks := e.p.keys[k.ID]
		return ks != nil && ks.bgCancel == nil && ks.err != ""
	})
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	w.mu.Lock()
	w.blockOn[api.SlotTypeTang] = hold
	w.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := e.p.Unlock(ctx, api.UnlockRequest{KeyID: k.ID}); err != nil {
		t.Fatal(err)
	}
	calls := w.callsFor(k.ID)
	if last := calls[len(calls)-1]; !slices.Contains(last.types, api.SlotTypeTang) {
		t.Fatalf("a retry without input left tang out: %v", last.types)
	}

	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := e.p.Unlock(ctx, api.UnlockRequest{KeyID: k.ID, SlotID: "password-ops", Passphrase: []byte("pw-ops")})
	if err != nil {
		t.Fatal(err)
	}
	calls = w.callsFor(k.ID)
	if last := calls[len(calls)-1]; slices.Contains(last.types, api.SlotTypeTang) || !st.Keys[0].Loaded {
		t.Fatalf("operator retry after the attempt ended: types %v, key %+v", last.types, st.Keys[0])
	}
}

func TestActiveKeySwitchesOnlyWhenLoaded(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	k1 := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	k2 := f.entry("k20261221-0000000b", api.KeyStaged, ns, "tpm:m1")
	k3 := f.entry("k20261221-0000000c", api.KeyStaged, ns, "password:ops")
	b := newChain(f)
	e := newEnv(t, f, b.add(ns, k1, k2, k3), nil)
	e.init()
	e.waitLoaded(k1.ID, k2.ID)
	c := e.serveKMS([]uint32{myUID})
	ctx := context.Background()

	status := func() *kmsapi.StatusResponse {
		st, err := c.Status(ctx, &kmsapi.StatusRequest{})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := status(); st.Healthz != "ok" || st.KeyId != k1.ID {
		t.Fatalf("status %+v", st)
	}
	old, err := c.Encrypt(ctx, &kmsapi.EncryptRequest{Plaintext: []byte("under k1")})
	if err != nil {
		t.Fatal(err)
	}

	k1r, k2a := k1, k2
	k1r.State, k2a.State = api.KeyRetiring, api.KeyActive
	if _, err = e.p.Push(b.add(ns, k1r, k2a, k3)); err != nil {
		t.Fatal(err)
	}
	if st := status(); st.Healthz != "ok" || st.KeyId != k2.ID {
		t.Fatalf("status after activating k2: %+v", st)
	}
	enc, err := c.Encrypt(ctx, &kmsapi.EncryptRequest{Plaintext: []byte("under k2")})
	if err != nil || enc.KeyId != k2.ID {
		t.Fatalf("encrypt after activating k2: %v %v", enc, err)
	}
	if dec, decErr := c.Decrypt(ctx, &kmsapi.DecryptRequest{KeyId: old.KeyId, Ciphertext: old.Ciphertext}); decErr != nil || string(dec.Plaintext) != "under k1" {
		t.Fatalf("decrypt under the retiring key: %v", decErr)
	}

	k2r, k3a := k2a, k3
	k2r.State, k3a.State = api.KeyRetiring, api.KeyActive
	if _, err = e.p.Push(b.add(ns, k1r, k2r, k3a)); err != nil {
		t.Fatal(err)
	}
	if st := status(); st.Healthz == "ok" || st.KeyId != "" {
		t.Fatalf("status with an active key that is not loaded: %+v", st)
	}
	_, err = c.Encrypt(ctx, &kmsapi.EncryptRequest{Plaintext: []byte("x")})
	wantCode(t, err, codes.Unavailable)

	if _, err := e.p.Unlock(ctx, api.UnlockRequest{KeyID: k3.ID, SlotID: "password-ops", Passphrase: []byte("pw-ops")}); err != nil {
		t.Fatal(err)
	}
	if st := status(); st.Healthz != "ok" || st.KeyId != k3.ID {
		t.Fatalf("status after operator unlock: %+v", st)
	}
}

func TestArchivedKeysAndDrop(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	k1 := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	k0 := f.entry("k20261221-00000009", api.KeyRetiring, ns, "tpm:m1")
	b := newChain(f)
	e := newEnv(t, f, b.add(ns, k1, k0), nil)
	e.init()
	e.waitLoaded(k1.ID, k0.ID)
	c := e.serveKMS([]uint32{myUID})
	ctx := context.Background()
	ct := w.sealWith(k0.ID, []byte("under k0"), kmsAAD(testCluster, k0.ID))

	a0 := f.archived(k0, k1)
	if _, err := e.p.Push(b.add(ns, k1, a0)); err != nil {
		t.Fatal(err)
	}
	if dec, err := c.Decrypt(ctx, &kmsapi.DecryptRequest{KeyId: k0.ID, Ciphertext: ct}); err != nil || string(dec.Plaintext) != "under k0" {
		t.Fatalf("decrypt after archiving: %v", err)
	}

	restarted := newEnv(t, w.keyring("m1"), e.storedChain(), nil)
	restarted.init()
	restarted.waitLoaded(k1.ID, k0.ID)
	if via := restarted.keyStatus(k0.ID).UnlockedVia; !slices.Equal(via, []string{"archive:" + k1.ID}) {
		t.Fatalf("archived key opened via %v", via)
	}
	if len(restarted.logs.lines(`msg="unarchived key"`)) != 1 {
		t.Fatal("unarchive not logged")
	}
	rc := restarted.serveKMS([]uint32{myUID})
	if dec, err := rc.Decrypt(ctx, &kmsapi.DecryptRequest{KeyId: k0.ID, Ciphertext: ct}); err != nil || string(dec.Plaintext) != "under k0" {
		t.Fatalf("decrypt with an unarchived key: %v", err)
	}

	e.p.mu.RLock()
	held := e.p.keys[k0.ID].loaded.k.(*fakeKey)
	e.p.mu.RUnlock()
	if _, err := e.p.Push(b.add(ns, k1)); err != nil {
		t.Fatal(err)
	}
	_, err := c.Decrypt(ctx, &kmsapi.DecryptRequest{KeyId: k0.ID, Ciphertext: ct})
	wantCode(t, err, codes.NotFound)
	if !held.isWiped() {
		t.Fatal("dropped key was not wiped")
	}
	if st := e.keyStatus(k0.ID); st.ID != "" {
		t.Fatalf("dropped key still in status: %+v", st)
	}
	if len(e.logs.lines("forgot key dropped from the record")) != 1 {
		t.Fatal("drop not logged")
	}
}

func TestCloseWipesKeys(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	k1 := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	e := newEnv(t, f, newChain(f).add(ns, k1), nil)
	e.init()
	e.waitLoaded(k1.ID)
	e.p.Close()
	for _, fk := range w.handedOut(k1.ID) {
		if !fk.isWiped() {
			t.Fatal("Close left a key unwiped")
		}
	}
}
