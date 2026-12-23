package tpm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/patrickdk77/kanebitsu/api"
)

func newSim(t *testing.T) *simulator.Simulator {
	t.Helper()
	sim, err := simulator.Get()
	if err != nil {
		t.Skipf("TPM simulator unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := sim.Close(); err != nil {
			t.Error(err)
		}
	})
	return sim
}

func openSim(t *testing.T, sim *simulator.Simulator, cfg Config) *TPM {
	t.Helper()
	tp, err := OpenTransport(cfg, transport.FromReadWriter(sim))
	if err != nil {
		t.Fatalf("OpenTransport: %v", err)
	}
	t.Cleanup(func() {
		if err := tp.Close(); err != nil {
			t.Error(err)
		}
	})
	return tp
}

func closeOrFatal(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func nodeInfo(t *testing.T, tp *TPM) api.NodeInfo {
	t.Helper()
	info, err := tp.NodeInfo()
	if err != nil {
		t.Fatalf("NodeInfo: %v", err)
	}
	return info
}

func slotReq(info api.NodeInfo) api.SlotRequest {
	return api.SlotRequest{
		Cluster: "prod-east",
		KeyID:   "k20261221-3fa9c1d2",
		SlotID:  "tpm-" + info.Name,
		Params:  map[string]string{"node": info.Name, "pub": info.TPMWrapPub},
	}
}

func secret32() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func extendPCR(t *testing.T, sim *simulator.Simulator, pcr uint32) {
	t.Helper()
	_, err := tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(pcr), Auth: tpm2.PasswordAuth(nil)},
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{
			HashAlg: tpm2.TPMAlgSHA256,
			Digest:  bytes.Repeat([]byte{0xab}, 32),
		}}},
	}.Execute(transport.FromReadWriter(sim))
	if err != nil {
		t.Fatalf("extend PCR %d: %v", pcr, err)
	}
}

func TestWrapPublicUnwrapTPM(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	info := nodeInfo(t, tp)
	if info.Name != "m1" || info.TPMWrapPub == "" || info.TPMAKPub == "" {
		t.Fatalf("NodeInfo = %+v", info)
	}
	der, _ := base64.StdEncoding.DecodeString(info.TPMWrapPub)
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatalf("wrap pub: %v", err)
	}
	if rk, ok := k.(*rsa.PublicKey); !ok || rk.N.BitLen() != 2048 {
		t.Fatalf("wrap pub is %T, want RSA-2048", k)
	}

	req := slotReq(info)
	secret := secret32()
	ctx := context.Background()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("PublicSlot Wrap: %v", err)
	}
	if len(wrapped) != 257 || wrapped[0] != wrapVersion {
		t.Fatalf("wrapped is %d bytes, version %d", len(wrapped), wrapped[0])
	}
	got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap returned %x, want %x", got, secret)
	}

	wrapped2, err := tp.Slot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("node slot Wrap: %v", err)
	}
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped2, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap of node slot Wrap = %x, %v", got, err)
	}

	if _, err := PublicSlot().Unwrap(ctx, req, wrapped, nil); !errors.Is(err, api.ErrNotThisNode) {
		t.Fatalf("PublicSlot Unwrap error = %v, want ErrNotThisNode", err)
	}
	if PublicSlot().Type() != api.SlotTypeTPM || tp.Slot().Type() != api.SlotTypeTPM {
		t.Fatal("slot type is not tpm")
	}
}

func TestUnwrapWrongNode(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	info := nodeInfo(t, tp)
	ctx := context.Background()

	other := info
	other.Name = "m2"
	req := slotReq(other)
	wrapped, err := PublicSlot().Wrap(ctx, req, secret32(), nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if _, err = tp.Slot().Unwrap(ctx, req, wrapped, nil); !errors.Is(err, api.ErrNotThisNode) {
		t.Fatalf("Unwrap for node m2 on m1: %v, want ErrNotThisNode", err)
	}

	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	req = slotReq(info)
	req.Params["pub"] = base64.StdEncoding.EncodeToString(der)
	wrapped, err = PublicSlot().Wrap(ctx, req, secret32(), nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	_, err = tp.Slot().Unwrap(ctx, req, wrapped, nil)
	if err == nil || errors.Is(err, api.ErrNotThisNode) {
		t.Fatalf("Unwrap of slot wrapped to another key: %v, want a plain error", err)
	}
}

func TestUnwrapWrongAAD(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	info := nodeInfo(t, tp)
	ctx := context.Background()
	req := slotReq(info)
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	for name, mutate := range map[string]func(*api.SlotRequest){
		"cluster": func(r *api.SlotRequest) { r.Cluster = "prod-west" },
		"key":     func(r *api.SlotRequest) { r.KeyID = "k20261221-00000000" },
		"slot":    func(r *api.SlotRequest) { r.SlotID = "tpm-m9" },
	} {
		bad := req
		mutate(&bad)
		got, err := tp.Slot().Unwrap(ctx, bad, wrapped, nil)
		if err == nil {
			t.Fatalf("%s changed: Unwrap succeeded with %x", name, got)
		}
		t.Logf("%s changed: %v", name, err)
	}
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap with the right AAD after failures = %x, %v", got, err)
	}
	if _, err := tp.Slot().Unwrap(ctx, req, append([]byte{3}, wrapped[1:]...), nil); err == nil {
		t.Fatal("Unwrap accepted an unknown version byte")
	}
}

func TestPersistenceAcrossReopen(t *testing.T) {
	sim := newSim(t)
	dir := t.TempDir()
	cfg := Config{StateDir: dir, Node: "m1"}
	ctx := context.Background()

	tp1, err := OpenTransport(cfg, transport.FromReadWriter(sim))
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	info1 := nodeInfo(t, tp1)
	req := slotReq(info1)
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if err = tp1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st, err := os.Stat(filepath.Join(dir, StateFile))
	if err != nil {
		t.Fatalf("state file: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v, want 0600", st.Mode().Perm())
	}

	if err = sim.Reset(); err != nil {
		t.Fatalf("simulator reboot: %v", err)
	}
	tp2 := openSim(t, sim, cfg)
	info2 := nodeInfo(t, tp2)
	if info2 != info1 {
		t.Fatalf("NodeInfo changed across reopen:\n%+v\n%+v", info1, info2)
	}
	got, err := tp2.Slot().Unwrap(ctx, req, wrapped, nil)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap after reboot = %x, %v", got, err)
	}
	closeOrFatal(t, tp2)

	tp3 := openSim(t, sim, cfg)
	if info3 := nodeInfo(t, tp3); info3 != info1 {
		t.Fatalf("NodeInfo changed on third open")
	}

	_, err = OpenTransport(Config{StateDir: dir, Node: "m1", PCRs: []int{7}}, transport.FromReadWriter(sim))
	wantErr(t, err, "bound to PCRs [] but config says [7]")
}

func TestPersistenceTPMCleared(t *testing.T) {
	sim := newSim(t)
	dir := t.TempDir()
	cfg := Config{StateDir: dir, Node: "m1"}
	tp := openSim(t, sim, cfg)
	closeOrFatal(t, tp)
	if err := sim.ManufactureReset(); err != nil {
		t.Fatalf("manufacture reset: %v", err)
	}
	_, err := OpenTransport(cfg, transport.FromReadWriter(sim))
	if err == nil {
		t.Fatal("open succeeded with key blobs from a cleared TPM")
	}
	t.Logf("open after TPM clear: %v", err)
}

func TestPCRBinding(t *testing.T) {
	sim := newSim(t)
	dir := t.TempDir()
	cfg := Config{StateDir: dir, Node: "m1", PCRs: []int{7}}
	ctx := context.Background()
	tp := openSim(t, sim, cfg)
	info := nodeInfo(t, tp)
	req := slotReq(info)
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap with PCR 7 unchanged = %x, %v", got, err)
	}

	extendPCR(t, sim, 7)
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err == nil {
		t.Fatalf("Unwrap after PCR 7 changed succeeded with %x", got)
	} else {
		t.Logf("Unwrap after PCR 7 changed: %v", err)
	}

	closeOrFatal(t, tp)
	if err := sim.Reset(); err != nil {
		t.Fatalf("simulator reboot: %v", err)
	}
	tp = openSim(t, sim, cfg)
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap after reboot restored PCR 7 = %x, %v", got, err)
	}
}

func TestNoPCRBinding(t *testing.T) {
	sim := newSim(t)
	ctx := context.Background()
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	req := slotReq(nodeInfo(t, tp))
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	extendPCR(t, sim, 7)
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap without PCR binding after PCR 7 changed = %x, %v", got, err)
	}
}

func hybridReq(info api.NodeInfo) api.SlotRequest {
	req := slotReq(info)
	req.Params["kem"] = info.TPMKEMPub
	return req
}

func cloneReq(r api.SlotRequest) api.SlotRequest {
	c := r
	c.Params = make(map[string]string, len(r.Params))
	for k, v := range r.Params {
		c.Params[k] = v
	}
	return c
}

func TestHybridRoundTrip(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	info := nodeInfo(t, tp)
	ek, err := base64.StdEncoding.DecodeString(info.TPMKEMPub)
	if err != nil || len(ek) != mlkem.EncapsulationKeySize768 {
		t.Fatalf("TPMKEMPub is %d bytes, %v", len(ek), err)
	}
	if _, err = mlkem.NewEncapsulationKey768(ek); err != nil {
		t.Fatalf("TPMKEMPub: %v", err)
	}

	ctx := context.Background()
	req := hybridReq(info)
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("PublicSlot Wrap: %v", err)
	}
	if want := 1 + 256 + mlkem.CiphertextSize768 + 12 + 32 + 16; len(wrapped) != want || wrapped[0] != hybridVersion {
		t.Fatalf("wrapped is %d bytes, version %d; want %d bytes, version 2", len(wrapped), wrapped[0], want)
	}
	if got, unwrapErr := tp.Slot().Unwrap(ctx, req, wrapped, nil); unwrapErr != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap = %x, %v", got, unwrapErr)
	}
	wrapped2, err := tp.Slot().Wrap(ctx, req, secret, nil)
	if err != nil || wrapped2[0] != hybridVersion {
		t.Fatalf("node slot Wrap: %v", err)
	}
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped2, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap of node slot Wrap = %x, %v", got, err)
	}
	if _, err := PublicSlot().Unwrap(ctx, req, wrapped, nil); !errors.Is(err, api.ErrNotThisNode) {
		t.Fatalf("PublicSlot Unwrap error = %v, want ErrNotThisNode", err)
	}
	if _, err := tp.Slot().Unwrap(ctx, req, wrapped[:hybridMinSize-1], nil); err == nil {
		t.Fatal("Unwrap accepted truncated hybrid bytes")
	}
}

func TestHybridWrongNode(t *testing.T) {
	sim := newSim(t)
	ctx := context.Background()
	m2 := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m2"})
	info2 := nodeInfo(t, m2)
	closeOrFatal(t, m2)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	info := nodeInfo(t, tp)
	if info.TPMKEMPub == info2.TPMKEMPub {
		t.Fatal("two nodes got the same ML-KEM key")
	}

	req := hybridReq(info2)
	wrapped, err := PublicSlot().Wrap(ctx, req, secret32(), nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if _, err = tp.Slot().Unwrap(ctx, req, wrapped, nil); !errors.Is(err, api.ErrNotThisNode) {
		t.Fatalf("Unwrap for node m2 on m1: %v, want ErrNotThisNode", err)
	}
	named := cloneReq(req)
	named.SlotID = "tpm-m1"
	named.Params["node"] = "m1"
	wrapped, err = PublicSlot().Wrap(ctx, named, secret32(), nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	_, err = tp.Slot().Unwrap(ctx, named, wrapped, nil)
	if err == nil || errors.Is(err, api.ErrNotThisNode) {
		t.Fatalf("Unwrap of a slot wrapped to m2's keys under m1's name: %v, want a plain error", err)
	}
	delete(named.Params, "pub")
	delete(named.Params, "kem")
	_, err = tp.Slot().Unwrap(ctx, named, wrapped, nil)
	if err == nil {
		t.Fatal("m1's TPM opened a slot wrapped to m2's keys")
	}
	t.Logf("m2's keys, no params to compare: %v", err)

	mixed := hybridReq(info)
	mixed.Params["kem"] = info2.TPMKEMPub
	wrapped, err = PublicSlot().Wrap(ctx, mixed, secret32(), nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	wantErr(t, func() error { _, unwrapErr := tp.Slot().Unwrap(ctx, mixed, wrapped, nil); return unwrapErr }(), "different ML-KEM key")
	delete(mixed.Params, "kem")
	_, err = tp.Slot().Unwrap(ctx, mixed, wrapped, nil)
	wantErr(t, err, "open hybrid slot")
}

func TestHybridWrongAAD(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	ctx := context.Background()
	req := hybridReq(nodeInfo(t, tp))
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	for name, mutate := range map[string]func(*api.SlotRequest){
		"cluster": func(r *api.SlotRequest) { r.Cluster = "prod-west" },
		"key":     func(r *api.SlotRequest) { r.KeyID = "k20261221-00000000" },
		"slot":    func(r *api.SlotRequest) { r.SlotID = "tpm-m9" },
	} {
		bad := req
		mutate(&bad)
		got, err := tp.Slot().Unwrap(ctx, bad, wrapped, nil)
		if err == nil {
			t.Fatalf("%s changed: Unwrap succeeded with %x", name, got)
		}
		t.Logf("%s changed: %v", name, err)
	}
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap with the right AAD after failures = %x, %v", got, err)
	}
}

func TestHybridTamperedKEMCiphertext(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	ctx := context.Background()
	req := hybridReq(nodeInfo(t, tp))
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	for _, off := range []int{0, mlkem.CiphertextSize768 / 2, mlkem.CiphertextSize768 - 1} {
		bad := bytes.Clone(wrapped)
		bad[1+256+off] ^= 1
		_, err := tp.Slot().Unwrap(ctx, req, bad, nil)
		wantErr(t, err, "open hybrid slot")
	}
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap of the untouched bytes = %x, %v", got, err)
	}
}

func TestHybridPCRBinding(t *testing.T) {
	sim := newSim(t)
	cfg := Config{StateDir: t.TempDir(), Node: "m1", PCRs: []int{7}}
	ctx := context.Background()
	tp := openSim(t, sim, cfg)
	req := hybridReq(nodeInfo(t, tp))
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if got, unwrapErr := tp.Slot().Unwrap(ctx, req, wrapped, nil); unwrapErr != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap with PCR 7 unchanged = %x, %v", got, unwrapErr)
	}
	h, err := tp.load(tp.kem.keyBlob)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tpm2.Unseal{ItemHandle: tpm2.AuthHandle{Handle: h.Handle, Name: h.Name, Auth: tpm2.PasswordAuth(nil)}}.Execute(transport.FromReadWriter(sim))
	if ferr := tp.flush(h.Handle); ferr != nil {
		t.Fatal(ferr)
	}
	if err == nil {
		t.Fatal("PCR-bound ML-KEM seed unsealed with a password session")
	}
	t.Logf("Unseal with a password session: %v", err)

	extendPCR(t, sim, 7)
	_, err = tp.Slot().Unwrap(ctx, req, wrapped, nil)
	if !errors.Is(err, tpm2.TPMRCPolicyFail) {
		t.Fatalf("Unwrap after PCR 7 changed: %v, want TPM_RC_POLICY_FAIL", err)
	}
	wantErr(t, err, "Unseal ML-KEM key")

	closeOrFatal(t, tp)
	if err := sim.Reset(); err != nil {
		t.Fatalf("simulator reboot: %v", err)
	}
	tp = openSim(t, sim, cfg)
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap after reboot restored PCR 7 = %x, %v", got, err)
	}
}

func TestHybridV1Compat(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	ctx := context.Background()
	info := nodeInfo(t, tp)
	req := slotReq(info)
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap without kem: %v", err)
	}
	if len(wrapped) != 257 || wrapped[0] != wrapVersion {
		t.Fatalf("Wrap without kem gave %d bytes, version %d; want 257, version 1", len(wrapped), wrapped[0])
	}
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap of version 1 on a node with an ML-KEM key = %x, %v", got, err)
	}
	empty := cloneReq(req)
	empty.Params["kem"] = ""
	if w, err := PublicSlot().Wrap(ctx, empty, secret, nil); err != nil || w[0] != wrapVersion {
		t.Fatalf("Wrap with an empty kem param: %v", err)
	}
}

func TestHybridNodeInfoStable(t *testing.T) {
	sim := newSim(t)
	dir := t.TempDir()
	cfg := Config{StateDir: dir, Node: "m1"}
	ctx := context.Background()
	tp1 := openSim(t, sim, cfg)
	info1 := nodeInfo(t, tp1)
	if info1.TPMKEMPub == "" {
		t.Fatal("NodeInfo has no TPMKEMPub")
	}
	req := hybridReq(info1)
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	closeOrFatal(t, tp1)
	if err := sim.Reset(); err != nil {
		t.Fatalf("simulator reboot: %v", err)
	}
	for i := range 2 {
		tp := openSim(t, sim, cfg)
		if info := nodeInfo(t, tp); info != info1 {
			t.Fatalf("open %d: NodeInfo changed:\n%+v\n%+v", i+2, info1, info)
		}
		if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("open %d: Unwrap = %x, %v", i+2, got, err)
		}
		closeOrFatal(t, tp)
	}
}

func TestKEMKeyAddedToOldState(t *testing.T) {
	sim := newSim(t)
	dir := t.TempDir()
	cfg := Config{StateDir: dir, Node: "m1", PCRs: []int{7}}
	ctx := context.Background()
	tp := openSim(t, sim, cfg)
	old := nodeInfo(t, tp)
	v1req := slotReq(old)
	v1secret := secret32()
	v1, err := PublicSlot().Wrap(ctx, v1req, v1secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	closeOrFatal(t, tp)

	root := openTestRoot(t, dir)
	path := filepath.Join(dir, StateFile)
	b, err := root.ReadFile(StateFile)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]json.RawMessage
	if err = json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	delete(st, "kem")
	b, _ = json.Marshal(st)
	if err = os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	extendPCR(t, sim, 7)
	tp = openSim(t, sim, cfg)
	info := nodeInfo(t, tp)
	if info.TPMKEMPub == "" || info.TPMWrapPub != old.TPMWrapPub || info.TPMAKPub != old.TPMAKPub {
		t.Fatalf("NodeInfo after adding the ML-KEM key:\nold %+v\nnew %+v", old, info)
	}
	var stored keyState
	if b, err = root.ReadFile(StateFile); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &stored); err != nil || stored.KEM == nil {
		t.Fatalf("state file has no ML-KEM key after Open: %v", err)
	}
	req := hybridReq(info)
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	_, err = tp.Slot().Unwrap(ctx, req, wrapped, nil)
	if !errors.Is(err, tpm2.TPMRCPolicyFail) {
		t.Fatalf("Unwrap with PCR 7 changed since the RSA key was made: %v, want TPM_RC_POLICY_FAIL", err)
	}
	closeOrFatal(t, tp)

	if err := sim.Reset(); err != nil {
		t.Fatalf("simulator reboot: %v", err)
	}
	tp = openSim(t, sim, cfg)
	if got := nodeInfo(t, tp); got != info {
		t.Fatalf("NodeInfo changed on the open after the upgrade")
	}
	if got, err := tp.Slot().Unwrap(ctx, req, wrapped, nil); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("hybrid Unwrap with PCR 7 back at the RSA key's value = %x, %v", got, err)
	}
	if got, err := tp.Slot().Unwrap(ctx, v1req, v1, nil); err != nil || !bytes.Equal(got, v1secret) {
		t.Fatalf("version 1 slot from before the upgrade = %x, %v", got, err)
	}
}

func TestOAEPLabelRules(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	pub, err := parseWrapPub(nodeInfo(t, tp).TPMWrapPub)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("label test")
	enc := func(label []byte) []byte {
		ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, label)
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}

	if _, err := tp.decrypt(enc([]byte("abc")), []byte("abc")); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("label without terminating zero: %v, want TPM_RC_VALUE", err)
	}
	if _, err := tp.decrypt(enc([]byte("abc")), []byte("abc\x00")); err == nil {
		t.Fatal("TPM decrypted with label abc\\0 a ciphertext made with label abc, so it does not hash the zero octet")
	}
	if got, err := tp.decrypt(enc([]byte("abc\x00")), []byte("abc\x00")); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("Go label abc\\0, TPM label abc\\0: %q, %v", got, err)
	}
	if got, err := tp.decrypt(enc(nil), nil); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("empty label: %q, %v", got, err)
	}

	aad := api.SlotRequest{Cluster: "production-us-east-1", KeyID: "k20261221-3fa9c1d2", SlotID: "tpm-control-plane-01"}.AAD()
	rawLabel := append(append([]byte(nil), aad...), 0)
	if _, err := tp.decrypt(enc(rawLabel), rawLabel); !errors.Is(err, tpm2.TPMRCSize) {
		t.Fatalf("raw AAD label of %d bytes: %v, want TPM_RC_SIZE", len(rawLabel), err)
	}
	t.Logf("raw AAD plus zero is %d bytes and the simulator refuses it; oaepLabel is %d bytes", len(rawLabel), len(oaepLabel(aad)))
	if got, err := tp.decrypt(enc(oaepLabel(aad)), oaepLabel(aad)); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("oaepLabel: %q, %v", got, err)
	}
}

func TestQuoteVerify(t *testing.T) {
	sim := newSim(t)
	pcrs := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16}
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1", PCRs: pcrs})
	extendPCR(t, sim, 7)
	info := nodeInfo(t, tp)
	ctx := context.Background()
	nonce := []byte("nonce-0123456789")

	if tp.Attester().Node() != "m1" {
		t.Fatalf("Attester Node = %q", tp.Attester().Node())
	}
	att, err := tp.Attester().Attest(ctx, nonce)
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if len(att.PCRs) != len(pcrs) || att.PCRAlg != PCRAlgSHA256 || att.Node != "m1" {
		t.Fatalf("attestation has %d PCRs, alg %q, node %q", len(att.PCRs), att.PCRAlg, att.Node)
	}
	js, err := json.Marshal(att)
	if err != nil {
		t.Fatal(err)
	}
	var round api.Attestation
	if err = json.Unmarshal(js, &round); err != nil {
		t.Fatal(err)
	}

	v := NewVerifier()
	if err = v.Verify(round, nonce, info); err != nil {
		t.Fatalf("Verify good quote after JSON round trip: %v", err)
	}
	wantErr(t, v.Verify(att, []byte("another nonce"), info), "qualifying data")

	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&ak.PublicKey)
	wrongAK := info
	wrongAK.TPMAKPub = base64.StdEncoding.EncodeToString(der)
	wantErr(t, v.Verify(att, nonce, wrongAK), "signature does not verify")

	wrongName := info
	wrongName.Name = "m2"
	wantErr(t, v.Verify(att, nonce, wrongName), "attestation is from node")

	tampered := clonedAttestation(att)
	tampered.PCRs[7][0] ^= 1
	wantErr(t, v.Verify(tampered, nonce, info), "PCR values do not match")
	dropped := clonedAttestation(att)
	delete(dropped.PCRs, 16)
	wantErr(t, v.Verify(dropped, nonce, info), "but the quote covers")
	badQuote := clonedAttestation(att)
	badQuote.Quote[len(badQuote.Quote)-1] ^= 1
	wantErr(t, v.Verify(badQuote, nonce, info), "signature does not verify")

	good := NewVerifierWithConfig(VerifierConfig{ExpectedPCRs: map[int][]byte{0: att.PCRs[0], 7: att.PCRs[7]}})
	if err = good.Verify(att, nonce, info); err != nil {
		t.Fatalf("Verify with matching expected PCRs: %v", err)
	}
	wrong := bytes.Clone(att.PCRs[7])
	wrong[31] ^= 1
	bad := NewVerifierWithConfig(VerifierConfig{ExpectedPCRs: map[int][]byte{0: att.PCRs[0], 7: wrong}})
	wantErr(t, bad.Verify(att, nonce, info), "PCR 7 does not have the expected value")
	uncovered := NewVerifierWithConfig(VerifierConfig{ExpectedPCRs: map[int][]byte{11: make([]byte, 32)}})
	wantErr(t, uncovered.Verify(att, nonce, info), "does not cover expected PCR 11")

	h, err := tp.load(tp.ak)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if ferr := tp.flush(h.Handle); ferr != nil {
			t.Error(ferr)
		}
	}()
	qd := sha256.Sum256(nonce)
	cert, err := tpm2.Certify{
		ObjectHandle:   h,
		SignHandle:     h,
		QualifyingData: tpm2.TPM2BData{Buffer: qd[:]},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}.Execute(transport.FromReadWriter(sim))
	if err != nil {
		t.Fatalf("Certify: %v", err)
	}
	sig, err := ecdsaDER(cert.Signature)
	if err != nil {
		t.Fatal(err)
	}
	certAtt := api.Attestation{Node: "m1", Quote: cert.CertifyInfo.Bytes(), Sig: sig}
	wantErr(t, v.Verify(certAtt, nonce, info), "is not a quote")

	fake, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ = x509.MarshalPKIXPublicKey(&fake.PublicKey)
	fakeInfo := api.NodeInfo{Name: "m1", TPMAKPub: base64.StdEncoding.EncodeToString(der)}
	noMagic := clonedAttestation(att)
	noMagic.Quote[0] = 0
	d := sha256.Sum256(noMagic.Quote)
	noMagic.Sig, _ = ecdsa.SignASN1(rand.Reader, fake, d[:])
	if err := v.Verify(noMagic, nonce, fakeInfo); err == nil || !strings.Contains(err.Error(), "TPM_GENERATED") {
		t.Fatalf("quote without TPM_GENERATED magic: %v", err)
	}
}

func wantErr(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), substr) {
		t.Fatalf("error = %v, want one containing %q", err, substr)
	}
}

func TestQuoteWithoutPCRs(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	nonce := sha256.Sum256([]byte("challenge and body"))
	att, err := tp.Attester().Attest(context.Background(), nonce[:])
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if len(att.PCRs) != 0 {
		t.Fatalf("attestation without PCR config carries %d PCRs", len(att.PCRs))
	}
	if err := NewVerifier().Verify(att, nonce[:], nodeInfo(t, tp)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	wantErr(t, NewVerifierWithConfig(VerifierConfig{ExpectedPCRs: map[int][]byte{7: make([]byte, 32)}}).Verify(att, nonce[:], nodeInfo(t, tp)), "does not cover expected PCR 7")
}

func clonedAttestation(a api.Attestation) api.Attestation {
	c := a
	c.Quote = bytes.Clone(a.Quote)
	c.Sig = bytes.Clone(a.Sig)
	c.PCRs = make(map[int][]byte, len(a.PCRs))
	for k, v := range a.PCRs {
		c.PCRs[k] = bytes.Clone(v)
	}
	return c
}

func TestNVCounter(t *testing.T) {
	sim := newSim(t)
	cfg := Config{StateDir: t.TempDir(), Node: "m1"}
	tp := openSim(t, sim, cfg)
	gs := tp.GenerationStore(0x01800001)

	if g, err := gs.Load(); err != nil || g != 0 {
		t.Fatalf("Load on undefined index = %d, %v", g, err)
	}
	if err := gs.Store(0); err != nil {
		t.Fatalf("Store(0) on undefined index: %v", err)
	}
	if err := gs.Store(3); err != nil {
		t.Fatalf("Store(3): %v", err)
	}
	if g, err := gs.Load(); err != nil || g != 3 {
		t.Fatalf("Load = %d, %v, want 3", g, err)
	}
	if err := gs.Store(3); err != nil {
		t.Fatalf("Store(3) again: %v", err)
	}
	if err := gs.Store(5); err != nil {
		t.Fatalf("Store(5): %v", err)
	}
	if err := gs.Store(4); !errors.Is(err, api.ErrRollback) {
		t.Fatalf("Store(4) after 5: %v, want ErrRollback", err)
	}
	if g, _ := gs.Load(); g != 5 {
		t.Fatalf("Load after refused rollback = %d, want 5", g)
	}

	closeOrFatal(t, tp)
	if err := sim.Reset(); err != nil {
		t.Fatalf("simulator reboot: %v", err)
	}
	tp = openSim(t, sim, cfg)
	gs = tp.GenerationStore(0x01800001)
	if g, err := gs.Load(); err != nil || g != 5 {
		t.Fatalf("Load after reboot = %d, %v, want 5", g, err)
	}
	if err := gs.Store(2); !errors.Is(err, api.ErrRollback) {
		t.Fatalf("Store(2) after reboot: %v, want ErrRollback", err)
	}
	if err := gs.Store(6); err != nil {
		t.Fatalf("Store(6): %v", err)
	}

	def := tp.GenerationStore(0)
	if err := def.Store(1); err != nil {
		t.Fatalf("Store on default index: %v", err)
	}
	if _, err := (tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(DefaultNVIndex)}).Execute(transport.FromReadWriter(sim)); err != nil {
		t.Fatalf("default index %#x not defined: %v", DefaultNVIndex, err)
	}
}

func burnCounter(t *testing.T, sim *simulator.Simulator, index tpm2.TPMHandle, n int) {
	t.Helper()
	tpmT := transport.FromReadWriter(sim)
	_, err := tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex:    index,
			NameAlg:    tpm2.TPMAlgSHA256,
			Attributes: tpm2.TPMANV{AuthWrite: true, AuthRead: true, NT: tpm2.TPMNTCounter, NoDA: true},
			DataSize:   8,
		}),
	}.Execute(tpmT)
	if err != nil {
		t.Fatalf("define counter: %v", err)
	}
	pub, err := tpm2.NVReadPublic{NVIndex: index}.Execute(tpmT)
	if err != nil {
		t.Fatal(err)
	}
	nh := tpm2.NamedHandle{Handle: index, Name: pub.NVName}
	for range n {
		if _, err := (tpm2.NVIncrement{AuthHandle: tpm2.AuthHandle{Handle: index, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)}, NVIndex: nh}).Execute(tpmT); err != nil {
			t.Fatalf("increment: %v", err)
		}
	}
	if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: nh}).Execute(tpmT); err != nil {
		t.Fatalf("undefine: %v", err)
	}
}

func readGenFile(t *testing.T, dir string, index uint32) genFile {
	t.Helper()
	b, err := openTestRoot(t, dir).ReadFile(fmt.Sprintf("tpm-nv-%08x.json", index))
	if err != nil {
		t.Fatalf("generation file: %v", err)
	}
	var f genFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("generation file: %v", err)
	}
	return f
}

func TestNVCounterStartsHigh(t *testing.T) {
	sim := newSim(t)
	dir := t.TempDir()
	tp := openSim(t, sim, Config{StateDir: dir, Node: "m1"})
	burnCounter(t, sim, 0x01800001, 20)

	gs := tp.GenerationStore(0x01800002)
	if g, err := gs.Load(); err != nil || g != 0 {
		t.Fatalf("Load on a new index = %d, %v", g, err)
	}
	if err := gs.Store(1); err != nil {
		t.Fatalf("Store(1) on a new counter after another counter reached 20: %v", err)
	}
	if g, err := gs.Load(); err != nil || g != 1 {
		t.Fatalf("Load = %d, %v, want 1", g, err)
	}
	f := readGenFile(t, dir, 0x01800002)
	if f.Generation != 1 || f.Counter != 21 {
		t.Fatalf("generation file = %+v, want generation 1 and counter 21", f)
	}
	if err := gs.Store(2); err != nil {
		t.Fatalf("Store(2): %v", err)
	}
	if err := gs.Store(2); err != nil {
		t.Fatalf("Store(2) again: %v", err)
	}
	if f = readGenFile(t, dir, 0x01800002); f.Generation != 2 || f.Counter != 22 {
		t.Fatalf("generation file = %+v, want generation 2 and counter 22", f)
	}

	tpmT := transport.FromReadWriter(sim)
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}).Execute(tpmT); err != nil {
		t.Fatalf("TPM2_Clear: %v", err)
	}
	_, err := gs.Load()
	if !errors.Is(err, api.ErrRollback) {
		t.Fatalf("Load of the old file after TPM2_Clear: %v, want ErrRollback", err)
	}
	wantErr(t, err, "never been incremented")
	if err = tp.Close(); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("Close after TPM2_Clear flushed the storage key: %v, want TPM_RC_HANDLE", err)
	}
	dir2 := t.TempDir()
	c := openSim(t, sim, Config{StateDir: dir2, Node: "m1"})
	if err := c.GenerationStore(0x01800004).Store(1); err != nil {
		t.Fatalf("Store(1) on a new counter after TPM2_Clear: %v", err)
	}
	if g, err := c.GenerationStore(0x01800004).Load(); err != nil || g != 1 {
		t.Fatalf("Load after TPM2_Clear = %d, %v, want 1", g, err)
	}
	f = readGenFile(t, dir2, 0x01800004)
	t.Logf("after TPM2_Clear a new counter started at %d", f.Counter)
	if f.Counter <= 22 {
		t.Fatalf("counter after TPM2_Clear is %d, want above 22", f.Counter)
	}
}

func TestNVGenerationFileRestore(t *testing.T) {
	sim := newSim(t)
	dir := t.TempDir()
	tp := openSim(t, sim, Config{StateDir: dir, Node: "m1"})
	gs := tp.GenerationStore(0x01800001)
	root := openTestRoot(t, dir)
	const name = "tpm-nv-01800001.json"
	path := filepath.Join(dir, name)

	if err := gs.Store(1); err != nil {
		t.Fatalf("Store(1): %v", err)
	}
	old, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("generation file mode %v, want 0600", st.Mode().Perm())
	}
	for _, g := range []uint64{2, 3} {
		if err = gs.Store(g); err != nil {
			t.Fatalf("Store(%d): %v", g, err)
		}
	}
	cur, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}

	if err = root.WriteFile(name, old, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = gs.Load()
	if !errors.Is(err, api.ErrRollback) {
		t.Fatalf("Load with a restored old file: %v, want ErrRollback", err)
	}
	wantErr(t, err, "records TPM NV counter")
	for _, g := range []uint64{1, 3, 4} {
		if err = gs.Store(g); !errors.Is(err, api.ErrRollback) {
			t.Fatalf("Store(%d) with a restored old file: %v, want ErrRollback", g, err)
		}
	}

	if err = root.WriteFile(name, cur, 0o600); err != nil {
		t.Fatal(err)
	}
	if g, loadErr := gs.Load(); loadErr != nil || g != 3 {
		t.Fatalf("Load with the current file put back = %d, %v, want 3", g, loadErr)
	}

	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_, err = gs.Load()
	if !errors.Is(err, api.ErrRollback) {
		t.Fatalf("Load with the file deleted: %v, want ErrRollback", err)
	}
	wantErr(t, err, "does not exist")
	if err = gs.Store(4); !errors.Is(err, api.ErrRollback) {
		t.Fatalf("Store(4) with the file deleted: %v, want ErrRollback", err)
	}

	if err = root.WriteFile("tpm-nv-01800009.json", cur, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = tp.GenerationStore(0x01800009).Load()
	if !errors.Is(err, api.ErrRollback) {
		t.Fatalf("Load of a file for a counter never incremented: %v, want ErrRollback", err)
	}
	wantErr(t, err, "never been incremented")
}

func writeGenFile(t *testing.T, dir string, index uint32, f genFile) {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("tpm-nv-%08x.json", index)), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNVStoreFailedWriteKeepsCounter(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	sim := newSim(t)
	dir := t.TempDir()
	tp := openSim(t, sim, Config{StateDir: dir, Node: "m1"})
	gs := tp.GenerationStore(0x01800001)
	if err := gs.Store(1); err != nil {
		t.Fatalf("Store(1): %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // read-only state dir so the generation file write fails; a dir needs x to be read
		t.Fatal(err)
	}
	err := gs.Store(2)
	if cerr := os.Chmod(dir, 0o700); cerr != nil { //nolint:gosec // restores the test state dir; a dir needs x to be read
		t.Fatal(cerr)
	}
	if err == nil {
		t.Fatal("Store(2) into a read-only state directory succeeded")
	}
	if g, err := gs.Load(); err != nil || g != 1 {
		t.Fatalf("Load after a failed file write = %d, %v, want 1", g, err)
	}
	if err := gs.Store(2); err != nil {
		t.Fatalf("Store(2) once the directory is writable: %v", err)
	}
}

func TestNVInterruptedStore(t *testing.T) {
	sim := newSim(t)
	dir := t.TempDir()
	tp := openSim(t, sim, Config{StateDir: dir, Node: "m1"})
	gs := tp.GenerationStore(0x01800001)
	for _, g := range []uint64{1, 2} {
		if err := gs.Store(g); err != nil {
			t.Fatalf("Store(%d): %v", g, err)
		}
	}
	c := readGenFile(t, dir, 0x01800001).Counter

	writeGenFile(t, dir, 0x01800001, genFile{Generation: 3, Counter: c + 1})
	if g, err := gs.Load(); err != nil || g != 3 {
		t.Fatalf("Load after a Store that wrote the file but never incremented = %d, %v, want 3", g, err)
	}
	if err := gs.Store(4); err != nil {
		t.Fatalf("Store(4) after the finished increment: %v", err)
	}
	if f := readGenFile(t, dir, 0x01800001); f.Generation != 4 || f.Counter != c+2 {
		t.Fatalf("generation file = %+v, want generation 4 and counter %d", f, c+2)
	}

	for name, f := range map[string]genFile{
		"one behind":      {Generation: 5, Counter: c + 1},
		"two ahead":       {Generation: 5, Counter: c + 4},
		"counter not set": {Generation: 5},
	} {
		writeGenFile(t, dir, 0x01800001, f)
		if _, err := gs.Load(); !errors.Is(err, api.ErrRollback) {
			t.Errorf("%s: Load = %v, want ErrRollback", name, err)
		}
	}
	writeGenFile(t, dir, 0x01800001, genFile{Generation: 4, Counter: c + 2})
	if g, err := gs.Load(); err != nil || g != 4 {
		t.Fatalf("Load with the current file put back = %d, %v, want 4", g, err)
	}
}

func TestNVIndexChecks(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	_, err := tp.GenerationStore(0x81000001).Load()
	wantErr(t, err, "not an NV index handle")
	_, err = tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex:    tpm2.TPMHandle(0x01800003),
			NameAlg:    tpm2.TPMAlgSHA256,
			Attributes: tpm2.TPMANV{AuthWrite: true, AuthRead: true, NT: tpm2.TPMNTOrdinary, NoDA: true},
			DataSize:   8,
		}),
	}.Execute(transport.FromReadWriter(sim))
	if err != nil {
		t.Fatalf("define ordinary index: %v", err)
	}
	wantErr(t, tp.GenerationStore(0x01800003).Store(1), "is not an 8-byte counter")
}

func TestClosed(t *testing.T) {
	sim := newSim(t)
	tp := openSim(t, sim, Config{StateDir: t.TempDir(), Node: "m1"})
	info := nodeInfo(t, tp)
	req := slotReq(info)
	wrapped, _ := PublicSlot().Wrap(context.Background(), req, secret32(), nil)
	hreq := hybridReq(info)
	hybrid, _ := PublicSlot().Wrap(context.Background(), hreq, secret32(), nil)
	if err := tp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := tp.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := tp.Slot().Unwrap(context.Background(), req, wrapped, nil); err == nil {
		t.Fatal("Unwrap after Close succeeded")
	}
	if _, err := tp.Slot().Unwrap(context.Background(), hreq, hybrid, nil); err == nil {
		t.Fatal("hybrid Unwrap after Close succeeded")
	}
	if _, err := tp.Attester().Attest(context.Background(), []byte("n")); err == nil {
		t.Fatal("Attest after Close succeeded")
	}
	if _, err := tp.GenerationStore(0).Load(); err == nil {
		t.Fatal("Load after Close succeeded")
	}
}

func TestWrapRejectsBadParams(t *testing.T) {
	ctx := context.Background()
	k, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // a 1024-bit key that Wrap must refuse
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	small := base64.StdEncoding.EncodeToString(der)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ = x509.MarshalPKIXPublicKey(&ec.PublicKey)
	ecPub := base64.StdEncoding.EncodeToString(der)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ = x509.MarshalPKIXPublicKey(&rk.PublicKey)
	rsaPub := base64.StdEncoding.EncodeToString(der)
	bk, _ := rsa.GenerateKey(rand.Reader, 3072)
	der, _ = x509.MarshalPKIXPublicKey(&bk.PublicKey)
	bigPub := base64.StdEncoding.EncodeToString(der)
	dk, _ := mlkem.GenerateKey768()
	kemPub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
	for name, params := range map[string]map[string]string{
		"no node":  {"pub": ecPub},
		"no pub":   {"node": "m1"},
		"not b64":  {"node": "m1", "pub": "!!"},
		"not spki": {"node": "m1", "pub": base64.StdEncoding.EncodeToString([]byte("x"))},
		"ecdsa":    {"node": "m1", "pub": ecPub},
		"rsa-1024": {"node": "m1", "pub": small},
		"nil map":  nil,
		"kem b64":  {"node": "m1", "pub": rsaPub, "kem": "!!"},
		"kem size": {"node": "m1", "pub": rsaPub, "kem": base64.StdEncoding.EncodeToString(make([]byte, 800))},
		"kem 3072": {"node": "m1", "pub": bigPub, "kem": kemPub},
	} {
		req := api.SlotRequest{Cluster: "c", KeyID: "k", SlotID: "tpm-m1", Params: params}
		if _, err := PublicSlot().Wrap(ctx, req, secret32(), nil); err == nil {
			t.Errorf("%s: Wrap succeeded", name)
		}
	}
}

func TestConfigChecks(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no node":   {StateDir: "/tmp/x"},
		"no state":  {Node: "m1"},
		"pcr high":  {Node: "m1", StateDir: "/tmp/x", PCRs: []int{24}},
		"pcr minus": {Node: "m1", StateDir: "/tmp/x", PCRs: []int{-1}},
		"pcr twice": {Node: "m1", StateDir: "/tmp/x", PCRs: []int{7, 7}},
	} {
		if _, err := OpenTransport(cfg, nil); err == nil {
			t.Errorf("%s: OpenTransport accepted the config", name)
		}
	}
	missing := filepath.Join(t.TempDir(), "no-such-tpm")
	if _, err := Open(Config{Device: missing, StateDir: t.TempDir(), Node: "m1"}); err == nil {
		t.Fatal("Open succeeded on a missing device path")
	}
}

func TestHardwareTPM(t *testing.T) {
	dev := os.Getenv("KANEBITSU_TEST_TPM_DEVICE")
	if dev == "" {
		t.Skip("set KANEBITSU_TEST_TPM_DEVICE to a TPM device to run against real hardware")
	}
	tp, err := Open(Config{Device: dev, StateDir: t.TempDir(), Node: "hw"})
	if err != nil {
		t.Fatalf("Open %s: %v", dev, err)
	}
	defer closeOrFatal(t, tp)
	info := nodeInfo(t, tp)
	ctx := context.Background()
	req := slotReq(info)
	secret := secret32()
	wrapped, err := PublicSlot().Wrap(ctx, req, secret, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if got, unwrapErr := tp.Slot().Unwrap(ctx, req, wrapped, nil); unwrapErr != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Unwrap = %x, %v", got, unwrapErr)
	}
	hreq := hybridReq(info)
	hybrid, err := PublicSlot().Wrap(ctx, hreq, secret, nil)
	if err != nil {
		t.Fatalf("hybrid Wrap: %v", err)
	}
	if got, unwrapErr := tp.Slot().Unwrap(ctx, hreq, hybrid, nil); unwrapErr != nil || !bytes.Equal(got, secret) {
		t.Fatalf("hybrid Unwrap = %x, %v", got, unwrapErr)
	}
	att, err := tp.Attester().Attest(ctx, []byte("nonce"))
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if err := NewVerifier().Verify(att, []byte("nonce"), info); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}
