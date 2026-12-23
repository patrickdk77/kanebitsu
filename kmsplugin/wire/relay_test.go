package wire

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/kmsplugin"
	"github.com/patrickdk77/kanebitsu/slots/soft"
	"github.com/patrickdk77/kanebitsu/slots/tpm"
)

type relayKey struct{}

type relayHook struct {
	ids     []string
	deliver func(string, []api.SealedInput)
}

// fakeWithRelay stands in for tangslot.WithRelay.
func fakeWithRelay(ctx context.Context, ids []string, deliver func(string, []api.SealedInput)) context.Context {
	return context.WithValue(ctx, relayKey{}, relayHook{ids: slices.Clone(ids), deliver: deliver})
}

// fakeTang plays the webhook. Every Unwrap is one webhook request, which
// approve answers at once. Under a relay context it hands back the inputs
// approve returns for the request's operator slots and its request hash.
type fakeTang struct {
	mu       sync.Mutex
	requests int
	asked    [][]string
	approve  func(keyID string, operator []string, requestHash string) []api.SealedInput
}

func (f *fakeTang) Type() string { return api.SlotTypeTang }

func (f *fakeTang) Wrap(ctx context.Context, req api.SlotRequest, secret []byte, op *api.OperatorInput) ([]byte, error) {
	return slices.Concat(req.AAD(), []byte{0xff}, secret), nil
}

func (f *fakeTang) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	aad := append(req.AAD(), 0xff)
	if !bytes.HasPrefix(wrapped, aad) {
		return nil, errors.New("fake tang: AAD mismatch")
	}
	h := make([]byte, 32)
	rand.Read(h)
	hash := hex.EncodeToString(h)
	f.mu.Lock()
	f.requests++
	hook, ok := ctx.Value(relayKey{}).(relayHook)
	if ok {
		f.asked = append(f.asked, hook.ids)
	}
	approve := f.approve
	f.mu.Unlock()
	if ok && approve != nil {
		hook.deliver(hash, approve(req.KeyID, hook.ids, hash))
	}
	return bytes.Clone(wrapped[len(aad):]), nil
}

func (f *fakeTang) count() (int, [][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests, slices.Clone(f.asked)
}

// recordingKeyring notes the leaf cache of every unlock and how many
// secrets it held when the unlock started.
type recordingKeyring struct {
	kmsplugin.Keyring
	mu     sync.Mutex
	caches []*kmsplugin.LeafCache
	held   []int
}

func (r *recordingKeyring) Unlock(ctx context.Context, types []string, cluster string, entry api.KeyEntry, ops map[string]*api.OperatorInput, cache *kmsplugin.LeafCache) (kmsplugin.Key, error) {
	r.mu.Lock()
	r.caches = append(r.caches, cache)
	r.held = append(r.held, cache.Len())
	r.mu.Unlock()
	return r.Keyring.Unlock(ctx, types, cluster, entry, ops, cache)
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) count(substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), substr)
}

func openSimTPM(t *testing.T, node string) *tpm.TPM {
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
	tp, err := tpm.OpenTransport(tpm.Config{StateDir: t.TempDir(), Node: node}, transport.FromReadWriter(sim))
	if err != nil {
		t.Fatalf("open simulated TPM: %v", err)
	}
	t.Cleanup(func() {
		if cerr := tp.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	return tp
}

type relaySetup struct {
	rp       *realPlugin
	tang     *fakeTang
	kr       *recordingKeyring
	logs     *lockedBuffer
	identity string
	keyID    string
}

// newRelaySetup runs the plugin as node m1 on the real keyring, a
// simulated TPM, the real age slot and a fake webhook, and inits a key
// under 2 of [tang, age].
func newRelaySetup(t *testing.T, approve func(s *relaySetup, keyID string, operator []string, requestHash string) []api.SealedInput) *relaySetup {
	t.Helper()
	tp := openSimTPM(t, "m1")
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s := &relaySetup{tang: &fakeTang{}, logs: &lockedBuffer{}, identity: filepath.Join(t.TempDir(), "admin.age")}
	if err := os.WriteFile(s.identity, []byte(id.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.tang.approve = func(keyID string, operator []string, hash string) []api.SealedInput {
		return approve(s, keyID, operator, hash)
	}
	reg := api.SlotRegistry{
		api.SlotTypeTPM:  tp.Slot(),
		api.SlotTypeTang: s.tang,
		api.SlotTypeAge:  soft.NewAgeSlot(),
	}
	s.rp = newRealPluginWith(t, reg, nil, func(o *kmsplugin.Options) {
		s.kr = &recordingKeyring{Keyring: o.Keyring}
		o.Keyring = s.kr
		o.Node = tp
		o.Relay = tangRelay{with: fakeWithRelay, tpm: tp.Slot()}
		o.Logger = slog.New(slog.NewTextHandler(s.logs, nil))
	})
	s.keyID = s.rp.initKey("2 of [tang:https://unlock.example/?thp=AbC&attest=none, age:"+id.Recipient().String()+"]", nil)
	return s
}

// ageSlot is the ID of the key's age slot in the newest record.
func (s *relaySetup) ageSlot(t *testing.T) string {
	t.Helper()
	rec, err := s.record()
	if err != nil {
		t.Fatal(err)
	}
	for _, ps := range keyring.PendingOperatorSlots(rec.Keys[0]) {
		if ps.Type == api.SlotTypeAge {
			return ps.SlotID
		}
	}
	t.Fatal("no age slot")
	return ""
}

// record is the newest record, verified against the bootstrap signers the
// way the CLI does it, without trusting the webhook or the plugin.
func (s *relaySetup) record() (*api.Record, error) {
	rec := httptest.NewRecorder()
	s.rp.p.AdminHandler(true).ServeHTTP(rec, httptest.NewRequestWithContext(s.rp.t.Context(), "GET", api.AdminPathChain, nil))
	var cr api.ChainResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cr); err != nil {
		return nil, err
	}
	return keyring.VerifyChain(s.rp.signerSet(), cr.Chain, &memGen{})
}

// adminSecret decrypts the age slot with the admin's identity.
func (s *relaySetup) adminSecret(rec *api.Record, keyID, slotID string) (*api.SlotEntry, []byte, error) {
	for _, e := range rec.Keys {
		if e.ID != keyID {
			continue
		}
		var slot *api.SlotEntry
		var walk func(n *api.PolicyNode)
		walk = func(n *api.PolicyNode) {
			if n.Slot != nil && n.Slot.ID == slotID {
				slot = n.Slot
			}
			for i := range n.Children {
				walk(&n.Children[i])
			}
		}
		walk(e.Policy)
		if slot == nil {
			return nil, nil, errors.New("no slot " + slotID)
		}
		secret, err := soft.AgeDecrypt([]string{s.identity}, api.SlotRequest{Cluster: rec.Cluster, KeyID: keyID, SlotID: slot.ID, Params: slot.Params}, slot.Wrapped)
		return slot, secret, err
	}
	return nil, nil, errors.New("no key " + keyID)
}

// seal makes the bytes `kanebitsu webhook approve --identity` sends: the
// tpm hybrid format to the node's keys, bound to the relay slot ID.
func seal(rec *api.Record, node api.NodeInfo, keyID, slotID string, secret []byte) ([]byte, error) {
	return tpm.PublicSlot().Wrap(context.Background(), api.SlotRequest{
		Cluster: rec.Cluster,
		KeyID:   keyID,
		SlotID:  slotID,
		Params:  map[string]string{"node": node.Name, "pub": node.TPMWrapPub, "kem": node.TPMKEMPub},
	}, secret, nil)
}

func nodeInfo(rec *api.Record, name string) api.NodeInfo {
	for _, n := range rec.Nodes {
		if n.Name == name {
			return n
		}
	}
	return api.NodeInfo{}
}

func TestRelayOpensKeyWithOneWebhookRequest(t *testing.T) {
	var approveErr error
	var mu sync.Mutex
	s := newRelaySetup(t, func(s *relaySetup, keyID string, operator []string, hash string) []api.SealedInput {
		var out []api.SealedInput
		err := func() error {
			rec, err := s.record()
			if err != nil {
				return err
			}
			for _, slotID := range operator {
				slot, secret, err := s.adminSecret(rec, keyID, slotID)
				if err != nil {
					return err
				}
				b, err := seal(rec, nodeInfo(rec, "m1"), keyID, "relay-v1/"+slot.ID+"/"+hash, secret)
				if err != nil {
					return err
				}
				out = append(out, api.SealedInput{SlotID: slot.ID, Sealed: b})
			}
			return nil
		}()
		mu.Lock()
		approveErr = errors.Join(approveErr, err)
		mu.Unlock()
		return out
	})
	ks := s.rp.settled(s.keyID)
	mu.Lock()
	if approveErr != nil {
		t.Fatalf("admin side: %v", approveErr)
	}
	mu.Unlock()
	if !ks.Loaded {
		t.Fatalf("key not opened by the relayed age input: %+v", ks)
	}
	requests, asked := s.tang.count()
	if requests != 1 {
		t.Fatalf("%d webhook requests, want 1", requests)
	}
	ageSlot := s.ageSlot(t)
	if len(asked) == 0 || slices.ContainsFunc(asked, func(ids []string) bool { return !slices.Equal(ids, []string{ageSlot}) }) {
		t.Fatalf("operator slots on the requests %v, want [%s] each time", asked, ageSlot)
	}
	if !slices.Contains(ks.UnlockedVia, ageSlot) || len(ks.UnlockedVia) != 2 {
		t.Fatalf("unlocked via %v", ks.UnlockedVia)
	}
	if s.logs.count("accepted relayed operator input") != 1 {
		t.Fatal("relayed input not logged")
	}
	s.kr.mu.Lock()
	defer s.kr.mu.Unlock()
	if len(s.kr.held) < 2 || s.kr.held[len(s.kr.held)-1] == 0 {
		t.Fatalf("the unlock that opened the key started with %v cached secrets, want the tang secret", s.kr.held)
	}
	for _, c := range s.kr.caches {
		if c.Len() != 0 || c.HasType(api.SlotTypeTang) {
			t.Fatal("leaf cache not wiped after the key opened")
		}
	}
}

func TestRelayRefusesInputsBoundElsewhere(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherDK, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	otherSPKI, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	otherNode := api.NodeInfo{Name: "m1", TPMWrapPub: base64.StdEncoding.EncodeToString(otherSPKI), TPMKEMPub: base64.StdEncoding.EncodeToString(otherDK.EncapsulationKey().Bytes())}

	var mu sync.Mutex
	var problems []error
	s := newRelaySetup(t, func(s *relaySetup, keyID string, operator []string, hash string) []api.SealedInput {
		rec, recErr := s.record()
		var slot *api.SlotEntry
		var secret []byte
		if recErr == nil && len(operator) != 1 {
			recErr = errors.New("request names operator slots " + strings.Join(operator, ","))
		}
		if recErr == nil {
			slot, secret, recErr = s.adminSecret(rec, keyID, operator[0])
		}
		if recErr != nil {
			mu.Lock()
			problems = append(problems, recErr)
			mu.Unlock()
			return nil
		}
		me := nodeInfo(rec, "m1")
		var out []api.SealedInput
		for _, c := range []struct {
			node   api.NodeInfo
			key    string
			slotID string
		}{
			{me, keyID, "relay-v1/" + slot.ID + "/" + strings.Repeat("0", 64)},
			{me, keyID, "relay-v1/" + slot.ID + "-other/" + hash},
			{me, "k20261221-00000000", "relay-v1/" + slot.ID + "/" + hash},
			{otherNode, keyID, "relay-v1/" + slot.ID + "/" + hash},
			{me, keyID, slot.ID},
		} {
			b, sealErr := seal(rec, c.node, c.key, c.slotID, secret)
			if sealErr != nil {
				mu.Lock()
				problems = append(problems, sealErr)
				mu.Unlock()
				return nil
			}
			out = append(out, api.SealedInput{SlotID: slot.ID, Sealed: b})
		}
		return out
	})
	ks := s.rp.settled(s.keyID)
	mu.Lock()
	if len(problems) > 0 {
		t.Fatalf("admin side: %v", problems)
	}
	mu.Unlock()
	if ks.Loaded {
		t.Fatalf("key opened with inputs bound elsewhere: %+v", ks)
	}
	if n := s.logs.count(`msg="refused relayed operator input"`); n != 5 {
		t.Fatalf("%d inputs refused, want 5", n)
	}
	if s.logs.count("accepted relayed operator input") != 0 {
		t.Fatal("an input bound elsewhere was accepted")
	}

	rec, err := s.record()
	if err != nil {
		t.Fatal(err)
	}
	ageSlot := s.ageSlot(t)
	_, secret, err := s.adminSecret(rec, s.keyID, ageSlot)
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.rp.p.Unlock(t.Context(), api.UnlockRequest{KeyID: s.keyID, SlotID: ageSlot, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Keys) != 1 || !st.Keys[0].Loaded {
		t.Fatalf("operator unlock: %+v", st)
	}
	if requests, _ := s.tang.count(); requests != 1 {
		t.Fatalf("%d webhook requests, want 1: the operator retry should use the cached tang secret", requests)
	}
}

type countingSlot struct {
	api.Slot
	mu    sync.Mutex
	calls int
}

func (c *countingSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.Slot.Unwrap(ctx, req, wrapped, op)
}

func TestUnlockRegistryUsesTheLeafCache(t *testing.T) {
	aws := &countingSlot{Slot: plainSlot{typ: api.SlotTypeAWSKMS}}
	pass := &countingSlot{Slot: plainSlot{typ: api.SlotTypePassword, needPass: true}}
	a := NewKeyring(api.SlotRegistry{api.SlotTypeAWSKMS: aws, api.SlotTypePassword: pass})
	ctx := context.Background()
	k, entry, err := a.NewKey(ctx, "c1", nil, "2 of [awskms:arn:aws:kms:us-east-1:111122223333:key/abcd, password:ops]", map[string][]byte{"ops": []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	k.Wipe()
	ops := map[string]*api.OperatorInput{"password-ops": {Passphrase: []byte("pw")}}

	cache := &kmsplugin.LeafCache{}
	if _, err = a.Unlock(ctx, []string{api.SlotTypeAWSKMS}, "c1", entry, nil, cache); err == nil {
		t.Fatal("opened without the password")
	} else if !strings.Contains(err.Error(), "password slots are not tried in this pass") || strings.Contains(err.Error(), "no backend") {
		t.Fatalf("a type left out of the pass: %v", err)
	}
	if aws.calls != 1 || !cache.HasType(api.SlotTypeAWSKMS) {
		t.Fatalf("awskms calls %d, cached %v", aws.calls, cache.HasType(api.SlotTypeAWSKMS))
	}
	u, err := a.Unlock(ctx, []string{api.SlotTypePassword}, "c1", entry, ops, cache)
	if err != nil {
		t.Fatalf("cached awskms secret did not count in a pass without awskms: %v", err)
	}
	u.Wipe()
	if aws.calls != 1 || pass.calls != 1 {
		t.Fatalf("calls awskms %d password %d, want 1 and 1", aws.calls, pass.calls)
	}
	u, err = a.Unlock(ctx, []string{api.SlotTypeAWSKMS, api.SlotTypePassword}, "c1", entry, ops, cache)
	if err != nil {
		t.Fatal(err)
	}
	u.Wipe()
	if aws.calls != 1 || pass.calls != 1 {
		t.Fatalf("a cached slot was asked again: awskms %d password %d", aws.calls, pass.calls)
	}

	cache.Wipe()
	if _, err = a.Unlock(ctx, []string{api.SlotTypePassword}, "c1", entry, ops, cache); err == nil {
		t.Fatal("a wiped cache still answered for awskms")
	} else if !strings.Contains(err.Error(), "awskms slots are not tried in this pass") {
		t.Fatalf("a type left out of the pass after a cache miss: %v", err)
	}
	u, err = a.Unlock(ctx, []string{api.SlotTypeAWSKMS, api.SlotTypePassword}, "c1", entry, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	u.Wipe()
	if aws.calls != 2 {
		t.Fatalf("awskms calls %d without a cache, want 2", aws.calls)
	}
}
