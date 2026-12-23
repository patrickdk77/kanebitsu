package wire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/kmsplugin"
	"github.com/patrickdk77/kanebitsu/slots/soft"
)

type cloudAPIError struct {
	service, code string
}

func (e *cloudAPIError) Error() string {
	return fmt.Sprintf("%s: api error %s: caller has no access to the key", e.service, e.code)
}

type fakeCloud struct {
	mu       sync.Mutex
	stored   map[string][]byte
	fail     error
	wraps    int
	unwraps  int
	keyNames []string
}

func newFakeCloud(fail error) *fakeCloud {
	return &fakeCloud{stored: map[string][]byte{}, fail: fail}
}

func (f *fakeCloud) seal(key string, pt, aad []byte) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wraps++
	f.keyNames = append(f.keyNames, key)
	ct := make([]byte, 16)
	rand.Read(ct)
	f.stored[hex.EncodeToString(ct)] = slices.Concat([]byte(key), []byte{0}, aad, []byte{0}, pt)
	return ct
}

func (f *fakeCloud) open(key string, ct, aad []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unwraps++
	if f.fail != nil {
		return nil, f.fail
	}
	v, ok := f.stored[hex.EncodeToString(ct)]
	prefix := slices.Concat([]byte(key), []byte{0}, aad, []byte{0})
	if !ok || !bytes.HasPrefix(v, prefix) {
		return nil, &cloudAPIError{"fake", "InvalidCiphertext"}
	}
	return bytes.Clone(v[len(prefix):]), nil
}

func (f *fakeCloud) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.wraps, f.unwraps
}

var errNotUsed = errors.New("not used by this test")

type fakeAWS struct{ *fakeCloud }

func encCtx(m map[string]string) []byte {
	b, _ := json.Marshal(m)
	return b
}

func (f fakeAWS) Encrypt(ctx context.Context, arn string, pt []byte, ec map[string]string) ([]byte, error) {
	return f.seal(arn, pt, encCtx(ec)), nil
}
func (f fakeAWS) Decrypt(ctx context.Context, arn string, ct []byte, ec map[string]string) ([]byte, error) {
	return f.open(arn, ct, encCtx(ec))
}
func (f fakeAWS) Sign(context.Context, string, string, []byte) ([]byte, error) {
	return nil, errNotUsed
}
func (f fakeAWS) PublicKey(context.Context, string) ([]byte, error) { return nil, errNotUsed }

type fakeGCP struct{ *fakeCloud }

func (f fakeGCP) Encrypt(ctx context.Context, name string, pt, aad []byte) ([]byte, error) {
	return f.seal(name, pt, aad), nil
}
func (f fakeGCP) Decrypt(ctx context.Context, name string, ct, aad []byte) ([]byte, error) {
	return f.open(name, ct, aad)
}
func (f fakeGCP) Sign(context.Context, string, string, []byte) ([]byte, error) {
	return nil, errNotUsed
}
func (f fakeGCP) PublicKey(context.Context, string) ([]byte, error) { return nil, errNotUsed }

type fakeAzure struct{ *fakeCloud }

func (f fakeAzure) KeyType(context.Context, string) (string, error) { return "RSA", nil }
func (f fakeAzure) WrapKey(ctx context.Context, id string, pt []byte) ([]byte, error) {
	return f.seal(id, pt, nil), nil
}
func (f fakeAzure) UnwrapKey(ctx context.Context, id string, ct []byte) ([]byte, error) {
	return f.open(id, ct, nil)
}
func (f fakeAzure) Sign(context.Context, string, string, []byte) ([]byte, error) {
	return nil, errNotUsed
}
func (f fakeAzure) PublicKey(context.Context, string) ([]byte, error) { return nil, errNotUsed }
func (f fakeAzure) Encrypt(context.Context, string, []byte, []byte) ([]byte, []byte, []byte, error) {
	return nil, nil, nil, errNotUsed
}
func (f fakeAzure) Decrypt(context.Context, string, []byte, []byte, []byte, []byte) ([]byte, error) {
	return nil, errNotUsed
}

const (
	testARN      = "arn:aws:kms:us-east-1:111122223333:key/abcd"
	testGCPKey   = "projects/p/locations/global/keyRings/r/cryptoKeys/k"
	testAzureKey = "https://vault1.vault.example/keys/kanebitsu/0123456789abcdef"
)

type mldsaSigner struct{ priv *mldsa.PrivateKey }

func (s mldsaSigner) ID() string { return "admin" }
func (s mldsaSigner) Sign(_ context.Context, namespace string, msg []byte) ([]byte, error) {
	m := sha512.Sum512(append([]byte(namespace+"\x00"), msg...))
	return s.priv.Sign(nil, m[:], nil)
}

func (s mldsaSigner) set() api.SignerSet {
	return api.SignerSet{Threshold: 1, Keys: []api.SignerKey{{
		ID: s.ID(), Type: api.SignerTypeMLDSA, Alg: "ML-DSA-65",
		Public: base64.StdEncoding.EncodeToString(s.priv.PublicKey().Bytes()),
	}}}
}

type realPlugin struct {
	t      *testing.T
	p      *kmsplugin.Plugin
	signer mldsaSigner
	signed []api.SignedRecord
}

// newRealPlugin runs the plugin on the real keyring with the given slots.
func newRealPlugin(t *testing.T, reg api.SlotRegistry, order []string) *realPlugin {
	t.Helper()
	return newRealPluginWith(t, reg, order, nil)
}

// newRealPluginWith lets opts change the plugin options before New.
func newRealPluginWith(t *testing.T, reg api.SlotRegistry, order []string, opts func(*kmsplugin.Options)) *realPlugin {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	s := mldsaSigner{priv}
	ss := s.set()
	dir := t.TempDir()
	cfg := &kmsplugin.Config{Cluster: "c1", Node: "m1", StateDir: dir, BootstrapSigners: ss, UnlockOrder: order}
	cfg.SetDefaults()
	if err = cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	o := kmsplugin.Options{
		Config:      cfg,
		Keyring:     NewKeyring(reg),
		Generations: keyring.NewFileGenerationStore(filepath.Join(dir, "gen")),
	}
	if opts != nil {
		opts(&o)
	}
	p, err := kmsplugin.New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err := p.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	return &realPlugin{t: t, p: p, signer: s}
}

func (rp *realPlugin) signerSet() api.SignerSet { return rp.signer.set() }

func (rp *realPlugin) propose(req api.ProposeRequest) (int, string, *api.ProposeResponse) {
	rp.t.Helper()
	b, _ := json.Marshal(req)
	rec := httptest.NewRecorder()
	rp.p.AdminHandler(true).ServeHTTP(rec, httptest.NewRequestWithContext(rp.t.Context(), "POST", api.AdminPathPropose, bytes.NewReader(b)))
	if rec.Code != http.StatusOK {
		return rec.Code, strings.TrimSpace(rec.Body.String()), nil
	}
	var resp api.ProposeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		rp.t.Fatal(err)
	}
	return rec.Code, "", &resp
}

func (rp *realPlugin) push(resp *api.ProposeResponse) {
	rp.t.Helper()
	sig, err := keyring.SignRecord(rp.t.Context(), rp.signer, resp.Signed.Body)
	if err != nil {
		rp.t.Fatal(err)
	}
	rp.signed = append(rp.signed, api.SignedRecord{Body: resp.Signed.Body, Signatures: []api.Signature{sig}})
	if _, err := rp.p.Push(rp.signed); err != nil {
		rp.t.Fatal(err)
	}
}

func (rp *realPlugin) initKey(policy string, passphrases map[string]string) string {
	rp.t.Helper()
	pw := map[string][]byte{}
	for k, v := range passphrases {
		pw[k] = []byte(v)
	}
	signers := rp.signerSet()
	code, body, resp := rp.propose(api.ProposeRequest{Action: api.ProposeInit, Policy: policy, Signers: &signers, Passphrases: pw})
	if resp == nil {
		rp.t.Fatalf("init: %d %s", code, body)
	}
	rp.push(resp)
	return resp.Record.Keys[0].ID
}

// settled waits until the automatic unlock of id has finished, loaded or
// with an error.
func (rp *realPlugin) settled(id string) api.KeyStatus {
	rp.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, k := range rp.p.Status().Keys {
			if k.ID == id && (k.Loaded || k.Error != "") {
				return k
			}
		}
		if time.Now().After(deadline) {
			rp.t.Fatalf("automatic unlock of %s did not finish: %+v", id, rp.p.Status())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestCloudSlotErrorsFailOnlyThatSlot(t *testing.T) {
	aws := newFakeCloud(fmt.Errorf("operation Decrypt: %w", &cloudAPIError{"kms.us-east-1.amazonaws.com", "AccessDeniedException"}))
	gcp := newFakeCloud(fmt.Errorf("rpc error: %w", &cloudAPIError{"cloudkms.googleapis.com", "PERMISSION_DENIED"}))
	azure := newFakeCloud(fmt.Errorf("POST unwrapkey: %w", &cloudAPIError{"vault1.vault.example", "Forbidden"}))
	reg := api.SlotRegistry{
		api.SlotTypeAWSKMS:   soft.NewAWSKMSSlot(fakeAWS{aws}),
		api.SlotTypeGCPKMS:   soft.NewGCPKMSSlot(fakeGCP{gcp}),
		api.SlotTypeAzureKV:  soft.NewAzureKVSlot(fakeAzure{azure}),
		api.SlotTypePassword: soft.NewPasswordSlot(),
	}
	order := []string{api.SlotTypeTPM, api.SlotTypeAWSKMS, api.SlotTypeGCPKMS, api.SlotTypeAzureKV, api.SlotTypeTang, api.SlotTypeAge, api.SlotTypePassword}
	rp := newRealPlugin(t, reg, order)
	id := rp.initKey("1 of [awskms:"+testARN+", gcpkms:"+testGCPKey+", azurekv:"+testAzureKey+", password:ops]", map[string]string{"ops": "pw-ops"})

	ks := rp.settled(id)
	if ks.Loaded {
		t.Fatalf("key loaded although every automatic slot fails: %+v", ks)
	}
	for _, c := range []struct {
		name string
		f    *fakeCloud
		code string
	}{{"awskms", aws, "AccessDeniedException"}, {"gcpkms", gcp, "PERMISSION_DENIED"}, {"azurekv", azure, "Forbidden"}} {
		w, u := c.f.counts()
		if w != 1 || u == 0 {
			t.Errorf("%s: %d wraps, %d unwraps", c.name, w, u)
		}
		if !strings.Contains(ks.Error, c.code) {
			t.Errorf("status error does not name the %s failure: %q", c.name, ks.Error)
		}
	}
	st := rp.p.Status()
	if len(st.Pending) != 1 || st.Pending[0].SlotID != "password-ops" {
		t.Fatalf("pending %+v", st.Pending)
	}

	st, err := rp.p.Unlock(t.Context(), api.UnlockRequest{KeyID: id, SlotID: "password-ops", Passphrase: []byte("pw-ops")})
	if err != nil {
		t.Fatal(err)
	}
	if st.Active != id || len(st.Keys) != 1 || !st.Keys[0].Loaded || !slices.Equal(st.Keys[0].UnlockedVia, []string{"password-ops"}) {
		t.Fatalf("after the password: %+v", st)
	}
}

func TestFailingCloudSlotDoesNotBlockTheNextOne(t *testing.T) {
	azure := newFakeCloud(fmt.Errorf("POST unwrapkey: %w", &cloudAPIError{"vault1.vault.example", "Forbidden"}))
	gcp := newFakeCloud(nil)
	reg := api.SlotRegistry{
		api.SlotTypeGCPKMS:  soft.NewGCPKMSSlot(fakeGCP{gcp}),
		api.SlotTypeAzureKV: soft.NewAzureKVSlot(fakeAzure{azure}),
	}
	order := []string{api.SlotTypeAzureKV, api.SlotTypeGCPKMS}
	rp := newRealPlugin(t, reg, order)
	id := rp.initKey("1 of [azurekv:"+testAzureKey+", gcpkms:"+testGCPKey+"]", nil)

	ks := rp.settled(id)
	if !ks.Loaded || len(ks.UnlockedVia) != 1 || !strings.HasPrefix(ks.UnlockedVia[0], "gcpkms-") {
		t.Fatalf("key status %+v", ks)
	}
	if _, u := azure.counts(); u != 2 {
		t.Fatalf("azurekv was tried %d times, want once per pass", u)
	}
}

func TestUnversionedAzureKeyRefusedAtPropose(t *testing.T) {
	azure := newFakeCloud(nil)
	reg := api.SlotRegistry{
		api.SlotTypeAzureKV:  soft.NewAzureKVSlot(fakeAzure{azure}),
		api.SlotTypePassword: soft.NewPasswordSlot(),
	}
	rp := newRealPlugin(t, reg, nil)
	unversioned := "https://vault1.vault.example/keys/kanebitsu"
	signers := rp.signerSet()

	check := func(what string, req api.ProposeRequest) {
		t.Helper()
		code, body, _ := rp.propose(req)
		if code != http.StatusBadRequest || !strings.Contains(body, unversioned) || !strings.Contains(body, "/keys/NAME/VERSION") {
			t.Errorf("%s: got %d %q, want 400 naming the key and the NAME/VERSION form", what, code, body)
		}
	}
	check("init", api.ProposeRequest{Action: api.ProposeInit, Policy: "1 of [azurekv:" + unversioned + ", password:ops]", Signers: &signers, Passphrases: map[string][]byte{"ops": []byte("pw")}})

	id := rp.initKey("1 of [password:ops]", map[string]string{"ops": "pw"})
	if _, err := rp.p.Unlock(t.Context(), api.UnlockRequest{KeyID: id, SlotID: "password-ops", Passphrase: []byte("pw")}); err != nil {
		t.Fatal(err)
	}
	if ks := rp.settled(id); !ks.Loaded {
		t.Fatalf("key %+v", ks)
	}
	check("stage", api.ProposeRequest{Action: api.ProposeStage, Policy: "1 of [azurekv:" + unversioned + ", password:ops2]", Passphrases: map[string][]byte{"ops2": []byte("pw2")}})
	check("add-slot", api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: id, ParentNode: "r", Slot: "azurekv:" + unversioned})
	if w, _ := azure.counts(); w != 0 {
		t.Fatalf("azurekv wrapped %d times for an unversioned key ID", w)
	}

	code, body, resp := rp.propose(api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: id, ParentNode: "r", Slot: "azurekv:" + testAzureKey})
	if resp == nil {
		t.Fatalf("add-slot with a versioned key ID: %d %s", code, body)
	}
	if w, _ := azure.counts(); w != 1 || !slices.Equal(azure.keyNames, []string{testAzureKey}) {
		t.Fatalf("versioned add-slot wrapped with %v", azure.keyNames)
	}
	got := map[string]string{}
	for _, c := range resp.Record.Keys[0].Policy.Children {
		if c.Slot != nil {
			got[c.Slot.Type] = c.Slot.Params["keyId"]
		}
	}
	if got[api.SlotTypeAzureKV] != testAzureKey {
		t.Fatalf("slots %v", got)
	}
}

func TestPluginStartValidatesBootstrapSigners(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	good := mldsaSigner{priv}.set()
	noAlg := api.SignerSet{Threshold: 1, Keys: []api.SignerKey{good.Keys[0]}}
	noAlg.Keys[0].Alg = ""
	gcp := good.Keys[0]
	gcp.ID, gcp.Type, gcp.Alg, gcp.KeyName = "gcp", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_65", "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	for name, tc := range map[string]struct {
		ss   api.SignerSet
		want string
	}{
		"mldsa without alg":    {noAlg, `bootstrapSigners: signer ` + good.Keys[0].ID + `: unsupported mldsa signing algorithm ""`},
		"one key as two types": {api.SignerSet{Threshold: 2, Keys: []api.SignerKey{good.Keys[0], gcp}}, "share one public key"},
		"a placeholder key":    {api.SignerSet{Threshold: 1, Keys: []api.SignerKey{{ID: "alice", Type: api.SignerTypeMLDSA, Alg: "ML-DSA-65", Public: "REPLACE_WITH_BASE64_ML_DSA_65_PUBLIC_KEY"}}}, "signer alice"},
		"a working signer set": {good, ""},
	} {
		cfg := &kmsplugin.Config{Cluster: "c1", Node: "m1", StateDir: t.TempDir(), BootstrapSigners: tc.ss}
		cfg.SetDefaults()
		p, err := kmsplugin.New(kmsplugin.Options{Config: cfg, Keyring: NewKeyring(api.SlotRegistry{}), Generations: &memGen{}})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v, want an error with %q", name, err, tc.want)
		}
		if p != nil {
			p.Close()
		}
	}
}
