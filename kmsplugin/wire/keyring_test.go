package wire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/patrickdk77/kanebitsu/api"
)

type plainSlot struct {
	typ      string
	needPass bool
}

func (s plainSlot) Type() string { return s.typ }

func (s plainSlot) Wrap(ctx context.Context, req api.SlotRequest, secret []byte, op *api.OperatorInput) ([]byte, error) {
	if s.needPass && (op == nil || len(op.Passphrase) == 0) {
		return nil, api.ErrOperatorRequired
	}
	var pw []byte
	if s.needPass {
		pw = op.Passphrase
	}
	return slices.Concat([]byte{byte(len(pw))}, pw, req.AAD(), []byte{0xff}, secret), nil
}

func (s plainSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	n := int(wrapped[0])
	pw, rest := wrapped[1:1+n], wrapped[1+n:]
	if s.needPass && (op == nil || !bytes.Equal(op.Passphrase, pw)) {
		return nil, api.ErrOperatorRequired
	}
	aad := append(req.AAD(), 0xff)
	if !bytes.HasPrefix(rest, aad) {
		return nil, errors.New("aad mismatch")
	}
	return bytes.Clone(rest[len(aad):]), nil
}

func TestKeyringAdapterWithRealKeyring(t *testing.T) {
	reg := api.SlotRegistry{
		api.SlotTypeAWSKMS:   plainSlot{typ: api.SlotTypeAWSKMS},
		api.SlotTypePassword: plainSlot{typ: api.SlotTypePassword, needPass: true},
	}
	a := NewKeyring(reg)
	ctx := context.Background()
	arn := "arn:aws:kms:us-east-1:111122223333:key/abcd"
	k, entry, err := a.NewKey(ctx, "c1", nil, "1 of [awskms:"+arn+", password:ops]", map[string][]byte{"ops": []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	if k.ID() != entry.ID || !strings.HasPrefix(entry.ID, "k") || len(entry.Check) != 32 {
		t.Fatalf("new key %s entry %+v", k.ID(), entry)
	}
	if _, _, err := a.NewKey(ctx, "c1", nil, "password:ops", nil); err == nil {
		t.Fatal("password leaf without a passphrase accepted")
	}

	if _, err := a.Unlock(ctx, []string{api.SlotTypeTPM}, "c1", entry, nil, nil); err == nil {
		t.Fatal("unlock with no usable slot type succeeded")
	}
	viaKMS, err := a.Unlock(ctx, []string{api.SlotTypeTPM, api.SlotTypeAWSKMS}, "c1", entry, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer viaKMS.Wipe()
	if len(viaKMS.Used()) != 1 || !strings.HasPrefix(viaKMS.Used()[0], "awskms-") {
		t.Fatalf("used %v", viaKMS.Used())
	}
	viaPass, err := a.Unlock(ctx, []string{api.SlotTypePassword}, "c1", entry, map[string]*api.OperatorInput{"password-ops": {Passphrase: []byte("pw")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer viaPass.Wipe()
	if !slices.Equal(viaPass.Used(), []string{"password-ops"}) {
		t.Fatalf("used %v", viaPass.Used())
	}
	if len(a.PendingOperatorSlots(entry)) != 1 {
		t.Fatalf("pending %+v", a.PendingOperatorSlots(entry))
	}

	ct, err := k.Seal([]byte("seed"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := viaPass.Open(ct, []byte("aad")); err != nil || string(pt) != "seed" {
		t.Fatalf("open with the unlocked copy: %q %v", pt, err)
	}

	if err := a.AddSlot(ctx, viaKMS, "c1", nil, &entry, "r", "password:spare", map[string][]byte{"spare": []byte("pw2")}); err != nil {
		t.Fatal(err)
	}
	if n := len(entry.Policy.Children); n != 3 {
		t.Fatalf("%d children after add-slot", n)
	}
	if _, err := a.Unlock(ctx, []string{api.SlotTypePassword}, "c1", entry, map[string]*api.OperatorInput{"password-spare": {Passphrase: []byte("pw2")}}, nil); err != nil {
		t.Fatalf("unlock through the added slot: %v", err)
	}
	if err := a.RemoveSlot(&entry, "password-ops"); err != nil {
		t.Fatal(err)
	}
	if len(entry.Policy.Children) != 2 {
		t.Fatal("remove-slot left the slot in place")
	}

	old, oldEntry, err := a.NewKey(ctx, "c1", nil, "awskms:"+arn, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldCT, _ := old.Seal([]byte("old"), []byte("aad"))
	arch, err := a.Archive(k, "c1", old)
	if err != nil {
		t.Fatal(err)
	}
	old.Wipe()
	if arch.WrappedBy != entry.ID {
		t.Fatalf("archive wrapped by %s", arch.WrappedBy)
	}
	archived := api.KeyEntry{ID: oldEntry.ID, State: api.KeyArchived, Check: oldEntry.Check, Archive: arch}
	back, err := a.Unarchive(viaKMS, "c1", archived)
	if err != nil {
		t.Fatal(err)
	}
	defer back.Wipe()
	if back.ID() != oldEntry.ID {
		t.Fatalf("unarchived %s", back.ID())
	}
	if pt, err := back.Open(oldCT, []byte("aad")); err != nil || string(pt) != "old" {
		t.Fatalf("open with the unarchived key: %v", err)
	}

	entry.State = api.KeyActive
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	rec := &api.Record{
		Format: api.RecordFormat, Cluster: "c1", Generation: 1,
		Signers: api.SignerSet{Threshold: 1, Keys: []api.SignerKey{{ID: "a", Type: api.SignerTypeSSH, Public: string(ssh.MarshalAuthorizedKey(sshPub))}}},
		Keys:    []api.KeyEntry{entry, archived},
	}
	if err := a.ValidateRecord(rec); err != nil {
		t.Fatalf("validate: %v", err)
	}
	body, err := a.EncodeRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := a.DecodeRecord(body)
	if err != nil || dec.Keys[0].ID != entry.ID || len(a.BodyHash(body)) != 64 {
		t.Fatalf("decode %v", err)
	}
}
