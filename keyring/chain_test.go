package keyring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

type memGen struct{ g uint64 }

func (m *memGen) Load() (uint64, error) { return m.g, nil }

func (m *memGen) Store(g uint64) error {
	if g < m.g {
		return api.ErrRollback
	}
	m.g = g
	return nil
}

func testRecord(gen uint64, parent string, signers api.SignerSet) *api.Record {
	return &api.Record{
		Format:     api.RecordFormat,
		Cluster:    "c1",
		Generation: gen,
		Parent:     parent,
		Created:    time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC),
		Signers:    signers,
	}
}

func signBody(t *testing.T, body []byte, signers ...api.Signer) api.SignedRecord {
	t.Helper()
	sr := api.SignedRecord{Body: body}
	for _, s := range signers {
		sig, err := SignRecord(context.Background(), s, body)
		if err != nil {
			t.Fatal(err)
		}
		sr.Signatures = append(sr.Signatures, sig)
	}
	return sr
}

func signRecord(t *testing.T, r *api.Record, signers ...api.Signer) api.SignedRecord {
	t.Helper()
	body, err := EncodeRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	return signBody(t, body, signers...)
}

type chainFixture struct {
	a, b, c   keyedSigner
	bootstrap api.SignerSet
	chain     []api.SignedRecord
}

func newChainFixture(t *testing.T) *chainFixture {
	f := &chainFixture{
		a: newSSHSigner(t, "alice"),
		b: newCloudSigner(t, "bob", api.SignerTypeAWSKMS, "ECDSA_SHA_256"),
		c: newCloudSigner(t, "carol", api.SignerTypeAzureKV, "ES256"),
	}
	f.bootstrap = signerSet(2, f.a, f.b, f.c)
	parent := ""
	for g := uint64(1); g <= 3; g++ {
		sr := signRecord(t, testRecord(g, parent, f.bootstrap), f.a, f.c)
		f.chain = append(f.chain, sr)
		parent = BodyHash(sr.Body)
	}
	return f
}

func TestVerifyChainGood(t *testing.T) {
	f := newChainFixture(t)
	gen := &memGen{}
	r, err := VerifyChain(f.bootstrap, f.chain, gen)
	if err != nil {
		t.Fatal(err)
	}
	if r.Generation != 3 || gen.g != 3 {
		t.Fatalf("newest %d, store %d", r.Generation, gen.g)
	}
	if _, err := VerifyChain(f.bootstrap, f.chain[:2], nil); err != nil {
		t.Fatalf("prefix without store: %v", err)
	}
}

func TestVerifyChainBadSignature(t *testing.T) {
	f := newChainFixture(t)
	f.chain[1].Signatures[1].Sig[10] ^= 1
	_, err := VerifyChain(f.bootstrap, f.chain, nil)
	if !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyChainTamperedBody(t *testing.T) {
	f := newChainFixture(t)
	r, _ := DecodeRecord(f.chain[2].Body)
	r.Cluster = "c2"
	body, _ := EncodeRecord(r)
	f.chain[2].Body = body
	if _, err := VerifyChain(f.bootstrap, f.chain, nil); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyChainWrongParent(t *testing.T) {
	f := newChainFixture(t)
	f.chain[2] = signRecord(t, testRecord(3, BodyHash(f.chain[0].Body), f.bootstrap), f.a, f.b)
	if _, err := VerifyChain(f.bootstrap, f.chain, nil); err == nil {
		t.Fatal("wrong parent accepted")
	}
	f.chain[0] = signRecord(t, testRecord(1, BodyHash([]byte("x")), f.bootstrap), f.a, f.b)
	if _, err := VerifyChain(f.bootstrap, f.chain[:1], nil); err == nil {
		t.Fatal("record 1 with a parent accepted")
	}
}

func TestVerifyChainGenerationGap(t *testing.T) {
	f := newChainFixture(t)
	f.chain[2] = signRecord(t, testRecord(4, BodyHash(f.chain[1].Body), f.bootstrap), f.a, f.b)
	if _, err := VerifyChain(f.bootstrap, f.chain, nil); err == nil {
		t.Fatal("generation gap accepted")
	}
	if _, err := VerifyChain(f.bootstrap, f.chain[1:], nil); err == nil {
		t.Fatal("chain starting at generation 2 accepted")
	}
}

func TestVerifyChainClusterChange(t *testing.T) {
	f := newChainFixture(t)
	r := testRecord(3, BodyHash(f.chain[1].Body), f.bootstrap)
	r.Cluster = "other"
	f.chain[2] = signRecord(t, r, f.a, f.b)
	if _, err := VerifyChain(f.bootstrap, f.chain, nil); err == nil {
		t.Fatal("cluster change accepted")
	}
}

func TestVerifyChainSignerRotation(t *testing.T) {
	a, b, c, d := newSSHSigner(t, "a"), newSSHSigner(t, "b"), newSSHSigner(t, "c"), newCloudSigner(t, "d", api.SignerTypeGCPKMS, "EC_SIGN_P256_SHA256")
	boot := signerSet(1, a)
	setB := signerSet(1, b)
	setCD := signerSet(2, c, d)

	r1 := signRecord(t, testRecord(1, "", setB), a)
	r2bad := signRecord(t, testRecord(2, BodyHash(r1.Body), setCD), a)
	if _, err := VerifyChain(boot, []api.SignedRecord{r1, r2bad}, nil); err == nil {
		t.Fatal("record 2 signed by the bootstrap signer after rotation was accepted")
	}
	r2 := signRecord(t, testRecord(2, BodyHash(r1.Body), setCD), b)
	r3one := signRecord(t, testRecord(3, BodyHash(r2.Body), setCD), c)
	if _, err := VerifyChain(boot, []api.SignedRecord{r1, r2, r3one}, nil); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("record 3 with one of two signers: %v", err)
	}
	r3 := signRecord(t, testRecord(3, BodyHash(r2.Body), setCD), c, d)
	got, err := VerifyChain(boot, []api.SignedRecord{r1, r2, r3}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Signers.Threshold != 2 {
		t.Fatalf("newest signer set %+v", got.Signers)
	}
	if _, err := VerifyChain(setB, []api.SignedRecord{r1, r2, r3}, nil); err == nil {
		t.Fatal("chain accepted under the wrong bootstrap set")
	}
}

func TestVerifyChainRollback(t *testing.T) {
	f := newChainFixture(t)
	gs := NewFileGenerationStore(filepath.Join(t.TempDir(), "generation"))
	if err := gs.Store(5); err != nil {
		t.Fatal(err)
	}
	_, err := VerifyChain(f.bootstrap, f.chain, gs)
	if !errors.Is(err, api.ErrRollback) {
		t.Fatalf("got %v", err)
	}
	if g, _ := gs.Load(); g != 5 {
		t.Fatalf("store changed to %d", g)
	}

	gs2 := NewFileGenerationStore(filepath.Join(t.TempDir(), "generation"))
	if _, err := VerifyChain(f.bootstrap, f.chain[:2], gs2); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(f.bootstrap, f.chain, gs2); err != nil {
		t.Fatal(err)
	}
	if g, _ := gs2.Load(); g != 3 {
		t.Fatalf("store holds %d", g)
	}
	if _, err := VerifyChain(f.bootstrap, f.chain[:2], gs2); !errors.Is(err, api.ErrRollback) {
		t.Fatalf("older chain after newer: %v", err)
	}
	if _, err := VerifyChain(f.bootstrap, f.chain, gs2); err != nil {
		t.Fatalf("same chain again: %v", err)
	}
}

type lenientGen struct{ g, stored uint64 }

func (m *lenientGen) Load() (uint64, error) { return m.g, nil }

func (m *lenientGen) Store(g uint64) error { m.stored = g; return nil }

func TestVerifyChainRollbackOwnCheck(t *testing.T) {
	f := newChainFixture(t)
	gen := &lenientGen{g: 4}
	if _, err := VerifyChain(f.bootstrap, f.chain, gen); !errors.Is(err, api.ErrRollback) {
		t.Fatalf("got %v", err)
	}
	if gen.stored != 0 {
		t.Fatalf("stored %d after a rollback", gen.stored)
	}
}

func TestVerifyRecordDistinctSigners(t *testing.T) {
	a, b, stranger := newSSHSigner(t, "a"), newSSHSigner(t, "b"), newSSHSigner(t, "x")
	trust := signerSet(2, a, b)
	body, _ := EncodeRecord(testRecord(1, "", trust))

	twice := signBody(t, body, a, a)
	if _, err := VerifyRecord(trust, twice); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("same signer twice: %v", err)
	}
	withStranger := signBody(t, body, a, stranger)
	if _, err := VerifyRecord(trust, withStranger); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("unknown signer counted: %v", err)
	}
	impostor := signBody(t, body, a)
	sig, _ := SignRecord(context.Background(), stranger, body)
	sig.SignerID = "b"
	impostor.Signatures = append(impostor.Signatures, sig)
	if _, err := VerifyRecord(trust, impostor); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("signature under a borrowed id counted: %v", err)
	}
	good := signBody(t, body, stranger, a, a, b)
	if _, err := VerifyRecord(trust, good); err != nil {
		t.Fatal(err)
	}
	approvalSigned := api.SignedRecord{Body: body}
	for _, s := range []api.Signer{a, b} {
		sig, _ := SignApproval(context.Background(), s, body)
		approvalSigned.Signatures = append(approvalSigned.Signatures, sig)
	}
	if _, err := VerifyRecord(trust, approvalSigned); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("approval namespace accepted for a record: %v", err)
	}
	if _, err := VerifyRecord(api.SignerSet{Threshold: 0}, api.SignedRecord{Body: body}); err == nil {
		t.Fatal("empty trust set accepted")
	}
}

func TestVerifyRecordRejectsBadContent(t *testing.T) {
	a := newSSHSigner(t, "a")
	trust := signerSet(1, a)
	r := testRecord(1, "", api.SignerSet{Threshold: 0})
	if _, err := VerifyRecord(trust, signRecord(t, r, a)); err == nil {
		t.Fatal("record with an empty signer set accepted")
	}
	body, _ := EncodeRecord(testRecord(1, "", trust))
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	m["extra"] = true
	extra, _ := json.Marshal(m)
	if _, err := VerifyRecord(trust, signBody(t, extra, a)); err == nil {
		t.Fatal("record with an unknown field accepted")
	}
	if _, err := VerifyRecord(trust, signBody(t, append(body, []byte(" {}")...), a)); err == nil {
		t.Fatal("record with trailing data accepted")
	}
	r = testRecord(1, "", trust)
	r.Format = 2
	if _, err := VerifyRecord(trust, signRecord(t, r, a)); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestVerifyChainEmpty(t *testing.T) {
	if _, err := VerifyChain(api.SignerSet{}, nil, nil); err == nil {
		t.Fatal("empty chain accepted")
	}
}

func TestApprovals(t *testing.T) {
	a, b := newSSHSigner(t, "a"), newCloudSigner(t, "b", api.SignerTypeAzureKV, "PS256")
	trust := signerSet(2, a, b)
	body, _ := json.Marshal(api.Approval{ID: "p1", Decision: api.DecisionApprove, Expires: time.Now().Add(time.Minute)})
	sa := api.SignedApproval{Body: body}
	for _, s := range []api.Signer{a, b} {
		sig, err := SignApproval(context.Background(), s, body)
		if err != nil {
			t.Fatal(err)
		}
		sa.Signatures = append(sa.Signatures, sig)
	}
	ap, err := VerifyApproval(trust, sa)
	if err != nil {
		t.Fatal(err)
	}
	if ap.ID != "p1" || ap.Decision != api.DecisionApprove {
		t.Fatalf("approval %+v", ap)
	}
	one := api.SignedApproval{Body: body, Signatures: sa.Signatures[:1]}
	if _, err := VerifyApproval(trust, one); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("one signature: %v", err)
	}
	rec := api.SignedApproval{Body: body}
	for _, s := range []api.Signer{a, b} {
		sig, _ := SignRecord(context.Background(), s, body)
		rec.Signatures = append(rec.Signatures, sig)
	}
	if _, err := VerifyApproval(trust, rec); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("record namespace accepted for an approval: %v", err)
	}
	badBody, _ := json.Marshal(api.Approval{ID: "p1", Decision: "maybe"})
	bad := api.SignedApproval{Body: badBody}
	for _, s := range []api.Signer{a, b} {
		sig, _ := SignApproval(context.Background(), s, badBody)
		bad.Signatures = append(bad.Signatures, sig)
	}
	if _, err := VerifyApproval(trust, bad); err == nil {
		t.Fatal("unknown decision accepted")
	}
}

func TestEncodeRecordIsPlainJSON(t *testing.T) {
	r := testRecord(1, "", api.SignerSet{Threshold: 1})
	got, err := EncodeRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(r)
	if string(got) != string(want) {
		t.Fatalf("EncodeRecord differs from json.Marshal")
	}
	back, err := DecodeRecord(got)
	if err != nil || back.Cluster != "c1" || back.Generation != 1 {
		t.Fatalf("decode: %v %+v", err, back)
	}
	if BodyHash([]byte("")) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("BodyHash is not lowercase hex SHA-256")
	}
}

func TestVerifyChainMLDSASigners(t *testing.T) {
	a := newMLDSASigner(t, "a", api.SignerTypeMLDSA, "ML-DSA-65", true)
	b := newMLDSASigner(t, "b", api.SignerTypeAWSKMS, "ML_DSA_SHAKE_256", false)
	c := newMLDSASigner(t, "c", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_65", true)
	d := newMLDSASigner(t, "d", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_87", false)
	e := newMLDSASigner(t, "e", api.SignerTypeGCPKMS, "PQ_SIGN_ML_DSA_44", true)
	boot := signerSet(2, a, b, c)
	next := signerSet(2, c, d, e)

	r1 := signRecord(t, testRecord(1, "", boot), a, b)
	r2 := signRecord(t, testRecord(2, BodyHash(r1.Body), next), b, c)
	r3 := signRecord(t, testRecord(3, BodyHash(r2.Body), next), d, e)
	gen := &memGen{}
	got, err := VerifyChain(boot, []api.SignedRecord{r1, r2, r3}, gen)
	if err != nil {
		t.Fatal(err)
	}
	if got.Generation != 3 || gen.g != 3 || len(got.Signers.Keys) != 3 || got.Signers.Keys[1].ID != "d" {
		t.Fatalf("newest %d, store %d, signers %+v", got.Generation, gen.g, got.Signers)
	}

	r3one := signRecord(t, testRecord(3, BodyHash(r2.Body), next), d)
	if _, err = VerifyChain(boot, []api.SignedRecord{r1, r2, r3one}, nil); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("record 3 with one of two signers: %v", err)
	}
	r3old := signRecord(t, testRecord(3, BodyHash(r2.Body), next), a, b)
	if _, err = VerifyChain(boot, []api.SignedRecord{r1, r2, r3old}, nil); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("record 3 signed by the rotated-out signers: %v", err)
	}

	appr, err := SignApproval(context.Background(), c, r2.Body)
	if err != nil {
		t.Fatal(err)
	}
	r2ns := api.SignedRecord{Body: r2.Body, Signatures: []api.Signature{r2.Signatures[0], appr}}
	if _, err := VerifyChain(boot, []api.SignedRecord{r1, r2ns, r3}, nil); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("record 2 with an approval-namespace signature: %v", err)
	}

	tampered := api.SignedRecord{Body: bytes.Replace(r2.Body, []byte(`"c1"`), []byte(`"c2"`), 1), Signatures: r2.Signatures}
	if bytes.Equal(tampered.Body, r2.Body) {
		t.Fatal("tamper did not change the body")
	}
	if _, err := VerifyChain(boot, []api.SignedRecord{r1, tampered}, nil); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("tampered record 2: %v", err)
	}

	if _, err := VerifyChain(next, []api.SignedRecord{r1, r2, r3}, nil); err == nil {
		t.Fatal("chain accepted under the wrong bootstrap set")
	}
}
