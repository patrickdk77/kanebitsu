package app

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/slots/soft"
)

func keygen(t *testing.T, dir, name string) (string, api.SignerKey) {
	t.Helper()
	path := filepath.Join(dir, name+".mldsa")
	r := runCLI(t, Deps{Keyring: realKeyring{}}, "--signer-id", name, "signer", "keygen", "--type", "mldsa", "--out", path)
	if r.code != 0 {
		t.Fatalf("keygen %s: %s", name, r.err)
	}
	var k api.SignerKey
	if err := json.Unmarshal([]byte(r.out), &k); err != nil {
		t.Fatal(err)
	}
	return path, k
}

func validRecord(ss api.SignerSet) api.Record {
	return api.Record{
		Format: api.RecordFormat, Cluster: "prod", Generation: 1, Created: time.Unix(1766300000, 0).UTC(),
		Signers: ss, Nodes: []api.NodeInfo{{Name: "m1"}},
		Keys: []api.KeyEntry{{ID: "k20261221-00000001", State: api.KeyActive, Check: make([]byte, 32), Policy: &api.PolicyNode{
			ID: "r", Slot: &api.SlotEntry{ID: "awskms-0", Type: api.SlotTypeAWSKMS, Params: map[string]string{"keyArn": "arn:aws:kms:us-east-1:111122223333:key/abcd"}, Wrapped: []byte{1}},
		}}},
	}
}

func TestMLDSAKeygenAndPubkey(t *testing.T) {
	dir := isolate(t)
	path := filepath.Join(dir, "alice.mldsa")
	d := Deps{Keyring: realKeyring{}}
	r := runCLI(t, d, "signer", "keygen", "--type", "mldsa", "--out", path)
	if r.code != 0 {
		t.Fatalf("keygen: %s", r.err)
	}
	if m := mode(t, path); m != 0o600 {
		t.Fatalf("key file mode %o", m)
	}
	var gen api.SignerKey
	if jerr := json.Unmarshal([]byte(r.out), &gen); jerr != nil {
		t.Fatal(jerr)
	}
	raw, err := base64.StdEncoding.DecodeString(gen.Public)
	if err != nil || len(raw) != mldsa.MLDSA65().PublicKeySize() {
		t.Fatalf("public key: %d bytes, %v", len(raw), err)
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw); err != nil {
		t.Fatalf("not an ML-DSA-65 public key: %v", err)
	}
	if gen.Type != api.SignerTypeMLDSA || gen.Alg != "ML-DSA-65" || gen.ID != Fingerprint(raw) || gen.KeyARN != "" || gen.KeyName != "" {
		t.Fatalf("keygen printed %+v", gen)
	}
	if pub, err := soft.MLDSAPublicKey(path); err != nil || pub != gen.Public {
		t.Fatalf("soft.MLDSAPublicKey disagrees: %v", err)
	}

	r = runCLI(t, d, "--signer-mldsa-key-file", path, "signer", "pubkey")
	var k api.SignerKey
	if jerr := json.Unmarshal([]byte(r.out), &k); jerr != nil {
		t.Fatal(jerr)
	}
	if r.code != 0 || k != gen {
		t.Fatalf("pubkey: %s %+v, want %+v", r.err, k, gen)
	}
	r = runCLI(t, d, "--signer-mldsa-key-file", path, "--signer-id", "alice", "signer", "pubkey")
	if jerr := json.Unmarshal([]byte(r.out), &k); jerr != nil {
		t.Fatal(jerr)
	}
	if r.code != 0 || k.ID != "alice" || k.Public != gen.Public {
		t.Fatalf("pubkey with id: %s %+v", r.err, k)
	}
	if err := keyring.ValidateSignerSet(api.SignerSet{Threshold: 1, Keys: []api.SignerKey{k}}); err != nil {
		t.Fatalf("keyring refuses the signer key: %v", err)
	}

	before := readTestFile(t, path)
	r = runCLI(t, d, "signer", "keygen", "--type", "mldsa", "--out", path)
	after := readTestFile(t, path)
	if r.code == 0 || string(before) != string(after) {
		t.Fatalf("keygen overwrote %s: %d %s", path, r.code, r.err)
	}
	if ferr := os.WriteFile(filepath.Join(dir, "bad.mldsa"), []byte("not a key"), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	r = runCLI(t, d, "--signer-mldsa-key-file", filepath.Join(dir, "bad.mldsa"), "signer", "pubkey")
	if r.code == 0 || !strings.Contains(r.err, "PEM") {
		t.Fatalf("bad key file: %d %s", r.code, r.err)
	}
}

func TestMLDSARecordsVerify(t *testing.T) {
	dir := isolate(t)
	aliceKey, alice := keygen(t, dir, "alice")
	bobKey, bob := keygen(t, dir, "bob")
	_, carol := keygen(t, dir, "carol")
	ss := api.SignerSet{Threshold: 2, Keys: []api.SignerKey{alice, bob, carol}}
	ssFile := filepath.Join(dir, "signers.json")
	if ferr := os.WriteFile(ssFile, must(json.Marshal(ss)), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	trustSigners(t, ss)

	var mu sync.Mutex
	var chain []api.SignedRecord
	var pushErr error
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == api.AdminPathChain:
			writeJSON(t, w, api.ChainResponse{Chain: chain})
		case r.Method == http.MethodPost && r.URL.Path == api.AdminPathPropose:
			var req api.ProposeRequest
			if jerr := json.NewDecoder(r.Body).Decode(&req); jerr != nil {
				t.Error(jerr)
			}
			if req.Action != api.ProposeInit || req.Signers == nil {
				http.Error(w, "init only", 400)
				return
			}
			rec := validRecord(*req.Signers)
			body, _ := keyring.EncodeRecord(&rec)
			writeJSON(t, w, api.ProposeResponse{Record: rec, Signed: api.SignedRecord{Body: body}})
		case r.Method == http.MethodPost && r.URL.Path == api.AdminPathChain:
			var push api.ChainPush
			if jerr := json.NewDecoder(r.Body).Decode(&push); jerr != nil {
				t.Error(jerr)
			}
			if _, pushErr = keyring.VerifyChain(ss, push.Records, &memGeneration{}); pushErr != nil {
				http.Error(w, pushErr.Error(), http.StatusConflict)
				return
			}
			chain = push.Records
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "not found", 404)
		}
	}))
	defer srv.Close()
	d := Deps{Keyring: realKeyring{}}
	next := filepath.Join(dir, "next.json")

	r := runCLI(t, d, "--master", srv.URL, "--signer-mldsa-key-file", aliceKey, "--signer-id", "alice",
		"init", "--policy", "awskms:arn:aws:kms:us-east-1:111122223333:key/abcd", "--signers", ssFile, "--out", next)
	if r.code != 0 || !strings.Contains(r.out, "1 of 2 signatures") {
		t.Fatalf("init --out: %d %s %s", r.code, r.out, r.err)
	}
	sr, _ := readSigned(next)
	if _, err := keyring.VerifyRecord(api.SignerSet{Threshold: 1, Keys: []api.SignerKey{alice}}, sr); err != nil {
		t.Fatalf("alice's signature: %v", err)
	}
	if _, err := keyring.VerifyRecord(ss, sr); err == nil {
		t.Fatal("one signature met a threshold of 2")
	}
	r = runCLI(t, d, "--master", srv.URL, "--signer-mldsa-key-file", aliceKey, "--signer-id", "alice", "record", "push", next)
	if r.code == 0 || !strings.Contains(r.err, "1 of 2") {
		t.Fatalf("push at 1 of 2: %d %s", r.code, r.err)
	}

	r = runCLI(t, d, "--signer-mldsa-key-file", bobKey, "--signer-id", "bob", "record", "sign", next)
	if r.code != 0 {
		t.Fatalf("record sign: %s", r.err)
	}
	sr, _ = readSigned(next)
	rec, err := keyring.VerifyRecord(ss, sr)
	if err != nil || rec.Generation != 1 {
		t.Fatalf("keyring.VerifyRecord: %v", err)
	}

	r = runCLI(t, d, "--master", srv.URL, "--signer-mldsa-key-file", bobKey, "--signer-id", "bob", "record", "push", next)
	if r.code != 0 || len(chain) != 1 || pushErr != nil {
		t.Fatalf("push: %d %s %v", r.code, r.err, pushErr)
	}
	if _, err := keyring.VerifyChain(ss, chain, nil); err != nil {
		t.Fatalf("keyring.VerifyChain: %v", err)
	}
	r = runCLI(t, d, "--master", srv.URL, "--bootstrap-signers", ssFile, "record", "verify")
	if r.code != 0 || !strings.Contains(r.out, "chain ok: 1 records") {
		t.Fatalf("record verify: %d %s %s", r.code, r.out, r.err)
	}

	sr.Signatures[0].Sig[10] ^= 1
	if _, err := keyring.VerifyRecord(ss, sr); err == nil {
		t.Fatal("a changed ML-DSA signature verified")
	}
	swapped := api.SignedRecord{Body: sr.Body, Signatures: []api.Signature{{SignerID: "carol", Sig: sr.Signatures[1].Sig}}}
	if _, err := keyring.VerifyRecord(api.SignerSet{Threshold: 1, Keys: []api.SignerKey{carol}}, swapped); err == nil {
		t.Fatal("bob's signature verified as carol")
	}
}
