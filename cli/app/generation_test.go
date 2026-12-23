package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patrickdk77/kanebitsu/api"
)

func nextRecord(t *testing.T, prev api.SignedRecord, by ...admin) api.SignedRecord {
	t.Helper()
	var r api.Record
	if err := json.Unmarshal(prev.Body, &r); err != nil {
		t.Fatal(err)
	}
	r.Parent = fakeKeyring{}.BodyHash(prev.Body)
	r.Generation++
	return signedRecord(t, r, by...)
}

func (f *fakePlugin) setChain(chain ...api.SignedRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chain = chain
}

func TestRecordVerifyKeepsGenerations(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	bootstrap := writeSignerSet(t, ss)
	g1 := genesis(t, ss, alice)
	g2 := nextRecord(t, g1, alice)
	g3 := nextRecord(t, g2, alice)
	master := newFakePlugin(t, "m1", ss, g1, g2)
	verify := func(url string, extra ...string) result {
		return runCLI(t, Deps{}, append(append([]string{"--master", url}, extra...), "record", "verify")...)
	}
	dir := filepath.Join(filepath.Dir(DefaultConfigPath()), "generations")
	stored := func(name string) string {
		t.Helper()
		return string(readTestFile(t, filepath.Join(dir, name)))
	}

	if r := verify(master.url, "--bootstrap-signers", bootstrap); r.code != 0 || !strings.Contains(r.out, "generation 2") {
		t.Fatalf("verify: %d %s %s", r.code, r.out, r.err)
	}
	if got := stored("prod"); got != genLine(2, g2) {
		t.Fatalf("generation file holds %q after generation 2", got)
	}

	master.setChain(g1)
	for _, extra := range [][]string{{"--bootstrap-signers", bootstrap}, nil} {
		r := verify(master.url, extra...)
		if r.code == 0 || strings.Contains(r.out, "chain ok") ||
			!strings.Contains(r.err, "the chain of cluster prod ends at generation 1, but generation 2 was verified on this machine before ("+filepath.Join(dir, "prod")+"): refusing the older chain") {
			t.Fatalf("older chain %v: %d %s %s", extra, r.code, r.out, r.err)
		}
	}
	if got := stored("prod"); got != genLine(2, g2) {
		t.Fatalf("a refused chain changed the generation file to %q", got)
	}

	master.setChain(g1, g2, g3)
	if r := verify(master.url, "--bootstrap-signers", bootstrap); r.code != 0 || !strings.Contains(r.out, "generation 3") {
		t.Fatalf("newer chain: %d %s %s", r.code, r.out, r.err)
	}
	if got := stored("prod"); got != genLine(3, g3) {
		t.Fatalf("generation file holds %q after generation 3", got)
	}

	devRec := genesisRecord(t, ss)
	devRec.Cluster = "dev"
	devG1 := signedRecord(t, devRec, alice)
	dev := newFakePlugin(t, "d1", ss, devG1)
	if r := verify(dev.url, "--bootstrap-signers", bootstrap); r.code != 0 || !strings.Contains(r.out, "cluster dev, generation 1") {
		t.Fatalf("another cluster at generation 1: %d %s %s", r.code, r.out, r.err)
	}
	if dv, pv := stored("dev"), stored("prod"); dv != genLine(1, devG1) || pv != genLine(3, g3) {
		t.Fatalf("generation files dev %q prod %q", dv, pv)
	}
	master.setChain(g1, g2)
	if r := verify(master.url, "--bootstrap-signers", bootstrap); r.code == 0 || !strings.Contains(r.err, "ends at generation 2, but generation 3 was verified") {
		t.Fatalf("prod after dev: %d %s %s", r.code, r.out, r.err)
	}

	odd := genesisRecord(t, ss)
	odd.Cluster = "../Prod/x"
	oddG1 := signedRecord(t, odd, alice)
	oddMaster := newFakePlugin(t, "o1", ss, oddG1)
	if r := verify(oddMaster.url, "--bootstrap-signers", bootstrap); r.code != 0 {
		t.Fatalf("cluster with a path in its name: %d %s %s", r.code, r.out, r.err)
	}
	if got := stored("%2E.%2F%50rod%2Fx"); got != genLine(1, oddG1) {
		t.Fatalf("escaped generation file holds %q", got)
	}
	entries, _ := os.ReadDir(filepath.Dir(dir))
	if len(entries) != 2 || entries[0].Name() != "cli.yaml" || entries[1].Name() != "generations" {
		t.Fatalf("config dir holds %v", entries)
	}

	other := filepath.Join(t.TempDir(), "other")
	if ferr := os.Mkdir(other, 0o700); ferr != nil {
		t.Fatal(ferr)
	}
	if ferr := os.WriteFile(filepath.Join(other, "cli.yaml"), nil, 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	master.setChain(g1)
	if r := verify(master.url, "--config", filepath.Join(other, "cli.yaml"), "--bootstrap-signers", bootstrap); r.code != 0 {
		t.Fatalf("another config dir: %d %s %s", r.code, r.out, r.err)
	}
	if b := readTestFile(t, filepath.Join(other, "generations", "prod")); string(b) != genLine(1, g1) {
		t.Fatalf("generation file next to --config: %q", b)
	}
}

func genLine(gen uint64, sr api.SignedRecord) string {
	return fmt.Sprintf("%d %s\n", gen, fakeKeyring{}.BodyHash(sr.Body))
}

func forkOf(t *testing.T, prev api.SignedRecord, by ...admin) api.SignedRecord {
	t.Helper()
	var r api.Record
	if err := json.Unmarshal(prev.Body, &r); err != nil {
		t.Fatal(err)
	}
	r.Parent = fakeKeyring{}.BodyHash(prev.Body)
	r.Generation++
	r.Nodes = r.Nodes[:len(r.Nodes)-1]
	return signedRecord(t, r, by...)
}

func TestGenerationFileRefusesForks(t *testing.T) {
	isolate(t)
	alice := newAdmin(t, "alice")
	ss := signerSet(1, alice)
	trustSigners(t, ss)
	g1 := genesis(t, ss, alice)
	g2 := nextRecord(t, g1, alice)
	g3 := nextRecord(t, g2, alice)
	f2 := forkOf(t, g1, alice)
	f3 := nextRecord(t, f2, alice)
	master := newFakePlugin(t, "m1", ss, g1, g2)
	path := filepath.Join(filepath.Dir(DefaultConfigPath()), "generations", "prod")
	stored := func() string {
		t.Helper()
		return string(readTestFile(t, path))
	}
	verify := func() result { return runCLI(t, Deps{}, "--master", master.url, "record", "verify") }
	forkedAt := func(gen int) string {
		return fmt.Sprintf("the chain of cluster prod holds another record at generation %d than the one verified on this machine before (%s): refusing the forked chain", gen, path)
	}
	forked := forkedAt(2)

	if r := verify(); r.code != 0 {
		t.Fatalf("verify: %d %s", r.code, r.err)
	}
	for _, tc := range []struct {
		name  string
		chain []api.SignedRecord
	}{
		{"a fork of the same length", []api.SignedRecord{g1, f2}},
		{"a longer fork", []api.SignedRecord{g1, f2, f3}},
	} {
		master.setChain(tc.chain...)
		if r := verify(); r.code == 0 || !strings.Contains(r.err, forked) {
			t.Fatalf("%s: %d %q %s", tc.name, r.code, r.out, r.err)
		}
	}
	if stored() != genLine(2, g2) {
		t.Fatalf("file %q after the refused forks, want %q", stored(), genLine(2, g2))
	}

	master.setChain(g1, f2, f3)
	r := runCLI(t, Deps{}, "--master", master.url, "--signer-ssh-key-file", alice.keyFile, "--signer-id", "alice", "node", "remove", "m1")
	if r.code == 0 || !strings.Contains(r.err, forked) || len(master.proposals) != 0 {
		t.Fatalf("proposal on a fork: %d %s, %d proposals", r.code, r.err, len(master.proposals))
	}

	master.setChain(g1, g2, g3)
	if r := verify(); r.code != 0 || stored() != genLine(3, g3) {
		t.Fatalf("the chain grows: %d %s, file %q", r.code, r.err, stored())
	}

	if err := os.WriteFile(path, []byte("2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := verify(); r.code != 0 || stored() != genLine(3, g3) {
		t.Fatalf("a file without a hash: %d %s, file %q", r.code, r.err, stored())
	}
	master.setChain(g1, f2, f3)
	if r := verify(); r.code == 0 || !strings.Contains(r.err, forkedAt(3)) {
		t.Fatalf("a fork after adopting a file without a hash: %d %s", r.code, r.err)
	}
	for _, bad := range []string{"", "x\n", "3 nothex\n", "3 " + strings.Repeat("a", 64) + " more\n"} {
		if ferr := os.WriteFile(path, []byte(bad), 0o600); ferr != nil {
			t.Fatal(ferr)
		}
		if r := verify(); r.code == 0 || !strings.Contains(r.err, "generation file") {
			t.Errorf("file %q: %d %s", bad, r.code, r.err)
		}
	}
}

func TestGenerationFileNames(t *testing.T) {
	seen := map[string]string{}
	for _, c := range []struct{ cluster, want string }{
		{"prod", "prod"},
		{"eu-west_1.a", "eu-west_1.a"},
		{"..", "%2E."},
		{".hidden", "%2Ehidden"},
		{"a/b", "a%2Fb"},
		{"a%2Fb", "a%252%46b"},
		{"Prod", "%50rod"},
		{"prod ", "prod%20"},
	} {
		cluster, want := c.cluster, c.want
		got := generationFileName(cluster)
		if got != want {
			t.Errorf("%q: %q, want %q", cluster, got, want)
		}
		if strings.ContainsRune(got, '/') || got == "." || got == ".." {
			t.Errorf("%q: %q is not a plain file name", cluster, got)
		}
		if prev, dup := seen[got]; dup {
			t.Errorf("%q and %q share %q", prev, cluster, got)
		}
		seen[got] = cluster
	}
}
