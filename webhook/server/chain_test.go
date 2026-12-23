package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func captureLog(t *testing.T, o *Options) *logBuf {
	lb := &logBuf{}
	o.Logger = slog.New(slog.NewTextHandler(io.MultiWriter(t.Output(), lb), nil))
	return lb
}

func withCluster(t *testing.T, c []api.SignedRecord, cluster string) []api.SignedRecord {
	t.Helper()
	out := make([]api.SignedRecord, len(c))
	for i, sr := range c {
		var r api.Record
		if err := json.Unmarshal(sr.Body, &r); err != nil {
			t.Fatal(err)
		}
		r.Cluster = cluster
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = api.SignedRecord{Body: b}
	}
	return out
}

var otherNodes = []api.NodeInfo{{Name: "m1", TPMWrapPub: "wrap-m1", TPMAKPub: "ak-m1"}, {Name: "evil", TPMWrapPub: "wrap-evil", TPMAKPub: "ak-evil"}}

func TestRefreshRefusesFork(t *testing.T) {
	var lb *logBuf
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	path := filepath.Join(dir, "generation")
	e := newEnv(t, func(o *Options) {
		lb = captureLog(t, o)
		o.Generation = NewGenerationFile(path)
	})
	real := chainOf(t, 3)
	if rec, err := e.srv.Refresh(context.Background()); err != nil || rec.Generation != 3 {
		t.Fatalf("refresh: %v %v", rec, err)
	}
	want := "3 " + keyring.BodyHash(real[2].Body) + "\n"
	if b, rerr := root.ReadFile("generation"); rerr != nil || string(b) != want {
		t.Fatalf("generation file %q %v, want %q", b, rerr, want)
	}

	forks := map[string][]api.SignedRecord{
		"same length":       append(chainOf(t, 2), chainWith(t, 3, signers, otherNodes)[2]),
		"longer":            append(append(chainOf(t, 2), chainWith(t, 3, signers, otherNodes)[2:]...), chainWith(t, 5, signers, otherNodes)[3:]...),
		"diverges at start": chainWith(t, 6, signers, otherNodes),
	}
	for name, fork := range forks {
		e.chain.set([][]api.SignedRecord{fork}, nil)
		rec, err := e.srv.Refresh(context.Background())
		if err != nil || rec.Generation != 3 || len(rec.Nodes) != 1 {
			t.Fatalf("%s: fork replaced the record: %+v %v", name, rec, err)
		}
		if b, rerr := root.ReadFile("generation"); rerr != nil || string(b) != want {
			t.Fatalf("%s: generation file %q %v, want %q", name, b, rerr, want)
		}
	}
	if !strings.Contains(lb.String(), "level=ERROR") || !strings.Contains(lb.String(), errFork.Error()) {
		t.Fatalf("fork not logged at error level:\n%s", lb.String())
	}

	again := newEnv(t, func(o *Options) { o.Generation = NewGenerationFile(path) })
	again.chain.set([][]api.SignedRecord{forks["longer"]}, nil)
	if rec, err := again.srv.Refresh(context.Background()); err == nil {
		t.Fatalf("a restarted webhook took a fork: %+v", rec)
	}
	ext := append(chainOf(t, 3), chainWith(t, 4, signers, otherNodes)[3])
	again.chain.set([][]api.SignedRecord{forks["longer"], ext}, nil)
	if rec, err := again.srv.Refresh(context.Background()); err != nil || rec.Generation != 4 || len(rec.Nodes) != 2 {
		t.Fatalf("chain that extends the verified record: %+v %v", rec, err)
	}
	if b, rerr := root.ReadFile("generation"); rerr != nil || string(b) != "4 "+keyring.BodyHash(ext[3].Body)+"\n" {
		t.Fatalf("generation file after the extension %q %v", b, rerr)
	}
}

func TestGenerationFileAdoptsOldFormat(t *testing.T) {
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	path := filepath.Join(dir, "generation")
	if err := os.WriteFile(path, []byte("3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := NewGenerationFile(path)
	if gen, hash, err := g.Load(); err != nil || gen != 3 || hash != "" {
		t.Fatalf("old file: %d %q %v", gen, hash, err)
	}
	e := newEnv(t, func(o *Options) { o.Generation = g })
	e.chain.set([][]api.SignedRecord{chainOf(t, 3)}, nil)
	if rec, err := e.srv.Refresh(context.Background()); err != nil || rec.Generation != 3 {
		t.Fatalf("refresh over an old file: %+v %v", rec, err)
	}
	if b, rerr := root.ReadFile("generation"); rerr != nil || string(b) != "3 "+keyring.BodyHash(chainOf(t, 3)[2].Body)+"\n" {
		t.Fatalf("hash not written on first verify: %q %v", b, rerr)
	}
	e.chain.set([][]api.SignedRecord{chainWith(t, 3, signers, otherNodes)}, nil)
	if rec, _ := e.srv.Refresh(context.Background()); len(rec.Nodes) != 1 {
		t.Fatalf("fork taken after the hash was adopted: %+v", rec)
	}
	if err := g.Store(2, keyring.BodyHash([]byte("x"))); !errors.Is(err, api.ErrRollback) {
		t.Fatalf("Store(2) after 3: %v", err)
	}
	for _, bad := range []string{"", "x\n", "3 nothex\n", "3 " + strings.Repeat("AB", 32) + "\n", "3 aa bb\n"} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := g.Load(); err == nil {
			t.Errorf("generation file %q accepted", bad)
		}
	}
}

func TestRefreshRefusesOtherCluster(t *testing.T) {
	e := newEnv(t, nil)
	e.chain.set([][]api.SignedRecord{withCluster(t, chainOf(t, 5), "c2")}, nil)
	if rec, err := e.srv.Refresh(context.Background()); err == nil {
		t.Fatalf("chain of cluster c2 accepted: %+v", rec)
	}
	if g, h, _ := e.gen.Load(); g != 0 || h != "" {
		t.Fatalf("other cluster's chain moved the generation store to %d %q", g, h)
	}
	mixed := append(withCluster(t, chainOf(t, 2), "c2"), chainOf(t, 3)[2])
	e.chain.set([][]api.SignedRecord{mixed}, nil)
	if rec, err := e.srv.Refresh(context.Background()); err == nil {
		t.Fatalf("chain with records of cluster c2 accepted: %+v", rec)
	}
	if g, _, _ := e.gen.Load(); g != 0 {
		t.Fatalf("mixed chain moved the generation store to %d", g)
	}
	e.chain.set([][]api.SignedRecord{chainOf(t, 3)}, nil)
	if rec, err := e.srv.Refresh(context.Background()); err != nil || rec.Generation != 3 {
		t.Fatalf("own chain: %+v %v", rec, err)
	}
	e.chain.set([][]api.SignedRecord{withCluster(t, chainOf(t, 9), "c2")}, nil)
	if rec, err := e.srv.Refresh(context.Background()); err != nil || rec.Generation != 3 || rec.Cluster != "c1" {
		t.Fatalf("longer chain of cluster c2 replaced the record: %+v %v", rec, err)
	}
	if g, _, _ := e.gen.Load(); g != 3 {
		t.Fatalf("generation store holds %d, want 3", g)
	}
}

type countingChain struct {
	*staticChain
	mu      sync.Mutex
	calls   int
	gate    chan struct{}
	entered chan struct{}
}

func (c *countingChain) Chains(ctx context.Context) ([][]api.SignedRecord, error) {
	c.mu.Lock()
	c.calls++
	first := c.calls == 1
	c.mu.Unlock()
	if first && c.gate != nil {
		close(c.entered)
		<-c.gate
	}
	return c.staticChain.Chains(ctx)
}

func (c *countingChain) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func TestRecordCachedBetweenRequests(t *testing.T) {
	e := newEnv(t, nil)
	cc := &countingChain{staticChain: e.chain}
	e.srv.opts.Chain = cc
	w := e.wrap(tangslot.AttestTPM, secret)
	unwrap := func(node string) error {
		t.Helper()
		_, err := e.slot(fakeAttester{node: node}, nil).Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil)
		return err
	}
	for i := range 3 {
		if err := unwrap("m1"); err != nil {
			t.Fatalf("unwrap %d: %v", i, err)
		}
	}
	if n := cc.count(); n != 1 {
		t.Fatalf("3 unwraps within %v fetched the chain %d times, want 1", recordMaxAge, n)
	}
	if err := unwrap("m9"); !errors.Is(err, api.ErrDenied) {
		t.Fatalf("unknown node: %v", err)
	}
	if n := cc.count(); n != 2 {
		t.Fatalf("a refused attestation fetched the chain %d times in all, want 2", n)
	}
	e.clock.Add(recordMaxAge)
	if err := unwrap("m1"); err != nil {
		t.Fatal(err)
	}
	if n := cc.count(); n != 3 {
		t.Fatalf("unwrap after %v fetched the chain %d times in all, want 3", recordMaxAge, n)
	}
	two := []api.NodeInfo{testNodes[0], {Name: "m2", TPMWrapPub: "wrap-m2", TPMAKPub: "ak-m2"}}
	e.chain.set([][]api.SignedRecord{append(chainOf(t, 3), chainWith(t, 4, signers, two)[3])}, nil)
	if err := unwrap("m2"); err != nil {
		t.Fatalf("node added by a newer record: %v", err)
	}
	if n := cc.count(); n != 4 {
		t.Fatalf("new node fetched the chain %d times in all, want 4", n)
	}
}

func TestRefreshCoalesces(t *testing.T) {
	e := newEnv(t, nil)
	cc := &countingChain{staticChain: e.chain, gate: make(chan struct{}), entered: make(chan struct{})}
	e.srv.opts.Chain = cc
	const callers = 8
	var started, done sync.WaitGroup
	started.Add(callers)
	errs := make(chan error, callers)
	for range callers {
		done.Go(func() {
			started.Done()
			rec, err := e.srv.Refresh(context.Background())
			if err == nil && rec.Generation != 3 {
				err = errors.New("wrong record")
			}
			errs <- err
		})
	}
	started.Wait()
	<-cc.entered
	time.Sleep(200 * time.Millisecond)
	close(cc.gate)
	done.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := cc.count(); n > 2 {
		t.Fatalf("%d concurrent refreshes fetched the chain %d times, want at most 2", callers, n)
	}
}
