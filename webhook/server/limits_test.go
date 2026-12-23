package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

func TestChallengeFloodKeepsUnlocksWorking(t *testing.T) {
	e := newEnv(t, nil)
	for i := range 10001 {
		rr := httptest.NewRecorder()
		e.srv.handleChallenge(rr, httptest.NewRequestWithContext(t.Context(), http.MethodPost, api.WebhookPathChallenge, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("challenge %d: %d %s", i+1, rr.Code, rr.Body.String())
		}
	}
	got, err := e.slot(fakeAttester{node: "m1"}, nil).Unwrap(context.Background(), e.req(tangslot.AttestTPM), e.wrap(tangslot.AttestTPM, secret), nil)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("unwrap after a challenge flood: %v", err)
	}
}

func TestNonceTampered(t *testing.T) {
	e := newEnv(t, nil)
	other := newEnv(t, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	foreign := func() []byte {
		resp, err := doRequest(t, other.client, http.MethodPost, other.ts.URL+api.WebhookPathChallenge, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer closeBody(t, resp)
		var cr api.ChallengeResponse
		if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
			t.Fatal(err)
		}
		return cr.Nonce
	}()
	for name, edit := range map[string]func([]byte) []byte{
		"random part":  func(n []byte) []byte { n[0] ^= 1; return n },
		"later expiry": func(n []byte) []byte { n[nonceRandom+2]++; return n },
		"mac":          func(n []byte) []byte { n[len(n)-1] ^= 1; return n },
		"other server": func([]byte) []byte { return foreign },
	} {
		rt := rtFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.Path, "/rec/") {
				n, err := base64.StdEncoding.DecodeString(r.Header.Get(api.WebhookHeaderNonce))
				if err != nil {
					return nil, err
				}
				r = r.Clone(r.Context())
				r.Header.Set(api.WebhookHeaderNonce, base64.StdEncoding.EncodeToString(edit(n)))
			}
			return http.DefaultTransport.RoundTrip(r)
		})
		_, err := e.slot(fakeAttester{node: "m1"}, rt).Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil)
		if !errors.Is(err, api.ErrDenied) {
			t.Errorf("%s: got %v, want ErrDenied", name, err)
		}
	}
}

func (e *env) fillPending(n int, info api.PendingUnlock) []string {
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	ids := make([]string, 0, n)
	for i := range n {
		id := fmt.Sprintf("fill-%s-%t-%d", info.Context.Node, info.Attested, i)
		q := info
		q.ID = id
		e.srv.pending[id] = &pending{info: q, decision: make(chan string, 1), signers: map[string]api.SignerKey{}}
		ids = append(ids, id)
	}
	return ids
}

func (e *env) dropPending(ids []string) {
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	for _, id := range ids {
		delete(e.srv.pending, id)
	}
}

func TestPendingCaps(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, func(o *Options) { o.RequireAttest = false })
	unwrap := func(att api.Attester, attest string) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := e.slot(att, nil).Unwrap(ctx, e.req(attest), e.wrap(attest, secret), nil)
		return err
	}

	fill := e.fillPending(maxPending/2, api.PendingUnlock{})
	if err := unwrap(nil, tangslot.AttestNone); !errors.Is(err, api.ErrUnavailable) || !strings.Contains(err.Error(), "too many unattested pending requests") {
		t.Fatalf("unattested request with %d unattested entries pending: %v", maxPending/2, err)
	}
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	if !p.Attested {
		t.Fatalf("pending entry %+v, want the attested request", p)
	}
	if code, msg := e.approve(signedApproval(p, api.DecisionDeny, e.clock.Now().Add(time.Minute), "alice", "bob")); code != http.StatusOK {
		t.Fatalf("deny: %d %s", code, msg)
	}
	if r := <-res; !errors.Is(r.err, api.ErrDenied) {
		t.Fatalf("attested request next to full unattested room: %v", r.err)
	}
	e.dropPending(fill)

	fill = e.fillPending(maxPendingNode, api.PendingUnlock{Attested: true, Context: api.UnlockContext{Cluster: "c1", Node: "m1"}})
	other := e.fillPending(maxPendingNode, api.PendingUnlock{Attested: true, Context: api.UnlockContext{Cluster: "c1", Node: "m2"}})
	if err := unwrap(fakeAttester{node: "m1"}, tangslot.AttestTPM); !errors.Is(err, api.ErrUnavailable) || !strings.Contains(err.Error(), `too many pending requests for node "m1"`) {
		t.Fatalf("attested request with %d entries of its node pending: %v", maxPendingNode, err)
	}
	e.dropPending(fill)
	e.dropPending(other)
	if len(pend) != 0 {
		t.Fatalf("%d refused requests reached the pending list", len(pend))
	}
}

func countLines(t *testing.T, root *os.Root, name string) int {
	t.Helper()
	b, err := root.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Count(b, []byte("\n"))
}

func TestNotifyPool(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "notify.sh")
	started := filepath.Join(dir, "started")
	gate := filepath.Join(dir, "gate")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho x >> \"$1\"\nwhile [ ! -e \"$2\" ]; do sleep 0.05; done\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := openTestRoot(t, dir)
	var lb *logBuf
	e := newEnv(t, func(o *Options) {
		o.AutoApprove = false
		o.Hold = time.Minute
		o.Notify = []string{"/bin/sh", script, started, gate}
		lb = captureLog(t, o)
	})
	const extra = 3
	total := notifyWorkers + notifyQueue + extra
	ran := make(chan string, total)
	e.srv.onNotify = func(id string, err error) { ran <- id }
	queued := make(chan struct{}, total)
	e.srv.onPending = func(api.PendingUnlock) { queued <- struct{}{} }
	ctx, cancel := context.WithCancel(context.Background())
	var held sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		held.Wait()
	})
	hold := func(from, to int) {
		for i := from; i < to; i++ {
			held.Go(func() {
				if _, herr := e.srv.hold(ctx, api.PendingUnlock{Attested: true, Context: api.UnlockContext{Cluster: "c1", Node: fmt.Sprintf("n%d", i)}}); herr != nil && ctx.Err() == nil {
					t.Error(herr)
				}
			})
		}
		for i := from; i < to; i++ {
			<-queued
		}
	}

	hold(0, notifyWorkers)
	deadline := time.Now().Add(10 * time.Second)
	for countLines(t, root, "started") < notifyWorkers && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	hold(notifyWorkers, total)
	time.Sleep(300 * time.Millisecond)
	if n := countLines(t, root, "started"); n != notifyWorkers {
		t.Errorf("%d notify commands ran at once, want %d", n, notifyWorkers)
	}
	if n := strings.Count(lb.String(), "notify queue full"); n != extra {
		t.Errorf("%d notify commands dropped and logged, want %d", n, extra)
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	timeout := time.After(30 * time.Second)
	for i := range notifyWorkers + notifyQueue {
		select {
		case <-ran:
		case <-timeout:
			t.Fatalf("only %d notify commands finished", i)
		}
	}
}
