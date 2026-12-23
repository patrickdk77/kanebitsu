package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

func mustBytes(t *testing.T, got []byte, err error, want string) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func wantCalls(t *testing.T, e *env, exchange, apiCalls int) {
	t.Helper()
	gx, ga := e.calls()
	if gx != exchange || ga != apiCalls {
		t.Fatalf("calls: exchange=%d api=%d, want exchange=%d api=%d", gx, ga, exchange, apiCalls)
	}
}

func forEachCloud(t *testing.T, f func(t *testing.T, cc cloudCase)) {
	for _, cc := range cloudCases() {
		t.Run(cc.name, func(t *testing.T) { f(t, cc) })
	}
}

func TestReloadPeerValueFirst(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.a.apply(Update{
			Entries: []Entry{{
				Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
				Value: []byte("from-peer"), VersionID: cc.version("v2"), ObservedAt: t0,
			}},
			Decisions: []Decision{e.peerDecision(cc.pod("u0"), cc.ref, t0)},
		})
		got, err := e.a.Reload(context.Background(), cc.pod("u1"), cc.ref, []byte("old"), 5, time.Time{})
		mustBytes(t, got, err, "from-peer")
		wantCalls(t, e, 0, 0)
	})
}

func TestReloadPeerValueNeedsLiveDecision(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		ctx := context.Background()
		e := newEnv(t, nil)
		peer := func(id, value string, observedAt time.Time) {
			e.a.apply(Update{Entries: []Entry{{
				Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
				Value: []byte(value), VersionID: cc.version(id), ObservedAt: observedAt,
			}}})
		}
		setFetchErr := func(err error) {
			e.cloud.mu.Lock()
			e.cloud.fetchErr = err
			e.cloud.mu.Unlock()
		}
		pod := cc.pod("u1")
		e.cloud.put("db", "v1", "one")
		got, err := e.a.Mount(ctx, pod, cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 1)

		e.clock.Advance(time.Minute)
		e.cloud.put("db", "v2", "two")
		peer("v2", "two", e.clock.Now())
		got, err = e.a.Reload(ctx, pod, cc.ref, []byte("one"), 1, t0)
		mustBytes(t, got, err, "two")
		wantCalls(t, e, 1, 1)

		noIdent := cc.dropIdent(cc.pod("u4"))
		p, _ := e.a.provider(cc.ref.Provider)
		if _, perr := p.Principal(noIdent); perr != nil {
			got, err = e.a.Reload(ctx, noIdent, cc.ref, []byte("one"), 1, t0)
			if !errors.Is(err, cc.noIdentErr) || got != nil {
				t.Fatalf("pod without an identity: got %q, %v", got, err)
			}
			wantCalls(t, e, 1, 1)
		}

		other := cc.otherIdent(cc.pod("u2"))
		got, err = e.a.Reload(ctx, other, cc.ref, []byte("one"), 1, t0)
		mustBytes(t, got, err, "two")
		wantCalls(t, e, 2, 2)
		e.clock.Advance(time.Second)
		peer("v3", "three", e.clock.Now())
		got, err = e.a.Reload(ctx, other, cc.ref, []byte("two"), 1, t0)
		mustBytes(t, got, err, "three")
		wantCalls(t, e, 2, 2)

		setFetchErr(errors.New("fake: access denied"))
		e.clock.Advance(4 * time.Minute)
		peer("v4", "four", e.clock.Now())
		for i := range 2 {
			got, err = e.a.Reload(ctx, pod, cc.ref, []byte("three"), 1, t0)
			if err == nil || string(got) == "four" {
				t.Fatalf("reload %d after AllowTTL without access: got %q, %v", i, got, err)
			}
		}
		wantCalls(t, e, 2, 4)
		if ent := e.entry(cc.key); string(ent.Value) != "four" {
			t.Fatalf("failed fetch changed the entry: %+v", ent)
		}

		setFetchErr(nil)
		e.cloud.put("db", "v4", "four")
		e.clock.Advance(time.Second)
		peer("v5", "five", e.clock.Now().Add(time.Second))
		if ent := e.entry(cc.key); ent.ObservedAt.After(e.clock.Now()) {
			t.Fatalf("peer entry stamped ahead of the local clock kept observedAt %v, now %v", ent.ObservedAt, e.clock.Now())
		}
		got, err = e.a.Reload(ctx, pod, cc.ref, []byte("three"), 1, t0)
		mustBytes(t, got, err, "five")
		wantCalls(t, e, 2, 5)

		e.clock.Advance(4 * time.Minute)
		peer("v6", "six", e.clock.Now())
		got, err = e.a.Reload(ctx, cc.pod("u3"), cc.ref, []byte("five"), 1, t0)
		mustBytes(t, got, err, "six")
		wantCalls(t, e, 2, 5)
	})
}

func TestReloadAttemptOneReturnsCurrent(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		got, err := e.a.Mount(context.Background(), cc.pod("u1"), cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 1)
		e.cloud.put("db", "v2", "two")
		e.clock.Advance(time.Hour)
		for _, attempt := range []int{0, 1} {
			got, err = e.a.Reload(context.Background(), cc.pod("u1"), cc.ref, []byte("one"), attempt, t0.Add(time.Minute))
			mustBytes(t, got, err, "one")
		}
		wantCalls(t, e, 1, 1)
	})
}

func TestReloadConfirmedAfterPreviousRead(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		pod := cc.pod("u1")
		if _, err := e.a.Mount(context.Background(), pod, cc.ref); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(10 * time.Second)

		got, err := e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 2, t0.Add(-time.Second))
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 1)

		got, err = e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 2, t0.Add(5*time.Second))
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 2)
		ent := e.entry(cc.key)
		now := t0.Add(10 * time.Second)
		if !ent.ConfirmedAt.Equal(now) || !ent.LimitUntil.Equal(now.Add(time.Minute)) || ent.Pending {
			t.Fatalf("entry after unchanged check: %+v", ent)
		}
	})
}

func TestReloadLimitWindow(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		pod := cc.pod("u1")
		if _, err := e.a.Mount(context.Background(), pod, cc.ref); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(time.Second)
		t1 := e.clock.Now()
		if _, err := e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 2, t1); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 1, 2)

		e.clock.Advance(30 * time.Second)
		got, err := e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 3, t1.Add(time.Second))
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 2)

		e.clock.Advance(31 * time.Second)
		got, err = e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 4, t1.Add(time.Second))
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 3)
	})
}

func TestReloadVersionChangeFetchesAndBroadcasts(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		pki := newPKI(t, "ca")
		addr, updates := capturePeer(t, pki)
		e.withPeerClient(pki, addr)

		e.cloud.put("db", "v1", "one")
		pod := cc.pod("u1")
		if _, err := e.a.Mount(context.Background(), pod, cc.ref); err != nil {
			t.Fatal(err)
		}
		e.a.sending.Wait()
		drain(updates)

		e.cloud.put("db", "v2", "two")
		e.clock.Advance(2 * time.Second)
		now := e.clock.Now()
		got, err := e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 2, t0.Add(time.Second))
		mustBytes(t, got, err, "two")
		wantCalls(t, e, 1, 1+cc.changeCalls)

		ent := e.entry(cc.key)
		if string(ent.Value) != "two" || ent.VersionID != cc.version("v2") || !ent.ObservedAt.Equal(now) ||
			!ent.ConfirmedAt.Equal(now) || ent.Pending || !ent.LimitUntil.Equal(now.Add(time.Minute)) {
			t.Fatalf("entry after version change: %+v", ent)
		}

		e.a.sending.Wait()
		us := drain(updates)
		if len(us) != 1 || len(us[0].Entries) != 1 || string(us[0].Entries[0].Value) != "two" || len(us[0].Decisions) != 1 {
			t.Fatalf("broadcast after version change: %+v", us)
		}

		got, err = e.a.Reload(context.Background(), cc.pod("u2"), cc.ref, []byte("one"), 1, time.Time{})
		mustBytes(t, got, err, "two")
		wantCalls(t, e, 1, 1+cc.changeCalls)
	})
}

func TestReloadPendingRotation(t *testing.T) {
	cc := cloudCases()[0]
	if !cc.hasPending {
		t.Fatal("first case must be aws")
	}
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "one")
	pod := cc.pod("u1")
	if _, err := e.a.Mount(context.Background(), pod, cc.ref); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Second)
	t1 := e.clock.Now()
	if _, err := e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 2, t0); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e, 1, 2)
	limit := t1.Add(time.Minute)

	e.cloud.putPending("db", "v2", "two")
	e.clock.Advance(61 * time.Second)
	t2 := e.clock.Now()
	got, err := e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 2, t1.Add(time.Second))
	mustBytes(t, got, err, "one")
	wantCalls(t, e, 1, 3)
	ent := e.entry(cc.key)
	if !ent.Pending || !ent.ConfirmedAt.Equal(t2) || !ent.LimitUntil.Equal(limit) {
		t.Fatalf("pending check must set pending and confirmedAt and leave limitUntil: %+v", ent)
	}

	e.clock.Advance(time.Second)
	if _, err = e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 3, t2.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e, 1, 4)

	e.a.apply(Update{Confirmations: []Confirmation{{
		Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
		ConfirmedAt: e.clock.Now(), LimitUntil: e.clock.Now().Add(time.Hour),
	}}})
	e.a.apply(Update{Confirmations: []Confirmation{{
		Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
		ConfirmedAt: e.clock.Now().Add(time.Second), Pending: true,
	}}})
	e.clock.Advance(5 * time.Second)
	if ent := e.entry(cc.key); !ent.Pending || !ent.LimitUntil.After(e.clock.Now()) {
		t.Fatalf("setup: want pending inside a limit window: %+v", ent)
	}
	e.cloud.put("db", "v2", "two")
	got, err = e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 4, e.clock.Now().Add(-time.Second))
	mustBytes(t, got, err, "two")
	wantCalls(t, e, 1, 6)
	if ent := e.entry(cc.key); ent.Pending {
		t.Fatalf("version change must clear pending: %+v", ent)
	}
}

func TestReloadPinnedNeverCalls(t *testing.T) {
	for _, cc := range cloudCases() {
		if cc.pinned.ID == "" {
			continue
		}
		t.Run(cc.name, func(t *testing.T) { testPinned(t, cc) })
	}
}

func testPinned(t *testing.T, cc cloudCase) {
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "one")
	e.cloud.put("db", "v2", "two")
	got, err := e.a.Reload(context.Background(), cc.pod("u1"), cc.pinned, []byte("one"), 9, time.Time{})
	mustBytes(t, got, err, "one")
	wantCalls(t, e, 0, 0)
	got, err = e.a.Mount(context.Background(), cc.pod("u1"), cc.pinned)
	mustBytes(t, got, err, "one")
	wantCalls(t, e, 1, 1)
}

func TestReloadOneCallInFlight(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.a.apply(Update{Entries: []Entry{{
			Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
			Value: []byte("one"), VersionID: cc.version("v1"), ObservedAt: t0, ConfirmedAt: t0,
		}}})
		e.cloud.put("db", "v1", "one")
		e.cloud.put("db", "v2", "two")
		gate := make(chan struct{})
		e.cloud.gate = gate
		e.clock.Advance(10 * time.Second)

		const n = 10
		var wg sync.WaitGroup
		results := make([][]byte, n)
		errs := make([]error, n)
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i], errs[i] = e.a.Reload(context.Background(), cc.pod("u1"), cc.ref, []byte("one"), 2, t0.Add(time.Second))
			}()
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			e.a.mu.Lock()
			f := e.a.flights[cc.key]
			w := 0
			if f != nil {
				w = f.waiters
			}
			e.a.mu.Unlock()
			if w == n {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("only %d of %d callers joined the flight", w, n)
			}
			time.Sleep(time.Millisecond)
		}
		close(gate)
		wg.Wait()
		for i := range n {
			mustBytes(t, results[i], errs[i], "two")
		}
		wantCalls(t, e, 1, cc.changeCalls)
	})
}

func TestReloadWaiterContextCancel(t *testing.T) {
	cc := cloudCases()[0]
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "one")
	gate := make(chan struct{})
	e.cloud.gate = gate
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := e.a.Reload(ctx, cc.pod("u1"), cc.ref, []byte("one"), 2, time.Time{})
		done <- err
	}()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	close(gate)
}

func TestMountDecisions(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		ctx := context.Background()
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")

		got, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 1)

		got, err = e.a.Mount(ctx, cc.pod("u1"), cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 1)

		got, err = e.a.Mount(ctx, cc.pod("u2"), cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 1)

		got, err = e.a.Mount(ctx, cc.otherIdent(cc.pod("u3")), cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 2, 2)

		other := cc.pod("u4")
		other.ServiceAccount = "other"
		if _, err = e.a.Mount(ctx, other, cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 3, 3)
	})
}

func TestMountValueWithoutDecision(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v2", "aws-value")
		e.a.apply(Update{Entries: []Entry{{
			Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
			Value: []byte("peer-value"), VersionID: cc.version("v1"), ObservedAt: t0.Add(-time.Hour),
		}}})
		got, err := e.a.Mount(context.Background(), cc.pod("u1"), cc.ref)
		mustBytes(t, got, err, "aws-value")
		wantCalls(t, e, 1, 1)
		if ent := e.entry(cc.key); string(ent.Value) != "aws-value" || !ent.ConfirmedAt.Equal(t0) {
			t.Fatalf("mount must store the fetched value: %+v", ent)
		}
	})
}

func TestMountDecisionWithoutValue(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		pod := cc.pod("u1")
		p, _ := e.a.provider(cc.key.Provider)
		principal, err := p.Principal(pod)
		if err != nil {
			t.Fatal(err)
		}
		e.a.apply(Update{Decisions: []Decision{e.a.decisionKey(pod, cc.key, principal).decision(t0)}})
		got, err := e.a.Mount(context.Background(), pod, cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 1)
	})
}

func TestMountPeerDecisionAndValue(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		pod := cc.pod("u1")
		p, _ := e.a.provider(cc.key.Provider)
		principal, _ := p.Principal(pod)
		e.a.apply(Update{
			Entries: []Entry{{
				Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
				Value: []byte("peer-value"), VersionID: cc.version("v1"), ObservedAt: t0,
			}},
			Decisions: []Decision{e.a.decisionKey(pod, cc.key, principal).decision(t0)},
		})
		got, err := e.a.Mount(context.Background(), cc.pod("u9"), cc.ref)
		mustBytes(t, got, err, "peer-value")
		wantCalls(t, e, 0, 0)
	})
}

func TestMountAllowTTLExpiry(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		ctx := context.Background()
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		if _, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(5*time.Minute - time.Second)
		if _, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 1, 1)
		e.clock.Advance(2 * time.Second)
		if _, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 1, 2)
	})
}

func TestMountPerPodAllow(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		ctx := context.Background()
		e := newEnv(t, func(c *Config) { c.PerPodAllow = true })
		e.cloud.put("db", "v1", "one")
		if _, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref); err != nil {
			t.Fatal(err)
		}
		if _, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 1, 1)
		if _, err := e.a.Mount(ctx, cc.pod("u2"), cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 2, 2)

		e.a.Forget(cc.pod("u1"))
		if _, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 3, 3)
	})
}

func TestMountErrors(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		ctx := context.Background()
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")

		if _, err := e.a.Mount(ctx, cc.dropIdent(cc.pod("u1")), cc.ref); !errors.Is(err, cc.noIdentErr) {
			t.Fatalf("want %v, got %v", cc.noIdentErr, err)
		}
		wantCalls(t, e, 0, 0)

		e.cloud.fetchErr = errors.New("AccessDenied")
		if _, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref); err == nil {
			t.Fatal("want fetch error")
		}
		e.a.mu.Lock()
		n := len(e.a.decisions)
		e.a.mu.Unlock()
		if n != 0 {
			t.Fatalf("failed fetch recorded %d decisions", n)
		}
		e.cloud.fetchErr = nil
		if _, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref); err != nil {
			t.Fatal(err)
		}
	})
}

func TestMountAWSTokenExpiry(t *testing.T) {
	cc := cloudCases()[0]
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "one")
	pod := cc.pod("u1")
	pod.TokenExpiry = t0
	if _, err := e.a.Mount(context.Background(), pod, cc.ref); !errors.Is(err, ErrNoToken) {
		t.Fatalf("expired token: want ErrNoToken, got %v", err)
	}
	pod.TokenExpiry = t0.Add(time.Hour)
	pod.Token = ""
	pod.Tokens = map[string]string{AudienceAWS: "from-tokens"}
	if _, err := e.a.Mount(context.Background(), pod, cc.ref); err != nil {
		t.Fatalf("token from Tokens map: %v", err)
	}
	wantCalls(t, e, 1, 1)
}

func (e *env) fetchKey(cc cloudCase, pod api.PodIdentity) decisionKey {
	e.t.Helper()
	p, _ := e.a.provider(cc.key.Provider)
	principal, err := p.Principal(pod)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.a.decisionKey(pod, cc.key, principal)
}

func (e *env) waitFetchWaiters(dk decisionKey, n int) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		e.a.mu.Lock()
		w := 0
		if f := e.a.fetches[dk]; f != nil {
			w = f.waiters
		}
		e.a.mu.Unlock()
		if w == n {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("only %d of %d callers joined the fetch", w, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func (e *env) gateCloud() chan struct{} {
	gate := make(chan struct{})
	e.cloud.mu.Lock()
	e.cloud.gate = gate
	e.cloud.mu.Unlock()
	return gate
}

type mountResult struct {
	v   []byte
	err error
}

func (e *env) mountAsync(ctx context.Context, pod api.PodIdentity, ref api.SecretRef) chan mountResult {
	ch := make(chan mountResult, 1)
	go func() {
		v, err := e.a.Mount(ctx, pod, ref)
		ch <- mountResult{v, err}
	}()
	return ch
}

func TestMountOneFetchInFlight(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		gate := e.gateCloud()
		const n = 20
		res := make([]chan mountResult, n)
		for i := range n {
			res[i] = e.mountAsync(context.Background(), cc.pod(fmt.Sprintf("u%d", i)), cc.ref)
		}
		e.waitFetchWaiters(e.fetchKey(cc, cc.pod("u0")), n)
		close(gate)
		for i := range n {
			r := <-res[i]
			mustBytes(t, r.v, r.err, "one")
		}
		wantCalls(t, e, 1, 1)

		got, err := e.a.Mount(context.Background(), cc.pod("u99"), cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 1)
	})
}

func TestMountOneFetchPerIdentity(t *testing.T) {
	t.Run("two identities", func(t *testing.T) { forEachCloud(t, testTwoIdentities) })
	t.Run("per pod allow", func(t *testing.T) { forEachCloud(t, testPerPodFetches) })
}

func testTwoIdentities(t *testing.T, cc cloudCase) {
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "one")
	gate := e.gateCloud()
	const n = 10
	res := make([]chan mountResult, 0, 2*n)
	for i := range n {
		res = append(res, e.mountAsync(context.Background(), cc.pod(fmt.Sprintf("a%d", i)), cc.ref))
		res = append(res, e.mountAsync(context.Background(), cc.otherIdent(cc.pod(fmt.Sprintf("b%d", i))), cc.ref))
	}
	e.waitFetchWaiters(e.fetchKey(cc, cc.pod("a0")), n)
	e.waitFetchWaiters(e.fetchKey(cc, cc.otherIdent(cc.pod("b0"))), n)
	close(gate)
	for _, ch := range res {
		r := <-ch
		mustBytes(t, r.v, r.err, "one")
	}
	wantCalls(t, e, 2, 2)
}

func testPerPodFetches(t *testing.T, cc cloudCase) {
	e := newEnv(t, func(c *Config) { c.PerPodAllow = true })
	e.cloud.put("db", "v1", "one")
	gate := e.gateCloud()
	r1 := e.mountAsync(context.Background(), cc.pod("u1"), cc.ref)
	r2 := e.mountAsync(context.Background(), cc.pod("u2"), cc.ref)
	e.waitFetchWaiters(e.fetchKey(cc, cc.pod("u1")), 1)
	e.waitFetchWaiters(e.fetchKey(cc, cc.pod("u2")), 1)
	close(gate)
	for _, ch := range []chan mountResult{r1, r2} {
		r := <-ch
		mustBytes(t, r.v, r.err, "one")
	}
	wantCalls(t, e, 2, 2)
}

func TestMountFetchErrorReachesEveryWaiter(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		denied := errors.New("fake: access denied")
		e.cloud.mu.Lock()
		e.cloud.fetchErr = denied
		e.cloud.mu.Unlock()
		gate := e.gateCloud()
		const n = 20
		res := make([]chan mountResult, n)
		for i := range n {
			res[i] = e.mountAsync(context.Background(), cc.pod(fmt.Sprintf("u%d", i)), cc.ref)
		}
		dk := e.fetchKey(cc, cc.pod("u0"))
		e.waitFetchWaiters(dk, n)
		close(gate)
		for i := range n {
			if r := <-res[i]; !errors.Is(r.err, denied) || r.v != nil {
				t.Fatalf("waiter %d: got %q, %v", i, r.v, r.err)
			}
		}
		wantCalls(t, e, 1, 1)
		e.a.mu.Lock()
		nd, nf := len(e.a.decisions), len(e.a.fetches)
		e.a.mu.Unlock()
		if nd != 0 || nf != 0 {
			t.Fatalf("after a failed fetch: %d decisions, %d fetches in flight", nd, nf)
		}

		e.cloud.mu.Lock()
		e.cloud.fetchErr = nil
		e.cloud.mu.Unlock()
		got, err := e.a.Mount(context.Background(), cc.pod("u99"), cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 2, 2)
	})
}

func TestMountWaiterContextCancel(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		gate := e.gateCloud()
		dk := e.fetchKey(cc, cc.pod("u0"))
		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		first := e.mountAsync(ctx1, cc.pod("u0"), cc.ref)
		e.waitFetchWaiters(dk, 1)
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		second := e.mountAsync(ctx2, cc.pod("u1"), cc.ref)
		var rest []chan mountResult
		for i := 2; i < 5; i++ {
			rest = append(rest, e.mountAsync(context.Background(), cc.pod(fmt.Sprintf("u%d", i)), cc.ref))
		}
		e.waitFetchWaiters(dk, 5)

		cancel1()
		cancel2()
		for i, ch := range []chan mountResult{first, second} {
			if r := <-ch; !errors.Is(r.err, context.Canceled) || r.v != nil {
				t.Fatalf("canceled waiter %d: got %q, %v", i, r.v, r.err)
			}
		}
		close(gate)
		for _, ch := range rest {
			r := <-ch
			mustBytes(t, r.v, r.err, "one")
		}
		wantCalls(t, e, 1, 1)
		got, err := e.a.Mount(context.Background(), cc.pod("u99"), cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 1, 1)
	})
}

func TestReloadProofFetchSharedWithMount(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.a.apply(Update{Entries: []Entry{{
			Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
			Value: []byte("one"), VersionID: cc.version("v1"), ObservedAt: t0.Add(-time.Hour),
		}}})
		e.cloud.put("db", "v2", "two")
		gate := e.gateCloud()
		const n = 10
		res := make([]chan mountResult, 0, 2*n)
		for i := range n {
			ch := make(chan mountResult, 1)
			pod := cc.pod(fmt.Sprintf("r%d", i))
			go func() {
				v, err := e.a.Reload(context.Background(), pod, cc.ref, []byte("zero"), 1, t0)
				ch <- mountResult{v, err}
			}()
			res = append(res, ch, e.mountAsync(context.Background(), cc.pod(fmt.Sprintf("m%d", i)), cc.ref))
		}
		e.waitFetchWaiters(e.fetchKey(cc, cc.pod("r0")), 2*n)
		close(gate)
		for _, ch := range res {
			r := <-ch
			mustBytes(t, r.v, r.err, "two")
		}
		wantCalls(t, e, 1, 1)
	})
}

func (e *env) waitCheckWaiters(k Ref, n int) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		e.a.mu.Lock()
		w := 0
		if f := e.a.flights[k]; f != nil {
			w = f.waiters
		}
		e.a.mu.Unlock()
		if w == n {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("only %d of %d callers joined the check", w, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func (e *env) reloadAsync(pod api.PodIdentity, ref api.SecretRef, current string, previousRead time.Time) chan mountResult {
	ch := make(chan mountResult, 1)
	go func() {
		v, err := e.a.Reload(context.Background(), pod, ref, []byte(current), 2, previousRead)
		ch <- mountResult{v, err}
	}()
	return ch
}

func (e *env) decisionLive(cc cloudCase, pod api.PodIdentity) bool {
	e.t.Helper()
	dk := e.fetchKey(cc, pod)
	e.a.mu.Lock()
	defer e.a.mu.Unlock()
	return e.a.decisionLiveLocked(dk, e.clock.Now())
}

func TestReloadSharedCheckNeedsOwnDecision(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		ctx := context.Background()
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		revoked := cc.otherIdent(cc.pod("r1"))
		got, err := e.a.Mount(ctx, revoked, cc.ref)
		mustBytes(t, got, err, "one")
		e.cloud.deny(e.cloud.lastExchange())
		stale := cc.pod("s1")
		stale.ServiceAccount = "stale"
		e.a.apply(Update{Decisions: []Decision{e.peerDecision(stale, cc.ref, t0)}})
		e.clock.Advance(6 * time.Minute)
		allowed := cc.pod("a1")
		got, err = e.a.Mount(ctx, allowed, cc.ref)
		mustBytes(t, got, err, "one")
		wantCalls(t, e, 2, 2)

		e.cloud.put("db", "v2", "two")
		e.clock.Advance(time.Second)
		read := e.clock.Now()
		gate := e.gateCloud()
		first := e.reloadAsync(allowed, cc.ref, "one", read)
		e.waitCheckWaiters(cc.key, 1)
		second := e.reloadAsync(revoked, cc.ref, "one", read)
		third := e.reloadAsync(stale, cc.ref, "one", read)
		e.waitCheckWaiters(cc.key, 3)
		close(gate)
		r := <-first
		mustBytes(t, r.v, r.err, "two")
		if r = <-second; !errors.Is(r.err, errFakeDenied) || r.v != nil {
			t.Fatalf("revoked identity overlapping another identity's check: got %q, %v", r.v, r.err)
		}
		r = <-third
		mustBytes(t, r.v, r.err, "two")
		wantCalls(t, e, 3, 4+cc.changeCalls)
		if e.decisionLive(cc, revoked) {
			t.Fatal("a denied proof fetch recorded a decision")
		}
		if !e.decisionLive(cc, stale) {
			t.Fatal("the stale identity's proof fetch recorded no decision")
		}
		if ent := e.entry(cc.key); string(ent.Value) != "two" {
			t.Fatalf("entry after the check: %+v", ent)
		}
	})
}

func TestReloadFailedCheckSparesAllowedWaiters(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		ctx := context.Background()
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		revoked := cc.otherIdent(cc.pod("r1"))
		got, err := e.a.Mount(ctx, revoked, cc.ref)
		mustBytes(t, got, err, "one")
		e.cloud.deny(e.cloud.lastExchange())
		e.clock.Advance(6 * time.Minute)

		const n = 3
		allowed := make([]api.PodIdentity, 0, n)
		var u Update
		for i := range n {
			pod := cc.pod(fmt.Sprintf("a%d", i))
			pod.ServiceAccount = fmt.Sprintf("app%d", i)
			allowed = append(allowed, pod)
			u.Decisions = append(u.Decisions, e.peerDecision(pod, cc.ref, e.clock.Now()))
		}
		e.a.apply(u)
		e.cloud.put("db", "v2", "two")
		e.clock.Advance(time.Second)
		read := e.clock.Now()
		wantCalls(t, e, 1, 1)

		gate := e.gateCloud()
		first := e.reloadAsync(revoked, cc.ref, "one", read)
		e.waitCheckWaiters(cc.key, 1)
		rest := make([]chan mountResult, 0, len(allowed))
		for _, pod := range allowed {
			rest = append(rest, e.reloadAsync(pod, cc.ref, "one", read))
		}
		e.waitCheckWaiters(cc.key, n+1)
		close(gate)
		if r := <-first; !errors.Is(r.err, errFakeDenied) || r.v != nil {
			t.Fatalf("revoked identity's own check: got %q, %v", r.v, r.err)
		}
		for i, ch := range rest {
			r := <-ch
			if r.err != nil || string(r.v) != "two" {
				t.Fatalf("waiter %d after another identity's failed check: got %q, %v", i, r.v, r.err)
			}
		}
		wantCalls(t, e, 2, 2+cc.changeCalls)
		if e.decisionLive(cc, revoked) {
			t.Fatal("the revoked identity has a live decision")
		}
	})
}

func TestReloadFailedCheckWaiterWithoutDecision(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		ctx := context.Background()
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		revoked := cc.otherIdent(cc.pod("r1"))
		got, err := e.a.Mount(ctx, revoked, cc.ref)
		mustBytes(t, got, err, "one")
		e.cloud.deny(e.cloud.lastExchange())
		stale := cc.pod("s1")
		stale.ServiceAccount = "stale"
		e.a.apply(Update{Decisions: []Decision{e.peerDecision(stale, cc.ref, t0)}})
		e.clock.Advance(6 * time.Minute)
		e.cloud.put("db", "v2", "two")
		e.clock.Advance(time.Second)
		read := e.clock.Now()

		gate := e.gateCloud()
		first := e.reloadAsync(revoked, cc.ref, "one", read)
		e.waitCheckWaiters(cc.key, 1)
		second := e.reloadAsync(stale, cc.ref, "one", read)
		e.waitCheckWaiters(cc.key, 2)
		close(gate)
		if r := <-first; !errors.Is(r.err, errFakeDenied) || r.v != nil {
			t.Fatalf("revoked identity's own check: got %q, %v", r.v, r.err)
		}
		r := <-second
		mustBytes(t, r.v, r.err, "two")
		wantCalls(t, e, 2, 3)
		if !e.decisionLive(cc, stale) {
			t.Fatal("the stale identity's proof fetch recorded no decision")
		}
	})
}

func TestReloadUnchangedCheckServesNewerMapValue(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		pod := cc.pod("u1")
		got, err := e.a.Mount(context.Background(), pod, cc.ref)
		mustBytes(t, got, err, "one")
		e.cloud.put("db", "v2", "two")
		e.clock.Advance(time.Second)

		gate := e.gateCloud()
		ch := e.reloadAsync(pod, cc.ref, "one", e.clock.Now())
		e.waitCheckWaiters(cc.key, 1)
		e.a.apply(Update{Entries: []Entry{{
			Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
			Value: []byte("two"), VersionID: cc.version("v2"), ObservedAt: e.clock.Now(),
		}}})
		close(gate)
		r := <-ch
		mustBytes(t, r.v, r.err, "two")
		wantCalls(t, e, 1, 2)
	})
}

func TestReloadAllowedIdentitiesShareOneCheck(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		const n = 10
		u := Update{Entries: []Entry{{
			Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
			Value: []byte("one"), VersionID: cc.version("v1"), ObservedAt: t0, ConfirmedAt: t0,
		}}}
		pods := make([]api.PodIdentity, 0, n)
		for i := range n {
			pod := cc.pod(fmt.Sprintf("u%d", i))
			pod.ServiceAccount = fmt.Sprintf("app%d", i)
			pods = append(pods, pod)
			u.Decisions = append(u.Decisions, e.peerDecision(pod, cc.ref, t0))
		}
		e.a.apply(u)
		e.cloud.put("db", "v1", "one")
		e.cloud.put("db", "v2", "two")
		e.clock.Advance(10 * time.Second)

		gate := e.gateCloud()
		res := make([]chan mountResult, 0, len(pods))
		for _, pod := range pods {
			res = append(res, e.reloadAsync(pod, cc.ref, "one", t0.Add(time.Second)))
		}
		e.waitCheckWaiters(cc.key, n)
		close(gate)
		for _, ch := range res {
			r := <-ch
			mustBytes(t, r.v, r.err, "two")
		}
		wantCalls(t, e, 1, cc.changeCalls)
	})
}

func TestCredentialsCachedUntilExpiry(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		ctx := context.Background()
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		pod := cc.pod("u1")
		if _, err := e.a.Mount(ctx, pod, cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 1, 1)

		e.clock.Advance(6 * time.Minute)
		if _, err := e.a.Mount(ctx, pod, cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 1, 2)

		e.clock.Advance(time.Hour - 6*time.Minute - credentialMargin - time.Second)
		if _, err := e.a.Mount(ctx, pod, cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 1, 3)
		if !e.clock.Now().Equal(t0.Add(time.Hour - credentialMargin - time.Second)) {
			t.Fatalf("setup: clock at %v", e.clock.Now())
		}

		e.clock.Advance(2 * time.Second)
		if _, err := e.a.Reload(ctx, pod, cc.ref, []byte("one"), 2, e.clock.Now()); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 2, 4)

		e.clock.Advance(6 * time.Minute)
		if _, err := e.a.Mount(ctx, cc.pod("u2"), cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 3, 5)

		e.a.Forget(pod)
		e.clock.Advance(6 * time.Minute)
		if _, err := e.a.Mount(ctx, pod, cc.ref); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, e, 4, 6)
	})
}

func TestReloadCheckErrorIsReturned(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		e.cloud.put("db", "v1", "one")
		pod := cc.dropIdent(cc.pod("u1"))
		if _, err := e.a.Reload(context.Background(), pod, cc.ref, []byte("one"), 2, time.Time{}); !errors.Is(err, cc.noIdentErr) {
			t.Fatalf("want %v, got %v", cc.noIdentErr, err)
		}
		e.a.mu.Lock()
		n := len(e.a.flights)
		e.a.mu.Unlock()
		if n != 0 {
			t.Fatalf("flight left behind after error")
		}
	})
}

func TestAWSNamesKeyedByAccount(t *testing.T) {
	cc := cloudCases()[0]
	ctx := context.Background()
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "shop-value")
	e.cloud.putIn("444455556666", "db", "x1", "other-account-value")
	shop := cc.pod("u1")
	other := cc.pod("u2")
	other.Namespace, other.ServiceAccount = "intruder", "intruder"
	other.RoleARN = "arn:aws:iam::444455556666:role/intruder"

	got, err := e.a.Mount(ctx, shop, cc.ref)
	mustBytes(t, got, err, "shop-value")
	e.clock.Advance(time.Second)
	got, err = e.a.Mount(ctx, other, cc.ref)
	mustBytes(t, got, err, "other-account-value")
	e.clock.Advance(time.Second)
	got, err = e.a.Reload(ctx, shop, cc.ref, []byte("shop-value"), 1, t0)
	mustBytes(t, got, err, "shop-value")

	e.cloud.put("db", "v2", "shop-rotated")
	e.clock.Advance(e.a.cfg.CheckInterval)
	got, err = e.a.Reload(ctx, shop, cc.ref, []byte("shop-value"), 2, t0)
	mustBytes(t, got, err, "shop-rotated")
	got, err = e.a.Reload(ctx, other, cc.ref, []byte("other-account-value"), 1, t0)
	mustBytes(t, got, err, "other-account-value")
	if ent := e.entry(cc.key); string(ent.Value) != "shop-rotated" {
		t.Errorf("account 111122223333 entry %+v", ent)
	}
	otherKey := cc.key
	otherKey.Account = "444455556666"
	if ent := e.entry(otherKey); string(ent.Value) != "other-account-value" {
		t.Errorf("account 444455556666 entry %+v", ent)
	}
}

func TestUnusedEntriesEvicted(t *testing.T) {
	cc := cloudCases()[0]
	ctx := context.Background()
	e := newEnv(t, nil)
	ttl := e.a.cfg.AllowTTL
	api2 := api.SecretRef{ID: "api", File: "api"}
	apiKey := Ref{Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: "api"}
	idle := Ref{Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: "idle"}
	e.cloud.put("db", "v1", "db-value")
	e.cloud.put("api", "v1", "api-value")
	got, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref)
	mustBytes(t, got, err, "db-value")
	got, err = e.a.Mount(ctx, cc.pod("u1"), api2)
	mustBytes(t, got, err, "api-value")
	e.a.apply(Update{Entries: []Entry{{
		Provider: idle.Provider, Region: idle.Region, Account: idle.Account, ID: idle.ID,
		Value: []byte("idle-value"), VersionID: "v1", ObservedAt: t0,
	}}})

	e.clock.Advance(ttl - time.Second)
	got, err = e.a.Mount(ctx, cc.pod("u2"), cc.ref)
	mustBytes(t, got, err, "db-value")
	wantCalls(t, e, 1, 2)
	e.clock.Advance(ttl)
	got, err = e.a.Reload(ctx, cc.pod("u1"), api2, []byte("api-value"), 1, t0)
	mustBytes(t, got, err, "api-value")
	e.clock.Advance(time.Second)

	entries := e.a.snapshot().Entries
	ids := make([]string, 0, len(entries))
	for _, ent := range entries {
		ids = append(ids, ent.ID)
	}
	if len(ids) != 2 || strings.Contains(strings.Join(ids, ","), "idle") {
		t.Errorf("snapshot after 2 x AllowTTL holds %v, want db and api only", ids)
	}
	e.a.apply(Update{})
	e.a.mu.Lock()
	_, idleKept := e.a.entries[idle]
	_, dbKept := e.a.entries[cc.key]
	_, apiKept := e.a.entries[apiKey]
	e.a.mu.Unlock()
	if idleKept || !dbKept || !apiKept {
		t.Errorf("after the sweep: idle kept %v, db kept %v, api kept %v", idleKept, dbKept, apiKept)
	}
}

func TestResolve(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.DefaultRegion = "" })
	pod := api.PodIdentity{RoleARN: "arn:aws:iam::111122223333:role/app"}
	bad := map[api.SecretRef]error{
		{ID: "db"}:                    ErrNoRegion,
		{ID: "", Region: "us-east-1"}: ErrBadSecretID,
		{Provider: "ibm", ID: "x"}:    ErrUnknownProvider,
		{Provider: api.ProviderGCP, ID: "projects/p/secrets"}:                      ErrBadSecretID,
		{Provider: api.ProviderGCP, ID: "projects/p/secrets/s/versions"}:           ErrBadSecretID,
		{Provider: api.ProviderGCP, ID: "projects//secrets/s"}:                     ErrBadSecretID,
		{Provider: api.ProviderAzure, ID: "http://v.vault.example/secrets/s"}:      ErrBadSecretID,
		{Provider: api.ProviderAzure, ID: "https://v.vault.example/keys/s"}:        ErrBadSecretID,
		{Provider: api.ProviderAzure, ID: "https://v.vault.example/secrets/s/v/x"}: ErrBadSecretID,
		{Provider: api.ProviderAzure, ID: "https://v.vault.example/secrets/s?x=1"}: ErrBadSecretID,
	}
	for ref, want := range bad {
		if _, _, err := e.a.resolve(pod, ref); !errors.Is(err, want) {
			t.Errorf("resolve(%+v) = %v, want %v", ref, err, want)
		}
	}
	if _, _, err := e.a.resolve(api.PodIdentity{}, api.SecretRef{ID: "db", Region: "eu-west-1"}); !errors.Is(err, ErrNoRole) {
		t.Errorf("aws name without a role ARN: err = %v, want ErrNoRole", err)
	}
	if _, _, err := e.a.resolve(api.PodIdentity{RoleARN: "role/app"}, api.SecretRef{ID: "db", Region: "eu-west-1"}); err == nil {
		t.Errorf("aws name with a role ARN that names no account: no error")
	}
	arn := "arn:aws:secretsmanager:eu-west-1:444455556666:secret:db-AbCdEf"
	good := map[api.SecretRef]Ref{
		{ID: "db", Region: "eu-west-1"}:                                         {Provider: "aws", Region: "eu-west-1", Account: "111122223333", ID: "db"},
		{ID: arn, Region: "eu-west-1"}:                                          {Provider: "aws", Region: "eu-west-1", ID: arn},
		{Provider: api.ProviderGCP, ID: "projects/p/secrets/s/versions/3"}:      {Provider: "gcp", ID: "projects/p/secrets/s/versions/3"},
		{Provider: api.ProviderAzure, ID: "https://v.vault.example/secrets/s/"}: {Provider: "azure", ID: "https://v.vault.example/secrets/s"},
		{Provider: "Azure", ID: "https://V.Vault.Example/secrets/s/abc"}:        {Provider: "azure", ID: "https://v.vault.example/secrets/s/abc"},
		{Provider: " GCP ", ID: "projects/p/secrets/s/versions/latest"}:         {Provider: "gcp", ID: "projects/p/secrets/s"},
		{Provider: "AWS", ID: "db", Region: "us-west-2"}:                        {Provider: "aws", Region: "us-west-2", Account: "111122223333", ID: "db"},
	}
	for ref, want := range good {
		_, got, err := e.a.resolve(pod, ref)
		if err != nil || got != want {
			t.Errorf("resolve(%+v) = %+v, %v; want %+v", ref, got, err, want)
		}
	}
	gp := &gcpProvider{}
	if gp.Pinned(Ref{ID: "projects/p/secrets/s/versions/latest"}) || !gp.Pinned(Ref{ID: "projects/p/secrets/s/versions/3"}) || gp.Pinned(Ref{ID: "projects/p/secrets/s"}) {
		t.Error("gcp pinned detection")
	}
}

func TestGCPPrincipal(t *testing.T) {
	pod := api.PodIdentity{Namespace: "ns", ServiceAccount: "app"}
	p := &gcpProvider{audience: testGCPAudience}
	got, err := p.Principal(pod)
	want := "principal://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/subject/system:serviceaccount:ns:app"
	if err != nil || got != want {
		t.Fatalf("federated principal = %q, %v; want %q", got, err, want)
	}
	pod.Annotations = map[string]string{AnnotationGCPServiceAccount: "sa@p.iam.example"}
	if got, _ := p.Principal(pod); got != "serviceAccount:sa@p.iam.example" {
		t.Fatalf("impersonated principal = %q", got)
	}
	if _, err := (&gcpProvider{}).Principal(api.PodIdentity{}); !errors.Is(err, ErrNoGCPAudience) {
		t.Fatalf("want ErrNoGCPAudience, got %v", err)
	}
}

func TestGCPExchangeImpersonation(t *testing.T) {
	cc := cloudCases()[1]
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "one")
	if _, err := e.a.Mount(context.Background(), cc.pod("u1"), cc.ref); err != nil {
		t.Fatal(err)
	}
	pod := cc.pod("u2")
	pod.Annotations = nil
	if _, err := e.a.Mount(context.Background(), pod, cc.ref); err != nil {
		t.Fatal(err)
	}
	want := []string{"gcp:" + testGCPAudience + ":app@p1.iam.example", "gcp:" + testGCPAudience + ":"}
	if len(e.cloud.exchanges) != 2 || e.cloud.exchanges[0] != want[0] || e.cloud.exchanges[1] != want[1] {
		t.Fatalf("exchanges = %q, want %q", e.cloud.exchanges, want)
	}
}

func TestAzureTenant(t *testing.T) {
	cc := cloudCases()[2]
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "one")
	if _, err := e.a.Mount(context.Background(), cc.pod("u1"), cc.ref); err != nil {
		t.Fatal(err)
	}
	pod := cc.otherIdent(cc.pod("u2"))
	pod.Annotations[AnnotationAzureTenantID] = "tenant-2"
	if _, err := e.a.Mount(context.Background(), pod, cc.ref); err != nil {
		t.Fatal(err)
	}
	want := []string{"azure:tenant-1:client-1", "azure:tenant-2:client-2"}
	if len(e.cloud.exchanges) != 2 || e.cloud.exchanges[0] != want[0] || e.cloud.exchanges[1] != want[1] {
		t.Fatalf("exchanges = %q, want %q", e.cloud.exchanges, want)
	}
	e2 := newEnv(t, func(c *Config) { c.AzureTenantID = "" })
	if _, err := e2.a.Mount(context.Background(), cc.pod("u1"), cc.ref); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("want ErrNoTenant, got %v", err)
	}
}

func TestReturnedValuesAreCopies(t *testing.T) {
	cc := cloudCases()[0]
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "one")
	got, err := e.a.Mount(context.Background(), cc.pod("u1"), cc.ref)
	mustBytes(t, got, err, "one")
	got[0] = 'X'
	again, err := e.a.Mount(context.Background(), cc.pod("u1"), cc.ref)
	mustBytes(t, again, err, "one")
	if !bytes.Equal(e.entry(cc.key).Value, []byte("one")) {
		t.Fatal("caller mutation reached the map")
	}
}

func TestNewWithoutPeers(t *testing.T) {
	isolateAWSEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	src, err := New(ctx, Config{DefaultRegion: "us-east-1", Logger: discardLogger()})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err = src.(*Agent).Close(); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile, caFile := newPKI(t, "node-ca").files(t, DefaultPeerName)
	_, err = New(context.Background(), Config{PeerService: "peers", TLSCertFile: certFile, TLSKeyFile: keyFile, TLSCAFile: caFile, Logger: discardLogger()})
	if err == nil || !strings.Contains(err.Error(), "Namespace is required") {
		t.Fatalf("PeerService without Namespace: err = %v, want the Namespace error", err)
	}
	if _, err := New(context.Background(), Config{ListenAddr: "127.0.0.1:0"}); err == nil {
		t.Fatal("ListenAddr without TLS files must fail")
	}
}

func TestConcurrentExchangesForOnePodShareOneCall(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		gate := make(chan struct{})
		e.cloud.mu.Lock()
		e.cloud.exchGate = gate
		e.cloud.mu.Unlock()
		started := func() int {
			e.cloud.mu.Lock()
			defer e.cloud.mu.Unlock()
			return e.cloud.started
		}
		pod := cc.pod("u1")
		p, k, err := e.a.resolve(pod, cc.ref)
		if err != nil {
			t.Fatal(err)
		}
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := e.a.credentials(context.Background(), p, pod, k)
				errs <- err
			}()
		}
		deadline := time.Now().Add(5 * time.Second)
		for started() < 1 {
			if time.Now().After(deadline) {
				t.Fatal("no identity exchange started")
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)
		n := started()
		close(gate)
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		if n != 1 {
			t.Fatalf("%d identity exchanges started for one pod at once, want 1", n)
		}

		gate = make(chan struct{})
		e.cloud.mu.Lock()
		e.cloud.exchGate = gate
		e.cloud.started = 0
		e.cloud.mu.Unlock()
		pods := []api.PodIdentity{cc.pod("u2"), cc.pod("u3")}
		for _, pod := range pods {
			p, k, err := e.a.resolve(pod, cc.ref)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				_, err := e.a.credentials(context.Background(), p, pod, k)
				errs <- err
			}()
		}
		deadline = time.Now().Add(5 * time.Second)
		for started() < 2 {
			if time.Now().After(deadline) {
				close(gate)
				t.Fatalf("%d identity exchanges started for two pods at once, want 2", started())
			}
			time.Sleep(time.Millisecond)
		}
		close(gate)
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestExpiredCredentialsDroppedOnStore(t *testing.T) {
	forEachCloud(t, func(t *testing.T, cc cloudCase) {
		e := newEnv(t, nil)
		get := func(uid string) {
			t.Helper()
			pod := cc.pod(uid)
			p, k, err := e.a.resolve(pod, cc.ref)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.a.credentials(context.Background(), p, pod, k); err != nil {
				t.Fatal(err)
			}
		}
		get("u1")
		e.clock.Advance(2 * time.Hour)
		get("u2")
		get("u3")
		e.a.credMu.Lock()
		uids := make([]string, 0, len(e.a.creds))
		for k := range e.a.creds {
			uids = append(uids, k.PodUID)
		}
		e.a.credMu.Unlock()
		slices.Sort(uids)
		if !slices.Equal(uids, []string{"u2", "u3"}) {
			t.Fatalf("credentials kept for pods %v, want u2 and u3", uids)
		}
	})
}
