package reload

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type reloadCall struct {
	pod          api.PodIdentity
	ref          api.SecretRef
	current      string
	attempt      int
	previousRead time.Time
}

type fakeSource struct {
	mu     sync.Mutex
	calls  []reloadCall
	value  []byte
	err    error
	reload func(ctx context.Context, ref api.SecretRef) ([]byte, error)
}

func (s *fakeSource) Mount(context.Context, api.PodIdentity, api.SecretRef) ([]byte, error) {
	return nil, errors.New("unused")
}

func (s *fakeSource) Reload(ctx context.Context, pod api.PodIdentity, ref api.SecretRef, current []byte, attempt int, previousRead time.Time) ([]byte, error) {
	s.mu.Lock()
	s.calls = append(s.calls, reloadCall{pod: pod, ref: ref, current: string(current), attempt: attempt, previousRead: previousRead})
	fn, v, err := s.reload, s.value, s.err
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, ref)
	}
	return v, err
}

func (s *fakeSource) Forget(api.PodIdentity) {}

func (s *fakeSource) set(v string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value, s.err = []byte(v), err
}

func (s *fakeSource) getCalls() []reloadCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]reloadCall(nil), s.calls...)
}

type fakeRewriter struct {
	writes []string
	err    error
	panic  bool
}

func (r *fakeRewriter) Rewrite(v []byte) error {
	if r.panic {
		panic("rewrite exploded")
	}
	if r.err != nil {
		return r.err
	}
	r.writes = append(r.writes, string(v))
	return nil
}

var (
	testKey = Key{Dev: 42, Ino: 7}
	testRef = api.SecretRef{Provider: api.ProviderAWS, ID: "prod/db", File: "db"}
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func setup(t *testing.T, fresh bool) (*Engine, *fakeSource, *fakeClock, *Pod) {
	t.Helper()
	src := &fakeSource{}
	clock := newFakeClock()
	e := New(src, clock, quietLog())
	pod := NewPod(api.PodIdentity{Namespace: "ns", Name: "app", UID: "u1", Token: "tok1"})
	e.Add(testKey, pod, testRef, []byte("v1"), fresh)
	return e, src, clock, pod
}

func TestFirstOpenAfterWrite(t *testing.T) {
	e, src, clock, _ := setup(t, true)
	rw := &fakeRewriter{}
	if got := e.Open(testKey, rw); got != FirstOpen {
		t.Fatalf("first open: got %v, want first-open", got)
	}
	if n := len(src.getCalls()); n != 0 {
		t.Fatalf("first open called Reload %d times", n)
	}
	st, _ := e.State(testKey)
	if st.Fresh || !st.LastServed.Equal(clock.Now()) || st.Attempt != 0 {
		t.Fatalf("state after first open: %+v", st)
	}
	clock.Advance(5 * time.Second)
	src.set("v1", nil)
	if got := e.Open(testKey, rw); got != Unchanged {
		t.Fatalf("second open after 5s: got %v, want unchanged", got)
	}
}

func TestRepeatInsideOneSecond(t *testing.T) {
	e, src, clock, _ := setup(t, true)
	rw := &fakeRewriter{}
	e.Open(testKey, rw)
	for _, step := range []time.Duration{300 * time.Millisecond, 400 * time.Millisecond, 299 * time.Millisecond} {
		clock.Advance(step)
		if got := e.Open(testKey, rw); got != Repeat {
			t.Fatalf("open %v after the served open: got %v, want repeat", step, got)
		}
	}
	if n := len(src.getCalls()); n != 0 {
		t.Fatalf("repeats called Reload %d times", n)
	}
	clock.Advance(time.Millisecond)
	src.set("v1", nil)
	if got := e.Open(testKey, rw); got != Unchanged {
		t.Fatalf("open exactly 1s after the served open: got %v, want a reload", got)
	}
	if n := len(src.getCalls()); n != 1 {
		t.Fatalf("Reload calls = %d, want 1", n)
	}
	clock.Advance(999 * time.Millisecond)
	if got := e.Open(testKey, rw); got != Repeat {
		t.Fatalf("open 999ms after a reload: got %v, want repeat", got)
	}
}

func TestRepeatWindowStartsWhenTheReloadAnswers(t *testing.T) {
	e, src, clock, _ := setup(t, false)
	src.reload = func(context.Context, api.SecretRef) ([]byte, error) {
		clock.Advance(3 * time.Second)
		return []byte("v1"), nil
	}
	rw := &fakeRewriter{}
	if got := e.Open(testKey, rw); got != Unchanged {
		t.Fatalf("got %v", got)
	}
	clock.Advance(200 * time.Millisecond)
	if got := e.Open(testKey, rw); got != Repeat {
		t.Fatalf("open 200ms after a slow reload answered: got %v, want repeat", got)
	}
}

func TestReloadAttemptsAndReset(t *testing.T) {
	e, src, clock, _ := setup(t, true)
	rw := &fakeRewriter{}
	t0 := clock.Now()
	e.Open(testKey, rw)

	clock.Advance(2 * time.Second)
	t1 := clock.Now()
	src.set("v1", nil)
	if got := e.Open(testKey, rw); got != Unchanged {
		t.Fatalf("reload 1: got %v", got)
	}

	clock.Advance(2 * time.Second)
	t2 := clock.Now()
	src.set("v2", nil)
	if got := e.Open(testKey, rw); got != Reloaded {
		t.Fatalf("reload 2: got %v", got)
	}
	if len(rw.writes) != 1 || rw.writes[0] != "v2" {
		t.Fatalf("rewrites = %q, want [v2]", rw.writes)
	}
	st, _ := e.State(testKey)
	if st.Attempt != 0 || string(st.Value) != "v2" {
		t.Fatalf("after value change: attempt %d value %q", st.Attempt, st.Value)
	}

	clock.Advance(2 * time.Second)
	if got := e.Open(testKey, rw); got != Unchanged {
		t.Fatalf("reload 3: got %v", got)
	}

	calls := src.getCalls()
	want := []reloadCall{
		{current: "v1", attempt: 1, previousRead: t0},
		{current: "v1", attempt: 2, previousRead: t1},
		{current: "v2", attempt: 1, previousRead: t2},
	}
	if len(calls) != len(want) {
		t.Fatalf("Reload calls = %d, want %d", len(calls), len(want))
	}
	for i, w := range want {
		c := calls[i]
		if c.current != w.current || c.attempt != w.attempt || !c.previousRead.Equal(w.previousRead) {
			t.Errorf("call %d: current %q attempt %d previousRead %v; want %q %d %v", i, c.current, c.attempt, c.previousRead, w.current, w.attempt, w.previousRead)
		}
		if c.ref != testRef || c.pod.UID != "u1" {
			t.Errorf("call %d: ref %+v pod %+v", i, c.ref, c.pod)
		}
	}
	if len(rw.writes) != 1 {
		t.Fatalf("unchanged reload rewrote the file: %q", rw.writes)
	}
}

func TestReloadSeesNewToken(t *testing.T) {
	e, src, clock, pod := setup(t, false)
	src.set("v1", nil)
	pod.SetTokens(map[string]string{"sts.amazonaws.com": "tok2", "api://AzureADTokenExchange": "az"}, "tok2", clock.Now().Add(time.Hour))
	e.Open(testKey, &fakeRewriter{})
	c := src.getCalls()[0]
	if c.pod.Token != "tok2" || c.pod.Tokens["api://AzureADTokenExchange"] != "az" {
		t.Fatalf("reload used pod %+v", c.pod)
	}
}

func TestReloadErrorKeepsValue(t *testing.T) {
	e, src, clock, _ := setup(t, false)
	src.set("", errors.New("aws unavailable"))
	rw := &fakeRewriter{}
	if got := e.Open(testKey, rw); got != Failed {
		t.Fatalf("got %v, want failed", got)
	}
	clock.Advance(2 * time.Second)
	if got := e.Open(testKey, rw); got != Failed {
		t.Fatalf("got %v, want failed", got)
	}
	st, _ := e.State(testKey)
	if st.Attempt != 2 || string(st.Value) != "v1" || len(rw.writes) != 0 {
		t.Fatalf("after errors: attempt %d value %q writes %q", st.Attempt, st.Value, rw.writes)
	}
	src.set("v1", nil)
	clock.Advance(2 * time.Second)
	e.Open(testKey, rw)
	if a := src.getCalls()[2].attempt; a != 3 {
		t.Fatalf("attempt after two failures = %d, want 3", a)
	}
}

func TestReloadNilValueIsFailure(t *testing.T) {
	e, src, _, _ := setup(t, false)
	src.reload = func(context.Context, api.SecretRef) ([]byte, error) { return nil, nil }
	rw := &fakeRewriter{}
	if got := e.Open(testKey, rw); got != Failed || len(rw.writes) != 0 {
		t.Fatalf("got %v writes %q", got, rw.writes)
	}
}

func TestReloadTimeout(t *testing.T) {
	for name, fn := range map[string]func(ctx context.Context, stuck chan struct{}) ([]byte, error){
		"honors ctx": func(ctx context.Context, _ chan struct{}) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		"ignores ctx": func(_ context.Context, stuck chan struct{}) ([]byte, error) {
			<-stuck
			return []byte("late"), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, src, _, _ := setup(t, false)
			stuck := make(chan struct{})
			defer close(stuck)
			e.Timeout = 50 * time.Millisecond
			src.reload = func(ctx context.Context, _ api.SecretRef) ([]byte, error) { return fn(ctx, stuck) }
			rw := &fakeRewriter{}
			start := time.Now()
			if got := e.Open(testKey, rw); got != Failed {
				t.Fatalf("got %v, want failed", got)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("Open took %v with a 50ms timeout", d)
			}
			st, _ := e.State(testKey)
			if string(st.Value) != "v1" || len(rw.writes) != 0 {
				t.Fatalf("value %q writes %q", st.Value, rw.writes)
			}
		})
	}
}

func TestReloadPanicInSource(t *testing.T) {
	e, src, _, _ := setup(t, false)
	src.reload = func(context.Context, api.SecretRef) ([]byte, error) { panic("source exploded") }
	if got := e.Open(testKey, &fakeRewriter{}); got != Failed {
		t.Fatalf("got %v, want failed", got)
	}
}

func TestRewriteErrorKeepsAttempt(t *testing.T) {
	e, src, _, _ := setup(t, false)
	src.set("v2", nil)
	rw := &fakeRewriter{err: errors.New("disk on fire")}
	if got := e.Open(testKey, rw); got != Failed {
		t.Fatalf("got %v, want failed", got)
	}
	st, _ := e.State(testKey)
	if st.Attempt != 1 || string(st.Value) != "v1" {
		t.Fatalf("attempt %d value %q", st.Attempt, st.Value)
	}
}

func TestUnknownAndRemoved(t *testing.T) {
	e, src, _, _ := setup(t, false)
	if got := e.Open(Key{Dev: 1, Ino: 1}, &fakeRewriter{}); got != Unknown {
		t.Fatalf("got %v, want unknown", got)
	}
	e.Remove(testKey)
	if got := e.Open(testKey, &fakeRewriter{}); got != Unknown {
		t.Fatalf("got %v after Remove, want unknown", got)
	}
	if e.Len() != 0 || len(src.getCalls()) != 0 {
		t.Fatalf("len %d calls %d", e.Len(), len(src.getCalls()))
	}
}

func TestOneFileAtATimeFilesInParallel(t *testing.T) {
	src := &fakeSource{}
	e := New(src, newFakeClock(), quietLog())
	e.Window = 0
	pod := NewPod(api.PodIdentity{UID: "u"})
	keyA, keyB := Key{Dev: 1, Ino: 1}, Key{Dev: 1, Ino: 2}
	e.Add(keyA, pod, api.SecretRef{ID: "a", File: "a"}, []byte("v"), false)
	e.Add(keyB, pod, api.SecretRef{ID: "b", File: "b"}, []byte("v"), false)

	entered := make(chan string, 8)
	release := make(chan struct{})
	src.reload = func(_ context.Context, ref api.SecretRef) ([]byte, error) {
		entered <- ref.ID
		<-release
		return []byte("v"), nil
	}

	var wg sync.WaitGroup
	for _, k := range []Key{keyA, keyA, keyB} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.Open(k, &fakeRewriter{})
		}()
	}
	got := map[string]int{}
	got[<-entered]++
	got[<-entered]++
	if got["a"] != 1 || got["b"] != 1 {
		t.Fatalf("first two reloads = %v, want one for each file", got)
	}
	select {
	case id := <-entered:
		t.Fatalf("a second reload of %s started while the first was still running", id)
	case <-time.After(100 * time.Millisecond):
	}
	release <- struct{}{}
	release <- struct{}{}
	if id := <-entered; id != "a" {
		t.Fatalf("third reload was for %s, want a", id)
	}
	close(release)
	wg.Wait()
	if n := len(src.getCalls()); n != 3 {
		t.Fatalf("Reload calls = %d, want 3", n)
	}
}
