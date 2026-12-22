package reload

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	DefaultTimeout = 15 * time.Second
	DefaultWindow  = time.Second
)

type Clock interface {
	Now() time.Time
}

type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }

type Key struct {
	Dev uint64
	Ino uint64
}

type Rewriter interface {
	Rewrite(value []byte) error
}

type Outcome int

const (
	Unknown Outcome = iota
	FirstOpen
	Repeat
	Unchanged
	Reloaded
	Failed
)

func (o Outcome) String() string {
	switch o {
	case FirstOpen:
		return "first-open"
	case Repeat:
		return "repeat"
	case Unchanged:
		return "unchanged"
	case Reloaded:
		return "reloaded"
	case Failed:
		return "failed"
	}
	return "unknown"
}

type Pod struct {
	mu sync.Mutex
	id api.PodIdentity
}

func NewPod(id api.PodIdentity) *Pod { return &Pod{id: id} }

func (p *Pod) Get() api.PodIdentity {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.id
}

func (p *Pod) SetTokens(tokens map[string]string, token string, expiry time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.id.Tokens = tokens
	p.id.Token = token
	p.id.TokenExpiry = expiry
}

type file struct {
	mu         sync.Mutex
	pod        *Pod
	ref        api.SecretRef
	value      []byte
	fresh      bool
	lastServed time.Time
	attempt    int
}

type Engine struct {
	Source  api.SecretSource
	Clock   Clock
	Log     *slog.Logger
	Timeout time.Duration
	Window  time.Duration

	mu    sync.Mutex
	files map[Key]*file
}

func New(src api.SecretSource, clock Clock, log *slog.Logger) *Engine {
	if clock == nil {
		clock = SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &Engine{
		Source:  src,
		Clock:   clock,
		Log:     log,
		Timeout: DefaultTimeout,
		Window:  DefaultWindow,
		files:   map[Key]*file{},
	}
}

func (e *Engine) Add(key Key, pod *Pod, ref api.SecretRef, value []byte, fresh bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.files[key] = &file{pod: pod, ref: ref, value: value, fresh: fresh}
}

func (e *Engine) Remove(key Key) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.files, key)
}

func (e *Engine) Len() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.files)
}

type FileState struct {
	Ref        api.SecretRef
	Value      []byte
	Fresh      bool
	Attempt    int
	LastServed time.Time
}

func (e *Engine) State(key Key) (FileState, bool) {
	e.mu.Lock()
	f := e.files[key]
	e.mu.Unlock()
	if f == nil {
		return FileState{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return FileState{Ref: f.ref, Value: f.value, Fresh: f.fresh, Attempt: f.attempt, LastServed: f.lastServed}, true
}

func (e *Engine) Open(key Key, rw Rewriter) Outcome {
	e.mu.Lock()
	f := e.files[key]
	e.mu.Unlock()
	if f == nil {
		return Unknown
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	now := e.Clock.Now()
	if f.fresh {
		f.fresh = false
		f.lastServed = now
		return FirstOpen
	}
	if !f.lastServed.IsZero() && now.Sub(f.lastServed) < e.Window {
		return Repeat
	}

	f.attempt++
	previousRead := f.lastServed
	pod := f.pod.Get()
	log := e.Log.With("namespace", pod.Namespace, "pod", pod.Name, "secret", f.ref.ID, "file", f.ref.File, "attempt", f.attempt)

	outcome := Unchanged
	value, err := e.reload(pod, f.ref, f.value, f.attempt, previousRead)
	switch {
	case err != nil:
		outcome = Failed
		log.Warn("reload failed, serving the old value", "err", err)
	case value == nil:
		outcome = Failed
		log.Warn("source returned no value, serving the old value")
	case !bytes.Equal(value, f.value):
		if err := rw.Rewrite(value); err != nil {
			outcome = Failed
			log.Warn("rewrite failed, serving the old value", "err", err)
			break
		}
		f.value = value
		f.attempt = 0
		outcome = Reloaded
		log.Info("secret file rewritten")
	default:
		log.Debug("secret unchanged")
	}
	f.lastServed = e.Clock.Now()
	return outcome
}

type result struct {
	value []byte
	err   error
}

func (e *Engine) reload(pod api.PodIdentity, ref api.SecretRef, current []byte, attempt int, previousRead time.Time) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), e.Timeout)
	defer cancel()
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{err: fmt.Errorf("source panic: %v", r)}
			}
		}()
		v, err := e.Source.Reload(ctx, pod, ref, current, attempt, previousRead)
		ch <- result{value: v, err: err}
	}()
	select {
	case r := <-ch:
		return r.value, r.err
	case <-ctx.Done():
		return nil, fmt.Errorf("reload: %w", ctx.Err())
	}
}
