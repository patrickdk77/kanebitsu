package fanotify

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/nodeagent/reload"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type response struct {
	fd       int
	response uint32
}

type recorder struct {
	mu  sync.Mutex
	got []response
}

func (r *recorder) respond(ev Event, resp uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, response{ev.Fd, resp})
}

type stubSource struct {
	reload func(ctx context.Context) ([]byte, error)
}

func (s stubSource) Mount(context.Context, api.PodIdentity, api.SecretRef) ([]byte, error) {
	return nil, nil
}

func (s stubSource) Reload(ctx context.Context, _ api.PodIdentity, _ api.SecretRef, _ []byte, _ int, _ time.Time) ([]byte, error) {
	return s.reload(ctx)
}

func (s stubSource) Forget(api.PodIdentity) {}

type panicRewriter struct{}

func (panicRewriter) Rewrite([]byte) error { panic("rewrite exploded") }

func TestServeAlwaysAllows(t *testing.T) {
	key := reload.Key{Dev: 1, Ino: 2}
	engineWith := func(fn func(ctx context.Context) ([]byte, error)) *reload.Engine {
		e := reload.New(stubSource{reload: fn}, nil, quietLog())
		e.Timeout = 50 * time.Millisecond
		e.Add(key, reload.NewPod(api.PodIdentity{}), api.SecretRef{ID: "s", File: "f"}, []byte("old"), false)
		return e
	}
	cases := map[string]Handler{
		"normal": func(Event) {},
		"panic":  func(Event) { panic("handler exploded") },
		"reload error": func(Event) {
			engineWith(func(context.Context) ([]byte, error) { return nil, errors.New("boom") }).Open(key, panicRewriter{})
		},
		"reload timeout": func(Event) {
			engineWith(func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }).Open(key, panicRewriter{})
		},
		"reload panic": func(Event) {
			engineWith(func(context.Context) ([]byte, error) { panic("source exploded") }).Open(key, panicRewriter{})
		},
		"rewrite panic": func(Event) {
			engineWith(func(context.Context) ([]byte, error) { return []byte("new"), nil }).Open(key, panicRewriter{})
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{}
			Serve(Event{Fd: 99, Pid: 1234}, h, rec.respond, quietLog())
			if len(rec.got) != 1 || rec.got[0] != (response{99, unix.FAN_ALLOW}) {
				t.Fatalf("responses = %+v, want exactly one FAN_ALLOW for fd 99", rec.got)
			}
		})
	}
}

func encodeEvent(t *testing.T, buf *bytes.Buffer, m unix.FanotifyEventMetadata) {
	t.Helper()
	m.Event_len = unix.FAN_EVENT_METADATA_LEN
	m.Metadata_len = unix.FAN_EVENT_METADATA_LEN
	m.Vers = unix.FANOTIFY_METADATA_VERSION
	if err := binary.Write(buf, binary.NativeEndian, m); err != nil {
		t.Fatal(err)
	}
}

func TestParseRespondsToEveryPermissionEvent(t *testing.T) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	for _, fd := range p {
		defer func() {
			if cerr := unix.Close(fd); cerr != nil {
				t.Error(cerr)
			}
		}()
	}
	n := &Notifier{fd: p[1], log: quietLog()}

	evFds := make([]int, 0, 3)
	ev32 := make([]int32, 0, 3)
	for range 3 {
		fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		fd32, err := eventFd(fd)
		if err != nil {
			t.Fatal(err)
		}
		evFds = append(evFds, fd)
		ev32 = append(ev32, fd32)
	}
	var buf bytes.Buffer
	encodeEvent(t, &buf, unix.FanotifyEventMetadata{Mask: unix.FAN_OPEN_PERM, Fd: ev32[0], Pid: 10})
	encodeEvent(t, &buf, unix.FanotifyEventMetadata{Mask: unix.FAN_Q_OVERFLOW, Fd: unix.FAN_NOFD})
	encodeEvent(t, &buf, unix.FanotifyEventMetadata{Mask: unix.FAN_OPEN_PERM, Fd: ev32[1], Pid: 11})
	encodeEvent(t, &buf, unix.FanotifyEventMetadata{Mask: unix.FAN_OPEN, Fd: ev32[2], Pid: 12})

	var mu sync.Mutex
	var handled []int32
	err := n.parse(buf.Bytes(), func(ev Event) {
		mu.Lock()
		handled = append(handled, ev.Pid)
		mu.Unlock()
		if ev.Pid == 11 {
			panic("handler exploded")
		}
	})
	n.inflight.Wait()
	if err != nil {
		t.Fatal(err)
	}

	if len(handled) != 2 {
		t.Fatalf("handled pids %v, want 10 and 11", handled)
	}
	got := map[int32]uint32{}
	for range 2 {
		var r unix.FanotifyResponse
		if err := binary.Read(fdReader(p[0]), binary.NativeEndian, &r); err != nil {
			t.Fatal(err)
		}
		got[r.Fd] = r.Response
	}
	for _, fd := range ev32[:2] {
		if got[fd] != unix.FAN_ALLOW {
			t.Errorf("fd %d: response %v, want FAN_ALLOW", fd, got[fd])
		}
	}
	for _, fd := range evFds {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != unix.EBADF {
			t.Errorf("event fd %d still open after the event was handled", fd)
		}
	}
}

func TestParseRejectsMalformedEvents(t *testing.T) {
	n := &Notifier{fd: -1, log: quietLog()}
	var bad bytes.Buffer
	m := unix.FanotifyEventMetadata{Event_len: unix.FAN_EVENT_METADATA_LEN, Metadata_len: unix.FAN_EVENT_METADATA_LEN, Vers: 2, Fd: unix.FAN_NOFD}
	if err := binary.Write(&bad, binary.NativeEndian, m); err != nil {
		t.Fatal(err)
	}
	if err := n.parse(bad.Bytes(), func(Event) {}); err == nil {
		t.Errorf("wrong metadata version accepted")
	}
	bad.Reset()
	m.Vers = unix.FANOTIFY_METADATA_VERSION
	m.Event_len = 1000
	if err := binary.Write(&bad, binary.NativeEndian, m); err != nil {
		t.Fatal(err)
	}
	if err := n.parse(bad.Bytes(), func(Event) {}); err == nil {
		t.Errorf("event length past the buffer accepted")
	}
}

func eventFd(fd int) (int32, error) {
	if fd < 0 || fd > math.MaxInt32 {
		return 0, fmt.Errorf("fd %d is out of range", fd)
	}
	return int32(fd), nil
}

type fdReader int

func (f fdReader) Read(b []byte) (int, error) { return unix.Read(int(f), b) }

func TestEventFileFlagsReadOnly(t *testing.T) {
	if EventFileFlags != unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC {
		t.Errorf("EventFileFlags = %#x, want O_RDONLY|O_LARGEFILE|O_CLOEXEC", EventFileFlags)
	}
	if EventFileFlags&unix.O_ACCMODE != unix.O_RDONLY {
		t.Errorf("event fd access mode %#x, want O_RDONLY", EventFileFlags&unix.O_ACCMODE)
	}
}
