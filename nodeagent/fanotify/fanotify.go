package fanotify

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	InitFlags      = unix.FAN_CLASS_CONTENT | unix.FAN_CLOEXEC
	EventFileFlags = unix.O_RDONLY | unix.O_LARGEFILE | unix.O_CLOEXEC
)

var metadataSize = binary.Size(unix.FanotifyEventMetadata{})

type Event struct {
	Fd   int
	Pid  int32
	Mask uint64
}

func (e Event) Key() (dev, ino uint64, err error) {
	var st unix.Stat_t
	if err := unix.Fstat(e.Fd, &st); err != nil {
		return 0, 0, err
	}
	return st.Dev, st.Ino, nil
}

type Handler func(Event)

type Notifier struct {
	fd    int
	wakeR int
	wakeW int
	log   *slog.Logger

	inflight sync.WaitGroup
	mu       sync.Mutex
	running  bool
	closed   bool
	done     chan struct{}
}

func New(log *slog.Logger) (*Notifier, error) {
	if log == nil {
		log = slog.Default()
	}
	fd, err := unix.FanotifyInit(InitFlags, EventFileFlags)
	if err != nil {
		return nil, fmt.Errorf("fanotify_init: %w", err)
	}
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return nil, errors.Join(fmt.Errorf("pipe2: %w", err), unix.Close(fd))
	}
	return &Notifier{fd: fd, wakeR: p[0], wakeW: p[1], log: log, done: make(chan struct{})}, nil
}

func (n *Notifier) Mark(f *os.File) error {
	if err := unix.FanotifyMark(n.fd, unix.FAN_MARK_ADD, unix.FAN_OPEN_PERM, int(f.Fd()), ""); err != nil {
		return fmt.Errorf("fanotify_mark add %s: %w", f.Name(), err)
	}
	return nil
}

func (n *Notifier) Unmark(f *os.File) error {
	if err := unix.FanotifyMark(n.fd, unix.FAN_MARK_REMOVE, unix.FAN_OPEN_PERM, int(f.Fd()), ""); err != nil {
		return fmt.Errorf("fanotify_mark remove %s: %w", f.Name(), err)
	}
	return nil
}

func (n *Notifier) Run(h Handler) error {
	n.mu.Lock()
	if n.closed || n.running {
		n.mu.Unlock()
		return errors.New("fanotify notifier closed or already running")
	}
	n.running = true
	n.mu.Unlock()
	defer close(n.done)
	buf := make([]byte, 256*metadataSize)
	fd, wakeR := n.fd, n.wakeR
	if fd < 0 || fd > math.MaxInt32 || wakeR < 0 || wakeR > math.MaxInt32 {
		return fmt.Errorf("fanotify descriptors %d and %d are out of range", fd, wakeR)
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}, {Fd: int32(wakeR), Events: unix.POLLIN}}
	for {
		fds[0].Revents, fds[1].Revents = 0, 0
		if _, err := unix.Poll(fds, -1); err != nil {
			if err == unix.EINTR {
				continue
			}
			return fmt.Errorf("poll: %w", err)
		}
		if fds[1].Revents != 0 {
			return nil
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
				return fmt.Errorf("fanotify fd poll error: revents %#x", fds[0].Revents)
			}
			continue
		}
		nr, err := unix.Read(n.fd, buf)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil {
			return fmt.Errorf("read fanotify events: %w", err)
		}
		if err := n.parse(buf[:nr], h); err != nil {
			return err
		}
	}
}

func (n *Notifier) parse(b []byte, h Handler) error {
	for len(b) >= metadataSize {
		var m unix.FanotifyEventMetadata
		if err := binary.Read(bytes.NewReader(b[:metadataSize]), binary.NativeEndian, &m); err != nil {
			return fmt.Errorf("decode fanotify event: %w", err)
		}
		if m.Vers != unix.FANOTIFY_METADATA_VERSION {
			return fmt.Errorf("fanotify metadata version %d, want %d", m.Vers, unix.FANOTIFY_METADATA_VERSION)
		}
		if int(m.Event_len) < metadataSize || int(m.Event_len) > len(b) {
			return fmt.Errorf("bad fanotify event length %d", m.Event_len)
		}
		b = b[m.Event_len:]
		if m.Fd == unix.FAN_NOFD {
			if m.Mask&unix.FAN_Q_OVERFLOW != 0 {
				n.log.Error("fanotify queue overflow")
			}
			continue
		}
		ev := Event{Fd: int(m.Fd), Pid: m.Pid, Mask: m.Mask}
		if m.Mask&unix.FAN_OPEN_PERM == 0 {
			if err := unix.Close(ev.Fd); err != nil {
				n.log.Error("close fanotify event fd", "pid", ev.Pid, "err", err)
			}
			continue
		}
		n.inflight.Add(1)
		go func() {
			defer n.inflight.Done()
			Serve(ev, h, n.respond, n.log)
		}()
	}
	return nil
}

func Serve(ev Event, h Handler, respond func(Event, uint32), log *slog.Logger) {
	defer respond(ev, unix.FAN_ALLOW)
	defer func() {
		if r := recover(); r != nil {
			log.Error("panic in fanotify handler, allowing the open", "pid", ev.Pid, "panic", r)
		}
	}()
	h(ev)
}

func (n *Notifier) respond(ev Event, response uint32) {
	defer func() {
		if err := unix.Close(ev.Fd); err != nil {
			n.log.Error("close fanotify event fd", "pid", ev.Pid, "err", err)
		}
	}()
	fd := ev.Fd
	if fd < 0 || fd > math.MaxInt32 {
		n.log.Error("fanotify event fd out of range", "pid", ev.Pid, "fd", fd)
		return
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, unix.FanotifyResponse{Fd: int32(fd), Response: response}); err != nil {
		n.log.Error("encode fanotify response", "err", err)
		return
	}
	for {
		_, err := unix.Write(n.fd, buf.Bytes())
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			n.log.Error("write fanotify response", "pid", ev.Pid, "err", err)
		}
		return
	}
}

func (n *Notifier) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	running := n.running
	n.mu.Unlock()
	if running {
		if _, err := unix.Write(n.wakeW, []byte{0}); err != nil && !errors.Is(err, unix.EAGAIN) {
			n.log.Error("wake fanotify loop", "err", err)
		}
		<-n.done
	}
	n.inflight.Wait()
	return errors.Join(unix.Close(n.fd), unix.Close(n.wakeR), unix.Close(n.wakeW))
}
