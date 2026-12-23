package fanotify_test

import (
	"bufio"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/patrickdk77/kanebitsu/nodeagent/driver"
	"github.com/patrickdk77/kanebitsu/nodeagent/fanotify"
	"github.com/patrickdk77/kanebitsu/nodeagent/internal/mountinfo"
)

func hasCapSysAdmin(t *testing.T) bool {
	t.Helper()
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return false
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && caps&(1<<unix.CAP_SYS_ADMIN) != 0
		}
	}
	return false
}

func readFileIn(dir, name string) (b []byte, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.ReadFile(name)
}

func openHeld(dir, name string) (f *os.File, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.OpenFile(name, os.O_RDWR, 0)
}

func openRDWRIn(dir, name string) (err error) {
	f, err := openHeld(dir, name)
	if err != nil {
		return err
	}
	return f.Close()
}

func TestFanotifyReadOnlyBindMount(t *testing.T) {
	if !hasCapSysAdmin(t) {
		t.Skip("fanotify permission events and bind mounts need CAP_SYS_ADMIN")
	}
	n, err := fanotify.New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("fanotify: %v", err)
		}
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			if cerr := n.Close(); cerr != nil {
				t.Error(cerr)
			}
		}
	}()
	dir := t.TempDir()
	rw, ro := filepath.Join(dir, "staging"), filepath.Join(dir, "target")
	for _, d := range []string{rw, ro} {
		if err = os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err = (driver.TmpfsMounter{}).Bind(rw, ro, true); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("bind mount: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if uerr := unix.Unmount(ro, unix.MNT_DETACH); uerr != nil && !errors.Is(uerr, unix.EINVAL) && !errors.Is(uerr, unix.ENOENT) {
			t.Error(uerr)
		}
	})
	if m, ok, lookupErr := mountinfo.Lookup(ro); lookupErr != nil || !ok || !m.Has("ro") {
		t.Fatalf("read-only bind in /proc/self/mountinfo: %+v, %v, %v", m, ok, lookupErr)
	}

	path := filepath.Join(rw, "secret")
	if err = os.WriteFile(path, []byte("old value that is longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = openRDWRIn(ro, "secret"); !errors.Is(err, unix.EROFS) {
		t.Fatalf("O_RDWR open through the read-only bind: %v, want EROFS", err)
	}
	var st unix.Stat_t
	if err = unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	held, err := openHeld(rw, "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := held.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()

	if err := n.Mark(held); err != nil {
		t.Fatal(err)
	}
	type seen struct {
		dev, ino uint64
		flags    int
		err      error
	}
	events := make(chan seen, 4)
	runErr := make(chan error, 1)
	go func() {
		runErr <- n.Run(func(ev fanotify.Event) {
			dev, ino, err := ev.Key()
			flags := -1
			if err == nil {
				flags, err = unix.FcntlInt(uintptr(ev.Fd), unix.F_GETFL, 0)
			}
			if err == nil {
				if err = held.Truncate(0); err == nil {
					_, err = held.WriteAt([]byte("new"), 0)
				}
			}
			events <- seen{dev, ino, flags, err}
		})
	}()

	read := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		b, err := readFileIn(ro, "secret")
		if err != nil {
			readErr <- err
			return
		}
		read <- b
	}()

	select {
	case b := <-read:
		if string(b) != "new" {
			t.Errorf("reader on the read-only bind got %q, want %q", b, "new")
		}
	case err := <-readErr:
		t.Fatalf("open through the read-only bind: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("open of the marked file did not complete")
	}
	ev := <-events
	if ev.err != nil {
		t.Fatalf("handler: %v", ev.err)
	}
	if ev.dev != st.Dev || ev.ino != st.Ino {
		t.Errorf("event fd identifies dev %d ino %d, want %d %d", ev.dev, ev.ino, st.Dev, st.Ino)
	}
	if ev.flags&unix.O_ACCMODE != unix.O_RDONLY {
		t.Errorf("event fd flags %#o, want O_RDONLY", ev.flags)
	}

	if err := n.Unmark(held); err != nil {
		t.Errorf("unmark: %v", err)
	}
	closed = true
	if err := n.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	if err := <-runErr; err != nil {
		t.Errorf("run: %v", err)
	}
}

func TestMarkGoesThroughHeldFd(t *testing.T) {
	if !hasCapSysAdmin(t) {
		t.Skip("fanotify permission events need CAP_SYS_ADMIN")
	}
	n, err := fanotify.New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("fanotify: %v", err)
		}
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			if cerr := n.Close(); cerr != nil {
				t.Error(cerr)
			}
		}
	}()
	dir := t.TempDir()
	path, moved, other := filepath.Join(dir, "secret"), filepath.Join(dir, "moved"), filepath.Join(dir, "other")
	for _, p := range []string{path, other} {
		if err = os.WriteFile(p, []byte(filepath.Base(p)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	held, err := openHeld(dir, "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := held.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	var heldSt, otherSt unix.Stat_t
	if err := unix.Fstat(int(held.Fd()), &heldSt); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(other, &otherSt); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(other), path); err != nil {
		t.Fatal(err)
	}

	if err := n.Mark(held); err != nil {
		t.Fatal(err)
	}
	type key struct{ dev, ino uint64 }
	events := make(chan key, 8)
	runErr := make(chan error, 1)
	go func() {
		runErr <- n.Run(func(ev fanotify.Event) {
			dev, ino, err := ev.Key()
			if err == nil {
				events <- key{dev, ino}
			}
		})
	}()
	read := func(p string) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			_, err := readFileIn(filepath.Dir(p), filepath.Base(p))
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("read %s: %v", p, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("open of %s did not complete", p)
		}
	}
	seen := func() []key {
		var out []key
		for {
			select {
			case k := <-events:
				out = append(out, k)
			default:
				return out
			}
		}
	}

	read(other)
	read(path)
	if got := seen(); len(got) != 0 {
		t.Errorf("opens of the symlink target raised events %v; the mark followed the path, not the held fd (other is dev %d ino %d)", got, otherSt.Dev, otherSt.Ino)
	}
	read(moved)
	if got := seen(); len(got) != 1 || got[0] != (key{heldSt.Dev, heldSt.Ino}) {
		t.Errorf("open of the held inode raised events %v, want one for dev %d ino %d", got, heldSt.Dev, heldSt.Ino)
	}

	if err := n.Unmark(held); err != nil {
		t.Fatalf("unmark: %v", err)
	}
	read(moved)
	if got := seen(); len(got) != 0 {
		t.Errorf("open after unmark raised events %v; the unmark did not reach the held inode", got)
	}

	closed = true
	if err := n.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	if err := <-runErr; err != nil {
		t.Errorf("run: %v", err)
	}
}
