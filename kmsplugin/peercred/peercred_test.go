package peercred

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sockPath(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "swp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(d); err != nil {
			t.Error(err)
		}
	})
	return filepath.Join(d, "sub", "s.sock")
}

func ownUID() (uint32, error) {
	uid := os.Getuid()
	if uid < 0 || uid > math.MaxUint32 {
		return 0, fmt.Errorf("uid %d is out of range", uid)
	}
	return uint32(uid), nil
}

func TestAllowedUIDGetsThrough(t *testing.T) {
	path := sockPath(t)
	ln, err := ListenUnix(path, 0o600, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := ownUID()
	if err != nil {
		t.Fatal(err)
	}
	wl := Wrap(ln, []uint32{uid}, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, aerr := wl.Accept()
		if aerr != nil {
			if !errors.Is(aerr, net.ErrClosed) {
				t.Error(aerr)
			}
			return
		}
		if _, cerr := io.Copy(c, c); cerr != nil {
			t.Error(cerr)
		}
		if cerr := c.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	defer func() {
		if cerr := wl.Close(); cerr != nil {
			t.Error(cerr)
		}
		<-done
	}()

	var d net.Dialer
	c, err := d.DialContext(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := c.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q, %v", buf, err)
	}
}

func TestOtherUIDIsClosed(t *testing.T) {
	path := sockPath(t)
	ln, err := ListenUnix(path, 0o600, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := ownUID()
	if err != nil {
		t.Fatal(err)
	}
	wl := Wrap(ln, []uint32{uid + 1}, nil)
	accepted := make(chan net.Conn, 1)
	done := make(chan error, 1)
	go func() {
		c, aerr := wl.Accept()
		if c != nil {
			accepted <- c
		}
		done <- aerr
	}()

	var d net.Dialer
	c, err := d.DialContext(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := c.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := c.Read(make([]byte, 1))
	if !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("read from a denied connection: n=%d err=%v, want EOF", n, err)
	}

	if err = wl.Close(); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err == nil {
		t.Fatal("Accept returned no error after Close")
	}
	select {
	case c := <-accepted:
		if cerr := c.Close(); cerr != nil {
			t.Error(cerr)
		}
		t.Fatal("Accept returned a connection from a uid outside the allow list")
	default:
	}
}

func TestGetReportsOwnCredentials(t *testing.T) {
	path := sockPath(t)
	ln, err := ListenUnix(path, 0o600, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := ln.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	clientErr := make(chan error, 1)
	go func() {
		var d net.Dialer
		cc, derr := d.DialContext(t.Context(), "unix", path)
		if derr != nil {
			clientErr <- derr
			return
		}
		_, rerr := cc.Read(make([]byte, 1))
		if errors.Is(rerr, io.EOF) {
			rerr = nil
		}
		clientErr <- errors.Join(rerr, cc.Close())
	}()
	c, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := c.Close(); cerr != nil {
			t.Error(cerr)
		}
		if cerr := <-clientErr; cerr != nil {
			t.Error(cerr)
		}
	}()
	cred, err := Get(c)
	if err != nil {
		t.Fatal(err)
	}
	if int(cred.Uid) != os.Getuid() || int(cred.Pid) != os.Getpid() {
		t.Fatalf("cred %+v, want uid %d pid %d", cred, os.Getuid(), os.Getpid())
	}
}

func TestListenUnix(t *testing.T) {
	path := sockPath(t)
	ln, err := ListenUnix(path, 0o600, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode %v", fi.Mode())
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %v", di.Mode())
	}

	ln.SetUnlinkOnClose(false)
	if err = ln.Close(); err != nil {
		t.Fatal(err)
	}
	ln, err = ListenUnix(path, 0o666, 0o700)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	if err = ln.Close(); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(path, 0o600, 0o700); err == nil {
		t.Fatal("ListenUnix replaced a regular file")
	}
}
