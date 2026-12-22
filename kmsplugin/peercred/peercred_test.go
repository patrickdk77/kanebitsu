package peercred

import (
	"io"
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
	t.Cleanup(func() { os.RemoveAll(d) })
	return filepath.Join(d, "sub", "s.sock")
}

func TestAllowedUIDGetsThrough(t *testing.T) {
	path := sockPath(t)
	ln, err := ListenUnix(path, 0o600, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	wl := Wrap(ln, []uint32{uint32(os.Getuid())}, nil)
	defer wl.Close()
	go func() {
		c, err := wl.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()

	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q, %v", buf, err)
	}
}

func TestOtherUIDIsClosed(t *testing.T) {
	path := sockPath(t)
	ln, err := ListenUnix(path, 0o600, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	wl := Wrap(ln, []uint32{uint32(os.Getuid()) + 1}, nil)
	accepted := make(chan net.Conn, 1)
	done := make(chan error, 1)
	go func() {
		c, err := wl.Accept()
		if c != nil {
			accepted <- c
		}
		done <- err
	}()

	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(make([]byte, 1))
	if err != io.EOF || n != 0 {
		t.Fatalf("read from a denied connection: n=%d err=%v, want EOF", n, err)
	}

	wl.Close()
	if err := <-done; err == nil {
		t.Fatal("Accept returned no error after Close")
	}
	select {
	case c := <-accepted:
		c.Close()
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
	defer ln.Close()
	go func() {
		c, err := net.Dial("unix", path)
		if err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	c, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cred, err := Get(c)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Uid != uint32(os.Getuid()) || cred.Pid != int32(os.Getpid()) {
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
	ln.Close()
	ln, err = ListenUnix(path, 0o666, 0o700)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	ln.Close()

	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(path, 0o600, 0o700); err == nil {
		t.Fatal("ListenUnix replaced a regular file")
	}
}
