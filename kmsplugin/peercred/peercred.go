package peercred

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

type Listener struct {
	net.Listener
	allow []uint32
	log   *slog.Logger
}

// Wrap returns a listener whose Accept closes every connection from a peer
// UID not in allow and keeps waiting for the next one.
func Wrap(ln net.Listener, allow []uint32, log *slog.Logger) *Listener {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Listener{Listener: ln, allow: slices.Clone(allow), log: log}
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := c.(*net.UnixConn)
		if !ok {
			l.log.Warn("closing non-unix connection", "addr", l.Addr().String())
			if cerr := c.Close(); cerr != nil {
				l.log.Warn("close refused connection", "addr", l.Addr().String(), "error", cerr)
			}
			continue
		}
		cred, err := Get(uc)
		if err != nil {
			l.log.Warn("closing connection without peer credentials", "addr", l.Addr().String(), "error", err)
			if cerr := c.Close(); cerr != nil {
				l.log.Warn("close refused connection", "addr", l.Addr().String(), "error", cerr)
			}
			continue
		}
		if !slices.Contains(l.allow, cred.Uid) {
			l.log.Warn("closing connection from a uid not allowed", "addr", l.Addr().String(), "uid", cred.Uid, "pid", cred.Pid)
			if cerr := c.Close(); cerr != nil {
				l.log.Warn("close refused connection", "addr", l.Addr().String(), "error", cerr)
			}
			continue
		}
		return c, nil
	}
}

func Get(c *net.UnixConn) (*unix.Ucred, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	if serr != nil {
		return nil, serr
	}
	return cred, nil
}

// ListenUnix creates the parent directory if needed, replaces a stale socket
// file, listens, and sets the socket file mode.
func ListenUnix(path string, mode, dirMode os.FileMode) (*net.UnixListener, error) {
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(path, mode); err != nil {
		return nil, errors.Join(err, ln.Close())
	}
	return ln, nil
}
