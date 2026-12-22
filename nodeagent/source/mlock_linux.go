//go:build linux

package source

import "golang.org/x/sys/unix"

func mlockall() error { return unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE) }
