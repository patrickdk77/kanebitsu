package tpm

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/go-tpm/tpm2/transport"
)

// go-tpm polls an *os.File for each response and returns EINTR from that
// poll as an error, which leaves the response unread: a TPM character device
// then refuses the next command with EBUSY, and a pty hands the stale
// response to it. deviceFile is not an *os.File, so go-tpm skips the poll.
// The device is in blocking mode, so the TPM answers within write, and
// os.File retries EINTR on read.
type deviceFile struct{ *os.File }

func openDevice(path string) (transport.TPMCloser, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeCharDevice == 0 {
		return nil, fmt.Errorf("%s is not a character device", path)
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	_ = f.Fd()
	return transport.FromReadWriteCloser(deviceFile{f}), nil
}
