package tpm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"golang.org/x/sys/unix"
)

func TestDeviceCommandsSurviveSignals(t *testing.T) {
	path := simulatedDevice(t, newSim(t))
	tc, err := openDevice(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := tc.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if kerr := syscall.Kill(os.Getpid(), syscall.SIGURG); kerr != nil {
					t.Error(kerr)
					return
				}
				time.Sleep(20 * time.Microsecond)
			}
		}
	}()
	const n = 2000
	errs := 0
	for i := 0; i < n; i++ {
		if _, err := (tpm2.GetRandom{BytesRequested: uint16(1 + i%32)}).Execute(tc); err != nil {
			errs++
			if errs <= 3 {
				t.Logf("command %d: %v", i, err)
			}
		}
	}
	close(stop)
	wg.Wait()
	if errs > 0 {
		t.Fatalf("%d of %d commands failed while signals arrived", errs, n)
	}
}

func TestDeviceRefusesOtherFileTypes(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openDevice(file); err == nil || !strings.Contains(err.Error(), "is not a character device") {
		t.Fatalf("regular file: %v", err)
	}
	block := filepath.Join(dir, "example-b")
	if err := syscall.Mknod(block, syscall.S_IFBLK|0o600, 7<<8); err != nil {
		t.Skipf("cannot make a block device node: %v", err)
	}
	if _, err := openDevice(block); err == nil || !strings.Contains(err.Error(), "is not a character device") {
		t.Fatalf("block device: %v", err)
	}
}

func simulatedDevice(t *testing.T, sim *simulator.Simulator) string {
	t.Helper()
	master, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	if err = unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	num, err := unix.IoctlGetUint32(master, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/dev/pts/%d", num)
	slave, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	tio, err := unix.IoctlGetTermios(slave, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	tio.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON | syscall.IXOFF
	tio.Oflag &^= syscall.OPOST
	tio.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	tio.Cflag &^= syscall.CSIZE | syscall.PARENB
	tio.Cflag |= syscall.CS8
	tio.Cc[syscall.VMIN], tio.Cc[syscall.VTIME] = 1, 0
	if err = unix.IoctlSetTermios(slave, unix.TCSETS, tio); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		rsp := make([]byte, 1<<16)
		for {
			hdr := make([]byte, 10)
			if ptyRead(master, hdr) != nil {
				return
			}
			cmd := make([]byte, binary.BigEndian.Uint32(hdr[2:6]))
			copy(cmd, hdr)
			if ptyRead(master, cmd[10:]) != nil {
				return
			}
			if _, err := sim.Write(cmd); err != nil {
				return
			}
			n, err := sim.Read(rsp)
			if err != nil {
				return
			}
			for b := rsp[:n]; len(b) > 0; {
				w, err := syscall.Write(master, b)
				if errors.Is(err, syscall.EINTR) {
					continue
				}
				if err != nil {
					return
				}
				b = b[w:]
			}
		}
	}()
	t.Cleanup(func() {
		if err := syscall.Close(slave); err != nil {
			t.Error(err)
		}
		if err := syscall.Close(master); err != nil {
			t.Error(err)
		}
		<-done
	})
	return path
}

func ptyRead(fd int, b []byte) error {
	for len(b) > 0 {
		n, err := syscall.Read(fd, b)
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case err != nil:
			return err
		case n == 0:
			return errors.New("terminal closed")
		}
		b = b[n:]
	}
	return nil
}
