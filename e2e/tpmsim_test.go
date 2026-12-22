package e2e

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/google/go-tpm-tools/simulator"
)

// tpmSimArg makes the test binary serve a simulated TPM instead of running
// tests. The simulator library holds one TPM per process, and each master
// needs its own, so every simulated TPM runs in a process of its own.
const tpmSimArg = "serve-simulated-tpm"

func init() {
	if len(os.Args) == 3 && os.Args[1] == tpmSimArg {
		if err := serveSimulatedTPM(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "simulated TPM:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func requireTPMSimulator(t *testing.T) {
	t.Helper()
	sim, err := simulator.Get()
	if err != nil {
		t.Skipf("TPM simulator unavailable: %v", err)
	}
	sim.Close()
}

// startTPM returns a symlink to a pseudo-terminal with a simulated TPM
// behind it. The plugin opens it as it opens /dev/tpmrm0, and the simulator
// outlives plugin restarts, so a restarted plugin finds the same seeds.
func (h *harness) startTPM(node string) (*proc, string) {
	h.t.Helper()
	self, err := os.Executable()
	if err != nil {
		h.t.Fatal(err)
	}
	link := h.path("run/tpm-" + node)
	p := h.start("tpm-"+node, self, tpmSimArg, link)
	h.eventually("simulated TPM for "+node, 2*time.Minute, func() error {
		_, err := os.Stat(link)
		return err
	}, p)
	return p, link
}

func serveSimulatedTPM(link string) error {
	sim, err := simulator.Get()
	if err != nil {
		return err
	}
	defer sim.Close()
	master, slavePath, err := openPTY()
	if err != nil {
		return err
	}
	// Holding the terminal side open keeps the master readable while no
	// plugin has the device open, for example during a plugin restart.
	slave, err := syscall.Open(slavePath, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", slavePath, err)
	}
	defer syscall.Close(slave)
	if err := makeRaw(slave); err != nil {
		return err
	}
	tmp := link + ".tmp"
	os.Remove(tmp)
	if err := os.Symlink(slavePath, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Clean(link)); err != nil {
		return err
	}
	fmt.Printf("simulated TPM on %s, linked from %s\n", slavePath, link)

	rsp := make([]byte, 1<<16)
	for {
		cmd, err := readTPMCommand(master)
		if err != nil {
			return err
		}
		if _, err := sim.Write(cmd); err != nil {
			return fmt.Errorf("simulator: %w", err)
		}
		n, err := sim.Read(rsp)
		if err != nil {
			return fmt.Errorf("simulator: %w", err)
		}
		if err := writeAll(master, rsp[:n]); err != nil {
			return err
		}
	}
}

func openPTY() (int, string, error) {
	fd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", fmt.Errorf("open /dev/ptmx: %w", err)
	}
	var unlock int32
	if err := ioctl(fd, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		syscall.Close(fd)
		return -1, "", fmt.Errorf("unlock pty: %w", err)
	}
	var n uint32
	if err := ioctl(fd, syscall.TIOCGPTN, unsafe.Pointer(&n)); err != nil {
		syscall.Close(fd)
		return -1, "", fmt.Errorf("pty number: %w", err)
	}
	return fd, fmt.Sprintf("/dev/pts/%d", n), nil
}

// makeRaw turns off every line discipline feature, so TPM commands and
// responses pass through the terminal byte for byte.
func makeRaw(fd int) error {
	var tio syscall.Termios
	if err := ioctl(fd, syscall.TCGETS, unsafe.Pointer(&tio)); err != nil {
		return fmt.Errorf("TCGETS: %w", err)
	}
	tio.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR |
		syscall.IGNCR | syscall.ICRNL | syscall.IXON | syscall.IXOFF
	tio.Oflag &^= syscall.OPOST
	tio.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	tio.Cflag &^= syscall.CSIZE | syscall.PARENB
	tio.Cflag |= syscall.CS8
	tio.Cc[syscall.VMIN] = 1
	tio.Cc[syscall.VTIME] = 0
	if err := ioctl(fd, syscall.TCSETS, unsafe.Pointer(&tio)); err != nil {
		return fmt.Errorf("TCSETS: %w", err)
	}
	return nil
}

func ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

// readTPMCommand reads one command: a 10-byte header whose bytes 2 to 5
// hold the total size, then the rest.
func readTPMCommand(fd int) ([]byte, error) {
	hdr := make([]byte, 10)
	if err := readFull(fd, hdr); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(hdr[2:6])
	if size < 10 || size > 1<<16 {
		return nil, fmt.Errorf("TPM command header %x has size %d", hdr, size)
	}
	cmd := make([]byte, size)
	copy(cmd, hdr)
	if err := readFull(fd, cmd[10:]); err != nil {
		return nil, err
	}
	return cmd, nil
}

func readFull(fd int, b []byte) error {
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

func writeAll(fd int, b []byte) error {
	for len(b) > 0 {
		n, err := syscall.Write(fd, b)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}
