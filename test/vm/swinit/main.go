package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	bundleDir = "/bundle"
	workDir   = "/work"
	outDir    = "/work/out"
	tpmDevice = "/dev/tpmrm0"
	memLimit  = 8 << 30
	peersFile = "/peers"
)

type testBinary struct {
	name    string
	timeout int
	run     string
}

func main() {
	switch {
	case os.Getpid() == 1:
		vmInit()
	case len(os.Args) >= 3 && os.Args[1] == "summarize":
		summary, ok := summarize(os.Args[2], os.Args[3:])
		fmt.Print(summary)
		if !ok {
			os.Exit(1)
		}
	case len(os.Args) == 4 && os.Args[1] == "mkcpio":
		if err := mkcpio(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, "swinit mkcpio:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: swinit summarize OUTDIR NAME... | swinit mkcpio ROOTDIR OUTFILE")
		os.Exit(2)
	}
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func readTests(path string) ([]testBinary, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var tests []testBinary
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) < 2 || len(f) > 3 || !nameRe.MatchString(f[0]) {
			return nil, fmt.Errorf("%s:%d: want NAME TIMEOUT_SECONDS [RUN_PATTERN]", path, i+1)
		}
		secs, err := strconv.Atoi(f[1])
		if err != nil || secs <= 0 {
			return nil, fmt.Errorf("%s:%d: bad timeout %q", path, i+1, f[1])
		}
		t := testBinary{name: f[0], timeout: secs}
		if len(f) == 3 {
			t.run = f[2]
		}
		tests = append(tests, t)
	}
	return tests, nil
}

func vmInit() {
	defer powerOff()
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("swinit: panic: %v\n", r)
		}
	}()
	if err := setup(); err != nil {
		fmt.Printf("swinit: %v\n", err)
		return
	}
	peers, err := readPeers(peersFile)
	if err != nil {
		fmt.Printf("swinit: %v\n", err)
		return
	}
	if err = setupNetwork(peers); err != nil {
		fmt.Printf("swinit: %v\n", err)
		return
	}
	tests, err := readTests("/tests.txt")
	if err != nil {
		fmt.Printf("swinit: %v\n", err)
		return
	}
	writeOut("system.txt", systemInfo())
	env := []string{"PATH=" + bundleDir, "KANEBITSU_E2E_BIN=" + bundleDir}
	if len(peers) > 0 {
		var ips []string
		for _, p := range peers {
			ips = append(ips, p.String())
		}
		env = append(env, "KANEBITSU_E2E_PEER_IPS="+strings.Join(ips, ","))
	}
	if b, err := os.ReadFile("/ldpath"); err == nil && strings.TrimSpace(string(b)) != "" {
		env = append(env, "LD_LIBRARY_PATH="+strings.TrimSpace(string(b)))
	}
	if isCharDevice(tpmDevice) {
		env = append(env, "KANEBITSU_TEST_TPM_DEVICE="+tpmDevice)
	}
	var names []string
	for _, t := range tests {
		fmt.Printf("swinit: running %s\n", t.name)
		runTest(t, env)
		names = append(names, t.name)
	}
	writeOut("dmesg.txt", dmesg())
	summary, _ := summarize(outDir, names)
	writeOut("SUMMARY", summary)
	files := []string{"system.txt"}
	for _, n := range names {
		files = append(files, n+".log", n+".status", n+".mounts.txt", n+".leftover")
	}
	files = append(files, "dmesg.txt", "SUMMARY")
	for _, f := range files {
		emit(f)
	}
	fmt.Println("@@SW-DONE@@")
}

func setup() error {
	type mnt struct {
		src, dst, typ, data string
		flags               uintptr
	}
	for _, m := range []mnt{
		{"proc", "/proc", "proc", "", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC},
		{"sysfs", "/sys", "sysfs", "", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC},
		{"devtmpfs", "/dev", "devtmpfs", "mode=0755", syscall.MS_NOSUID},
		{"tmpfs", workDir, "tmpfs", "size=1g,mode=0755", syscall.MS_NOSUID | syscall.MS_NODEV},
	} {
		if err := os.MkdirAll(m.dst, 0o750); err != nil {
			return err
		}
		if err := syscall.Mount(m.src, m.dst, m.typ, m.flags, m.data); err != nil {
			return fmt.Errorf("mount %s on %s: %w", m.typ, m.dst, err)
		}
	}
	if fd, err := syscall.Open("/dev/console", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0); err == nil {
		for i := 0; i < 3; i++ {
			if err = syscall.Dup3(fd, i, 0); err != nil {
				return errors.Join(fmt.Errorf("dup /dev/console to fd %d: %w", i, err), syscall.Close(fd))
			}
		}
		if err = syscall.Close(fd); err != nil {
			return fmt.Errorf("close /dev/console: %w", err)
		}
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_AS, &syscall.Rlimit{Cur: memLimit, Max: memLimit}); err != nil {
		return fmt.Errorf("setrlimit RLIMIT_AS: %w", err)
	}
	return os.MkdirAll(outDir, 0o750)
}

// readPeers reads the comma-separated IPv4 addresses run-vm.sh writes for a
// test set with peer addresses. A missing file means none.
func readPeers(path string) ([]netip.Addr, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var peers []netip.Addr
	for _, s := range strings.Split(strings.TrimSpace(string(data)), ",") {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("%s: %q is not an IPv4 address", path, s)
		}
		peers = append(peers, a)
	}
	return peers, nil
}

// setupNetwork brings lo up and adds each peer address to it as lo:1, lo:2
// and so on. The VM has no other interface.
func setupNetwork(peers []netip.Addr) (err error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	defer func() {
		err = errors.Join(err, syscall.Close(fd))
	}()
	fl, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err = unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, fl); err != nil {
		return fmt.Errorf("SIOCGIFFLAGS lo: %w", err)
	}
	fl.SetUint16(fl.Uint16() | unix.IFF_UP)
	if err = unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, fl); err != nil {
		return fmt.Errorf("SIOCSIFFLAGS lo: %w", err)
	}
	for i, ip := range peers {
		v4 := ip.As4()
		for _, step := range []struct {
			req  uint
			addr []byte
		}{{unix.SIOCSIFADDR, v4[:]}, {unix.SIOCSIFNETMASK, []byte{255, 255, 255, 255}}} {
			ifr, ierr := unix.NewIfreq(fmt.Sprintf("lo:%d", i+1))
			if ierr != nil {
				return ierr
			}
			if ierr = ifr.SetInet4Addr(step.addr); ierr != nil {
				return ierr
			}
			if ierr = unix.IoctlIfreq(fd, step.req, ifr); ierr != nil {
				return fmt.Errorf("ioctl %#x lo:%d: %w", step.req, i+1, ierr)
			}
		}
	}
	return nil
}

func powerOff() {
	for unix.IoctlSetInt(1, unix.TCSBRK, 1) == unix.EINTR {
	}
	syscall.Sync()
	if err := syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF); err != nil {
		fmt.Printf("swinit: power off: %v\n", err)
	}
}

func isCharDevice(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode()&fs.ModeCharDevice != 0
}

func writeOut(name, content string) {
	if err := writeIn(outDir, name, []byte(content)); err != nil {
		fmt.Printf("swinit: write %s: %v\n", name, err)
	}
}

func writeIn(dir, name string, data []byte) (err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.WriteFile(name, data, 0o600)
}

func emit(name string) {
	data, err := readIn(outDir, name)
	if err != nil {
		fmt.Printf("swinit: %v\n", err)
		return
	}
	fmt.Printf("@@SW-BEGIN %s@@\n", name)
	if _, err = os.Stdout.Write(data); err != nil {
		fmt.Fprintf(os.Stderr, "swinit: write %s: %v\n", name, err)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		fmt.Println()
	}
	fmt.Printf("@@SW-END %s@@\n", name)
}

func readIn(dir, name string) (b []byte, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.ReadFile(name)
}

func systemInfo() string {
	var b strings.Builder
	var u unix.Utsname
	if err := unix.Uname(&u); err == nil {
		fmt.Fprintf(&b, "uname -a: %s %s %s %s %s\n", unix.ByteSliceToString(u.Sysname[:]), unix.ByteSliceToString(u.Nodename[:]),
			unix.ByteSliceToString(u.Release[:]), unix.ByteSliceToString(u.Version[:]), unix.ByteSliceToString(u.Machine[:]))
	}
	for _, f := range []string{"version", "cmdline"} {
		if data, err := readIn("/proc", f); err == nil {
			fmt.Fprintf(&b, "/proc/%s: %s\n", f, strings.TrimSpace(string(data)))
		} else {
			fmt.Fprintf(&b, "/proc/%s: %v\n", f, err)
		}
	}
	fmt.Fprintf(&b, "uid: %d\n", os.Geteuid())
	fmt.Fprintf(&b, "cpus: %d\n", runtime.NumCPU())
	for _, want := range []struct{ file, prefix string }{{"/proc/self/status", "CapEff:"}, {"/proc/meminfo", "MemTotal:"}} {
		if data, err := os.ReadFile(want.file); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, want.prefix) {
					fmt.Fprintln(&b, strings.Join(strings.Fields(line), " "))
				}
			}
		}
	}
	if isCharDevice(tpmDevice) {
		fmt.Fprintf(&b, "tpm: %s present, TestHardwareTPM enabled\n", tpmDevice)
	} else {
		fmt.Fprintf(&b, "tpm: %s absent, TestHardwareTPM will skip\n", tpmDevice)
	}
	b.WriteString(kernelConfig())
	return b.String()
}

var kconfigRe = regexp.MustCompile(`^(# )?CONFIG_(FANOTIFY|FANOTIFY_ACCESS_PERMISSIONS|TMPFS)( is not set|=)`)

func kernelConfig() string {
	f, err := os.Open("/proc/config.gz")
	if err != nil {
		return "kernel config: no /proc/config.gz in the guest; run-vm.sh records the booted kernel's config in host-kernel-config.txt\n"
	}
	var b strings.Builder
	if zr, zerr := gzip.NewReader(f); zerr != nil {
		fmt.Fprintf(&b, "kernel config: /proc/config.gz: %v\n", zerr)
	} else {
		b.WriteString("/proc/config.gz:\n")
		sc := bufio.NewScanner(zr)
		for sc.Scan() {
			if kconfigRe.MatchString(sc.Text()) {
				b.WriteString(sc.Text() + "\n")
			}
		}
	}
	if err = f.Close(); err != nil {
		fmt.Fprintf(&b, "kernel config: close /proc/config.gz: %v\n", err)
	}
	return b.String()
}

func dmesg() string {
	buf := make([]byte, 4<<20)
	n, err := syscall.Klogctl(3, buf)
	if err != nil {
		return fmt.Sprintf("klogctl: %v\n", err)
	}
	return string(buf[:n])
}

func runTest(t testBinary, env []string) {
	dir := filepath.Join(workDir, t.name)
	tmp := filepath.Join(dir, "tmp")
	status := ""
	defer func() { writeOut(t.name+".status", status+"\n") }()
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		status = fmt.Sprintf("exit=127 seconds=0 error=%q", err.Error())
		return
	}
	logf, err := os.Create(filepath.Join(outDir, t.name+".log"))
	if err != nil {
		status = fmt.Sprintf("exit=127 seconds=0 error=%q", err.Error())
		return
	}
	defer func() {
		if cerr := logf.Close(); cerr != nil {
			status += fmt.Sprintf(" close-log-error=%q", cerr.Error())
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(t.timeout+30)*time.Second)
	defer cancel()
	args := []string{"-test.v", "-test.count=1", "-test.timeout=" + strconv.Itoa(t.timeout) + "s"}
	if t.run != "" {
		args = append(args, "-test.run="+t.run)
	}
	cmd := exec.CommandContext(ctx, filepath.Join(bundleDir, t.name), args...) //nolint:gosec // the VM init runs the test binaries in the bundle
	cmd.Dir = dir
	cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + tmp}, env...)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.WaitDelay = 10 * time.Second
	start := time.Now()
	err = cmd.Run()
	secs := int(time.Since(start).Round(time.Second).Seconds())
	code := 0
	extra := ""
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			code = 128 + int(ws.Signal())
		} else {
			code = ee.ExitCode()
		}
	default:
		code = 127
		extra = fmt.Sprintf(" error=%q", err.Error())
	}
	if ctx.Err() != nil {
		extra += " killed-after-timeout"
	}
	status = fmt.Sprintf("exit=%d seconds=%d%s", code, secs, extra)
	checkMounts(t.name, dir)
}

func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func checkMounts(name, dir string) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		writeOut(name+".mounts.txt", fmt.Sprintf("/proc/self/mountinfo: %v\n", err))
		return
	}
	writeOut(name+".mounts.txt", "/proc/self/mountinfo after "+name+"\n"+string(data))
	var left []string
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) > 4 {
			if mp := unescapeMount(f[4]); strings.HasPrefix(mp, dir+"/") {
				left = append(left, mp)
			}
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(left)))
	var b strings.Builder
	for _, mp := range left {
		b.WriteString(mp + "\n")
		if err := syscall.Unmount(mp, syscall.MNT_DETACH); err != nil {
			fmt.Printf("swinit: unmount %s: %v\n", mp, err)
		}
	}
	writeOut(name+".leftover", b.String())
}

var (
	headerRe = regexp.MustCompile(`^=== (RUN|NAME|CONT)\s+(\S+)`)
	resultRe = regexp.MustCompile(`^\s*--- (PASS|FAIL|SKIP): (\S+) \(`)
	logRe    = regexp.MustCompile(`^\s+(\S+\.go:\d+: .*)$`)
)

func summarize(dir string, names []string) (summary string, ok bool) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Sprintf("MISSING  %v\n", err), false
	}
	defer func() {
		if cerr := root.Close(); cerr != nil {
			summary += fmt.Sprintf("CLOSE    %s %v\n", dir, cerr)
			ok = false
		}
	}()
	var b strings.Builder
	total := map[string]int{}
	ok = true
	for _, name := range names {
		status := "status missing"
		if s, err := root.ReadFile(name + ".status"); err == nil {
			status = strings.TrimSpace(string(s))
		}
		fmt.Fprintf(&b, "BINARY   %s %s\n", name, status)
		if !strings.HasPrefix(status, "exit=0 ") {
			ok = false
		}
		f, err := root.Open(name + ".log")
		if err != nil {
			fmt.Fprintf(&b, "MISSING  %s %v\n", name, err)
			total["MISSING"]++
			ok = false
			continue
		}
		var order []string
		result := map[string]string{}
		reason := map[string]string{}
		current := ""
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			line := sc.Text()
			if m := headerRe.FindStringSubmatch(line); m != nil {
				current = m[2]
				if _, seen := result[current]; !seen && m[1] == "RUN" {
					order = append(order, current)
					result[current] = ""
				}
				continue
			}
			if m := resultRe.FindStringSubmatch(line); m != nil {
				if _, seen := result[m[2]]; !seen {
					order = append(order, m[2])
				}
				result[m[2]] = m[1]
				continue
			}
			if m := logRe.FindStringSubmatch(line); m != nil && current != "" {
				reason[current] = m[1]
			}
		}
		if err := sc.Err(); err != nil {
			fmt.Fprintf(&b, "LOGERROR %s %v\n", name, err)
			ok = false
		}
		if err := f.Close(); err != nil {
			fmt.Fprintf(&b, "LOGERROR %s %v\n", name, err)
			ok = false
		}
		for _, t := range order {
			r := result[t]
			if r == "" {
				r = "NORESULT"
			}
			total[r]++
			line := fmt.Sprintf("%-8s %s %s", r, name, t)
			if r == "SKIP" && reason[t] != "" {
				line += "  (" + reason[t] + ")"
			}
			b.WriteString(line + "\n")
			if r == "FAIL" || r == "NORESULT" {
				ok = false
			}
		}
		if data, err := root.ReadFile(name + ".leftover"); err == nil {
			for _, mp := range strings.Fields(string(data)) {
				fmt.Fprintf(&b, "LEFTOVER %s %s\n", name, mp)
				total["LEFTOVER"]++
				ok = false
			}
		}
	}
	fmt.Fprintf(&b, "TOTAL    PASS=%d FAIL=%d SKIP=%d NORESULT=%d LEFTOVER=%d MISSING=%d\n",
		total["PASS"], total["FAIL"], total["SKIP"], total["NORESULT"], total["LEFTOVER"], total["MISSING"])
	return b.String(), ok
}

type cpioWriter struct {
	w   *bufio.Writer
	off int64
	ino uint32
}

func (c *cpioWriter) write(p []byte) error {
	n, err := c.w.Write(p)
	c.off += int64(n)
	return err
}

func (c *cpioWriter) pad() error {
	if r := c.off % 4; r != 0 {
		return c.write(make([]byte, 4-r))
	}
	return nil
}

func (c *cpioWriter) header(name string, mode, nlink uint32, mtime, size int64, rdevMajor, rdevMinor uint32) error {
	if size < 0 || size > math.MaxUint32 {
		return fmt.Errorf("%s: size %d does not fit a newc header", name, size)
	}
	if mtime < 0 || mtime > math.MaxUint32 {
		return fmt.Errorf("%s: mtime %d does not fit a newc header", name, mtime)
	}
	h := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		c.ino, mode, 0, 0, nlink, uint32(mtime), uint32(size), 0, 0, rdevMajor, rdevMinor, len(name)+1, 0)
	c.ino++
	if err := c.write([]byte(h + name + "\x00")); err != nil {
		return err
	}
	return c.pad()
}

func (c *cpioWriter) entry(name string, mode, nlink uint32, mtime int64, rdevMajor, rdevMinor uint32, data []byte) error {
	if err := c.header(name, mode, nlink, mtime, int64(len(data)), rdevMajor, rdevMinor); err != nil {
		return err
	}
	if err := c.write(data); err != nil {
		return err
	}
	return c.pad()
}

func (c *cpioWriter) file(name string, mode uint32, mtime, size int64, root *os.Root) (err error) {
	if err = c.header(name, mode, 1, mtime, size, 0, 0); err != nil {
		return err
	}
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, f.Close())
	}()
	n, err := io.Copy(c.w, f)
	c.off += n
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("%s: copied %d bytes, want %d", name, n, size)
	}
	return c.pad()
}

func mkcpio(rootDir, out string) (err error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	f, err := os.OpenFile(filepath.Clean(out), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // mkcpio writes to the output path named on its command line
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			err = errors.Join(err, f.Close())
		}
	}()
	c := &cpioWriter{w: bufio.NewWriterSize(f, 1<<20), ino: 1}
	now := time.Now().Unix()
	if err = c.entry("dev", syscall.S_IFDIR|0o755, 2, now, 0, 0, nil); err != nil {
		return err
	}
	if err = c.entry("dev/console", syscall.S_IFCHR|0o600, 1, now, 5, 1, nil); err != nil {
		return err
	}
	if err = c.entry("dev/null", syscall.S_IFCHR|0o666, 1, now, 1, 3, nil); err != nil {
		return err
	}
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		path := filepath.Join(rootDir, rel)
		if rel == "dev" || strings.HasPrefix(rel, "dev/") {
			return fmt.Errorf("%s: dev/ is generated by mkcpio", path)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		perm := uint32(info.Mode().Perm())
		mtime := info.ModTime().Unix()
		switch {
		case info.IsDir():
			return c.entry(rel, syscall.S_IFDIR|perm, 2, mtime, 0, 0, nil)
		case info.Mode().IsRegular():
			return c.file(rel, syscall.S_IFREG|perm, mtime, info.Size(), root)
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := root.Readlink(rel)
			if err != nil {
				return err
			}
			return c.entry(rel, syscall.S_IFLNK|0o777, 1, mtime, 0, 0, []byte(target))
		default:
			return fmt.Errorf("%s: unsupported file type %v", path, info.Mode().Type())
		}
	})
	if err != nil {
		return err
	}
	if err = c.entry("TRAILER!!!", 0, 1, 0, 0, 0, nil); err != nil {
		return err
	}
	if err = c.w.Flush(); err != nil {
		return err
	}
	closed = true
	return f.Close()
}
