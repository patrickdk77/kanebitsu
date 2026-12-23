package driver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"golang.org/x/sys/unix"

	"github.com/patrickdk77/kanebitsu/nodeagent/fanotify"
	"github.com/patrickdk77/kanebitsu/nodeagent/internal/mountinfo"
	"github.com/patrickdk77/kanebitsu/nodeagent/reload"
)

func TestTmpfsData(t *testing.T) {
	if got := TmpfsData(0); got != "size=4m,mode=0750" {
		t.Errorf("TmpfsData(0) = %q", got)
	}
	if got := TmpfsData(2000); got != "size=4m,mode=0750,gid=2000" {
		t.Errorf("TmpfsData(2000) = %q", got)
	}
}

func TestIsMountedPlainDir(t *testing.T) {
	dir := t.TempDir()
	if ok, err := (TmpfsMounter{}).IsMounted(dir); ok || err != nil {
		t.Errorf("plain dir: mounted %v err %v", ok, err)
	}
	if ok, err := (TmpfsMounter{}).IsMounted(filepath.Join(dir, "missing")); ok || err != nil {
		t.Errorf("missing dir: mounted %v err %v", ok, err)
	}
	if err := (TmpfsMounter{}).Unmount(dir); err != nil {
		t.Errorf("unmount of a plain dir: %v", err)
	}
}

type mountCall struct {
	op      string
	dirfd   int
	path    string
	toDirfd int
	toPath  string
	flags   uint64
	attr    unix.MountAttr
}

type fakeMountCalls struct {
	calls   []mountCall
	fd      int
	openErr error
	setErr  error
	moveErr error
}

func (f *fakeMountCalls) OpenTree(dirfd int, path string, flags uint) (int, error) {
	f.calls = append(f.calls, mountCall{op: "open_tree", dirfd: dirfd, path: path, flags: uint64(flags)})
	if f.openErr != nil {
		return -1, f.openErr
	}
	return f.fd, nil
}

func (f *fakeMountCalls) MountSetattr(dirfd int, path string, flags uint, attr *unix.MountAttr) error {
	f.calls = append(f.calls, mountCall{op: "mount_setattr", dirfd: dirfd, path: path, flags: uint64(flags), attr: *attr})
	return f.setErr
}

func (f *fakeMountCalls) MoveMount(fromDirfd int, fromPath string, toDirfd int, toPath string, flags int) error {
	if flags < 0 {
		return fmt.Errorf("move_mount flags %#x are negative", flags)
	}
	f.calls = append(f.calls, mountCall{op: "move_mount", dirfd: fromDirfd, path: fromPath, toDirfd: toDirfd, toPath: toPath, flags: uint64(flags)})
	return f.moveErr
}

func (f *fakeMountCalls) Close(fd int) error {
	f.calls = append(f.calls, mountCall{op: "close", dirfd: fd})
	return nil
}

func (f *fakeMountCalls) ops() []string {
	out := make([]string, 0, len(f.calls))
	for _, c := range f.calls {
		out = append(out, c.op)
	}
	return out
}

func TestBindBuildsDetachedMount(t *testing.T) {
	const fd = 42
	base := uint64(unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC)
	for _, tc := range []struct {
		readonly bool
		attrs    uint64
	}{
		{true, base | unix.MOUNT_ATTR_RDONLY},
		{false, base},
	} {
		sys := &fakeMountCalls{fd: fd}
		var m Mounter = TmpfsMounter{sys: sys}
		if err := m.Bind("/state/mounts/v1", "/pods/v1/mount", tc.readonly); err != nil {
			t.Fatalf("readonly=%v: %v", tc.readonly, err)
		}
		want := []mountCall{
			{op: "open_tree", dirfd: unix.AT_FDCWD, path: "/state/mounts/v1", flags: unix.OPEN_TREE_CLONE | unix.OPEN_TREE_CLOEXEC},
			{op: "mount_setattr", dirfd: fd, path: "", flags: unix.AT_EMPTY_PATH, attr: unix.MountAttr{Attr_set: tc.attrs}},
			{op: "move_mount", dirfd: fd, path: "", toDirfd: unix.AT_FDCWD, toPath: "/pods/v1/mount", flags: unix.MOVE_MOUNT_F_EMPTY_PATH},
			{op: "close", dirfd: fd},
		}
		if len(sys.calls) != len(want) {
			t.Fatalf("readonly=%v: calls %v, want %d calls", tc.readonly, sys.ops(), len(want))
		}
		for i := range want {
			if sys.calls[i] != want[i] {
				t.Errorf("readonly=%v: call %d = %+v, want %+v", tc.readonly, i, sys.calls[i], want[i])
			}
		}
	}
}

func TestBindErrorsCloseTheClone(t *testing.T) {
	for _, tc := range []struct {
		name string
		sys  *fakeMountCalls
		ops  []string
	}{
		{"open_tree", &fakeMountCalls{fd: 7, openErr: unix.EPERM}, []string{"open_tree"}},
		{"mount_setattr", &fakeMountCalls{fd: 7, setErr: unix.EPERM}, []string{"open_tree", "mount_setattr", "close"}},
		{"move_mount", &fakeMountCalls{fd: 7, moveErr: unix.EPERM}, []string{"open_tree", "mount_setattr", "move_mount", "close"}},
	} {
		var m Mounter = TmpfsMounter{sys: tc.sys}
		err := m.Bind("/state/mounts/v1", "/pods/v1/mount", true)
		if !errors.Is(err, unix.EPERM) {
			t.Errorf("%s fails: Bind error %v, want EPERM", tc.name, err)
		}
		if got := tc.sys.ops(); strings.Join(got, " ") != strings.Join(tc.ops, " ") {
			t.Errorf("%s fails: calls %v, want %v", tc.name, got, tc.ops)
		}
		for _, c := range tc.sys.calls {
			if c.op == "close" && c.dirfd != 7 {
				t.Errorf("%s fails: closed fd %d, want 7", tc.name, c.dirfd)
			}
		}
	}
}

func checkMountInfo(t *testing.T, path string, readonly bool) {
	t.Helper()
	m, ok, err := mountinfo.Lookup(path)
	if err != nil || !ok {
		t.Errorf("%s: no entry in /proc/self/mountinfo (%v)", path, err)
		return
	}
	mode := "rw"
	if readonly {
		mode = "ro"
	}
	for _, opt := range []string{mode, "nosuid", "nodev", "noexec"} {
		if !m.Has(opt) {
			t.Errorf("%s: mountinfo options %q lack %s", path, m.Options, opt)
		}
	}
}

func TestTmpfsMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounting tmpfs needs root")
	}
	target := filepath.Join(t.TempDir(), "mount")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	m := TmpfsMounter{}
	if err := m.Mount(target, 2000); err != nil {
		t.Fatal(err)
	}
	defer detachMount(t, target)

	ok, err := m.IsMounted(target)
	if err != nil || !ok {
		t.Fatalf("IsMounted = %v, %v", ok, err)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(target, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != unix.TMPFS_MAGIC {
		t.Errorf("fs type %#x, want tmpfs", fs.Type)
	}
	for name, flag := range map[string]int64{"nosuid": unix.MS_NOSUID, "nodev": unix.MS_NODEV, "noexec": unix.MS_NOEXEC} {
		if fs.Flags&flag == 0 {
			t.Errorf("mount lacks %s (flags %#x)", name, fs.Flags)
		}
	}
	if got, serr := statfsBytes(fs); serr != nil || got != 4<<20 {
		t.Errorf("size %d %v, want 4 MiB", got, serr)
	}
	var st unix.Stat_t
	if err := unix.Stat(target, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o7777 != 0o750 || st.Uid != 0 || st.Gid != 2000 {
		t.Errorf("root dir mode %o uid %d gid %d, want 750 0 2000", st.Mode&0o7777, st.Uid, st.Gid)
	}
	if err := os.WriteFile(filepath.Join(target, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Unmount(target); err != nil {
		t.Fatal(err)
	}
	if ok, _ := m.IsMounted(target); ok {
		t.Errorf("still mounted after Unmount")
	}
	if _, err := os.Stat(filepath.Join(target, "f")); !os.IsNotExist(err) {
		t.Errorf("file visible after unmount")
	}
}

func TestBindReadOnly(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounting tmpfs and bind mounts needs root")
	}
	dir := t.TempDir()
	staging, ro, rw := filepath.Join(dir, "staging"), filepath.Join(dir, "ro"), filepath.Join(dir, "rw")
	for _, d := range []string{staging, ro, rw} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range []string{ro, rw, staging} {
			detachMount(t, d)
		}
	})
	m := TmpfsMounter{}
	if err := m.Mount(staging, 0); err != nil {
		t.Fatal(err)
	}
	stagingRoot, err := os.OpenRoot(staging)
	if err != nil {
		t.Fatal(err)
	}
	held, err := stagingRoot.OpenFile("f", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if cerr := stagingRoot.Close(); cerr != nil {
		t.Error(cerr)
	}
	if err != nil {
		t.Fatal(err)
	}
	heldOpen := true
	defer func() {
		if heldOpen {
			if cerr := held.Close(); cerr != nil {
				t.Error(cerr)
			}
		}
	}()
	if _, err = held.Write([]byte("old")); err != nil {
		t.Fatal(err)
	}
	if err = m.Bind(staging, ro, true); err != nil {
		t.Fatal(err)
	}
	if err = m.Bind(staging, rw, false); err != nil {
		t.Fatal(err)
	}
	for d, wantRO := range map[string]bool{ro: true, rw: false} {
		if ok, mountErr := m.IsMounted(d); !ok || mountErr != nil {
			t.Errorf("%s: IsMounted = %v, %v", d, ok, mountErr)
		}
		var fs unix.Statfs_t
		if err = unix.Statfs(d, &fs); err != nil {
			t.Fatal(err)
		}
		if got := fs.Flags&unix.ST_RDONLY != 0; got != wantRO {
			t.Errorf("%s: read-only %v, want %v", d, got, wantRO)
		}
		checkMountInfo(t, d, wantRO)
		for name, flag := range map[string]int64{"nosuid": unix.MS_NOSUID, "nodev": unix.MS_NODEV, "noexec": unix.MS_NOEXEC} {
			if fs.Flags&flag == 0 {
				t.Errorf("%s: bind lacks %s (flags %#x)", d, name, fs.Flags)
			}
		}
	}
	roRoot, err := os.OpenRoot(ro)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roRoot.OpenFile("f", os.O_RDWR, 0); !errors.Is(err, unix.EROFS) {
		t.Errorf("O_RDWR open through the read-only bind: %v, want EROFS", err)
	}
	if err := held.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if _, err := held.WriteAt([]byte("new"), 0); err != nil {
		t.Fatal(err)
	}
	if b, err := roRoot.ReadFile("f"); err != nil || string(b) != "new" {
		t.Errorf("read through the read-only bind = %q, %v, want %q", b, err, "new")
	}
	heldOpen = false
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if err := roRoot.Close(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{ro, rw, staging} {
		if err := m.Unmount(d); err != nil {
			t.Fatalf("unmount %s: %v", d, err)
		}
		if ok, _ := m.IsMounted(d); ok {
			t.Errorf("%s still mounted after Unmount", d)
		}
	}
}

func TestBindPropagatesReadOnly(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounting tmpfs and bind mounts needs root")
	}
	dir := t.TempDir()
	shared, peer, staging := filepath.Join(dir, "shared"), filepath.Join(dir, "peer"), filepath.Join(dir, "staging")
	for _, d := range []string{shared, peer, staging} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range []string{"ro", "rw"} {
			detachMount(t, filepath.Join(shared, d))
			detachMount(t, filepath.Join(peer, d))
		}
		for _, d := range []string{peer, shared, staging} {
			detachMount(t, d)
		}
	})
	m := TmpfsMounter{}
	if err := m.Mount(shared, 0); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("", shared, "", unix.MS_SHARED, ""); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(shared, peer, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.Mount(staging, 0); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"ro", "rw"} {
		if err := os.Mkdir(filepath.Join(shared, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Bind(staging, filepath.Join(shared, "ro"), true); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(staging, filepath.Join(shared, "rw"), false); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{shared, peer} {
		checkMountInfo(t, filepath.Join(root, "ro"), true)
		checkMountInfo(t, filepath.Join(root, "rw"), false)
	}
	if err := os.WriteFile(filepath.Join(staging, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openTestRoot(t, filepath.Join(peer, "ro")).OpenFile("f", os.O_RDWR, 0)
	if err == nil {
		if cerr := f.Close(); cerr != nil {
			t.Error(cerr)
		}
	}
	if !errors.Is(err, unix.EROFS) {
		t.Errorf("O_RDWR open through the propagated read-only bind: %v, want EROFS", err)
	}
}

func detachMount(t *testing.T, dir string) {
	t.Helper()
	if err := unix.Unmount(dir, unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
		t.Error(err)
	}
}

func statfsBytes(fs unix.Statfs_t) (uint64, error) {
	if fs.Bsize < 0 {
		return 0, fmt.Errorf("negative block size %d", fs.Bsize)
	}
	return fs.Blocks * uint64(fs.Bsize), nil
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

func hasCapSysAdmin() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && caps&(1<<unix.CAP_SYS_ADMIN) != 0
		}
	}
	return false
}

func readWithin(t *testing.T, path string) string {
	t.Helper()
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := readFileIn(filepath.Dir(path), filepath.Base(path))
		ch <- res{b, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("read %s: %v", path, r.err)
		}
		return string(r.b)
	case <-time.After(20 * time.Second):
		t.Fatalf("open of %s did not complete", path)
	}
	return ""
}

func TestReadOnlyVolumeEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 || !hasCapSysAdmin() {
		t.Skip("tmpfs mounts and fanotify permission events need root with CAP_SYS_ADMIN")
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	state, root := t.TempDir(), t.TempDir()
	target := filepath.Join(root, "pods", podAttrs()[AttrPodUID], "volumes", "kubernetes.io~csi", "v1", "mount")
	staging := filepath.Join(state, "mounts", "csi-v1")
	t.Cleanup(func() {
		detachMount(t, target)
		detachMount(t, staging)
	})
	setReload := func(src *fakeSource, v string) {
		src.mu.Lock()
		src.reloadVal = v
		src.mu.Unlock()
	}
	accounts := fakeAccounts{"shop/web": {RoleAnnotation: roleARN}}
	start := func(src *fakeSource) (*Driver, *fanotify.Notifier, chan error) {
		t.Helper()
		n, err := fanotify.New(log)
		if err != nil {
			if errors.Is(err, unix.EPERM) {
				t.Skipf("fanotify: %v", err)
			}
			t.Fatal(err)
		}
		engine := reload.New(src, nil, log)
		engine.Window = 0
		d := New(Config{NodeID: "node-a", StateDir: state}, src, engine, TmpfsMounter{}, n, accounts, log)
		runErr := make(chan error, 1)
		go func() { runErr <- n.Run(d.HandleEvent) }()
		return d, n, runErr
	}
	stop := func(d *Driver, n *fanotify.Notifier, runErr chan error) {
		t.Helper()
		for _, v := range d.volumes {
			for _, f := range v.files {
				if err := f.held.Close(); err != nil {
					t.Error(err)
				}
			}
		}
		if err := n.Close(); err != nil {
			t.Errorf("close notifier: %v", err)
		}
		if err := <-runErr; err != nil {
			t.Errorf("fanotify loop: %v", err)
		}
	}

	src := &fakeSource{values: map[string]string{"prod/db": "db-v1", "prod/api": "api-v1"}, mountErr: map[string]error{}}
	d, n, runErr := start(src)
	req := publishReq("csi-v1", target, podAttrs(), "2000")
	req.Readonly = true
	if _, err := d.NodePublishVolume(context.Background(), req); err != nil {
		stop(d, n, runErr)
		t.Fatal(err)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(target, &fs); err != nil || fs.Flags&unix.ST_RDONLY == 0 {
		t.Errorf("target is not a read-only mount: flags %#x, %v", fs.Flags, err)
	}
	checkMountInfo(t, target, true)
	file := filepath.Join(target, "db.json")
	if got := readWithin(t, file); got != "db-v1" {
		t.Errorf("first read through the read-only target = %q", got)
	}
	setReload(src, "db-v2")
	if got := readWithin(t, file); got != "db-v2" {
		t.Errorf("reload through the read-only target = %q, want db-v2", got)
	}
	stop(d, n, runErr)

	src2 := &fakeSource{values: map[string]string{}, mountErr: map[string]error{}}
	d2, n2, runErr2 := start(src2)
	defer stop(d2, n2, runErr2)
	if err := d2.Restore(); err != nil {
		t.Fatal(err)
	}
	if v := d2.volumes["csi-v1"]; v == nil || len(v.files) != 2 {
		t.Fatalf("restore: volume %+v", v)
	}
	setReload(src2, "db-v3")
	if got := readWithin(t, file); got != "db-v3" {
		t.Errorf("reload after restart = %q, want db-v3", got)
	}

	if _, err := d2.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{VolumeId: "csi-v1", TargetPath: target}); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{target, staging} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s still there after unpublish: %v", dir, err)
		}
	}
	if _, err := os.Stat(statePath(state, "csi-v1")); !os.IsNotExist(err) {
		t.Errorf("state file left after unpublish")
	}
}
