package driver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/nodeagent/fanotify"
	"github.com/patrickdk77/kanebitsu/nodeagent/reload"
)

type opLog struct {
	mu  sync.Mutex
	ops []string
}

func (l *opLog) add(op string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ops = append(l.ops, op)
}

func (l *opLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.ops...)
}

type bind struct {
	source   string
	readonly bool
}

type fakeMounter struct {
	mu        sync.Mutex
	mounted   map[string]int
	binds     map[string]bind
	unmounted []string
	mountErr  error
	bindErr   error
	ops       *opLog
	onUnmount func(target string)
}

func (m *fakeMounter) Mount(target string, gid int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mountErr != nil {
		return m.mountErr
	}
	m.mounted[target] = gid
	m.ops.add("mount " + target)
	return nil
}

func (m *fakeMounter) Bind(source, target string, readonly bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bindErr != nil {
		return m.bindErr
	}
	if _, ok := m.mounted[source]; !ok {
		return errors.New("bind source is not mounted")
	}
	m.binds[target] = bind{source: source, readonly: readonly}
	m.ops.add("bind " + target)
	return nil
}

func (m *fakeMounter) Unmount(target string) error {
	if m.onUnmount != nil {
		m.onUnmount(target)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.binds[target]; ok {
		delete(m.binds, target)
		m.unmounted = append(m.unmounted, target)
		m.ops.add("unmount " + target)
	}
	if _, ok := m.mounted[target]; ok {
		delete(m.mounted, target)
		m.unmounted = append(m.unmounted, target)
		m.ops.add("unmount " + target)
		entries, _ := os.ReadDir(target)
		errs := make([]error, 0, len(entries))
		for _, e := range entries {
			errs = append(errs, os.Remove(filepath.Join(target, e.Name())))
		}
		return errors.Join(errs...)
	}
	return nil
}

func (m *fakeMounter) IsMounted(target string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.mounted[target]
	_, bound := m.binds[target]
	return ok || bound, nil
}

type fakeMarker struct {
	mu       sync.Mutex
	marks    map[string]bool
	inodes   map[string]reload.Key
	adds     int
	ops      *opLog
	onMark   func(path string)
	onUnmark func(path string)
}

func (m *fakeMarker) Mark(f *os.File) error {
	path := f.Name()
	if m.onMark != nil {
		m.onMark(path)
	}
	key, err := fileKey(f)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.marks[path] = true
	if m.inodes == nil {
		m.inodes = map[string]reload.Key{}
	}
	m.inodes[path] = key
	m.adds++
	m.ops.add("mark " + filepath.Base(path))
	return nil
}

func (m *fakeMarker) Unmark(f *os.File) error {
	path := f.Name()
	if m.onUnmark != nil {
		m.onUnmark(path)
	}
	key, err := fileKey(f)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.marks[path] || m.inodes[path] != key {
		return errors.New("not marked")
	}
	delete(m.marks, path)
	m.ops.add("unmark " + filepath.Base(path))
	return nil
}

type openFd struct {
	link  string
	flags int
}

func openFds(t *testing.T) []openFd {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	var fds []openFd
	for _, e := range entries {
		link, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil {
			continue
		}
		info, err := os.ReadFile("/proc/self/fdinfo/" + e.Name())
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(info), "\n") {
			if v, ok := strings.CutPrefix(line, "flags:"); ok {
				flags, err := strconv.ParseInt(strings.TrimSpace(v), 8, 64)
				if err == nil {
					fds = append(fds, openFd{link: link, flags: int(flags)})
				}
			}
		}
	}
	return fds
}

func realPath(t *testing.T, path string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, filepath.Base(path))
}

func heldRDWR(t *testing.T, path string) bool {
	t.Helper()
	want := realPath(t, path)
	for _, fd := range openFds(t) {
		if fd.link == want && fd.flags&unix.O_ACCMODE == unix.O_RDWR {
			return true
		}
	}
	return false
}

func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func fdsUnder(t *testing.T, dir string) int {
	t.Helper()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		real = dir
	}
	n := 0
	for _, fd := range openFds(t) {
		if strings.HasPrefix(fd.link, real+"/") || strings.HasPrefix(fd.link, dir+"/") {
			n++
		}
	}
	return n
}

type fakeSource struct {
	mu        sync.Mutex
	values    map[string]string
	mountErr  map[string]error
	mounts    []api.PodIdentity
	reloads   []api.PodIdentity
	reloadVal string
	forgotten []api.PodIdentity
}

func (s *fakeSource) Mount(_ context.Context, pod api.PodIdentity, ref api.SecretRef) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mounts = append(s.mounts, pod)
	if err := s.mountErr[ref.ID]; err != nil {
		return nil, err
	}
	return []byte(s.values[ref.ID]), nil
}

func (s *fakeSource) Reload(_ context.Context, pod api.PodIdentity, _ api.SecretRef, current []byte, _ int, _ time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloads = append(s.reloads, pod)
	if s.reloadVal == "" {
		return current, nil
	}
	return []byte(s.reloadVal), nil
}

func (s *fakeSource) Forget(pod api.PodIdentity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgotten = append(s.forgotten, pod)
}

type fakeAccounts map[string]map[string]string

func (f fakeAccounts) Annotations(_ context.Context, ns, name string) (map[string]string, error) {
	a, ok := f[ns+"/"+name]
	if !ok {
		return nil, errors.New("service account not found")
	}
	return a, nil
}

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

type harness struct {
	d       *Driver
	src     *fakeSource
	mounter *fakeMounter
	marker  *fakeMarker
	engine  *reload.Engine
	clock   *fakeClock
	state   string
	root    string
	chowns  map[string]int
	ops     *opLog
}

const roleARN = "arn:aws:iam::111122223333:role/web"

func newHarness(t *testing.T) *harness {
	t.Helper()
	ops := &opLog{}
	h := &harness{
		src:     &fakeSource{values: map[string]string{"prod/db": "db-v1", "prod/api": "api-v1"}, mountErr: map[string]error{}},
		mounter: &fakeMounter{mounted: map[string]int{}, binds: map[string]bind{}, ops: ops},
		marker:  &fakeMarker{marks: map[string]bool{}, ops: ops},
		clock:   &fakeClock{now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)},
		state:   t.TempDir(),
		root:    t.TempDir(),
		chowns:  map[string]int{},
		ops:     ops,
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h.engine = reload.New(h.src, h.clock, log)
	accounts := fakeAccounts{
		"shop/web":   {RoleAnnotation: roleARN, "iam.gke.io/gcp-service-account": "web@p.iam.example"},
		"shop/plain": {},
	}
	h.d = New(Config{NodeID: "node-a", StateDir: h.state, Version: "test"}, h.src, h.engine, h.mounter, h.marker, accounts, log)
	h.d.Chown = func(f *os.File, uid, gid int) error {
		if uid != 0 {
			t.Errorf("chown uid %d, want 0", uid)
		}
		h.chowns[f.Name()] = gid
		return nil
	}
	return h
}

func (h *harness) target(name string) string {
	return filepath.Join(h.root, "pods", podAttrs()[AttrPodUID], "volumes", "kubernetes.io~csi", name, "mount")
}

func (h *harness) staging(id string) string {
	return filepath.Join(h.state, "mounts", id)
}

func publishReq(id, target string, attrs map[string]string, group string) *csi.NodePublishVolumeRequest {
	return &csi.NodePublishVolumeRequest{
		VolumeId:   id,
		TargetPath: target,
		VolumeCapability: &csi.VolumeCapability{
			AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{VolumeMountGroup: group}},
			AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER},
		},
		VolumeContext: attrs,
	}
}

func TestPublishWritesFilesMarksAndState(t *testing.T) {
	h := newHarness(t)
	target, staging := h.target("v1"), h.staging("csi-v1")
	h.marker.onMark = func(path string) {
		if !heldRDWR(t, path) {
			t.Errorf("%s marked before the agent held an O_RDWR fd on it", path)
		}
	}
	if _, err := h.d.NodePublishVolume(context.Background(), publishReq("csi-v1", target, podAttrs(), "2000")); err != nil {
		t.Fatal(err)
	}
	if gid, ok := h.mounter.mounted[staging]; !ok || gid != 2000 {
		t.Errorf("staging mount gid = %d mounted %v", gid, ok)
	}
	if b, ok := h.mounter.binds[target]; !ok || b != (bind{source: staging, readonly: false}) {
		t.Errorf("bind on target = %+v %v, want read-write bind of %s", b, ok, staging)
	}
	if ops := h.ops.get(); len(ops) < 2 || ops[0] != "mount "+staging || ops[1] != "bind "+target {
		t.Errorf("ops = %v, want the staging mount then the bind first", ops)
	}
	root := openTestRoot(t, staging)
	for file, want := range map[string]string{"db.json": "db-v1", "api": "api-v1"} {
		p := filepath.Join(staging, file)
		b, err := root.ReadFile(file)
		if err != nil || string(b) != want {
			t.Errorf("%s = %q, %v", file, b, err)
		}
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o440 {
			t.Errorf("%s mode %o, want 440", file, fi.Mode().Perm())
		}
		if h.chowns[p] != 2000 {
			t.Errorf("%s group %d, want 2000", file, h.chowns[p])
		}
		if !h.marker.marks[p] {
			t.Errorf("%s not marked", file)
		}
	}
	for _, f := range h.d.volumes["csi-v1"].files {
		if h.marker.inodes[f.path] != f.key {
			t.Errorf("%s: marked inode %+v, want the held file's %+v", f.path, h.marker.inodes[f.path], f.key)
		}
	}
	if h.engine.Len() != 2 {
		t.Errorf("engine tracks %d files", h.engine.Len())
	}
	v := h.d.volumes["csi-v1"]
	for _, f := range v.files {
		st, ok := h.engine.State(f.key)
		if !ok || !st.Fresh {
			t.Errorf("%s: engine state %+v ok %v, want fresh", f.path, st, ok)
		}
		if f.held == nil || !heldRDWR(t, f.path) || h.d.files[f.key] != f {
			t.Errorf("%s: no O_RDWR fd held for it", f.path)
		}
	}
	pod := h.src.mounts[0]
	if pod.RoleARN != roleARN || pod.Token != "aws-tok" || pod.Tokens[gcpAudience] != "gcp-tok" ||
		pod.Annotations["iam.gke.io/gcp-service-account"] != "web@p.iam.example" {
		t.Errorf("Mount got pod %+v", pod)
	}
	st, err := loadState(volumesDir(h.state), "csi-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if st.TargetPath != target || len(st.Refs) != 2 || st.Pod.RoleARN != roleARN || st.Pod.UID != "0b6c1f2e-uid" {
		t.Errorf("state = %+v", st)
	}
}

func TestPublishWithoutMountGroupUsesGroupZero(t *testing.T) {
	h := newHarness(t)
	a := podAttrs()
	a[AttrFileMode] = "0400"
	target := h.target("v1")
	if _, err := h.d.NodePublishVolume(context.Background(), publishReq("csi-v1", target, a, "")); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(h.staging("csi-v1"), "api")
	if g, ok := h.chowns[p]; !ok || g != 0 {
		t.Errorf("group %d ok %v, want 0", g, ok)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o400 {
		t.Errorf("mode %o, want 400", fi.Mode().Perm())
	}
	if h.mounter.mounted[h.staging("csi-v1")] != 0 {
		t.Errorf("mount gid %d", h.mounter.mounted[h.staging("csi-v1")])
	}
}

func TestRepublishOnlyUpdatesToken(t *testing.T) {
	h := newHarness(t)
	target := h.target("v1")
	ctx := context.Background()
	if _, err := h.d.NodePublishVolume(ctx, publishReq("csi-v1", target, podAttrs(), "2000")); err != nil {
		t.Fatal(err)
	}
	stateBefore, _ := os.ReadFile(statePath(h.state, "csi-v1"))
	h.src.values["prod/db"] = "db-v2"
	marks, mounts := h.marker.adds, len(h.src.mounts)

	a := podAttrs()
	a[AttrTokens] = `{"sts.amazonaws.com":{"token":"aws-tok-2","expirationTimestamp":"2026-12-21T14:00:00Z"},"api://AzureADTokenExchange":{"token":"az-tok-2"}}`
	a[AttrRoleARN] = "arn:aws:iam::111122223333:role/other"
	a[AttrSecrets] = `[{"id":"prod/other","file":"other"}]`
	if _, err := h.d.NodePublishVolume(ctx, publishReq("csi-v1", target, a, "3000")); err != nil {
		t.Fatal(err)
	}
	if h.marker.adds != marks || len(h.src.mounts) != mounts {
		t.Errorf("republish marked %d files and called Mount %d times", h.marker.adds-marks, len(h.src.mounts)-mounts)
	}
	if b, _ := os.ReadFile(filepath.Join(h.staging("csi-v1"), "db.json")); string(b) != "db-v1" {
		t.Errorf("republish rewrote the file: %q", b)
	}
	if _, err := os.Stat(filepath.Join(h.staging("csi-v1"), "other")); !os.IsNotExist(err) {
		t.Errorf("republish created a new file")
	}
	stateAfter, _ := os.ReadFile(statePath(h.state, "csi-v1"))
	if string(stateBefore) != string(stateAfter) {
		t.Errorf("republish changed the state file")
	}
	pod := h.d.volumes["csi-v1"].pod.Get()
	if pod.Token != "aws-tok-2" || !pod.TokenExpiry.Equal(time.Date(2026, 12, 21, 14, 0, 0, 0, time.UTC)) ||
		pod.Tokens["api://AzureADTokenExchange"] != "az-tok-2" || len(pod.Tokens) != 2 {
		t.Errorf("token not updated: %+v", pod)
	}
	if pod.RoleARN != roleARN {
		t.Errorf("republish changed RoleARN to %q", pod.RoleARN)
	}

	delete(a, AttrTokens)
	if _, err := h.d.NodePublishVolume(ctx, publishReq("csi-v1", target, a, "")); err != nil {
		t.Fatal(err)
	}
	if got := h.d.volumes["csi-v1"].pod.Get().Token; got != "aws-tok-2" {
		t.Errorf("republish without tokens dropped the token: %q", got)
	}

	f := h.d.volumes["csi-v1"].files[0]
	h.engine.Open(f.key, nil)
	h.clock.now = h.clock.now.Add(5 * time.Second)
	h.engine.Open(f.key, nil)
	if len(h.src.reloads) != 1 || h.src.reloads[0].Token != "aws-tok-2" {
		t.Errorf("reload after republish used %+v", h.src.reloads)
	}
}

func TestRepublishOtherTargetFails(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.d.NodePublishVolume(ctx, publishReq("csi-v1", h.target("v1"), podAttrs(), "")); err != nil {
		t.Fatal(err)
	}
	_, err := h.d.NodePublishVolume(ctx, publishReq("csi-v1", h.target("elsewhere"), podAttrs(), ""))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("err = %v, want FailedPrecondition", err)
	}
}

func TestRoleARNAttributeOverridesAnnotation(t *testing.T) {
	h := newHarness(t)
	a := podAttrs()
	a[AttrRoleARN] = "arn:aws:iam::111122223333:role/override"
	if _, err := h.d.NodePublishVolume(context.Background(), publishReq("csi-v1", h.target("v1"), a, "")); err != nil {
		t.Fatal(err)
	}
	if got := h.src.mounts[0].RoleARN; got != "arn:aws:iam::111122223333:role/override" {
		t.Errorf("RoleARN = %q", got)
	}
}

func TestPublishNeedsRoleOnlyForAWS(t *testing.T) {
	h := newHarness(t)
	a := podAttrs()
	a[AttrServiceAccount] = "plain"
	_, err := h.d.NodePublishVolume(context.Background(), publishReq("csi-v1", h.target("v1"), a, ""))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("aws ref without role: err = %v, want FailedPrecondition", err)
	}
	if len(h.src.mounts) != 0 || len(h.mounter.mounted) != 0 {
		t.Errorf("mounted before failing")
	}

	h.src.values["projects/p/secrets/s"] = "gcp-v1"
	a[AttrSecrets] = `[{"provider":"gcp","id":"projects/p/secrets/s","file":"g"}]`
	if _, err = h.d.NodePublishVolume(context.Background(), publishReq("csi-v2", h.target("v2"), a, "")); err != nil {
		t.Fatalf("gcp ref without role: %v", err)
	}
	if h.src.mounts[0].RoleARN != "" || h.src.mounts[0].Tokens[gcpAudience] != "gcp-tok" {
		t.Errorf("gcp mount pod = %+v", h.src.mounts[0])
	}

	a[AttrServiceAccount] = "missing"
	_, err = h.d.NodePublishVolume(context.Background(), publishReq("csi-v3", h.target("v3"), a, ""))
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("missing service account: err = %v, want Unavailable", err)
	}
}

func TestPublishFailureCleansUp(t *testing.T) {
	for name, setup := range map[string]func(h *harness){
		"mount error": func(h *harness) { h.src.mountErr["prod/api"] = errors.New("AccessDenied") },
		"bind error":  func(h *harness) { h.mounter.bindErr = errors.New("bind failed") },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			setup(h)
			target, staging := h.target("v1"), h.staging("csi-v1")
			_, err := h.d.NodePublishVolume(context.Background(), publishReq("csi-v1", target, podAttrs(), ""))
			want := codes.Unavailable
			if h.mounter.bindErr != nil {
				want = codes.Internal
			}
			if status.Code(err) != want {
				t.Fatalf("err = %v, want %v", err, want)
			}
			if len(h.marker.marks) != 0 || h.engine.Len() != 0 || len(h.mounter.mounted) != 0 || len(h.mounter.binds) != 0 || len(h.d.files) != 0 {
				t.Errorf("left marks %v, engine %d, mounts %v, binds %v, files %d", h.marker.marks, h.engine.Len(), h.mounter.mounted, h.mounter.binds, len(h.d.files))
			}
			if n := fdsUnder(t, staging); n != 0 {
				t.Errorf("%d fds still open under %s", n, staging)
			}
			if _, err := os.Stat(statePath(h.state, "csi-v1")); !os.IsNotExist(err) {
				t.Errorf("state file written for a failed publish")
			}
			if h.d.volumes["csi-v1"] != nil {
				t.Errorf("failed volume kept in memory")
			}
			for _, dir := range []string{target, staging} {
				if _, err := os.Stat(dir); !os.IsNotExist(err) {
					t.Errorf("%s not removed: %v", dir, err)
				}
			}
		})
	}
}

func TestPublishValidation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	block := publishReq("csi-v1", h.target("v1"), podAttrs(), "")
	block.VolumeCapability.AccessType = &csi.VolumeCapability_Block{Block: &csi.VolumeCapability_BlockVolume{}}
	noCap := publishReq("csi-v1", h.target("v1"), podAttrs(), "")
	noCap.VolumeCapability = nil
	badGroup := publishReq("csi-v1", h.target("v1"), podAttrs(), "staff")
	badAttrs := podAttrs()
	badAttrs[AttrSecrets] = "nope"
	for name, req := range map[string]*csi.NodePublishVolumeRequest{
		"block":         block,
		"no capability": noCap,
		"bad group":     badGroup,
		"bad attrs":     publishReq("csi-v1", h.target("v1"), badAttrs, ""),
		"relative":      publishReq("csi-v1", "pods/x", podAttrs(), ""),
		"bad id":        publishReq("../etc", h.target("v1"), podAttrs(), ""),
	} {
		if _, err := h.d.NodePublishVolume(ctx, req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: err = %v, want InvalidArgument", name, err)
		}
	}
}

func TestPublishRefusesVolumesOfOtherPods(t *testing.T) {
	uid := podAttrs()[AttrPodUID]
	without := podAttrs()
	delete(without, AttrEphemeral)
	notEphemeral := podAttrs()
	notEphemeral[AttrEphemeral] = "false"
	otherUID := podAttrs()
	otherUID[AttrPodUID] = "7e2d4a10-uid"
	for name, tc := range map[string]struct {
		attrs  map[string]string
		target func(root string) string
	}{
		"no ephemeral attribute":  {without, nil},
		"ephemeral false":         {notEphemeral, nil},
		"pod UID of another pod":  {otherUID, nil},
		"target outside pods":     {podAttrs(), func(root string) string { return filepath.Join(root, "volumes", uid, "mount") }},
		"UID not the pod segment": {podAttrs(), func(root string) string { return filepath.Join(root, "pods", "x", "volumes", uid, "mount") }},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			target := h.target("v1")
			if tc.target != nil {
				target = tc.target(h.root)
			}
			_, err := h.d.NodePublishVolume(context.Background(), publishReq("csi-v1", target, tc.attrs, ""))
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("err = %v, want InvalidArgument", err)
			}
			if len(h.src.mounts) != 0 || len(h.mounter.mounted) != 0 || h.d.volumes["csi-v1"] != nil {
				t.Errorf("refused publish left mounts %d %v volume %v", len(h.src.mounts), h.mounter.mounted, h.d.volumes["csi-v1"])
			}
		})
	}

	h := newHarness(t)
	for i, root := range []string{"/var/lib/kubelet", "/srv/node/kubelet"} {
		target := filepath.Join(h.root, root, "pods", uid, "volumes", "kubernetes.io~csi", "secrets", "mount")
		if _, err := h.d.NodePublishVolume(context.Background(), publishReq("csi-r"+strconv.Itoa(i), target, podAttrs(), "")); err != nil {
			t.Errorf("kubelet root %s: %v", root, err)
		}
	}
}

func TestPublishDropsEmptyAudienceToken(t *testing.T) {
	h := newHarness(t)
	var logs strings.Builder
	h.d.log = slog.New(slog.NewTextHandler(&logs, nil))
	a := podAttrs()
	a[AttrTokens] = `{"sts.amazonaws.com":{"token":"aws-tok","expirationTimestamp":"2026-12-21T13:00:00Z"},` +
		`"":{"token":"kube-api-tok","expirationTimestamp":"2026-12-21T13:00:00Z"}}`
	ctx := context.Background()
	for _, id := range []string{"csi-v1", "csi-v2"} {
		if _, err := h.d.NodePublishVolume(ctx, publishReq(id, h.target(id), a, "")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.d.NodePublishVolume(ctx, publishReq("csi-v1", h.target("csi-v1"), a, "")); err != nil {
		t.Fatal(err)
	}
	for _, pod := range h.src.mounts {
		if _, ok := pod.Tokens[""]; ok || pod.Token != "aws-tok" || len(pod.Tokens) != 1 {
			t.Fatalf("Mount got tokens %v", pod.Tokens)
		}
	}
	if got := h.d.volumes["csi-v1"].pod.Get().Tokens; len(got) != 1 || got[""] != "" {
		t.Errorf("republished tokens %v", got)
	}
	if n := strings.Count(logs.String(), "level=ERROR"); n != 1 || !strings.Contains(logs.String(), DriverName) {
		t.Errorf("%d ERROR lines, want one naming %s:\n%s", n, DriverName, logs.String())
	}
}

func TestPublishReadsTokensFromSecrets(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	a := podAttrs()
	tokens := a[AttrTokens]
	delete(a, AttrTokens)
	req := publishReq("csi-v1", h.target("v1"), a, "")
	req.Secrets = map[string]string{AttrTokens: tokens}
	if _, err := h.d.NodePublishVolume(ctx, req); err != nil {
		t.Fatal(err)
	}
	if pod := h.src.mounts[0]; pod.Token != "aws-tok" || pod.Tokens[gcpAudience] != "gcp-tok" || len(pod.Tokens) != 3 {
		t.Fatalf("Mount got token %q tokens %v", pod.Token, pod.Tokens)
	}

	b := podAttrs()
	b[AttrTokens] = `{"sts.amazonaws.com":{"token":"context-tok","expirationTimestamp":"2026-12-21T13:00:00Z"}}`
	req = publishReq("csi-v1", h.target("v1"), b, "")
	req.Secrets = map[string]string{AttrTokens: `{"sts.amazonaws.com":{"token":"secret-tok","expirationTimestamp":"2026-12-21T14:00:00Z"}}`} //nolint:gosec // test token attribute JSON, not a credential
	if _, err := h.d.NodePublishVolume(ctx, req); err != nil {
		t.Fatal(err)
	}
	if pod := h.d.volumes["csi-v1"].pod.Get(); pod.Token != "secret-tok" {
		t.Errorf("republish took token %q, want the one in the request's secrets", pod.Token)
	}
}

func TestBusyVolumeAborts(t *testing.T) {
	h := newHarness(t)
	release, err := h.d.lock("csi-v1")
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.d.NodePublishVolume(context.Background(), publishReq("csi-v1", h.target("v1"), podAttrs(), ""))
	if status.Code(err) != codes.Aborted {
		t.Errorf("err = %v, want Aborted", err)
	}
	release()
	if _, err := h.d.NodePublishVolume(context.Background(), publishReq("csi-v1", h.target("v1"), podAttrs(), "")); err != nil {
		t.Errorf("after release: %v", err)
	}
}

func TestUnpublish(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	t1, t2 := h.target("v1"), h.target("v2")
	for id, target := range map[string]string{"csi-v1": t1, "csi-v2": t2} {
		if _, err := h.d.NodePublishVolume(ctx, publishReq(id, target, podAttrs(), "")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: "csi-v1", TargetPath: t1}); err != nil {
		t.Fatal(err)
	}
	if len(h.src.forgotten) != 0 {
		t.Errorf("Forget called while the pod still has a volume")
	}
	if h.engine.Len() != 2 || len(h.marker.marks) != 2 {
		t.Errorf("after first unpublish: engine %d marks %d, want 2 and 2", h.engine.Len(), len(h.marker.marks))
	}
	for _, dir := range []string{t1, h.staging("csi-v1")} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s not removed: %v", dir, err)
		}
	}
	if _, err := os.Stat(statePath(h.state, "csi-v1")); !os.IsNotExist(err) {
		t.Errorf("state not removed: %v", err)
	}

	if _, err := h.d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: "csi-v2", TargetPath: t2}); err != nil {
		t.Fatal(err)
	}
	if len(h.src.forgotten) != 1 || h.src.forgotten[0].UID != "0b6c1f2e-uid" {
		t.Errorf("forgotten = %+v", h.src.forgotten)
	}
	if h.engine.Len() != 0 || len(h.marker.marks) != 0 || len(h.mounter.mounted) != 0 || len(h.mounter.binds) != 0 || len(h.mounter.unmounted) != 4 || len(h.d.files) != 0 {
		t.Errorf("engine %d marks %v mounted %v binds %v unmounted %v files %d", h.engine.Len(), h.marker.marks, h.mounter.mounted, h.mounter.binds, h.mounter.unmounted, len(h.d.files))
	}

	if _, err := h.d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: "csi-v2", TargetPath: t2}); err != nil {
		t.Errorf("repeat unpublish: %v", err)
	}
	if len(h.src.forgotten) != 1 {
		t.Errorf("repeat unpublish called Forget again")
	}
}

func TestPublishReadOnly(t *testing.T) {
	h := newHarness(t)
	target, staging := h.target("v1"), h.staging("csi-v1")
	req := publishReq("csi-v1", target, podAttrs(), "2000")
	req.Readonly = true
	if _, err := h.d.NodePublishVolume(context.Background(), req); err != nil {
		t.Fatalf("read-only publish: %v", err)
	}
	if b, ok := h.mounter.binds[target]; !ok || b != (bind{source: staging, readonly: true}) {
		t.Errorf("bind on target = %+v %v, want read-only bind of %s", b, ok, staging)
	}
	if _, ok := h.mounter.mounted[staging]; !ok {
		t.Errorf("staging tmpfs not mounted")
	}
	for _, file := range []string{"db.json", "api"} {
		p := filepath.Join(staging, file)
		if !h.marker.marks[p] || !heldRDWR(t, p) {
			t.Errorf("%s: marked %v, held %v", p, h.marker.marks[p], heldRDWR(t, p))
		}
	}
	if _, err := os.Stat(statePath(h.state, "csi-v1")); err != nil {
		t.Errorf("state file: %v", err)
	}
}

func TestUnpublishCleanupOrder(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	target, staging := h.target("v1"), h.staging("csi-v1")
	req := publishReq("csi-v1", target, podAttrs(), "")
	req.Readonly = true
	if _, err := h.d.NodePublishVolume(ctx, req); err != nil {
		t.Fatal(err)
	}
	paths := []string{filepath.Join(staging, "db.json"), filepath.Join(staging, "api")}
	for _, p := range paths {
		if !heldRDWR(t, p) {
			t.Fatalf("%s not held before unpublish", p)
		}
	}
	h.marker.onUnmark = func(path string) {
		if !heldRDWR(t, path) {
			t.Errorf("unmark of %s after the agent closed its fd", path)
		}
	}
	h.mounter.onUnmount = func(dir string) {
		if n := fdsUnder(t, staging); n != 0 {
			t.Errorf("unmount of %s with %d fds open under the staging dir", dir, n)
		}
		if len(h.marker.marks) != 0 {
			t.Errorf("unmount of %s with marks %v left", dir, h.marker.marks)
		}
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("%s removed before it was unmounted: %v", dir, err)
		}
	}
	start := len(h.ops.get())
	if _, err := h.d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: "csi-v1", TargetPath: target}); err != nil {
		t.Fatal(err)
	}
	got := h.ops.get()[start:]
	want := []string{"unmark db.json", "unmark api", "unmount " + target, "unmount " + staging}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("ops = %v, want %v", got, want)
	}
	for _, dir := range []string{target, staging} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s not removed: %v", dir, err)
		}
	}
	if n := fdsUnder(t, staging); n != 0 {
		t.Errorf("%d fds left open under the staging dir", n)
	}

	h.mounter.onUnmount, h.marker.onUnmark = nil, nil
	if _, err := h.d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: "csi-v1", TargetPath: target}); err != nil {
		t.Errorf("repeat unpublish: %v", err)
	}
}

func TestRestoreMarksFilesAgain(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	target := h.target("v1")
	a := podAttrs()
	// Without CAP_DAC_OVERRIDE the restored agent can reopen a file O_RDWR only when its owner may write.
	a[AttrFileMode] = "0600"
	if _, err := h.d.NodePublishVolume(ctx, publishReq("csi-v1", target, a, "")); err != nil {
		t.Fatal(err)
	}
	if err := saveState(h.state, volumeState{VolumeID: "csi-gone", TargetPath: h.target("gone"), Pod: podState{UID: "u2"}, Refs: []api.SecretRef{{ID: "x", File: "x"}}}); err != nil {
		t.Fatal(err)
	}
	gone := h.target("gone")
	if err := os.MkdirAll(gone, 0o750); err != nil {
		t.Fatal(err)
	}
	h.mounter.binds[gone] = bind{source: h.staging("csi-gone")}
	if err := os.WriteFile(filepath.Join(volumesDir(h.state), "junk.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	staging := h.staging("csi-v1")
	for _, f := range h.d.volumes["csi-v1"].files {
		if err := f.held.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if n := fdsUnder(t, staging); n != 0 {
		t.Fatalf("%d fds still open under %s after the old agent stopped", n, staging)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	src := &fakeSource{values: map[string]string{}}
	engine := reload.New(src, h.clock, log)
	marker := &fakeMarker{marks: map[string]bool{}, ops: h.ops}
	marker.onMark = func(path string) {
		if filepath.Dir(path) != staging {
			t.Errorf("restore marked %s, want a path under %s", path, staging)
		}
		if !heldRDWR(t, path) {
			t.Errorf("restore marked %s before opening it O_RDWR", path)
		}
	}
	d := New(Config{NodeID: "node-a", StateDir: h.state}, src, engine, h.mounter, marker, fakeAccounts{}, log)
	if err := d.Restore(); err != nil {
		t.Fatal(err)
	}

	v := d.volumes["csi-v1"]
	if v == nil || len(v.files) != 2 || engine.Len() != 2 || len(marker.marks) != 2 || len(d.files) != 2 {
		t.Fatalf("restored volume %+v engine %d marks %v files %d", v, engine.Len(), marker.marks, len(d.files))
	}
	for _, f := range v.files {
		st, _ := engine.State(f.key)
		want := map[string]string{"db.json": "db-v1", "api": "api-v1"}[filepath.Base(f.path)]
		if st.Fresh || string(st.Value) != want || !f.marked || !heldRDWR(t, f.path) || d.files[f.key] != f {
			t.Errorf("%s: state %+v marked %v held %v", f.path, st, f.marked, heldRDWR(t, f.path))
		}
	}
	pod := v.pod.Get()
	if pod.Token != "" || pod.Tokens != nil || pod.RoleARN != roleARN || pod.Annotations[RoleAnnotation] != roleARN {
		t.Errorf("restored pod %+v", pod)
	}
	if d.volumes["csi-gone"] != nil {
		t.Errorf("volume without a staging mount restored")
	}
	if _, err := os.Stat(statePath(h.state, "csi-gone")); !os.IsNotExist(err) {
		t.Errorf("state of unmounted volume kept")
	}

	f := v.files[0]
	reader, err := os.Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := reader.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	src.reloadVal = "restored-v2"
	d.HandleEvent(fanotify.Event{Fd: int(reader.Fd()), Pid: 1})
	if len(src.reloads) != 1 || src.reloads[0].Token != "" {
		t.Fatalf("first open after restore: reloads %+v", src.reloads)
	}
	buf := make([]byte, 64)
	if n, _ := reader.ReadAt(buf, 0); string(buf[:n]) != "restored-v2" {
		t.Errorf("after a reload on a restored volume the reader sees %q", buf[:n])
	}
	src.reloadVal = ""

	if _, err := d.NodePublishVolume(ctx, publishReq("csi-v1", target, a, "")); err != nil {
		t.Fatal(err)
	}
	if len(src.mounts) != 0 || v.pod.Get().Token != "aws-tok" {
		t.Errorf("republish after restore: mounts %d token %q", len(src.mounts), v.pod.Get().Token)
	}

	if _, err := d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: "csi-v1", TargetPath: target}); err != nil {
		t.Fatal(err)
	}
	if len(marker.marks) != 0 || engine.Len() != 0 || len(src.forgotten) != 1 {
		t.Errorf("unpublish after restore: marks %v engine %d forgotten %d", marker.marks, engine.Len(), len(src.forgotten))
	}
}

func restoreHarness(t *testing.T) (*harness, string) {
	t.Helper()
	h := newHarness(t)
	a := podAttrs()
	a[AttrFileMode] = "0600"
	if _, err := h.d.NodePublishVolume(context.Background(), publishReq("csi-v1", h.target("v1"), a, "")); err != nil {
		t.Fatal(err)
	}
	for _, f := range h.d.volumes["csi-v1"].files {
		if err := f.held.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return h, h.staging("csi-v1")
}

func restoreWithin(t *testing.T, d *Driver, limit time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- d.Restore() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(limit):
		t.Fatalf("Restore did not return within %v", limit)
	}
}

func TestRestoreSkipsFIFOAndMarksHeldFile(t *testing.T) {
	h, staging := restoreHarness(t)
	fifo := filepath.Join(staging, "db.json")
	if err := os.Remove(fifo); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	var logMu sync.Mutex
	log := slog.New(slog.NewTextHandler(writerFunc(func(b []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logs.Write(b)
	}), nil))
	src := &fakeSource{values: map[string]string{}}
	engine := reload.New(src, h.clock, log)
	marker := &fakeMarker{marks: map[string]bool{}, ops: h.ops}
	d := New(Config{NodeID: "node-a", StateDir: h.state}, src, engine, h.mounter, marker, fakeAccounts{}, log)
	restoreWithin(t, d, 10*time.Second)

	v := d.volumes["csi-v1"]
	if v == nil || len(v.files) != 1 || filepath.Base(v.files[0].path) != "api" || len(d.files) != 1 || engine.Len() != 1 {
		t.Fatalf("restored volume %+v files %d engine %d", v, len(d.files), engine.Len())
	}
	api := filepath.Join(staging, "api")
	var st unix.Stat_t
	if err := unix.Stat(api, &st); err != nil {
		t.Fatal(err)
	}
	if len(marker.marks) != 1 || !marker.marks[api] || marker.inodes[api] != (reload.Key{Dev: st.Dev, Ino: st.Ino}) {
		t.Errorf("marks %v inodes %v, want only %s", marker.marks, marker.inodes, api)
	}
	logMu.Lock()
	out := logs.String()
	logMu.Unlock()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "db.json") || !strings.Contains(out, "not a regular file") {
		t.Errorf("no warning for the FIFO in the log:\n%s", out)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

func TestRestoreBoundsEachFile(t *testing.T) {
	h, staging := restoreHarness(t)
	stuck := make(chan struct{})
	defer close(stuck)
	oldOpen, oldTimeout := restoreOpen, restoreFileTimeout
	t.Cleanup(func() { restoreOpen, restoreFileTimeout = oldOpen, oldTimeout })
	restoreFileTimeout = 200 * time.Millisecond
	restoreOpen = func(path string) ([]byte, *os.File, reload.Key, error) {
		if filepath.Base(path) == "db.json" {
			<-stuck
		}
		return openFile(path)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	src := &fakeSource{values: map[string]string{}}
	engine := reload.New(src, h.clock, log)
	marker := &fakeMarker{marks: map[string]bool{}, ops: h.ops}
	d := New(Config{NodeID: "node-a", StateDir: h.state}, src, engine, h.mounter, marker, fakeAccounts{}, log)
	restoreWithin(t, d, 5*time.Second)
	v := d.volumes["csi-v1"]
	if v == nil || len(v.files) != 1 || filepath.Base(v.files[0].path) != "api" || !marker.marks[filepath.Join(staging, "api")] {
		t.Fatalf("restored volume %+v marks %v", v, marker.marks)
	}
}

func TestHandleEventRewritesThroughHeldFd(t *testing.T) {
	h := newHarness(t)
	a := podAttrs()
	a[AttrFileMode] = "0640"
	target := h.target("v1")
	req := publishReq("csi-v1", target, a, "")
	req.Readonly = true
	if _, err := h.d.NodePublishVolume(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.staging("csi-v1"), "db.json")
	reader, err := openTestRoot(t, h.staging("csi-v1")).Open("db.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := reader.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	var before unix.Stat_t
	if err := unix.Fstat(int(reader.Fd()), &before); err != nil {
		t.Fatal(err)
	}
	readerSees := func() string {
		t.Helper()
		buf := make([]byte, 64)
		n, err := reader.ReadAt(buf, 0)
		if err != nil && err != io.EOF {
			t.Fatal(err)
		}
		return string(buf[:n])
	}
	open := func() {
		t.Helper()
		ev, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if cerr := unix.Close(ev); cerr != nil {
				t.Error(cerr)
			}
		}()
		if _, err := unix.Write(ev, []byte("x")); err != unix.EBADF {
			t.Fatalf("write through the read-only event fd: %v, want EBADF", err)
		}
		h.d.HandleEvent(fanotify.Event{Fd: ev, Pid: 1})
	}
	open()
	h.clock.now = h.clock.now.Add(2 * time.Second)
	h.src.reloadVal = "db-v2-longer"
	open()
	if got := readerSees(); got != "db-v2-longer" {
		t.Fatalf("reader of the same inode sees %q after reload", got)
	}
	h.clock.now = h.clock.now.Add(2 * time.Second)
	h.src.reloadVal = "v3"
	open()
	if got := readerSees(); got != "v3" {
		t.Fatalf("reader of the same inode sees %q after a shorter reload", got)
	}
	var after unix.Stat_t
	if err := unix.Stat(path, &after); err != nil {
		t.Fatal(err)
	}
	if after.Ino != before.Ino || after.Dev != before.Dev {
		t.Errorf("rewrite replaced the inode: %d/%d, was %d/%d", after.Dev, after.Ino, before.Dev, before.Ino)
	}
	if after.Mode&0o7777 != 0o640 {
		t.Errorf("rewrite changed mode to %o", after.Mode&0o7777)
	}
	if st, _ := h.engine.State(h.d.volumes["csi-v1"].files[0].key); string(st.Value) != "v3" || st.Attempt != 0 {
		t.Errorf("engine state %+v after reload", st)
	}
	h.d.HandleEvent(fanotify.Event{Fd: -1})
}

func TestCapabilitiesAndIdentity(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	caps, err := h.d.NodeGetCapabilities(ctx, &csi.NodeGetCapabilitiesRequest{})
	if err != nil || len(caps.Capabilities) != 1 || caps.Capabilities[0].GetRpc().GetType() != csi.NodeServiceCapability_RPC_VOLUME_MOUNT_GROUP {
		t.Errorf("capabilities = %v, %v", caps, err)
	}
	info, _ := h.d.GetPluginInfo(ctx, &csi.GetPluginInfoRequest{})
	if info.Name != "secrets.kanebitsu" || info.VendorVersion != "test" {
		t.Errorf("plugin info = %v", info)
	}
	node, _ := h.d.NodeGetInfo(ctx, &csi.NodeGetInfoRequest{})
	if node.NodeId != "node-a" {
		t.Errorf("node id = %q", node.NodeId)
	}
	probe, _ := h.d.Probe(ctx, &csi.ProbeRequest{})
	if !probe.GetReady().GetValue() {
		t.Errorf("probe not ready")
	}
	pc, _ := h.d.GetPluginCapabilities(ctx, &csi.GetPluginCapabilitiesRequest{})
	if len(pc.Capabilities) != 0 {
		t.Errorf("plugin capabilities = %v, want none", pc.Capabilities)
	}
}

func TestKubeServiceAccounts(t *testing.T) {
	client := fake.NewClientset(&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
		Namespace:   "shop",
		Name:        "web",
		Annotations: map[string]string{RoleAnnotation: roleARN, "azure.workload.identity/client-id": "cid"},
	}})
	ann, err := KubeServiceAccounts{Client: client}.Annotations(context.Background(), "shop", "web")
	if err != nil || ann[RoleAnnotation] != roleARN || ann["azure.workload.identity/client-id"] != "cid" {
		t.Errorf("annotations = %v, %v", ann, err)
	}
	if _, err := (KubeServiceAccounts{Client: client}).Annotations(context.Background(), "shop", "nope"); err == nil {
		t.Errorf("missing service account: no error")
	}
}
