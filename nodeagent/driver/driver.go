package driver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/nodeagent/fanotify"
	"github.com/patrickdk77/kanebitsu/nodeagent/reload"
)

const (
	DefaultStateDir = "/var/lib/kanebitsu-node"
	maxFileSize     = 4 << 20
)

type Config struct {
	NodeID   string
	StateDir string
	Version  string
}

type Driver struct {
	csi.UnimplementedIdentityServer
	csi.UnimplementedNodeServer

	cfg      Config
	src      api.SecretSource
	engine   *reload.Engine
	mounter  Mounter
	marker   Marker
	accounts ServiceAccounts
	log      *slog.Logger

	Chown func(f *os.File, uid, gid int) error

	emptyAudience sync.Once

	mu      sync.Mutex
	volumes map[string]*volume
	files   map[reload.Key]*secretFile
	busy    map[string]bool
}

type volume struct {
	id     string
	target string
	pod    *reload.Pod
	refs   []api.SecretRef
	files  []*secretFile
}

type secretFile struct {
	path   string
	key    reload.Key
	held   *os.File
	marked bool
}

func (f *secretFile) Rewrite(value []byte) error {
	if err := f.held.Truncate(0); err != nil {
		return err
	}
	_, err := f.held.WriteAt(value, 0)
	return err
}

func New(cfg Config, src api.SecretSource, engine *reload.Engine, mounter Mounter, marker Marker, accounts ServiceAccounts, log *slog.Logger) *Driver {
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir
	}
	if log == nil {
		log = slog.Default()
	}
	return &Driver{
		cfg:      cfg,
		src:      src,
		engine:   engine,
		mounter:  mounter,
		marker:   marker,
		accounts: accounts,
		log:      log,
		Chown:    chownFile,
		volumes:  map[string]*volume{},
		files:    map[reload.Key]*secretFile{},
		busy:     map[string]bool{},
	}
}

func (d *Driver) GetPluginInfo(context.Context, *csi.GetPluginInfoRequest) (*csi.GetPluginInfoResponse, error) {
	return &csi.GetPluginInfoResponse{Name: DriverName, VendorVersion: d.cfg.Version}, nil
}

func (d *Driver) GetPluginCapabilities(context.Context, *csi.GetPluginCapabilitiesRequest) (*csi.GetPluginCapabilitiesResponse, error) {
	return &csi.GetPluginCapabilitiesResponse{}, nil
}

func (d *Driver) Probe(context.Context, *csi.ProbeRequest) (*csi.ProbeResponse, error) {
	return &csi.ProbeResponse{Ready: wrapperspb.Bool(true)}, nil
}

func (d *Driver) NodeGetCapabilities(context.Context, *csi.NodeGetCapabilitiesRequest) (*csi.NodeGetCapabilitiesResponse, error) {
	return &csi.NodeGetCapabilitiesResponse{Capabilities: []*csi.NodeServiceCapability{{
		Type: &csi.NodeServiceCapability_Rpc{Rpc: &csi.NodeServiceCapability_RPC{
			Type: csi.NodeServiceCapability_RPC_VOLUME_MOUNT_GROUP,
		}},
	}}}, nil
}

func (d *Driver) NodeGetInfo(context.Context, *csi.NodeGetInfoRequest) (*csi.NodeGetInfoResponse, error) {
	return &csi.NodeGetInfoResponse{NodeId: d.cfg.NodeID}, nil
}

func (d *Driver) lock(id string) (func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.busy[id] {
		return nil, status.Errorf(codes.Aborted, "an operation for volume %s is already in progress", id)
	}
	d.busy[id] = true
	return func() {
		d.mu.Lock()
		delete(d.busy, id)
		d.mu.Unlock()
	}, nil
}

func (d *Driver) NodePublishVolume(ctx context.Context, req *csi.NodePublishVolumeRequest) (*csi.NodePublishVolumeResponse, error) {
	id, target := req.GetVolumeId(), req.GetTargetPath()
	if err := validVolumeID(id); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if !filepath.IsAbs(target) {
		return nil, status.Errorf(codes.InvalidArgument, "target path %q is not absolute", target)
	}
	target = filepath.Clean(target)
	mnt := req.GetVolumeCapability().GetMount()
	if mnt == nil {
		return nil, status.Error(codes.InvalidArgument, "only mount volume capabilities are supported")
	}
	attrs := publishAttributes(req)
	if err := checkPodVolume(attrs, target); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	release, err := d.lock(id)
	if err != nil {
		return nil, err
	}
	defer release()

	d.mu.Lock()
	v := d.volumes[id]
	d.mu.Unlock()
	if v != nil {
		if v.target != target {
			return nil, status.Errorf(codes.FailedPrecondition, "volume %s is already published at %s", id, v.target)
		}
		tokens, ok, terr := ParseTokens(attrs)
		if terr != nil {
			return nil, status.Error(codes.InvalidArgument, terr.Error())
		}
		d.dropEmptyAudience(tokens.EmptyAudience)
		if ok {
			v.pod.SetTokens(tokens.All, tokens.AWS, tokens.AWSExpiry)
		}
		return &csi.NodePublishVolumeResponse{}, nil
	}

	va, err := ParseAttributes(attrs)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	d.dropEmptyAudience(va.EmptyAudience)
	gid, err := parseMountGroup(mnt.GetVolumeMountGroup())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	ann, err := d.accounts.Annotations(ctx, va.Pod.Namespace, va.Pod.ServiceAccount)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	va.Pod.Annotations = ann
	if va.Pod.RoleARN == "" {
		va.Pod.RoleARN = strings.TrimSpace(ann[RoleAnnotation])
	}
	if va.Pod.RoleARN == "" && needsRole(va.Refs) {
		return nil, status.Errorf(codes.FailedPrecondition, "service account %s/%s has no %s annotation and the volume has no %s attribute",
			va.Pod.Namespace, va.Pod.ServiceAccount, RoleAnnotation, AttrRoleARN)
	}

	v, err = d.publish(ctx, id, target, va, gid, req.GetReadonly())
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.volumes[id] = v
	d.mu.Unlock()
	d.log.Info("volume published", "volume", id, "namespace", va.Pod.Namespace, "pod", va.Pod.Name, "files", len(v.files))
	return &csi.NodePublishVolumeResponse{}, nil
}

func publishAttributes(req *csi.NodePublishVolumeRequest) map[string]string {
	attrs := req.GetVolumeContext()
	raw, ok := req.GetSecrets()[AttrTokens]
	if !ok {
		return attrs
	}
	merged := maps.Clone(attrs)
	if merged == nil {
		merged = map[string]string{}
	}
	merged[AttrTokens] = raw
	return merged
}

func checkPodVolume(attrs map[string]string, target string) error {
	if attrs[AttrEphemeral] != "true" {
		return fmt.Errorf("volume attribute %s is %q, want \"true\": the driver serves only inline ephemeral volumes, and the CSIDriver needs podInfoOnMount: true", AttrEphemeral, attrs[AttrEphemeral])
	}
	uid := attrs[AttrPodUID]
	if uid == "" {
		return fmt.Errorf("volume attribute %s is missing; the CSIDriver needs podInfoOnMount: true", AttrPodUID)
	}
	parts := strings.Split(target, "/")
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] == "pods" && parts[i+1] == uid && parts[i+2] == "volumes" {
			return nil
		}
	}
	return fmt.Errorf("target path %s is not under pods/%s/volumes/, the pod UID in volume attribute %s", target, uid, AttrPodUID)
}

func (d *Driver) dropEmptyAudience(dropped bool) {
	if !dropped {
		return
	}
	d.emptyAudience.Do(func() {
		d.log.Error("dropped a service account token with an empty audience: delete the tokenRequests entry with an empty audience from the CSIDriver",
			"csidriver", DriverName)
	})
}

func (d *Driver) stagingDir(id string) string {
	return filepath.Join(d.cfg.StateDir, "mounts", id)
}

func (d *Driver) publish(ctx context.Context, id, target string, va VolumeAttributes, gid int, readonly bool) (_ *volume, err error) {
	staging := d.stagingDir(id)
	v := &volume{id: id, target: target, pod: reload.NewPod(va.Pod), refs: va.Refs}
	defer func() {
		if err != nil {
			d.release(v)
			if uerr := d.unmount(id, target); uerr != nil {
				d.log.Error("cleanup after failed publish", "volume", id, "err", uerr)
			}
		}
	}()
	if err = os.MkdirAll(filepath.Dir(staging), 0o700); err != nil {
		return nil, status.Errorf(codes.Internal, "create %s: %v", filepath.Dir(staging), err)
	}
	for _, dir := range []string{staging, target} {
		if err = os.MkdirAll(dir, 0o750); err != nil {
			return nil, status.Errorf(codes.Internal, "create %s: %v", dir, err)
		}
	}
	if err = d.mounter.Mount(staging, gid); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if err = d.mounter.Bind(staging, target, readonly); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	stagingRoot, err := os.OpenRoot(staging)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "open %s: %v", staging, err)
	}
	defer func() {
		if cerr := stagingRoot.Close(); cerr != nil {
			err = errors.Join(err, status.Errorf(codes.Internal, "close %s: %v", staging, cerr))
		}
	}()

	for _, ref := range va.Refs {
		value, err := d.src.Mount(ctx, va.Pod, ref)
		if err != nil {
			return nil, status.Errorf(sourceCode(err), "secret %s: %v", ref.ID, err)
		}
		path := filepath.Join(staging, ref.File)
		held, key, err := d.writeFile(stagingRoot, ref.File, value, va.FileMode, gid)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "write %s: %v", path, err)
		}
		f := &secretFile{path: path, key: key, held: held}
		v.files = append(v.files, f)
		d.track(f)
		d.engine.Add(key, v.pod, ref, value, true)
		if err := d.marker.Mark(held); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		f.marked = true
	}
	if err := saveState(d.cfg.StateDir, volumeState{VolumeID: id, TargetPath: target, Pod: newPodState(va.Pod), Refs: va.Refs}); err != nil {
		return nil, status.Errorf(codes.Internal, "save volume state: %v", err)
	}
	return v, nil
}

func sourceCode(err error) codes.Code {
	if s, ok := status.FromError(err); ok && s.Code() != codes.Unknown {
		return s.Code()
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return codes.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		return codes.Canceled
	}
	return codes.Unavailable
}

func (d *Driver) writeFile(root *os.Root, name string, value []byte, mode os.FileMode, gid int) (_ *os.File, _ reload.Key, err error) {
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, mode)
	if err != nil {
		return nil, reload.Key{}, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, f.Close())
		}
	}()
	if _, err = f.Write(value); err != nil {
		return nil, reload.Key{}, err
	}
	if err = d.Chown(f, 0, gid); err != nil {
		return nil, reload.Key{}, err
	}
	if err = f.Chmod(mode); err != nil {
		return nil, reload.Key{}, err
	}
	key, err := fileKey(f)
	if err != nil {
		return nil, reload.Key{}, err
	}
	return f, key, nil
}

func fileKey(f *os.File) (reload.Key, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return reload.Key{}, err
	}
	return reload.Key{Dev: st.Dev, Ino: st.Ino}, nil
}

func (d *Driver) track(f *secretFile) {
	d.mu.Lock()
	d.files[f.key] = f
	d.mu.Unlock()
}

func (d *Driver) release(v *volume) {
	for _, f := range v.files {
		if f.marked {
			if err := d.marker.Unmark(f.held); err != nil {
				d.log.Warn("remove fanotify mark", "path", f.path, "err", err)
			}
			f.marked = false
		}
	}
	for _, f := range v.files {
		if err := f.held.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			d.log.Warn("close secret file", "path", f.path, "err", err)
		}
		d.engine.Remove(f.key)
		d.mu.Lock()
		if d.files[f.key] == f {
			delete(d.files, f.key)
		}
		d.mu.Unlock()
	}
}

func (d *Driver) unmount(id, target string) error {
	dirs := []string{target, d.stagingDir(id)}
	for _, dir := range dirs {
		if err := d.mounter.Unmount(dir); err != nil {
			return err
		}
	}
	for _, dir := range dirs {
		if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", dir, err)
		}
	}
	return nil
}

func (d *Driver) NodeUnpublishVolume(ctx context.Context, req *csi.NodeUnpublishVolumeRequest) (*csi.NodeUnpublishVolumeResponse, error) {
	id, target := req.GetVolumeId(), req.GetTargetPath()
	if err := validVolumeID(id); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if !filepath.IsAbs(target) {
		return nil, status.Errorf(codes.InvalidArgument, "target path %q is not absolute", target)
	}
	target = filepath.Clean(target)
	release, err := d.lock(id)
	if err != nil {
		return nil, err
	}
	defer release()

	d.mu.Lock()
	v := d.volumes[id]
	d.mu.Unlock()
	if v != nil {
		d.release(v)
	}
	if err := removeState(d.cfg.StateDir, id); err != nil {
		return nil, status.Errorf(codes.Internal, "remove volume state: %v", err)
	}
	if v != nil {
		d.mu.Lock()
		delete(d.volumes, id)
		last := true
		for _, o := range d.volumes {
			if o.pod.Get().UID == v.pod.Get().UID {
				last = false
				break
			}
		}
		d.mu.Unlock()
		if last {
			d.src.Forget(v.pod.Get())
		}
	}
	if err := d.unmount(id, target); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	d.log.Info("volume unpublished", "volume", id)
	return &csi.NodeUnpublishVolumeResponse{}, nil
}

func (d *Driver) Restore() error {
	dir := volumesDir(d.cfg.StateDir)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		st, err := loadState(dir, name)
		if err != nil {
			d.log.Error("skip volume state", "file", name, "err", err)
			continue
		}
		if strings.TrimSuffix(name, ".json") != st.VolumeID {
			d.log.Error("skip volume state", "file", name, "err", fmt.Sprintf("names volume %s", st.VolumeID))
			continue
		}
		staging := d.stagingDir(st.VolumeID)
		mounted, err := d.mounter.IsMounted(staging)
		if err != nil {
			d.log.Error("skip volume state", "volume", st.VolumeID, "err", err)
			continue
		}
		if !mounted {
			d.log.Warn("dropping state of a volume whose staging mount is gone", "volume", st.VolumeID, "staging", staging, "target", st.TargetPath)
			if err := removeState(d.cfg.StateDir, st.VolumeID); err != nil {
				d.log.Error("remove volume state", "volume", st.VolumeID, "err", err)
			}
			continue
		}
		v := &volume{id: st.VolumeID, target: st.TargetPath, pod: reload.NewPod(st.Pod.identity()), refs: st.Refs}
		for _, ref := range st.Refs {
			path := filepath.Join(staging, ref.File)
			value, held, key, err := openWithin(path, d.log)
			if errors.Is(err, errNotRegular) {
				d.log.Warn("skipping a secret file that is no longer a regular file", "volume", st.VolumeID, "path", path, "err", err)
				continue
			}
			if err != nil {
				d.log.Error("cannot mark secret file again", "volume", st.VolumeID, "path", path, "err", err)
				continue
			}
			f := &secretFile{path: path, key: key, held: held}
			v.files = append(v.files, f)
			d.track(f)
			d.engine.Add(key, v.pod, ref, value, false)
			if err := d.marker.Mark(held); err != nil {
				d.log.Error("cannot mark secret file again", "volume", st.VolumeID, "path", path, "err", err)
				continue
			}
			f.marked = true
		}
		d.mu.Lock()
		d.volumes[v.id] = v
		d.mu.Unlock()
		d.log.Info("volume restored", "volume", v.id, "files", len(v.files))
	}
	return nil
}

var (
	errNotRegular      = errors.New("not a regular file")
	restoreOpen        = openFile
	restoreFileTimeout = 2 * time.Second
)

type openResult struct {
	value []byte
	held  *os.File
	key   reload.Key
	err   error
}

func openWithin(path string, log *slog.Logger) ([]byte, *os.File, reload.Key, error) {
	open := restoreOpen
	done := make(chan openResult, 1)
	go func() {
		var r openResult
		r.value, r.held, r.key, r.err = open(path)
		done <- r
	}()
	timer := time.NewTimer(restoreFileTimeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.value, r.held, r.key, r.err
	case <-timer.C:
		go func() {
			if r := <-done; r.held != nil {
				if err := r.held.Close(); err != nil {
					log.Error("close a secret file opened after the restore timeout", "path", path, "err", err)
				}
			}
		}()
		return nil, nil, reload.Key{}, fmt.Errorf("not opened and read within %v", restoreFileTimeout)
	}
}

func openFile(path string) (_ []byte, _ *os.File, _ reload.Key, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0) //nolint:gosec // O_NOFOLLOW refuses a planted symlink; os.Root would follow one inside the root
	if err != nil {
		return nil, nil, reload.Key{}, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, f.Close())
		}
	}()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, nil, reload.Key{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, nil, reload.Key{}, fmt.Errorf("%w: mode %#o", errNotRegular, st.Mode&unix.S_IFMT)
	}
	value, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, nil, reload.Key{}, err
	}
	if len(value) > maxFileSize {
		return nil, nil, reload.Key{}, fmt.Errorf("larger than %d bytes", maxFileSize)
	}
	return value, f, reload.Key{Dev: st.Dev, Ino: st.Ino}, nil
}

func (d *Driver) HandleEvent(ev fanotify.Event) {
	dev, ino, err := ev.Key()
	if err != nil {
		d.log.Warn("fstat fanotify event fd", "pid", ev.Pid, "err", err)
		return
	}
	key := reload.Key{Dev: dev, Ino: ino}
	d.mu.Lock()
	f := d.files[key]
	d.mu.Unlock()
	if f == nil {
		return
	}
	d.engine.Open(key, f)
}
