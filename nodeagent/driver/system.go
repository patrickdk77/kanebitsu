package driver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	TmpfsFlags   = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	TmpfsOptions = "size=4m,mode=0750"
)

type Mounter interface {
	Mount(target string, gid int) error
	Bind(source, target string, readonly bool) error
	Unmount(target string) error
	IsMounted(target string) (bool, error)
}

type Marker interface {
	Mark(f *os.File) error
	Unmark(f *os.File) error
}

type ServiceAccounts interface {
	Annotations(ctx context.Context, namespace, name string) (map[string]string, error)
}

type TmpfsMounter struct {
	sys mountCalls
}

type mountCalls interface {
	OpenTree(dirfd int, path string, flags uint) (int, error)
	MountSetattr(dirfd int, path string, flags uint, attr *unix.MountAttr) error
	MoveMount(fromDirfd int, fromPath string, toDirfd int, toPath string, flags int) error
	Close(fd int) error
}

type kernelMountCalls struct{}

func (kernelMountCalls) OpenTree(dirfd int, path string, flags uint) (int, error) {
	return unix.OpenTree(dirfd, path, flags)
}

func (kernelMountCalls) MountSetattr(dirfd int, path string, flags uint, attr *unix.MountAttr) error {
	return unix.MountSetattr(dirfd, path, flags, attr)
}

func (kernelMountCalls) MoveMount(fromDirfd int, fromPath string, toDirfd int, toPath string, flags int) error {
	return unix.MoveMount(fromDirfd, fromPath, toDirfd, toPath, flags)
}

func (kernelMountCalls) Close(fd int) error { return unix.Close(fd) }

func (m TmpfsMounter) calls() mountCalls {
	if m.sys == nil {
		return kernelMountCalls{}
	}
	return m.sys
}

func TmpfsData(gid int) string {
	if gid == 0 {
		return TmpfsOptions
	}
	return TmpfsOptions + ",gid=" + strconv.Itoa(gid)
}

func (TmpfsMounter) Mount(target string, gid int) error {
	if err := unix.Mount("tmpfs", target, "tmpfs", TmpfsFlags, TmpfsData(gid)); err != nil {
		return fmt.Errorf("mount tmpfs on %s: %w", target, err)
	}
	return nil
}

func bindAttrs(readonly bool) uint64 {
	attrs := uint64(unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC)
	if readonly {
		attrs |= unix.MOUNT_ATTR_RDONLY
	}
	return attrs
}

// The flags are set before move_mount, so every propagated copy starts with them.
func (m TmpfsMounter) Bind(source, target string, readonly bool) (err error) {
	sys := m.calls()
	fd, err := sys.OpenTree(unix.AT_FDCWD, source, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return fmt.Errorf("clone mount %s: %w", source, err)
	}
	defer func() {
		err = errors.Join(err, sys.Close(fd))
	}()
	attr := unix.MountAttr{Attr_set: bindAttrs(readonly)}
	if err := sys.MountSetattr(fd, "", unix.AT_EMPTY_PATH, &attr); err != nil {
		return fmt.Errorf("set attributes on the clone of %s: %w", source, err)
	}
	if err := sys.MoveMount(fd, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("attach the clone of %s on %s: %w", source, target, err)
	}
	return nil
}

func (m TmpfsMounter) Unmount(target string) error {
	mounted, err := m.IsMounted(target)
	if err != nil || !mounted {
		return err
	}
	if err := unix.Unmount(target, 0); err != nil {
		return fmt.Errorf("unmount %s: %w", target, err)
	}
	return nil
}

func (TmpfsMounter) IsMounted(target string) (bool, error) {
	var st, parent unix.Stat_t
	if err := unix.Lstat(target, &st); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if err := unix.Lstat(filepath.Dir(filepath.Clean(target)), &parent); err != nil {
		return false, err
	}
	if st.Dev == parent.Dev {
		return false, nil
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(target, &fs); err != nil {
		return false, err
	}
	return fs.Type == unix.TMPFS_MAGIC, nil
}

type KubeServiceAccounts struct {
	Client kubernetes.Interface
}

func (k KubeServiceAccounts) Annotations(ctx context.Context, namespace, name string) (map[string]string, error) {
	sa, err := k.Client.CoreV1().ServiceAccounts(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get service account %s/%s: %w", namespace, name, err)
	}
	return sa.Annotations, nil
}

func chownFile(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }
