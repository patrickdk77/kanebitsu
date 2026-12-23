package driver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/patrickdk77/kanebitsu/api"
)

type podState struct {
	Namespace      string            `json:"namespace"`
	Name           string            `json:"name"`
	UID            string            `json:"uid"`
	ServiceAccount string            `json:"serviceAccount"`
	RoleARN        string            `json:"roleArn,omitempty"`
	Annotations    map[string]string `json:"annotations,omitempty"`
}

type volumeState struct {
	VolumeID   string          `json:"volumeId"`
	TargetPath string          `json:"targetPath"`
	Pod        podState        `json:"pod"`
	Refs       []api.SecretRef `json:"refs"`
}

func newPodState(p api.PodIdentity) podState {
	return podState{Namespace: p.Namespace, Name: p.Name, UID: p.UID, ServiceAccount: p.ServiceAccount, RoleARN: p.RoleARN, Annotations: p.Annotations}
}

func (p podState) identity() api.PodIdentity {
	return api.PodIdentity{Namespace: p.Namespace, Name: p.Name, UID: p.UID, ServiceAccount: p.ServiceAccount, RoleARN: p.RoleARN, Annotations: p.Annotations}
}

func validVolumeID(id string) error {
	if id == "" || strings.HasPrefix(id, ".") || strings.ContainsAny(id, "/\x00") {
		return fmt.Errorf("volume ID %q cannot be used as a file name", id)
	}
	return nil
}

func volumesDir(stateDir string) string { return filepath.Join(stateDir, "volumes") }

func statePath(stateDir, id string) string {
	return filepath.Join(volumesDir(stateDir), id+".json")
}

func saveState(stateDir string, st volumeState) (err error) {
	dir := volumesDir(stateDir)
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if rerr := os.Remove(tmp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}()
	if _, err = f.Write(append(b, '\n')); err != nil {
		return errors.Join(err, f.Close())
	}
	if err = f.Sync(); err != nil {
		return errors.Join(err, f.Close())
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, statePath(stateDir, st.VolumeID)); err != nil {
		return err
	}
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, d.Close())
	}()
	return d.Sync()
}

func loadState(dir, name string) (st volumeState, err error) {
	path := filepath.Join(dir, name)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return st, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	b, err := root.ReadFile(name)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("%s: %w", path, err)
	}
	if err := validVolumeID(st.VolumeID); err != nil {
		return st, fmt.Errorf("%s: %w", path, err)
	}
	if !filepath.IsAbs(st.TargetPath) {
		return st, fmt.Errorf("%s: target path %q is not absolute", path, st.TargetPath)
	}
	for _, r := range st.Refs {
		if err := validFileName(r.File); err != nil {
			return st, fmt.Errorf("%s: %w", path, err)
		}
	}
	return st, nil
}

func removeState(stateDir, id string) error {
	err := os.Remove(statePath(stateDir, id))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
