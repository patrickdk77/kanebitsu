package driver

import (
	"encoding/json"
	"fmt"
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

func saveState(stateDir string, st volumeState) error {
	dir := volumesDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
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
	defer os.Remove(tmp)
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, statePath(stateDir, st.VolumeID)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func loadState(path string) (volumeState, error) {
	var st volumeState
	b, err := os.ReadFile(path)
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
