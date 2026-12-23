package driver

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	pod := api.PodIdentity{
		Namespace:      "shop",
		Name:           "web",
		UID:            "uid-1",
		ServiceAccount: "web",
		RoleARN:        "arn:aws:iam::111122223333:role/web",
		Token:          "secret-token-value",
		TokenExpiry:    time.Now(),
		Tokens:         map[string]string{"sts.amazonaws.com": "secret-token-value", "api://AzureADTokenExchange": "azure-token-value"}, //nolint:gosec // test token values, not credentials
		Annotations:    map[string]string{"azure.workload.identity/client-id": "cid"},
	}
	st := volumeState{
		VolumeID:   "csi-0123abcd",
		TargetPath: "/var/lib/kubelet/pods/uid-1/volumes/kubernetes.io~csi/secrets/mount",
		Pod:        newPodState(pod),
		Refs:       []api.SecretRef{{Provider: "aws", ID: "prod/db", Region: "us-east-1", File: "db"}, {Provider: "gcp", ID: "projects/p/secrets/s", File: "g"}},
	}
	if err := saveState(dir, st); err != nil {
		t.Fatal(err)
	}
	path := statePath(dir, st.VolumeID)
	raw, err := openTestRoot(t, volumesDir(dir)).ReadFile(st.VolumeID + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "token-value") {
		t.Errorf("state file holds a token:\n%s", raw)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("state file mode %o", fi.Mode().Perm())
	}
	got, err := loadState(volumesDir(dir), st.VolumeID+".json")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, st) {
		t.Errorf("round trip:\n got %+v\nwant %+v", got, st)
	}
	id := got.Pod.identity()
	if id.Token != "" || id.Tokens != nil || id.RoleARN != pod.RoleARN || id.Annotations["azure.workload.identity/client-id"] != "cid" {
		t.Errorf("identity from state = %+v", id)
	}

	st.Refs = st.Refs[:1]
	if err := saveState(dir, st); err != nil {
		t.Fatal(err)
	}
	if got, _ := loadState(volumesDir(dir), st.VolumeID+".json"); len(got.Refs) != 1 {
		t.Errorf("overwrite kept %d refs", len(got.Refs))
	}
	entries, _ := os.ReadDir(volumesDir(dir))
	if len(entries) != 1 {
		t.Errorf("volumes dir has %d entries, want 1 (no temp files left)", len(entries))
	}

	if err := removeState(dir, st.VolumeID); err != nil {
		t.Fatal(err)
	}
	if err := removeState(dir, st.VolumeID); err != nil {
		t.Errorf("second remove: %v", err)
	}
}

func TestLoadStateRejectsBadFiles(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"garbage":       "{",
		"bad id":        `{"volumeId":"../x","targetPath":"/t","refs":[]}`,
		"relative path": `{"volumeId":"v","targetPath":"t","refs":[]}`,
		"bad file":      `{"volumeId":"v","targetPath":"/t","refs":[{"id":"a","file":"../a"}]}`,
	} {
		file := strings.ReplaceAll(name, " ", "-") + ".json"
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadState(dir, file); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidVolumeID(t *testing.T) {
	for _, id := range []string{"csi-8f2a", "a", "vol.1"} {
		if err := validVolumeID(id); err != nil {
			t.Errorf("%q: %v", id, err)
		}
	}
	for _, id := range []string{"", ".", "..", ".tmp-1", "a/b", "a\x00b"} {
		if err := validVolumeID(id); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
}
