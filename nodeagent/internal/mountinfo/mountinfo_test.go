package mountinfo

import (
	"slices"
	"strings"
	"testing"
)

const sample = `21 1 0:20 / / rw,relatime shared:1 - ext4 /dev/example-b rw
40 21 0:35 / /var/lib/kubelet/pods/p1/mount rw,nosuid,nodev,noexec,relatime shared:7 - tmpfs tmpfs rw,size=4096k,mode=750
41 40 0:35 / /var/lib/kubelet/pods/p1/mount ro,nosuid,nodev,noexec,relatime shared:7 - tmpfs tmpfs rw,size=4096k,mode=750
42 21 0:36 / /run/with\040space\134dir rw,relatime - tmpfs tmpfs rw
43 21 0:37 / /run/opt rw,relatime master:3 propagate_from:2 - tmpfs none rw
`

func TestParse(t *testing.T) {
	ms, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 5 {
		t.Fatalf("got %d mounts, want 5", len(ms))
	}
	m := ms[1]
	if m.ID != 40 || m.Parent != 21 || m.MountPoint != "/var/lib/kubelet/pods/p1/mount" || m.FSType != "tmpfs" {
		t.Errorf("mount 40 parsed as %+v", m)
	}
	if want := []string{"rw", "nosuid", "nodev", "noexec", "relatime"}; !slices.Equal(m.Options, want) {
		t.Errorf("options %q, want %q", m.Options, want)
	}
	if !m.Has("nodev") || m.Has("ro") || m.Has("size=4096k") {
		t.Errorf("Has reads the wrong field: %q", m.Options)
	}
	if got := ms[3].MountPoint; got != `/run/with space\dir` {
		t.Errorf("escaped mount point = %q", got)
	}
	if m := ms[4]; m.MountPoint != "/run/opt" || m.FSType != "tmpfs" || !slices.Equal(m.Options, []string{"rw", "relatime"}) {
		t.Errorf("optional fields: %+v", ms[4])
	}
}

func TestParseRejectsMalformedLines(t *testing.T) {
	for _, line := range []string{
		"21 1 0:20 / / rw",
		"21 1 0:20 / / rw shared:1 -",
		"x 1 0:20 / / rw - ext4 none rw",
		"21 y 0:20 / / rw - ext4 none rw",
		"21 1 0:20 / - rw ext4 none rw",
	} {
		if _, err := Parse(strings.NewReader(line + "\n")); err == nil {
			t.Errorf("Parse(%q) succeeded", line)
		}
	}
}

func TestTopPicksTheStackedMount(t *testing.T) {
	ms, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := Top(ms, "/var/lib/kubelet/pods/p1/mount")
	if !ok || m.ID != 41 || !m.Has("ro") {
		t.Errorf("Top = %+v, %v, want mount 41 (ro)", m, ok)
	}
	reversed := slices.Clone(ms)
	slices.Reverse(reversed)
	if m, ok := Top(reversed, "/var/lib/kubelet/pods/p1/mount"); !ok || m.ID != 41 {
		t.Errorf("Top on reversed input = %+v, %v, want mount 41", m, ok)
	}
	if _, ok := Top(ms, "/var/lib/kubelet/pods/p2/mount"); ok {
		t.Errorf("Top found a mount on a path with none")
	}
}

func TestLookupRoot(t *testing.T) {
	m, ok, err := Lookup("/")
	if err != nil || !ok {
		t.Fatalf("Lookup(/) = %+v, %v, %v", m, ok, err)
	}
	if !m.Has("rw") && !m.Has("ro") {
		t.Errorf("root mount options %q name neither rw nor ro", m.Options)
	}
}
