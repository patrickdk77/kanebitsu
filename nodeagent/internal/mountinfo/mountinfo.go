package mountinfo

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
)

type Mount struct {
	ID         int
	Parent     int
	MountPoint string
	Options    []string
	FSType     string
}

func (m Mount) Has(option string) bool { return slices.Contains(m.Options, option) }

func Parse(r io.Reader) ([]Mount, error) {
	var out []Mount
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		f := strings.Fields(sc.Text())
		sep := slices.Index(f, "-")
		if len(f) < 6 || sep < 6 || sep+1 >= len(f) {
			return nil, fmt.Errorf("mountinfo line %d: malformed", n)
		}
		id, err := strconv.Atoi(f[0])
		if err != nil {
			return nil, fmt.Errorf("mountinfo line %d: mount ID: %w", n, err)
		}
		parent, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, fmt.Errorf("mountinfo line %d: parent ID: %w", n, err)
		}
		out = append(out, Mount{
			ID:         id,
			Parent:     parent,
			MountPoint: unescape(f[4]),
			Options:    strings.Split(f[5], ","),
			FSType:     unescape(f[sep+1]),
		})
	}
	return out, sc.Err()
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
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

func Top(mounts []Mount, path string) (Mount, bool) {
	var at []Mount
	for _, m := range mounts {
		if m.MountPoint == path {
			at = append(at, m)
		}
	}
	for _, m := range at {
		covered := slices.ContainsFunc(at, func(o Mount) bool { return o.Parent == m.ID })
		if !covered {
			return m, true
		}
	}
	return Mount{}, false
}

func Lookup(path string) (_ Mount, _ bool, err error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return Mount{}, false, err
	}
	defer func() {
		err = errors.Join(err, f.Close())
	}()
	mounts, err := Parse(f)
	if err != nil {
		return Mount{}, false, err
	}
	m, ok := Top(mounts, path)
	return m, ok, nil
}
