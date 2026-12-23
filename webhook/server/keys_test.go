package server

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/patrickdk77/kanebitsu/webhook/internal/tang"
)

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func newSet(t *testing.T) []keyFile {
	t.Helper()
	var set []keyFile
	for _, alg := range []string{tang.AlgSign, tang.AlgExchange} {
		f, err := newTangKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		set = append(set, f)
	}
	f, err := newKEMKey()
	if err != nil {
		t.Fatal(err)
	}
	return append(set, f)
}

func loadOK(t *testing.T, dir string, wantCreated int) *KeyStore {
	t.Helper()
	ks, created, err := LoadKeyDir(dir)
	if err != nil {
		t.Fatalf("load: %v (dir holds %v)", err, dirNames(t, dir))
	}
	if len(created) != wantCreated {
		t.Fatalf("created %v, want %d files", created, wantCreated)
	}
	names := dirNames(t, dir)
	for _, n := range names {
		if fi, statErr := os.Stat(filepath.Join(dir, n)); statErr != nil || !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Mode().Perm() != 0o600 {
			t.Fatalf("dir holds %v; %s is not a non-empty 0600 file", names, n)
		}
	}
	if len(ks.SigningThumbprints()) != 1 || ks.KEMThumbprint() == "" || len(ks.exchange) == 0 {
		t.Fatalf("loaded %v %q %d", ks.SigningThumbprints(), ks.KEMThumbprint(), len(ks.exchange))
	}
	again, created, err := LoadKeyDir(dir)
	if err != nil || len(created) != 0 || !slices.Equal(again.SigningThumbprints(), ks.SigningThumbprints()) || again.KEMThumbprint() != ks.KEMThumbprint() {
		t.Fatalf("second load: %v %v", created, err)
	}
	return ks
}

func TestKeyDirFreshSet(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	loadOK(t, dir, 3)
	if n := dirNames(t, dir); len(n) != 3 {
		t.Fatalf("dir holds %v", n)
	}
}

func TestKeyDirCrashDuringSetWrite(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string, set []keyFile) (wantCreated int, keepSign bool){
		"temp dir half written": func(t *testing.T, dir string, set []keyFile) (int, bool) {
			tmp := filepath.Join(dir, stageTmp)
			if err := os.Mkdir(tmp, 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(tmp, set[0].name), set[0].data)
			writeFile(t, filepath.Join(tmp, set[1].name), nil)
			return 3, false
		},
		"temp dir full, not renamed": func(t *testing.T, dir string, set []keyFile) (int, bool) {
			if err := stageKeys(dir, set); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(dir, stageNew), filepath.Join(dir, stageTmp)); err != nil {
				t.Fatal(err)
			}
			return 3, false
		},
		"committed, nothing moved": func(t *testing.T, dir string, set []keyFile) (int, bool) {
			if err := stageKeys(dir, set); err != nil {
				t.Fatal(err)
			}
			return 3, true
		},
		"committed, signing key moved": func(t *testing.T, dir string, set []keyFile) (int, bool) {
			if err := stageKeys(dir, set); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(dir, stageNew, set[0].name), filepath.Join(dir, set[0].name)); err != nil {
				t.Fatal(err)
			}
			return 2, true
		},
		"temp dir left next to a complete set": func(t *testing.T, dir string, set []keyFile) (int, bool) {
			if err := stageKeys(dir, set); err != nil {
				t.Fatal(err)
			}
			if _, err := finishStage(dir); err != nil {
				t.Fatal(err)
			}
			tmp := filepath.Join(dir, stageTmp)
			if err := os.Mkdir(tmp, 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(tmp, "AAAA.kem"), nil)
			return 0, true
		},
		"everything moved, stage dir left": func(t *testing.T, dir string, set []keyFile) (int, bool) {
			if err := stageKeys(dir, set); err != nil {
				t.Fatal(err)
			}
			for _, f := range set {
				if err := os.Rename(filepath.Join(dir, stageNew, f.name), filepath.Join(dir, f.name)); err != nil {
					t.Fatal(err)
				}
			}
			return 0, true
		},
	}
	for name, crash := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			set := newSet(t)
			wantCreated, keepSign := crash(t, dir, set)
			ks := loadOK(t, dir, wantCreated)
			sign := strings.TrimSuffix(set[0].name, jwkSuffix)
			if got := ks.SigningThumbprints()[0]; (got == sign) != keepSign {
				t.Fatalf("signing key %s, staged %s, want kept %v", got, sign, keepSign)
			}
			if n := dirNames(t, dir); len(n) != 3 {
				t.Fatalf("dir holds %v", n)
			}
		})
	}
}

func TestKeyDirRefusesOperatorMistakes(t *testing.T) {
	refused := func(name, dir, want string) {
		t.Helper()
		before := dirNames(t, dir)
		_, _, err := LoadKeyDir(dir)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v, want an error naming %q", name, err, want)
		}
		if after := dirNames(t, dir); !slices.Equal(after, before) {
			t.Fatalf("%s: refusal changed the directory from %v to %v", name, before, after)
		}
	}
	dir := t.TempDir()
	if _, err := writeNewKey(dir, tang.AlgExchange); err != nil {
		t.Fatal(err)
	}
	refused("exchange key only", dir, "no advertised signing key")
	dir = t.TempDir()
	if _, err := writeNewKey(dir, tang.AlgSign); err != nil {
		t.Fatal(err)
	}
	f, err := newKEMKey()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "."+f.name), f.data)
	refused("signing key with a rotated ML-KEM key", dir, "no advertised exchange key")
	dir = t.TempDir()
	if _, err := writeNewKey(dir, tang.AlgSign); err != nil {
		t.Fatal(err)
	}
	refused("signing key only", dir, "no advertised exchange key")
	dir = t.TempDir()
	for _, alg := range []string{tang.AlgSign, tang.AlgExchange} {
		name, err := writeNewKey(dir, alg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, "."+name)); err != nil {
			t.Fatal(err)
		}
	}
	refused("rotated keys only", dir, "no advertised signing key")
	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, "AAAA.jwk"), []byte("{"))
	refused("corrupt key file", dir, "AAAA.jwk")
	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, "AAAA.jwk"), nil)
	refused("empty key file", dir, "AAAA.jwk")
	dir = t.TempDir()
	for _, alg := range []string{tang.AlgSign, tang.AlgExchange} {
		if _, err := writeNewKey(dir, alg); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "AAAA.kem"), nil)
	refused("empty ML-KEM key file", dir, "AAAA.kem")
}

func writeNewKey(dir, alg string) (string, error) {
	f, err := newTangKey(alg)
	if err != nil {
		return "", err
	}
	return f.name, writeKeyFile(dir, f.name, f.data)
}
