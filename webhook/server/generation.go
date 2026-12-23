package server

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
)

type GenerationStore interface {
	Load() (gen uint64, hash string, err error)
	Store(gen uint64, hash string) error
}

var errFork = errors.New("chain forks from the record the webhook verified")

type GenerationFile struct {
	mu   sync.Mutex
	path string
}

func NewGenerationFile(path string) *GenerationFile {
	return &GenerationFile{path: path}
}

func (g *GenerationFile) Load() (uint64, string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.load()
}

func (g *GenerationFile) load() (uint64, string, error) {
	b, err := os.ReadFile(g.path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	f := strings.Fields(string(b))
	if len(f) < 1 || len(f) > 2 {
		return 0, "", fmt.Errorf("generation file %s: want a generation and a record hash", g.path)
	}
	gen, err := strconv.ParseUint(f[0], 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("generation file %s: %w", g.path, err)
	}
	if len(f) == 1 {
		return gen, "", nil
	}
	if h, err := hex.DecodeString(f[1]); err != nil || len(h) != 32 || strings.ToLower(f[1]) != f[1] {
		return 0, "", fmt.Errorf("generation file %s: record hash %q is not lowercase hex SHA-256", g.path, f[1])
	}
	return gen, f[1], nil
}

func (g *GenerationFile) Store(gen uint64, hash string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur, curHash, err := g.load()
	if err != nil {
		return err
	}
	if cur > gen {
		return fmt.Errorf("%w: store holds %d, asked to store %d", api.ErrRollback, cur, gen)
	}
	if cur == gen && curHash == hash {
		if _, err := os.Stat(g.path); err == nil {
			return nil
		}
	}
	return writeFileSync(g.path, []byte(strconv.FormatUint(gen, 10)+" "+hash+"\n"))
}

func writeFileSync(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	closed := false
	defer func() {
		if !ok {
			if !closed {
				err = errors.Join(err, f.Close())
			}
			err = errors.Join(err, os.Remove(tmp))
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	closed = true
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

type chainGeneration struct {
	store GenerationStore
	chain []api.SignedRecord
}

func (c chainGeneration) Load() (uint64, error) {
	gen, _, err := c.store.Load()
	return gen, err
}

func (c chainGeneration) Store(gen uint64) error {
	if gen < 1 || gen > uint64(len(c.chain)) {
		return fmt.Errorf("generation %d is outside a chain of %d records", gen, len(c.chain))
	}
	cur, hash, err := c.store.Load()
	if err != nil {
		return err
	}
	if cur > gen {
		return fmt.Errorf("%w: store holds %d, chain ends at %d", api.ErrRollback, cur, gen)
	}
	if hash != "" && cur > 0 {
		if got := keyring.BodyHash(c.chain[cur-1].Body); got != hash {
			return fmt.Errorf("%w: record %d has hash %s, the webhook verified %s", errFork, cur, got, hash)
		}
	}
	return c.store.Store(gen, keyring.BodyHash(c.chain[gen-1].Body))
}
