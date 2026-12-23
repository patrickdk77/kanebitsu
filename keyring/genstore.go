package keyring

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/patrickdk77/kanebitsu/api"
)

type fileGenerationStore struct {
	mu   sync.Mutex
	path string
}

func NewFileGenerationStore(path string) api.GenerationStore {
	return &fileGenerationStore{path: path}
}

func (s *fileGenerationStore) Load() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *fileGenerationStore) load() (uint64, error) {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	g, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("generation file %s: %w", s.path, err)
	}
	return g, nil
}

func (s *fileGenerationStore) Store(gen uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.load()
	if err != nil {
		return err
	}
	if cur > gen {
		return fmt.Errorf("%w: store holds %d, asked to store %d", api.ErrRollback, cur, gen)
	}
	if cur == gen {
		if _, err := os.Stat(s.path); err == nil {
			return nil
		}
	}
	return writeFileSync(s.path, []byte(strconv.FormatUint(gen, 10)+"\n"))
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
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, d.Close())
	}()
	return d.Sync()
}
