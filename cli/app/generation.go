package app

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/patrickdk77/kanebitsu/api"
)

var recordHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func generationFileName(cluster string) string {
	var b strings.Builder
	for i := 0; i < len(cluster); i++ {
		c := cluster[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' && i > 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func (a *App) generationFile(cluster string) (string, error) {
	cfg := expandHome(a.configPath)
	if cfg == "" {
		return "", errors.New("no config directory to keep the generation file in: pass --config")
	}
	if cluster == "" {
		return "", errors.New("the verified record names no cluster")
	}
	return filepath.Join(filepath.Dir(cfg), "generations", generationFileName(cluster)), nil
}

func loadGenerationFile(path string) (uint64, string, error) {
	b, err := readFileIn(filepath.Dir(path), filepath.Base(path))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	f := strings.Fields(string(b))
	if len(f) == 0 || len(f) > 2 {
		return 0, "", fmt.Errorf("generation file %s: want a generation and a record hash", path)
	}
	g, err := strconv.ParseUint(f[0], 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("generation file %s: %w", path, err)
	}
	if len(f) == 1 {
		return g, "", nil
	}
	if !recordHashPattern.MatchString(f[1]) {
		return 0, "", fmt.Errorf("generation file %s: %q is not a record hash", path, f[1])
	}
	return g, f[1], nil
}

func writeGenerationFile(path string, gen uint64, hash string) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if rerr := os.Remove(tmp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return errors.Join(err, f.Close())
	}
	if _, err = fmt.Fprintf(f, "%d %s\n", gen, hash); err != nil {
		return errors.Join(err, f.Close())
	}
	if err = f.Sync(); err != nil {
		return errors.Join(err, f.Close())
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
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

func (a *App) openGenerationFile(cluster string) (string, uint64, string, error) {
	path, err := a.generationFile(cluster)
	if err != nil {
		return "", 0, "", err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", 0, "", fmt.Errorf("generation file: %w", err)
	}
	seen, hash, err := loadGenerationFile(path)
	if err != nil {
		return "", 0, "", err
	}
	return path, seen, hash, nil
}

func (a *App) checkGeneration(chain []api.SignedRecord, rec *api.Record) error {
	if uint64(len(chain)) != rec.Generation {
		return fmt.Errorf("the chain holds %d records and ends at generation %d", len(chain), rec.Generation)
	}
	path, seen, hash, err := a.openGenerationFile(rec.Cluster)
	if err != nil {
		return err
	}
	if seen > rec.Generation {
		return fmt.Errorf("the chain of cluster %s ends at generation %d, but generation %d was verified on this machine before (%s): refusing the older chain", rec.Cluster, rec.Generation, seen, path)
	}
	if seen > 0 && hash != "" && a.deps.Keyring.BodyHash(chain[seen-1].Body) != hash {
		return fmt.Errorf("the chain of cluster %s holds another record at generation %d than the one verified on this machine before (%s): refusing the forked chain", rec.Cluster, seen, path)
	}
	newest := a.deps.Keyring.BodyHash(chain[len(chain)-1].Body)
	if seen == rec.Generation && hash == newest {
		return nil
	}
	if err := writeGenerationFile(path, rec.Generation, newest); err != nil {
		return fmt.Errorf("generation file %s: %w", path, err)
	}
	return nil
}

func (a *App) verifiedRecord(chain []api.SignedRecord) (*api.Record, error) {
	if a.cfg.BootstrapSigners == nil {
		return nil, errors.New("no bootstrapSigners in the config or --bootstrap-signers, so the chain cannot be verified")
	}
	if a.cfg.Cluster == "" {
		return nil, errors.New("no cluster in the config, so the chain cannot be tied to a cluster")
	}
	if len(chain) == 0 {
		path, seen, _, err := a.openGenerationFile(a.cfg.Cluster)
		if err != nil {
			return nil, err
		}
		if seen > 0 {
			return nil, fmt.Errorf("the chain of cluster %s is empty, but generation %d was verified on this machine before (%s): refusing the empty chain", a.cfg.Cluster, seen, path)
		}
		return nil, nil
	}
	rec, err := a.deps.Keyring.VerifyChain(*a.cfg.BootstrapSigners, chain, &memGeneration{})
	if err != nil {
		return nil, fmt.Errorf("verify the chain: %w", err)
	}
	if rec.Cluster != a.cfg.Cluster {
		return nil, fmt.Errorf("the verified chain is for cluster %q, the config names %q", rec.Cluster, a.cfg.Cluster)
	}
	if err := a.checkGeneration(chain, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (a *App) checkRecordCluster(rec *api.Record) error {
	if rec.Cluster != a.cfg.Cluster {
		return fmt.Errorf("the record is for cluster %q, the config names %q", rec.Cluster, a.cfg.Cluster)
	}
	return nil
}
