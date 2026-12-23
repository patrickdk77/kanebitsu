package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mlkem"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/patrickdk77/kanebitsu/webhook/internal/tang"
)

type tangKey struct {
	file   string
	key    *tang.Key
	priv   *ecdsa.PrivateKey
	hidden bool
}

type kemKey struct {
	file   string
	thp    string
	dk     *mlkem.DecapsulationKey768
	hidden bool
}

type KeyStore struct {
	sign       []*tangKey
	exchange   []*tangKey
	signByThp  map[string]*tangKey
	exchByThp  map[string]*tangKey
	defaultAdv []byte
	payload    []byte
	kemByThp   map[string]*kemKey
	kemActive  *kemKey
	kemPublic  []byte
}

const (
	jwkSuffix = ".jwk"
	kemSuffix = ".kem"
	stageTmp  = ".kanebitsu-tmp"
	stageNew  = ".kanebitsu-new"
)

func LoadKeyDir(dir string) (*KeyStore, []string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	created, err := prepareKeyDir(dir)
	if err != nil {
		return nil, nil, err
	}
	names, err := keyFiles(dir, jwkSuffix)
	if err != nil {
		return nil, nil, err
	}
	ks, err := loadTangKeys(dir, names)
	if err != nil {
		return nil, nil, err
	}
	if err := ks.loadKEM(dir); err != nil {
		return nil, nil, err
	}
	return ks, created, nil
}

func loadTangKeys(dir string, names []string) (_ *KeyStore, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	ks := &KeyStore{signByThp: map[string]*tangKey{}, exchByThp: map[string]*tangKey{}, kemByThp: map[string]*kemKey{}}
	for _, name := range names {
		b, err := root.ReadFile(name)
		if err != nil {
			return nil, err
		}
		k, err := tang.ParseKey(b)
		if err != nil {
			return nil, fmt.Errorf("key file %s: %w", name, err)
		}
		priv, err := k.Private()
		if err != nil {
			return nil, fmt.Errorf("key file %s: %w", name, err)
		}
		tk := &tangKey{file: name, key: k, priv: priv, hidden: strings.HasPrefix(name, ".")}
		thps, err := k.Thumbprints()
		if err != nil {
			return nil, fmt.Errorf("key file %s: %w", name, err)
		}
		switch {
		case isSignKey(k):
			ks.sign = append(ks.sign, tk)
			for _, t := range thps {
				ks.signByThp[t] = tk
			}
		case k.HasOp(tang.OpDeriveKey) && (k.JWK.Algorithm == "" || k.JWK.Algorithm == tang.AlgExchange):
			ks.exchange = append(ks.exchange, tk)
			for _, t := range thps {
				ks.exchByThp[t] = tk
			}
		default:
			return nil, fmt.Errorf("key file %s is neither an %s signing key nor an %s exchange key", name, tang.AlgSign, tang.AlgExchange)
		}
	}
	if err := ks.buildAdvertisement(); err != nil {
		return nil, err
	}
	return ks, nil
}

func isSignKey(k *tang.Key) bool {
	return k.HasOp(tang.OpSign) && (k.JWK.Algorithm == "" || k.JWK.Algorithm == tang.AlgSign)
}

type keyFile struct {
	name string
	data []byte
}

// prepareKeyDir finishes or discards a key set that an earlier start left
// half written, then writes every missing key as one set.
func prepareKeyDir(dir string) ([]string, error) {
	created, err := recoverStage(dir)
	if err != nil {
		return nil, err
	}
	jwks, err := keyFiles(dir, jwkSuffix)
	if err != nil {
		return nil, err
	}
	kems, err := keyFiles(dir, kemSuffix)
	if err != nil {
		return nil, err
	}
	var algs []string
	if len(jwks) == 0 {
		algs = []string{tang.AlgSign, tang.AlgExchange}
	} else if _, err = loadTangKeys(dir, jwks); err != nil {
		return nil, err
	}
	var set []keyFile
	for _, alg := range algs {
		f, terr := newTangKey(alg)
		if terr != nil {
			return nil, terr
		}
		set = append(set, f)
	}
	if !slices.ContainsFunc(kems, func(n string) bool { return !strings.HasPrefix(n, ".") }) {
		f, kerr := newKEMKey()
		if kerr != nil {
			return nil, kerr
		}
		set = append(set, f)
	}
	if len(set) == 0 {
		return created, nil
	}
	if err = stageKeys(dir, set); err != nil {
		return nil, err
	}
	moved, err := finishStage(dir)
	return append(created, moved...), err
}

func recoverStage(dir string) ([]string, error) {
	if err := os.RemoveAll(filepath.Join(dir, stageTmp)); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(filepath.Join(dir, stageNew)); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return finishStage(dir)
}

// stageKeys commits the set by renaming the filled temp directory, so after
// a crash the set is either absent or complete in stageNew.
func stageKeys(dir string, set []keyFile) error {
	tmp := filepath.Join(dir, stageTmp)
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return err
	}
	for _, f := range set {
		if err := writeKeyFile(tmp, f.name, f.data); err != nil {
			return err
		}
	}
	if err := syncDir(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, stageNew)); err != nil {
		return err
	}
	return syncDir(dir)
}

func finishStage(dir string) ([]string, error) {
	stage := filepath.Join(dir, stageNew)
	ents, err := os.ReadDir(stage)
	if err != nil {
		return nil, err
	}
	var moved []string
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		if err := os.Rename(filepath.Join(stage, e.Name()), filepath.Join(dir, e.Name())); err != nil {
			return nil, err
		}
		moved = append(moved, e.Name())
	}
	if err := syncDir(dir); err != nil {
		return nil, err
	}
	if err := os.Remove(stage); err != nil {
		return nil, err
	}
	return moved, syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

func (ks *KeyStore) loadKEM(dir string) (err error) {
	names, err := keyFiles(dir, kemSuffix)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	for _, name := range names {
		b, ferr := root.ReadFile(name)
		if ferr != nil {
			return ferr
		}
		dk, ferr := tang.ParseKEMPrivate(b)
		if ferr != nil {
			return fmt.Errorf("key file %s: %w", name, ferr)
		}
		k := &kemKey{file: name, thp: tang.KEMThumbprint(dk.EncapsulationKey()), dk: dk, hidden: strings.HasPrefix(name, ".")}
		ks.kemByThp[k.thp] = k
		if !k.hidden && ks.kemActive == nil {
			ks.kemActive = k
		}
	}
	if ks.kemActive == nil {
		return errors.New("key directory has no advertised ML-KEM key")
	}
	ks.kemPublic, err = tang.MarshalKEMPublic(ks.kemActive.dk.EncapsulationKey())
	return err
}

func keyFiles(dir, suffix string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), suffix) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func newTangKey(alg string) (keyFile, error) {
	k, err := tang.GenerateKey(alg)
	if err != nil {
		return keyFile{}, err
	}
	thp, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		return keyFile{}, err
	}
	b, err := k.MarshalJSON()
	if err != nil {
		return keyFile{}, err
	}
	return keyFile{name: thp + jwkSuffix, data: b}, nil
}

func newKEMKey() (keyFile, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return keyFile{}, err
	}
	b, err := tang.MarshalKEMPrivate(dk)
	if err != nil {
		return keyFile{}, err
	}
	return keyFile{name: tang.KEMThumbprint(dk.EncapsulationKey()) + kemSuffix, data: b}, nil
}

func writeKeyFile(dir, name string, b []byte) (err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		return errors.Join(err, f.Close())
	}
	if err = f.Sync(); err != nil {
		return errors.Join(err, f.Close())
	}
	return f.Close()
}

func (ks *KeyStore) buildAdvertisement() error {
	var pubs []json.RawMessage
	var signers []*ecdsa.PrivateKey
	for _, k := range ks.sign {
		if k.hidden {
			continue
		}
		b, err := tang.PublicJWK(&k.priv.PublicKey, tang.AlgSign, tang.OpVerify)
		if err != nil {
			return err
		}
		pubs = append(pubs, b)
		signers = append(signers, k.priv)
	}
	exchanges := 0
	for _, k := range ks.exchange {
		if k.hidden {
			continue
		}
		b, err := tang.PublicJWK(&k.priv.PublicKey, tang.AlgExchange, tang.OpDeriveKey)
		if err != nil {
			return err
		}
		pubs = append(pubs, b)
		exchanges++
	}
	if len(signers) == 0 {
		return errors.New("key directory has no advertised signing key")
	}
	if exchanges == 0 {
		return errors.New("key directory has no advertised exchange key")
	}
	payload, err := json.Marshal(map[string][]json.RawMessage{"keys": pubs})
	if err != nil {
		return err
	}
	adv, err := tang.SignAdvertisement(payload, signers)
	if err != nil {
		return err
	}
	ks.payload, ks.defaultAdv = payload, adv
	return nil
}

func (ks *KeyStore) DefaultAdvertisement() []byte { return ks.defaultAdv }

func (ks *KeyStore) Advertisement(thp string) ([]byte, error) {
	k, ok := ks.signByThp[thp]
	if !ok {
		return nil, nil
	}
	if !k.hidden {
		return ks.defaultAdv, nil
	}
	signers := []*ecdsa.PrivateKey{k.priv}
	for _, s := range ks.sign {
		if !s.hidden {
			signers = append(signers, s.priv)
		}
	}
	return tang.SignAdvertisement(ks.payload, signers)
}

func (ks *KeyStore) exchangeKey(thp string) *ecdsa.PrivateKey {
	if k, ok := ks.exchByThp[thp]; ok {
		return k.priv
	}
	return nil
}

func (ks *KeyStore) KEMPublic() []byte { return ks.kemPublic }

func (ks *KeyStore) KEMThumbprint() string { return ks.kemActive.thp }

func (ks *KeyStore) kemKey(thp string) *mlkem.DecapsulationKey768 {
	if k, ok := ks.kemByThp[thp]; ok {
		return k.dk
	}
	return nil
}

func (ks *KeyStore) SigningThumbprints() []string {
	var out []string
	for _, k := range ks.sign {
		if k.hidden {
			continue
		}
		if t, err := k.key.Thumbprint(crypto.SHA256); err == nil {
			out = append(out, t)
		}
	}
	return out
}
