package tpm

import (
	"bytes"
	"crypto/mlkem"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	DefaultDevice  = "/dev/tpmrm0"
	DefaultNVIndex = uint32(0x01805357)
	StateFile      = "tpm-keys.json"

	stateVersion = 1
	maxPCR       = 23
)

var errClosed = errors.New("tpm: closed")

type Config struct {
	Device   string
	StateDir string
	Node     string
	// PCRs, when set, binds the decryption key to the current values of
	// these SHA-256 PCRs and is also the selection Attest quotes.
	PCRs []int
}

type TPM struct {
	mu     sync.Mutex
	tpm    transport.TPM
	closer io.Closer
	closed bool

	node   string
	dir    string
	pcrs   []int
	srk    tpm2.NamedHandle
	srkPub tpm2.TPMTPublic
	wrap   keyBlob
	ak     keyBlob
	kem    kemBlob
	info   api.NodeInfo
}

type keyBlob struct {
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
}

type kemBlob struct {
	keyBlob
	EncapsulationKey []byte `json:"encapsulationKey"`
}

type keyState struct {
	Version int      `json:"version"`
	PCRs    []int    `json:"pcrs"`
	Wrap    keyBlob  `json:"wrap"`
	AK      keyBlob  `json:"ak"`
	KEM     *kemBlob `json:"kem,omitempty"`
}

func Open(cfg Config) (*TPM, error) {
	if _, err := checkConfig(cfg); err != nil {
		return nil, err
	}
	dev := cfg.Device
	if dev == "" {
		dev = DefaultDevice
	}
	tc, err := openDevice(dev)
	if err != nil {
		return nil, fmt.Errorf("tpm: open %s: %w", dev, err)
	}
	t, err := OpenTransport(cfg, tc)
	if err != nil {
		return nil, errors.Join(err, tc.Close())
	}
	t.closer = tc
	return t, nil
}

// OpenTransport is Open over an already opened TPM connection. Close does not
// close tp.
func OpenTransport(cfg Config, tp transport.TPM) (*TPM, error) {
	pcrs, err := checkConfig(cfg)
	if err != nil {
		return nil, err
	}
	t := &TPM{tpm: tp, node: cfg.Node, dir: cfg.StateDir, pcrs: pcrs}
	if err := t.createSRK(); err != nil {
		return nil, err
	}
	if err := t.loadOrCreateKeys(cfg.StateDir); err != nil {
		return nil, errors.Join(err, t.flush(t.srk.Handle))
	}
	return t, nil
}

func checkConfig(cfg Config) ([]int, error) {
	if cfg.Node == "" {
		return nil, errors.New("tpm: config needs a node name")
	}
	if cfg.StateDir == "" {
		return nil, errors.New("tpm: config needs a state directory")
	}
	pcrs := slices.Clone(cfg.PCRs)
	slices.Sort(pcrs)
	for i, p := range pcrs {
		if p < 0 || p > maxPCR {
			return nil, fmt.Errorf("tpm: PCR %d out of range 0-%d", p, maxPCR)
		}
		if i > 0 && pcrs[i-1] == p {
			return nil, fmt.Errorf("tpm: PCR %d listed twice", p)
		}
	}
	return pcrs, nil
}

func (t *TPM) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	err := t.flush(t.srk.Handle)
	if t.closer != nil {
		err = errors.Join(err, t.closer.Close())
	}
	return err
}

func (t *TPM) NodeInfo() (api.NodeInfo, error) {
	return t.info, nil
}

func (t *TPM) Slot() api.Slot { return nodeSlot{t: t} }

func (t *TPM) Attester() api.Attester { return attester{t: t} }

func (t *TPM) GenerationStore(nvIndex uint32) api.GenerationStore {
	if nvIndex == 0 {
		nvIndex = DefaultNVIndex
	}
	return &nvStore{t: t, index: tpm2.TPMHandle(nvIndex)}
}

func (t *TPM) createSRK() error {
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(t.tpm)
	if err != nil {
		return fmt.Errorf("tpm: create storage key: %w", err)
	}
	t.srk = tpm2.NamedHandle{Handle: rsp.ObjectHandle, Name: rsp.Name}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		return errors.Join(fmt.Errorf("tpm: storage key public: %w", err), t.flush(rsp.ObjectHandle))
	}
	t.srkPub = *pub
	return nil
}

func (t *TPM) flush(h tpm2.TPMHandle) error {
	_, err := tpm2.FlushContext{FlushHandle: h}.Execute(t.tpm)
	return err
}

func (t *TPM) loadOrCreateKeys(dir string) error {
	path := filepath.Join(dir, StateFile)
	b, err := readInDir(dir, StateFile)
	var st keyState
	switch {
	case err == nil:
		if err = json.Unmarshal(b, &st); err != nil {
			return fmt.Errorf("tpm: parse %s: %w", path, err)
		}
		if st.Version != stateVersion {
			return fmt.Errorf("tpm: %s has version %d, want %d", path, st.Version, stateVersion)
		}
		if !slices.Equal(st.PCRs, t.pcrs) {
			return fmt.Errorf("tpm: keys in %s are bound to PCRs %v but config says %v; move the file away to create new keys", path, st.PCRs, t.pcrs)
		}
	case errors.Is(err, fs.ErrNotExist):
		st, err = t.createKeys()
		if err != nil {
			return err
		}
		if err = writeState(dir, path, st); err != nil {
			return err
		}
	default:
		return fmt.Errorf("tpm: read key state: %w", err)
	}

	wrapPub, err := t.checkKey(st.Wrap, "decryption", func(p *tpm2.TPMTPublic) tpm2.TPMTPublic {
		return wrapTemplate(p.AuthPolicy.Buffer)
	})
	if err != nil {
		return err
	}
	if (len(wrapPub.AuthPolicy.Buffer) > 0) != (len(t.pcrs) > 0) {
		return fmt.Errorf("tpm: decryption key policy does not match PCR config %v", t.pcrs)
	}
	akPub, err := t.checkKey(st.AK, "attestation", func(*tpm2.TPMTPublic) tpm2.TPMTPublic { return akTemplate() })
	if err != nil {
		return err
	}
	policy := wrapPub.AuthPolicy.Buffer
	if st.KEM == nil {
		kb, kerr := t.createKEM(policy)
		if kerr != nil {
			return fmt.Errorf("tpm: create ML-KEM key: %w", kerr)
		}
		st.KEM = &kb
		if err = writeState(dir, path, st); err != nil {
			return err
		}
	}
	if _, err = t.checkKey(st.KEM.keyBlob, "ML-KEM sealed", func(*tpm2.TPMTPublic) tpm2.TPMTPublic { return sealTemplate(policy) }); err != nil {
		return err
	}
	if _, err = mlkem.NewEncapsulationKey768(st.KEM.EncapsulationKey); err != nil {
		return fmt.Errorf("tpm: ML-KEM encapsulation key in %s: %w", path, err)
	}
	t.wrap, t.ak, t.kem = st.Wrap, st.AK, *st.KEM
	t.info.Name = t.node
	if t.info.TPMWrapPub, err = spki(wrapPub); err != nil {
		return err
	}
	if t.info.TPMAKPub, err = spki(akPub); err != nil {
		return err
	}
	t.info.TPMKEMPub = base64.StdEncoding.EncodeToString(st.KEM.EncapsulationKey)
	return nil
}

func (t *TPM) createKeys() (keyState, error) {
	st := keyState{Version: stateVersion, PCRs: t.pcrs}
	var policy []byte
	if len(t.pcrs) > 0 {
		var err error
		if policy, err = t.pcrPolicyDigest(); err != nil {
			return st, err
		}
	}
	var err error
	if st.Wrap, err = t.createKey(wrapTemplate(policy)); err != nil {
		return st, fmt.Errorf("tpm: create decryption key: %w", err)
	}
	if st.AK, err = t.createKey(akTemplate()); err != nil {
		return st, fmt.Errorf("tpm: create attestation key: %w", err)
	}
	kb, err := t.createKEM(policy)
	if err != nil {
		return st, fmt.Errorf("tpm: create ML-KEM key: %w", err)
	}
	st.KEM = &kb
	return st, nil
}

func (t *TPM) createKEM(policy []byte) (kemBlob, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return kemBlob{}, err
	}
	seed := dk.Bytes()
	defer clear(seed)
	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: t.srk.Handle,
			Name:   t.srk.Name,
			Auth:   tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(nil), tpm2.AESEncryption(128, tpm2.EncryptIn), tpm2.Salted(t.srk.Handle, t.srkPub)),
		},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: seed}),
		}},
		InPublic: tpm2.New2B(sealTemplate(policy)),
	}.Execute(t.tpm)
	if err != nil {
		return kemBlob{}, err
	}
	return kemBlob{
		keyBlob:          keyBlob{Public: tpm2.Marshal(rsp.OutPublic), Private: tpm2.Marshal(rsp.OutPrivate)},
		EncapsulationKey: dk.EncapsulationKey().Bytes(),
	}, nil
}

func (t *TPM) createKey(tmpl tpm2.TPMTPublic) (keyBlob, error) {
	rsp, err := tpm2.Create{ParentHandle: t.srk, InPublic: tpm2.New2B(tmpl)}.Execute(t.tpm)
	if err != nil {
		return keyBlob{}, err
	}
	return keyBlob{Public: tpm2.Marshal(rsp.OutPublic), Private: tpm2.Marshal(rsp.OutPrivate)}, nil
}

func (t *TPM) pcrPolicyDigest() (_ []byte, err error) {
	sess, closeSess, err := tpm2.PolicySession(t.tpm, tpm2.TPMAlgSHA256, 16, tpm2.Trial())
	if err != nil {
		return nil, fmt.Errorf("tpm: trial session: %w", err)
	}
	defer func() {
		if cerr := closeSess(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("tpm: close trial session: %w", cerr))
		}
	}()
	if _, err = (tpm2.PolicyPCR{PolicySession: sess.Handle(), Pcrs: pcrSelection(t.pcrs)}).Execute(t.tpm); err != nil {
		return nil, fmt.Errorf("tpm: trial PolicyPCR: %w", err)
	}
	rsp, err := tpm2.PolicyGetDigest{PolicySession: sess.Handle()}.Execute(t.tpm)
	if err != nil {
		return nil, fmt.Errorf("tpm: PolicyGetDigest: %w", err)
	}
	return rsp.PolicyDigest.Buffer, nil
}

func (t *TPM) checkKey(b keyBlob, what string, expect func(*tpm2.TPMTPublic) tpm2.TPMTPublic) (*tpm2.TPMTPublic, error) {
	pub2b, err := tpm2.Unmarshal[tpm2.TPM2BPublic](b.Public)
	if err != nil {
		return nil, fmt.Errorf("tpm: %s key public blob: %w", what, err)
	}
	pub, err := pub2b.Contents()
	if err != nil {
		return nil, fmt.Errorf("tpm: %s key public area: %w", what, err)
	}
	want := expect(pub)
	want.Unique = pub.Unique
	if !bytes.Equal(tpm2.Marshal(want), tpm2.Marshal(*pub)) {
		return nil, fmt.Errorf("tpm: stored %s key does not have the expected attributes", what)
	}
	h, err := t.load(b)
	if err != nil {
		return nil, fmt.Errorf("tpm: load %s key (TPM cleared or blob from another TPM?): %w", what, err)
	}
	if err := t.flush(h.Handle); err != nil {
		return nil, err
	}
	return pub, nil
}

func (t *TPM) load(b keyBlob) (tpm2.NamedHandle, error) {
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](b.Public)
	if err != nil {
		return tpm2.NamedHandle{}, err
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](b.Private)
	if err != nil {
		return tpm2.NamedHandle{}, err
	}
	rsp, err := tpm2.Load{ParentHandle: t.srk, InPrivate: *priv, InPublic: *pub}.Execute(t.tpm)
	if err != nil {
		return tpm2.NamedHandle{}, err
	}
	return tpm2.NamedHandle{Handle: rsp.ObjectHandle, Name: rsp.Name}, nil
}

func writeState(dir, path string, st keyState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(dir, path, append(b, '\n'), "key state")
}

func readInDir(dir, name string) (b []byte, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.ReadFile(name)
}

func writeFileAtomic(dir, path string, b []byte, what string) (err error) {
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("tpm: create state dir: %w", err)
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return fmt.Errorf("tpm: write %s: %w", what, err)
	}
	tmp := f.Name()
	defer func() {
		if rerr := os.Remove(tmp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}()
	if _, err = f.Write(b); err != nil {
		return errors.Join(fmt.Errorf("tpm: write %s: %w", what, err), f.Close())
	}
	if err = f.Sync(); err != nil {
		return errors.Join(fmt.Errorf("tpm: write %s: %w", what, err), f.Close())
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("tpm: write %s: %w", what, err)
	}
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("tpm: write %s: %w", what, err)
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

func spki(pub *tpm2.TPMTPublic) (string, error) {
	k, err := tpm2.Pub(*pub)
	if err != nil {
		return "", fmt.Errorf("tpm: convert public key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return "", fmt.Errorf("tpm: encode public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

func wrapTemplate(policy []byte) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        len(policy) == 0,
			AdminWithPolicy:     len(policy) > 0,
			NoDA:                true,
			Decrypt:             true,
		},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
			Scheme: tpm2.TPMTRSAScheme{
				Scheme:  tpm2.TPMAlgOAEP,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgOAEP, &tpm2.TPMSEncSchemeOAEP{HashAlg: tpm2.TPMAlgSHA256}),
			},
			KeyBits: 2048,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{}),
	}
}

func sealTemplate(policy []byte) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:        true,
			FixedParent:     true,
			UserWithAuth:    len(policy) == 0,
			AdminWithPolicy: len(policy) > 0,
			NoDA:            true,
		},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
			Scheme: tpm2.TPMTKeyedHashScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgKeyedHash, &tpm2.TPM2BDigest{}),
	}
}

func akTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			NoDA:                true,
			Restricted:          true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
			KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
	}
}

func pcrSelection(pcrs []int) tpm2.TPMLPCRSelection {
	if len(pcrs) == 0 {
		return tpm2.TPMLPCRSelection{}
	}
	idx := make([]uint, len(pcrs))
	for i, p := range pcrs {
		idx[i] = uint(p)
	}
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
		Hash:      tpm2.TPMAlgSHA256,
		PCRSelect: tpm2.PCClientCompatible.PCRs(idx...),
	}}}
}
