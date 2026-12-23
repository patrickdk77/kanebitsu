// Package wire connects the plugin to the keyring module and the slot
// backends in slots/tpm, slots/soft and webhook/tangslot.
package wire

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/kmsplugin"
	"github.com/patrickdk77/kanebitsu/pqtls"
	"github.com/patrickdk77/kanebitsu/slots/soft"
	"github.com/patrickdk77/kanebitsu/slots/tpm"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

const generationFile = "generation"

type nodeTPM interface {
	NodeInfo() (api.NodeInfo, error)
	Slot() api.Slot
	Attester() api.Attester
	GenerationStore(nvIndex uint32) api.GenerationStore
	Close() error
}

type backends struct {
	openTPM   func(tpm.Config) (nodeTPM, error)
	publicTPM func() api.Slot
	awsKMS    func(ctx context.Context, region string) (api.Slot, error)
	gcpKMS    func(ctx context.Context) (api.Slot, error)
	azureKV   func(ctx context.Context) (api.Slot, error)
	tang      func(tangSetup) (api.Slot, error)
	relay     relayFunc
	age       func() api.Slot
	password  func() api.Slot
	fileGen   func(path string) api.GenerationStore
	setenv    func(key, value string) error
}

// relayFunc is the tang slot's relay hook, tangslot.WithRelay.
type relayFunc func(ctx context.Context, operatorSlotIDs []string, deliver func(requestHash string, inputs []api.SealedInput)) context.Context

// tangSetup is everything the tang slot gets from the plugin config.
// CARoots holds the certificates from tang.caFile.
type tangSetup struct {
	Config  tangslot.Config
	Servers []kmsplugin.TangServer
	CARoots *x509.CertPool
}

func newTangSlot(s tangSetup) (api.Slot, error) {
	cfg, err := tangConfig(s)
	if err != nil {
		return nil, err
	}
	return tangslot.NewSlot(cfg)
}

// tangConfig hands tangslot the tang.servers entries. With tang.caFile set,
// a server without an entry goes through a client that verifies it against
// those roots and requires ML-DSA certificates, the rule for servers[].ca,
// while servers with an entry keep their own settings.
func tangConfig(s tangSetup) (tangslot.Config, error) {
	cfg := s.Config
	servers := make([]tangslot.ServerTLS, 0, len(s.Servers))
	for _, srv := range s.Servers {
		servers = append(servers, tangslot.ServerTLS{
			URL: srv.URL, CA: srv.CA, ServerCertSHA256: srv.ServerCertSHA256, Cert: srv.Cert, Key: srv.Key,
		})
	}
	if s.CARoots == nil {
		cfg.Servers = servers
		return cfg, nil
	}
	var base http.Client
	if cfg.HTTPClient != nil {
		base = *cfg.HTTPClient
	}
	tr := http.DefaultTransport.(*http.Transport)
	if base.Transport != nil {
		t, ok := base.Transport.(*http.Transport)
		if !ok {
			return tangslot.Config{}, errors.New("tang.caFile needs an *http.Transport in the tang HTTP client")
		}
		tr = t
	}
	withRoots := tr.Clone()
	withRoots.TLSClientConfig = pqtls.Apply(&tls.Config{RootCAs: s.CARoots})
	unlisted, err := tangslot.Config{HTTPClient: &http.Client{Transport: withRoots}}.Client()
	if err != nil {
		return tangslot.Config{}, err
	}
	listed, err := tangslot.Config{HTTPClient: &http.Client{Transport: tr}, Servers: servers}.Client()
	if err != nil {
		return tangslot.Config{}, err
	}
	hosts := map[string]bool{}
	for _, srv := range s.Servers {
		u, err := url.Parse(srv.URL)
		if err != nil {
			return tangslot.Config{}, fmt.Errorf("tang server url %q: %w", srv.URL, err)
		}
		hosts[hostKey(u)] = true
	}
	base.Transport = &tangRouter{listed: listed.Transport, unlisted: unlisted.Transport, hosts: hosts}
	cfg.HTTPClient = &base
	cfg.Servers = nil
	return cfg, nil
}

// tangRouter sends requests for servers with a tang.servers entry to the
// client built from those entries and every other request to the
// tang.caFile client.
type tangRouter struct {
	listed, unlisted http.RoundTripper
	hosts            map[string]bool
}

func (r *tangRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.hosts[hostKey(req.URL)] {
		return r.listed.RoundTrip(req)
	}
	return r.unlisted.RoundTrip(req)
}

func hostKey(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// tangRelay opens relayed inputs with this node's tpm slot.
type tangRelay struct {
	with relayFunc
	tpm  api.Slot
}

func (r tangRelay) WithRelay(ctx context.Context, operatorSlotIDs []string, deliver func(requestHash string, inputs []api.SealedInput)) context.Context {
	return r.with(ctx, operatorSlotIDs, deliver)
}

func (r tangRelay) Open(ctx context.Context, req api.SlotRequest, sealed []byte) ([]byte, error) {
	return r.tpm.Unwrap(ctx, req, sealed, nil)
}

var realBackends = backends{
	openTPM: func(c tpm.Config) (nodeTPM, error) {
		t, err := tpm.Open(c)
		if err != nil {
			return nil, err
		}
		if t == nil {
			return nil, errors.New("tpm.Open returned no TPM")
		}
		return t, nil
	},
	publicTPM: tpm.PublicSlot,
	awsKMS: func(ctx context.Context, region string) (api.Slot, error) {
		c, err := soft.NewAWSKMS(ctx, region)
		if err != nil {
			return nil, err
		}
		return soft.NewAWSKMSSlot(c), nil
	},
	gcpKMS: func(ctx context.Context) (api.Slot, error) {
		c, err := soft.NewGCPKMS(ctx)
		if err != nil {
			return nil, err
		}
		return soft.NewGCPKMSSlot(c), nil
	},
	azureKV: func(ctx context.Context) (api.Slot, error) {
		c, err := soft.NewAzureKV(ctx)
		if err != nil {
			return nil, err
		}
		return soft.NewAzureKVSlot(c), nil
	},
	tang:     newTangSlot,
	relay:    tangslot.WithRelay,
	age:      soft.NewAgeSlot,
	password: soft.NewPasswordSlot,
	fileGen:  keyring.NewFileGenerationStore,
	setenv:   os.Setenv,
}

// Relay is nil without a TPM, because relayed inputs are sealed to it, or
// without a tang relay hook.
type Deps struct {
	Keyring     kmsplugin.Keyring
	Node        kmsplugin.NodeInfoSource
	Generations api.GenerationStore
	Slots       api.SlotRegistry
	Relay       kmsplugin.Relay
	closers     []func() error
}

func (d *Deps) Close() error {
	errs := make([]error, 0, len(d.closers))
	for _, c := range d.closers {
		errs = append(errs, c())
	}
	d.closers = nil
	return errors.Join(errs...)
}

// Build opens the TPM, builds the slot registry and the generation store
// named in cfg. A slot backend that fails to start is logged and left out.
// The gcpkms and azurekv clients are built only when their config section
// is present, because their constructors fail without cloud credentials.
func Build(ctx context.Context, cfg *kmsplugin.Config, log *slog.Logger) (*Deps, error) {
	return build(ctx, cfg, log, realBackends)
}

func build(ctx context.Context, cfg *kmsplugin.Config, log *slog.Logger, b backends) (*Deps, error) {
	d := &Deps{Slots: api.SlotRegistry{}}
	add := func(typ string, s api.Slot, err error) {
		switch {
		case err != nil:
			log.Warn("slot backend unavailable", "type", typ, "error", err)
		case s == nil:
			log.Warn("slot backend unavailable", "type", typ, "error", "backend returned no slot")
		default:
			d.Slots[typ] = s
		}
	}

	var attester api.Attester
	t, err := b.openTPM(tpm.Config{Device: cfg.TPM.Device, StateDir: cfg.StateDir, Node: cfg.Node, PCRs: cfg.TPM.PCRs})
	if err != nil {
		log.Warn("TPM unavailable, this node can wrap tpm slots but not open them", "device", cfg.TPM.Device, "error", err)
		add(api.SlotTypeTPM, b.publicTPM(), nil)
	} else {
		d.Node = t
		d.closers = append(d.closers, t.Close)
		add(api.SlotTypeTPM, t.Slot(), nil)
		attester = t.Attester()
		if b.relay != nil {
			d.Relay = tangRelay{with: b.relay, tpm: t.Slot()}
		}
	}

	s, err := b.awsKMS(ctx, cfg.AWSKMS.Region)
	add(api.SlotTypeAWSKMS, s, err)

	if c := cfg.GCPKMS; c != nil {
		if err = setEnv(b.setenv, map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": c.CredentialsFile}); err != nil {
			return nil, errors.Join(err, d.Close())
		}
		s, err = b.gcpKMS(ctx)
		add(api.SlotTypeGCPKMS, s, err)
	}
	if c := cfg.AzureKV; c != nil {
		if err = setEnv(b.setenv, map[string]string{
			"AZURE_TENANT_ID":            c.TenantID,
			"AZURE_CLIENT_ID":            c.ClientID,
			"AZURE_FEDERATED_TOKEN_FILE": c.FederatedTokenFile,
		}); err != nil {
			return nil, errors.Join(err, d.Close())
		}
		s, err = b.azureKV(ctx)
		add(api.SlotTypeAzureKV, s, err)
	}

	roots, err := tangCARoots(cfg.Tang.CAFile)
	if err != nil {
		return nil, errors.Join(err, d.Close())
	}
	ts, err := b.tang(tangSetup{
		Config:  tangslot.Config{HTTPClient: &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}, Attester: attester, Wait: cfg.Tang.Wait.Duration},
		Servers: slices.Clone(cfg.Tang.Servers),
		CARoots: roots,
	})
	add(api.SlotTypeTang, ts, err)
	add(api.SlotTypeAge, b.age(), nil)
	add(api.SlotTypePassword, b.password(), nil)

	switch cfg.GenerationStore {
	case kmsplugin.GenerationStoreTPMNV:
		if t == nil {
			return nil, errors.Join(errors.New("generationStore tpm-nv needs the TPM, which did not open"), d.Close())
		}
		d.Generations = t.GenerationStore(cfg.TPM.NVIndex)
	default:
		d.Generations = b.fileGen(filepath.Join(cfg.StateDir, generationFile))
	}
	if d.Generations == nil {
		return nil, errors.Join(fmt.Errorf("generation store %q is not available", cfg.GenerationStore), d.Close())
	}
	d.Keyring = NewKeyring(d.Slots)
	return d, nil
}

func setEnv(set func(string, string) error, vars map[string]string) error {
	for k, v := range vars {
		if v == "" {
			continue
		}
		if err := set(k, v); err != nil {
			return fmt.Errorf("set %s: %w", k, err)
		}
	}
	return nil
}

func tangCARoots(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Clean(caFile))
	if err != nil {
		return nil, fmt.Errorf("tang.caFile: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("tang.caFile %s holds no PEM certificates", caFile)
	}
	return pool, nil
}

type keyringAdapter struct {
	reg api.SlotRegistry
}

func NewKeyring(reg api.SlotRegistry) kmsplugin.Keyring {
	return &keyringAdapter{reg: reg}
}

func subRegistry(reg api.SlotRegistry, types []string) api.SlotRegistry {
	out := api.SlotRegistry{}
	for typ, s := range reg {
		if slices.Contains(types, typ) {
			out[typ] = s
		}
	}
	return out
}

// unlockRegistry gives keyring the backends of types, each behind cache,
// plus a cache-only stand-in for every other type, so a cached secret
// counts without calling its backend.
func unlockRegistry(reg api.SlotRegistry, types []string, cache *kmsplugin.LeafCache) api.SlotRegistry {
	out := subRegistry(reg, types)
	if cache == nil {
		return out
	}
	for typ, s := range out {
		out[typ] = cachingSlot{Slot: s, cache: cache}
	}
	for typ := range reg {
		if _, ok := out[typ]; !ok {
			out[typ] = cachedOnly{typ: typ, cache: cache}
		}
	}
	return out
}

type cachingSlot struct {
	api.Slot
	cache *kmsplugin.LeafCache
}

func (s cachingSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	if b, ok := s.cache.Get(s.Type(), req, wrapped); ok {
		return b, nil
	}
	b, err := s.Slot.Unwrap(ctx, req, wrapped, op)
	if err == nil {
		s.cache.Put(s.Type(), req, wrapped, b)
	}
	return b, err
}

type cachedOnly struct {
	typ   string
	cache *kmsplugin.LeafCache
}

func (s cachedOnly) Type() string { return s.typ }

func (s cachedOnly) Wrap(context.Context, api.SlotRequest, []byte, *api.OperatorInput) ([]byte, error) {
	return nil, fmt.Errorf("no backend for type %s", s.typ)
}

func (s cachedOnly) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	if b, ok := s.cache.Get(s.typ, req, wrapped); ok {
		return b, nil
	}
	return nil, fmt.Errorf("%s slots are not tried in this pass", s.typ)
}

func (a *keyringAdapter) EncodeRecord(r *api.Record) ([]byte, error) { return keyring.EncodeRecord(r) }

func (a *keyringAdapter) DecodeRecord(body []byte) (*api.Record, error) {
	r, err := keyring.DecodeRecord(body)
	if err == nil && r == nil {
		err = errors.New("keyring decoded no record")
	}
	return r, err
}

func (a *keyringAdapter) BodyHash(body []byte) string { return keyring.BodyHash(body) }

func (a *keyringAdapter) ValidateRecord(r *api.Record) error { return keyring.ValidateRecord(r) }

func (a *keyringAdapter) RemoveSlot(entry *api.KeyEntry, slotID string) error {
	return keyring.RemoveSlot(entry, slotID)
}

func (a *keyringAdapter) ValidateSignerSet(ss api.SignerSet) error {
	return keyring.ValidateSignerSet(ss)
}

func (a *keyringAdapter) VerifyChain(bootstrap api.SignerSet, chain []api.SignedRecord, gen api.GenerationStore) (*api.Record, error) {
	return keyring.VerifyChain(bootstrap, chain, gen)
}

func (a *keyringAdapter) PendingOperatorSlots(entry api.KeyEntry) []api.PendingSlot {
	return keyring.PendingOperatorSlots(entry)
}

func (a *keyringAdapter) Unlock(ctx context.Context, types []string, cluster string, entry api.KeyEntry, ops map[string]*api.OperatorInput, cache *kmsplugin.LeafCache) (kmsplugin.Key, error) {
	u, err := keyring.Unlock(ctx, unlockRegistry(a.reg, types, cache), cluster, entry, ops)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, errors.New("keyring returned no key")
	}
	return &unlocked{u}, nil
}

func (a *keyringAdapter) NewKey(ctx context.Context, cluster string, nodes []api.NodeInfo, policy string, passphrases map[string][]byte) (kmsplugin.Key, api.KeyEntry, error) {
	spec, err := keyring.ParsePolicy(policy)
	if err != nil {
		return nil, api.KeyEntry{}, err
	}
	if spec == nil {
		return nil, api.KeyEntry{}, errors.New("keyring parsed no policy")
	}
	ops, err := passphraseOps(spec, passphrases)
	if err != nil {
		return nil, api.KeyEntry{}, err
	}
	u, entry, err := keyring.NewKey(ctx, a.reg, cluster, nodes, spec, ops)
	if err != nil {
		return nil, api.KeyEntry{}, err
	}
	if u == nil {
		return nil, api.KeyEntry{}, errors.New("keyring returned no key")
	}
	return &unlocked{u}, entry, nil
}

func (a *keyringAdapter) AddSlot(ctx context.Context, k kmsplugin.Key, cluster string, nodes []api.NodeInfo, entry *api.KeyEntry, parentNode, slot string, passphrases map[string][]byte) error {
	u, err := asUnlocked(k)
	if err != nil {
		return err
	}
	spec, err := keyring.ParseSlot(slot)
	if err != nil {
		return err
	}
	if spec == nil {
		return errors.New("keyring parsed no slot")
	}
	var op *api.OperatorInput
	if spec.Type == api.SlotTypePassword {
		name := passwordName(*spec)
		pw := passphrases[name]
		if len(pw) == 0 {
			return fmt.Errorf("no passphrase for password slot %q", name)
		}
		op = &api.OperatorInput{Passphrase: pw}
	}
	return u.AddSlot(ctx, a.reg, cluster, nodes, entry, parentNode, *spec, op)
}

func (a *keyringAdapter) Archive(active kmsplugin.Key, cluster string, old kmsplugin.Key) (*api.Archived, error) {
	au, err := asUnlocked(active)
	if err != nil {
		return nil, err
	}
	ou, err := asUnlocked(old)
	if err != nil {
		return nil, err
	}
	return keyring.Archive(au, cluster, ou)
}

func (a *keyringAdapter) Unarchive(active kmsplugin.Key, cluster string, entry api.KeyEntry) (kmsplugin.Key, error) {
	au, err := asUnlocked(active)
	if err != nil {
		return nil, err
	}
	u, err := keyring.Unarchive(au, cluster, entry)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, errors.New("keyring returned no key")
	}
	return &unlocked{u}, nil
}

type unlocked struct {
	u *keyring.Unlocked
}

func asUnlocked(k kmsplugin.Key) (*keyring.Unlocked, error) {
	u, ok := k.(*unlocked)
	if !ok || u.u == nil {
		return nil, fmt.Errorf("key %T did not come from the keyring adapter", k)
	}
	return u.u, nil
}

func (k *unlocked) ID() string                                 { return k.u.KeyID() }
func (k *unlocked) Used() []string                             { return k.u.Report().Used }
func (k *unlocked) Seal(plaintext, aad []byte) ([]byte, error) { return k.u.Seal(plaintext, aad) }
func (k *unlocked) Open(ciphertext, aad []byte) ([]byte, error) {
	return k.u.Open(ciphertext, aad)
}
func (k *unlocked) Wipe() { k.u.Wipe() }

func passwordName(s keyring.SlotSpec) string {
	if s.Name != "" {
		return s.Name
	}
	return s.Params["name"]
}

// passphraseOps keys each passphrase by the password NAME and by the slot
// ID the keyring gives a password leaf, password-NAME.
func passphraseOps(spec *keyring.PolicySpec, passphrases map[string][]byte) (map[string]*api.OperatorInput, error) {
	ops := map[string]*api.OperatorInput{}
	var walk func(n *keyring.PolicySpec) error
	walk = func(n *keyring.PolicySpec) error {
		if n.Slot != nil && n.Slot.Type == api.SlotTypePassword {
			name := passwordName(*n.Slot)
			pw := passphrases[name]
			if len(pw) == 0 {
				return fmt.Errorf("no passphrase for password slot %q", name)
			}
			op := &api.OperatorInput{Passphrase: pw}
			ops[name] = op
			ops[api.SlotTypePassword+"-"+name] = op
		}
		for i := range n.Children {
			if err := walk(&n.Children[i]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(spec); err != nil {
		return nil, err
	}
	return ops, nil
}
