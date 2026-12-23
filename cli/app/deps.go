package app

import (
	"context"
	"crypto/x509"
	"io"
	"time"

	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/etcdscan"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

type Keyring interface {
	ParsePolicy(expr string) (*keyring.PolicySpec, error)
	ParseSlot(expr string) (*keyring.SlotSpec, error)
	EncodeRecord(r *api.Record) ([]byte, error)
	DecodeRecord(body []byte) (*api.Record, error)
	BodyHash(body []byte) string
	SignRecord(ctx context.Context, s api.Signer, body []byte) (api.Signature, error)
	SignApproval(ctx context.Context, s api.Signer, body []byte) (api.Signature, error)
	VerifyChain(bootstrap api.SignerSet, chain []api.SignedRecord, gen api.GenerationStore) (*api.Record, error)
	VerifySignature(key api.SignerKey, namespace string, msg, sig []byte) error
}

type PublicKeyFunc func(ctx context.Context) ([]byte, error)

type CloudSignerFunc func(ctx context.Context, id, key, alg, region string) (api.Signer, PublicKeyFunc, error)

type Prompter interface {
	Password(prompt string) ([]byte, error)
}

type EtcdConfig struct {
	Endpoints []string
	CACert    string
	Cert      string
	Key       string
	Timeout   time.Duration
}

type Deps struct {
	Keyring          Keyring
	AgeDecrypt       func(identityFiles []string, req api.SlotRequest, wrapped []byte) ([]byte, error)
	Thumbprints      func(ctx context.Context, cfg tangslot.Config, url string) ([]string, error)
	NewAWSKMSSigner  CloudSignerFunc
	NewGCPKMSSigner  CloudSignerFunc
	NewAzureKVSigner CloudSignerFunc
	NewMLDSASigner   func(id, keyFile string) (api.Signer, PublicKeyFunc, error)
	GenerateMLDSAKey func(path string) (publicB64 string, err error)
	KEMThumbprint    func(ctx context.Context, cfg tangslot.Config, url string) (string, error)
	Kube             func(kubeconfig string) (dynamic.Interface, discovery.DiscoveryInterface, error)
	Etcd             func(ctx context.Context, cfg EtcdConfig) (etcdscan.Reader, io.Closer, error)
	RelaySeal        api.Slot
	Prompt           Prompter
	SystemRoots      *x509.CertPool
	Now              func() time.Time
	Stdout           io.Writer
	Stderr           io.Writer
	Version          string
}

func (d *Deps) fill() {
	def := DefaultDeps()
	if d.Keyring == nil {
		d.Keyring = def.Keyring
	}
	if d.AgeDecrypt == nil {
		d.AgeDecrypt = def.AgeDecrypt
	}
	if d.Thumbprints == nil {
		d.Thumbprints = def.Thumbprints
	}
	if d.NewAWSKMSSigner == nil {
		d.NewAWSKMSSigner = def.NewAWSKMSSigner
	}
	if d.NewGCPKMSSigner == nil {
		d.NewGCPKMSSigner = def.NewGCPKMSSigner
	}
	if d.NewAzureKVSigner == nil {
		d.NewAzureKVSigner = def.NewAzureKVSigner
	}
	if d.NewMLDSASigner == nil {
		d.NewMLDSASigner = def.NewMLDSASigner
	}
	if d.GenerateMLDSAKey == nil {
		d.GenerateMLDSAKey = def.GenerateMLDSAKey
	}
	if d.KEMThumbprint == nil {
		d.KEMThumbprint = def.KEMThumbprint
	}
	if d.Kube == nil {
		d.Kube = def.Kube
	}
	if d.Etcd == nil {
		d.Etcd = def.Etcd
	}
	if d.RelaySeal == nil {
		d.RelaySeal = def.RelaySeal
	}
	if d.Prompt == nil {
		d.Prompt = def.Prompt
	}
	if d.Now == nil {
		d.Now = def.Now
	}
	if d.Stdout == nil {
		d.Stdout = def.Stdout
	}
	if d.Stderr == nil {
		d.Stderr = def.Stderr
	}
}

type memGeneration struct{ gen uint64 }

func (m *memGeneration) Load() (uint64, error) { return m.gen, nil }

func (m *memGeneration) Store(g uint64) error {
	if g < m.gen {
		return api.ErrRollback
	}
	m.gen = g
	return nil
}
