package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"
	"golang.org/x/term"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/etcdscan"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/slots/soft"
	"github.com/patrickdk77/kanebitsu/slots/tpm"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

func DefaultDeps() Deps {
	return Deps{
		Keyring:          realKeyring{},
		AgeDecrypt:       soft.AgeDecrypt,
		Thumbprints:      configThumbprints,
		NewAWSKMSSigner:  awsKMSSigner,
		NewGCPKMSSigner:  gcpKMSSigner,
		NewAzureKVSigner: azureKVSigner,
		NewMLDSASigner:   mldsaSigner,
		GenerateMLDSAKey: generateMLDSAKey,
		KEMThumbprint:    configKEMThumbprint,
		Kube:             kubeClients,
		Etcd:             etcdReader,
		RelaySeal:        tpm.PublicSlot(),
		Prompt:           &ttyPrompter{},
		Now:              time.Now,
		Stdout:           os.Stdout,
		Stderr:           os.Stderr,
	}
}

func configThumbprints(ctx context.Context, c tangslot.Config, url string) ([]string, error) {
	return c.Thumbprints(ctx, url)
}

func configKEMThumbprint(ctx context.Context, c tangslot.Config, url string) (string, error) {
	return c.KEMThumbprint(ctx, url)
}

type realKeyring struct{}

func (realKeyring) ParsePolicy(expr string) (*keyring.PolicySpec, error) {
	return keyring.ParsePolicy(expr)
}
func (realKeyring) ParseSlot(expr string) (*keyring.SlotSpec, error) { return keyring.ParseSlot(expr) }
func (realKeyring) EncodeRecord(r *api.Record) ([]byte, error)       { return keyring.EncodeRecord(r) }
func (realKeyring) DecodeRecord(body []byte) (*api.Record, error)    { return keyring.DecodeRecord(body) }
func (realKeyring) BodyHash(body []byte) string                      { return keyring.BodyHash(body) }
func (realKeyring) SignRecord(ctx context.Context, s api.Signer, body []byte) (api.Signature, error) {
	return keyring.SignRecord(ctx, s, body)
}
func (realKeyring) SignApproval(ctx context.Context, s api.Signer, body []byte) (api.Signature, error) {
	return keyring.SignApproval(ctx, s, body)
}
func (realKeyring) VerifyChain(b api.SignerSet, c []api.SignedRecord, g api.GenerationStore) (*api.Record, error) {
	return keyring.VerifyChain(b, c, g)
}
func (realKeyring) VerifySignature(k api.SignerKey, ns string, msg, sig []byte) error {
	return keyring.VerifySignature(k, ns, msg, sig)
}

func awsKMSSigner(ctx context.Context, id, keyARN, alg, region string) (api.Signer, PublicKeyFunc, error) {
	client, err := soft.NewAWSKMS(ctx, region)
	if err != nil {
		return nil, nil, err
	}
	return soft.NewAWSKMSSigner(id, client, keyARN, alg), func(ctx context.Context) ([]byte, error) {
		return client.PublicKey(ctx, keyARN)
	}, nil
}

func gcpKMSSigner(ctx context.Context, id, keyName, alg, _ string) (api.Signer, PublicKeyFunc, error) {
	client, err := soft.NewGCPKMS(ctx)
	if err != nil {
		return nil, nil, err
	}
	return soft.NewGCPKMSSigner(id, client, keyName, alg), func(ctx context.Context) ([]byte, error) {
		return client.PublicKey(ctx, keyName)
	}, nil
}

func azureKVSigner(ctx context.Context, id, keyID, alg, _ string) (api.Signer, PublicKeyFunc, error) {
	client, err := soft.NewAzureKV(ctx)
	if err != nil {
		return nil, nil, err
	}
	return soft.NewAzureKVSigner(id, client, keyID, alg), func(ctx context.Context) ([]byte, error) {
		return client.PublicKey(ctx, keyID)
	}, nil
}

func mldsaSigner(id, keyFile string) (api.Signer, PublicKeyFunc, error) {
	s, err := soft.NewMLDSASigner(id, keyFile)
	if err != nil {
		return nil, nil, err
	}
	return s, func(context.Context) ([]byte, error) {
		pub, err := soft.MLDSAPublicKey(keyFile)
		if err != nil {
			return nil, err
		}
		return base64.StdEncoding.DecodeString(pub)
	}, nil
}

func generateMLDSAKey(path string) (string, error) { return soft.GenerateMLDSAKey(path) }

func kubeClients(kubeconfig string) (dynamic.Interface, discovery.DiscoveryInterface, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, nil, err
	}
	cfg.QPS = 100
	cfg.Burst = 200
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, nil, err
	}
	dc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, nil, err
	}
	return dyn, dc, nil
}

func etcdReader(ctx context.Context, c EtcdConfig) (etcdscan.Reader, io.Closer, error) {
	tlsCfg, err := plainTLS(c.Cert, c.Key, c.CACert)
	if err != nil {
		return nil, nil, err
	}
	useTLS := c.Cert != "" || c.CACert != ""
	for _, ep := range c.Endpoints {
		if strings.HasPrefix(ep, "https://") {
			useTLS = true
		}
	}
	cfg := clientv3.Config{Endpoints: c.Endpoints, DialTimeout: 10 * time.Second, Context: ctx, Logger: zap.NewNop()}
	if useTLS {
		cfg.TLS = tlsCfg
	}
	cli, err := clientv3.New(cfg)
	if err != nil {
		return nil, nil, err
	}
	return etcdscan.NewReader(cli, c.Timeout), cli, nil
}

func plainTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cfg := &tls.Config{}
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, errors.New("tls: cert and key must be set together")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if caFile != "" {
		pem, err := os.ReadFile(filepath.Clean(caFile))
		if err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls: %s: no certificates found", caFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

type ttyPrompter struct {
	once  sync.Once
	stdin *bufio.Reader
}

func (p *ttyPrompter) Password(prompt string) (pw []byte, err error) {
	if tty, terr := os.OpenFile("/dev/tty", os.O_RDWR, 0); terr == nil {
		defer func() {
			err = errors.Join(err, tty.Close())
			if err != nil {
				clear(pw)
				pw = nil
			}
		}()
		if _, err = fmt.Fprint(tty, prompt); err != nil {
			return nil, err
		}
		pw, err = term.ReadPassword(int(tty.Fd()))
		if _, nerr := fmt.Fprintln(tty); nerr != nil {
			err = errors.Join(err, nerr)
		}
		return pw, err
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		pw, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return pw, err
	}
	p.once.Do(func() { p.stdin = bufio.NewReader(os.Stdin) })
	line, err := p.stdin.ReadString('\n')
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		return nil, fmt.Errorf("reading passphrase from stdin: %w", err)
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}
