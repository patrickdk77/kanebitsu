package app

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/adminclient"
	"github.com/patrickdk77/kanebitsu/cli/sshsigner"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

type App struct {
	deps Deps
	cfg  *Config

	configPath  string
	masters     []string
	socket      string
	tlsCert     string
	tlsKey      string
	tlsCA       string
	webhookURL  string
	webhookCA   string
	webhookPin  string
	webhookCert string
	webhookKey  string
	signerID    string
	sshKeyFile  string
	sshAgent    string
	awsKeyARN   string
	awsAlg      string
	awsRegion   string
	gcpKeyName  string
	gcpAlg      string
	azureKeyID  string
	azureAlg    string
	mldsaKey    string
	bootstrap   string
	identities  []string
	timeout     time.Duration
	signerCache Signer
}

type Signer interface {
	api.Signer
	SignerKey(ctx context.Context) (api.SignerKey, error)
}

func New(d Deps) *App {
	d.fill()
	return &App{deps: d}
}

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func Main(ctx context.Context, d Deps, args []string) int {
	a := New(d)
	err := a.Run(ctx, args)
	if err == nil {
		return 0
	}
	if _, werr := fmt.Fprintf(a.deps.Stderr, "kanebitsu: %v\n", err); werr != nil {
		fmt.Fprintf(os.Stderr, "kanebitsu: %v (writing the error failed: %v)\n", err, werr)
	}
	var ee *exitError
	if errors.As(err, &ee) && ee.code != 0 {
		return ee.code
	}
	return 1
}

func (a *App) Run(ctx context.Context, args []string) (err error) {
	root := a.Command()
	root.SetArgs(args)
	root.SetOut(a.deps.Stdout)
	root.SetErr(a.deps.Stderr)
	defer func() {
		if c, ok := a.signerCache.(interface{ Close() error }); ok {
			err = errors.Join(err, c.Close())
		}
	}()
	return root.ExecuteContext(ctx)
}

func (a *App) Command() *cobra.Command {
	root := &cobra.Command{
		Use:           "kanebitsu",
		Version:       a.deps.Version,
		Short:         "Admin CLI for the kanebitsu KMS plugin and unlock webhook",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return a.loadConfig(cmd)
		},
	}
	f := root.PersistentFlags()
	f.StringVar(&a.configPath, "config", DefaultConfigPath(), "config file")
	f.StringSliceVar(&a.masters, "master", nil, "master admin URL (repeatable, replaces masters from the config)")
	f.StringVar(&a.socket, "socket", "", "local admin socket")
	f.StringVar(&a.tlsCert, "tls-cert", "", "admin client certificate")
	f.StringVar(&a.tlsKey, "tls-key", "", "admin client key")
	f.StringVar(&a.tlsCA, "tls-ca", "", "CA for master certificates")
	f.StringVar(&a.webhookURL, "webhook", "", "webhook URL")
	f.StringVar(&a.webhookCA, "webhook-ca", "", "CA for the webhook certificate")
	f.StringVar(&a.webhookPin, "webhook-server-cert-sha256", "", "hex SHA-256 of the webhook's leaf certificate")
	f.StringVar(&a.webhookCert, "webhook-cert", "", "client certificate for the webhook")
	f.StringVar(&a.webhookKey, "webhook-key", "", "client key for the webhook")
	f.StringVar(&a.signerID, "signer-id", "", "signer ID")
	f.StringVar(&a.sshKeyFile, "signer-ssh-key-file", "", "ssh private key file to sign with")
	f.StringVar(&a.sshAgent, "signer-ssh-agent", "", "ssh-agent key to sign with (fingerprint, public key or comment)")
	f.StringVar(&a.awsKeyARN, "signer-awskms-key-arn", "", "AWS KMS key ARN to sign with")
	f.StringVar(&a.awsAlg, "signer-awskms-alg", "", "AWS KMS signing algorithm")
	f.StringVar(&a.awsRegion, "signer-awskms-region", "", "AWS region (default: from the key ARN)")
	f.StringVar(&a.gcpKeyName, "signer-gcpkms-key-name", "", "GCP Cloud KMS key version name to sign with")
	f.StringVar(&a.gcpAlg, "signer-gcpkms-alg", "", "GCP Cloud KMS signing algorithm")
	f.StringVar(&a.azureKeyID, "signer-azurekv-key-id", "", "Azure Key Vault key ID to sign with")
	f.StringVar(&a.azureAlg, "signer-azurekv-alg", "", "Azure Key Vault signing algorithm")
	f.StringVar(&a.mldsaKey, "signer-mldsa-key-file", "", "ML-DSA-65 key file to sign with")
	f.StringVar(&a.bootstrap, "bootstrap-signers", "", "signer set file that record 1 must verify against")
	f.StringSliceVar(&a.identities, "identity", nil, "age identity file (repeatable)")
	f.DurationVar(&a.timeout, "timeout", 2*time.Minute, "timeout for each request to a master or the webhook")

	root.AddCommand(
		a.statusCmd(),
		a.initCmd(),
		a.keyCmd(),
		a.slotCmd(),
		a.nodeCmd(),
		a.signersCmd(),
		a.recordCmd(),
		a.unlockCmd(),
		a.rewriteCmd(),
		a.scanEtcdCmd(),
		a.webhookCmd(),
		a.signerCmd(),
		a.pkiCmd(),
	)
	return root
}

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfg, err := LoadConfig(expandHome(a.configPath), cmd.Flags().Changed("config"))
	if err != nil {
		return err
	}
	if len(a.masters) > 0 {
		cfg.Masters = a.masters
	}
	cfg.Masters = splitList(cfg.Masters)
	set := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	set(&cfg.Socket, a.socket)
	set(&cfg.TLS.Cert, a.tlsCert)
	set(&cfg.TLS.Key, a.tlsKey)
	set(&cfg.TLS.CA, a.tlsCA)
	set(&cfg.Webhook.URL, a.webhookURL)
	set(&cfg.Webhook.CA, a.webhookCA)
	set(&cfg.Webhook.ServerCertSHA256, a.webhookPin)
	set(&cfg.Webhook.Cert, a.webhookCert)
	set(&cfg.Webhook.Key, a.webhookKey)
	set(&cfg.Signer.ID, a.signerID)
	kind := SignerConfig{}
	switch {
	case a.sshKeyFile != "" || a.sshAgent != "":
		kind.SSH = &SSHSigner{KeyFile: a.sshKeyFile, Agent: a.sshAgent}
	case a.awsKeyARN != "":
		kind.AWSKMS = &AWSKMSSigner{KeyARN: a.awsKeyARN, Alg: a.awsAlg, Region: a.awsRegion}
	case a.gcpKeyName != "":
		kind.GCPKMS = &GCPKMSSigner{KeyName: a.gcpKeyName, Alg: a.gcpAlg}
	case a.azureKeyID != "":
		kind.AzureKV = &AzureKVSigner{KeyID: a.azureKeyID, Alg: a.azureAlg}
	case a.mldsaKey != "":
		kind.MLDSA = &MLDSASigner{KeyFile: a.mldsaKey}
	}
	if kind != (SignerConfig{}) {
		kind.ID = cfg.Signer.ID
		cfg.Signer = kind
	}
	if a.bootstrap != "" {
		var ss api.SignerSet
		if err := readJSONOrYAML(expandHome(a.bootstrap), &ss); err != nil {
			return err
		}
		cfg.BootstrapSigners = &ss
	}
	if len(a.identities) > 0 {
		cfg.Identities = a.identities
	}
	cfg.Identities = splitList(cfg.Identities)
	cfg.expandPaths()
	a.cfg = cfg
	return nil
}

func (a *App) mastersTLS() (*tls.Config, error) {
	return adminclient.TLSConfig(a.cfg.TLS.Cert, a.cfg.TLS.Key, a.cfg.TLS.CA)
}

func (a *App) clientFor(target string) (*adminclient.Client, error) {
	if path, ok := strings.CutPrefix(target, "unix://"); ok {
		return adminclient.NewUnix(path, a.timeout), nil
	}
	if strings.HasPrefix(target, "/") {
		return adminclient.NewUnix(target, a.timeout), nil
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	tc, err := a.mastersTLS()
	if err != nil {
		return nil, err
	}
	return adminclient.NewHTTPS(target, tc, a.timeout), nil
}

func (a *App) masterClients() ([]*adminclient.Client, error) {
	var out []*adminclient.Client
	for _, m := range a.cfg.Masters {
		c, err := a.clientFor(m)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (a *App) targets() ([]*adminclient.Client, error) {
	if a.cfg.Socket != "" && len(a.masters) == 0 {
		return []*adminclient.Client{adminclient.NewUnix(a.cfg.Socket, a.timeout)}, nil
	}
	cs, err := a.masterClients()
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, errors.New("no master configured: set masters or socket in the config, or pass --master or --socket")
	}
	return cs, nil
}

func (a *App) everyMaster() ([]*adminclient.Client, error) {
	cs, err := a.masterClients()
	if err != nil {
		return nil, err
	}
	if len(cs) > 0 {
		return cs, nil
	}
	return a.targets()
}

func (a *App) primary(ctx context.Context, fn func(*adminclient.Client) error) error {
	cs, err := a.targets()
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range cs {
		err := fn(c)
		if err == nil {
			return nil
		}
		var he *adminclient.HTTPError
		if errors.As(err, &he) || ctx.Err() != nil {
			return err
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (a *App) webhookClient() (*adminclient.Webhook, *http.Client, error) {
	hc, err := a.webhookHTTP()
	if err != nil {
		return nil, nil, err
	}
	if a.cfg.Webhook.URL == "" {
		return nil, hc, errors.New("no webhook URL: set webhook.url in the config or pass --webhook")
	}
	return adminclient.NewWebhook(a.cfg.Webhook.URL, hc), hc, nil
}

func (a *App) webhookErr(err error) error {
	cert := a.cfg.Webhook.Cert
	if cert == "" && a.cfg.Webhook.Key == "" {
		cert = a.cfg.TLS.Cert
	}
	var he *adminclient.HTTPError
	if cert == "" || !errors.As(err, &he) || he.Status != http.StatusUnauthorized {
		return err
	}
	return fmt.Errorf("%w (client certificate %s was not sent, because the webhook did not name its CA in the TLS handshake: it must chain to a CA in the webhook's tls.ca)", err, cert)
}

func (a *App) webhookHTTP() (*http.Client, error) {
	s, err := a.cfg.Webhook.tlsSettings()
	if err != nil {
		return nil, err
	}
	if s.Cert == "" && s.Key == "" {
		s.Cert, s.Key = a.cfg.TLS.Cert, a.cfg.TLS.Key
	}
	tc, err := adminclient.WebhookTLSConfig(s, a.deps.SystemRoots)
	if err != nil {
		return nil, err
	}
	return adminclient.HTTPClient(tc, a.timeout), nil
}

func (a *App) thumbprintConfig(target string) (tangslot.Config, error) {
	s, err := a.cfg.Webhook.tlsSettings()
	if err != nil {
		return tangslot.Config{}, err
	}
	cfg := tangslot.Config{HTTPClient: adminclient.HTTPClient(&tls.Config{RootCAs: a.deps.SystemRoots}, a.timeout)}
	server := a.cfg.Webhook.URL
	if server == "" {
		server = target
	}
	if u, err := url.Parse(server); err == nil && strings.EqualFold(u.Scheme, "https") {
		cfg.Servers = []tangslot.ServerTLS{{URL: server, CA: s.CA, ServerCertSHA256: s.ServerCertSHA256, Cert: s.Cert, Key: s.Key}}
	}
	if _, err := cfg.Client(); err != nil {
		return tangslot.Config{}, err
	}
	return cfg, nil
}

func (a *App) signer(ctx context.Context) (Signer, error) {
	if a.signerCache != nil {
		return a.signerCache, nil
	}
	s, err := a.buildSigner(ctx)
	if err != nil {
		return nil, err
	}
	a.signerCache = s
	return s, nil
}

func (a *App) buildSigner(ctx context.Context) (Signer, error) {
	sc := a.cfg.Signer
	n := 0
	for _, set := range []bool{sc.SSH != nil, sc.AWSKMS != nil, sc.GCPKMS != nil, sc.AzureKV != nil, sc.MLDSA != nil} {
		if set {
			n++
		}
	}
	if n == 0 {
		return nil, errors.New("no signer configured: set signer in the config or pass a --signer-* flag")
	}
	if n > 1 {
		return nil, errors.New("signer: set exactly one of ssh, awskms, gcpkms, azurekv, mldsa")
	}
	switch {
	case sc.SSH != nil:
		switch {
		case sc.SSH.KeyFile != "" && sc.SSH.Agent != "":
			return nil, errors.New("signer.ssh: set keyFile or agent, not both")
		case sc.SSH.KeyFile != "":
			return sshsigner.FromKeyFile(sc.ID, sc.SSH.KeyFile, func() ([]byte, error) {
				return a.deps.Prompt.Password("Passphrase for " + sc.SSH.KeyFile + ": ")
			})
		case sc.SSH.Agent != "":
			return sshsigner.FromAgent(ctx, sc.ID, sc.SSH.Agent)
		}
		return nil, errors.New("signer.ssh: set keyFile or agent")
	case sc.MLDSA != nil:
		if sc.MLDSA.KeyFile == "" {
			return nil, errors.New("signer.mldsa: keyFile is required")
		}
		s, pub, err := a.deps.NewMLDSASigner(sc.ID, sc.MLDSA.KeyFile)
		if err != nil {
			return nil, err
		}
		k := &keySigner{Signer: s, id: sc.ID, kind: api.SignerTypeMLDSA, alg: MLDSAAlg, pub: pub}
		if k.id == "" {
			raw, err := pub(ctx)
			if err != nil {
				return nil, err
			}
			k.id = Fingerprint(raw)
		}
		return k, nil
	case sc.AWSKMS != nil:
		k := sc.AWSKMS
		region := k.Region
		if region == "" {
			region = arnRegion(k.KeyARN)
		}
		return a.cloudSigner(ctx, a.deps.NewAWSKMSSigner, api.SignerTypeAWSKMS, k.KeyARN, k.Alg, region)
	case sc.GCPKMS != nil:
		return a.cloudSigner(ctx, a.deps.NewGCPKMSSigner, api.SignerTypeGCPKMS, sc.GCPKMS.KeyName, sc.GCPKMS.Alg, "")
	default:
		return a.cloudSigner(ctx, a.deps.NewAzureKVSigner, api.SignerTypeAzureKV, sc.AzureKV.KeyID, sc.AzureKV.Alg, "")
	}
}

const MLDSAAlg = "ML-DSA-65"

func Fingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

func (a *App) cloudSigner(ctx context.Context, mk CloudSignerFunc, kind, key, alg, region string) (Signer, error) {
	if key == "" || alg == "" {
		return nil, fmt.Errorf("signer.%s: key and alg are required", kind)
	}
	id := a.cfg.Signer.ID
	if id == "" {
		id = key
	}
	s, pub, err := mk(ctx, id, key, alg, region)
	if err != nil {
		return nil, err
	}
	return &keySigner{Signer: s, id: id, kind: kind, key: key, alg: alg, pub: pub}, nil
}

type keySigner struct {
	api.Signer
	id, kind, key, alg string
	pub                PublicKeyFunc
}

func (k *keySigner) ID() string { return k.id }

func (k *keySigner) SignerKey(ctx context.Context) (api.SignerKey, error) {
	raw, err := k.pub(ctx)
	if err != nil {
		return api.SignerKey{}, err
	}
	sk := api.SignerKey{ID: k.id, Type: k.kind, Public: b64(raw), Alg: k.alg}
	switch k.kind {
	case api.SignerTypeAWSKMS:
		sk.KeyARN = k.key
	case api.SignerTypeGCPKMS, api.SignerTypeAzureKV:
		sk.KeyName = k.key
	}
	return sk, nil
}

func arnRegion(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) >= 6 && parts[0] == "arn" && parts[2] == "kms" {
		return parts[3]
	}
	return ""
}
