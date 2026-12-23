package app

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/adminclient"
)

type Config struct {
	Cluster          string         `json:"cluster,omitempty"`
	Masters          []string       `json:"masters,omitempty"`
	Socket           string         `json:"socket,omitempty"`
	TLS              TLSConfig      `json:"tls,omitempty"`
	Webhook          WebhookConfig  `json:"webhook,omitempty"`
	Signer           SignerConfig   `json:"signer,omitempty"`
	BootstrapSigners *api.SignerSet `json:"bootstrapSigners,omitempty"`
	Identities       []string       `json:"identities,omitempty"`
}

type TLSConfig struct {
	Cert string `json:"cert,omitempty"`
	Key  string `json:"key,omitempty"`
	CA   string `json:"ca,omitempty"`
}

type WebhookConfig struct {
	URL              string `json:"url,omitempty"`
	CA               string `json:"ca,omitempty"`
	ServerCertSHA256 string `json:"serverCertSHA256,omitempty"`
	Cert             string `json:"cert,omitempty"`
	Key              string `json:"key,omitempty"`
}

type SignerConfig struct {
	ID      string         `json:"id,omitempty"`
	SSH     *SSHSigner     `json:"ssh,omitempty"`
	AWSKMS  *AWSKMSSigner  `json:"awskms,omitempty"`
	GCPKMS  *GCPKMSSigner  `json:"gcpkms,omitempty"`
	AzureKV *AzureKVSigner `json:"azurekv,omitempty"`
	MLDSA   *MLDSASigner   `json:"mldsa,omitempty"`
}

type MLDSASigner struct {
	KeyFile string `json:"keyFile,omitempty"`
}

type SSHSigner struct {
	KeyFile string `json:"keyFile,omitempty"`
	Agent   string `json:"agent,omitempty"`
}

type AWSKMSSigner struct {
	KeyARN string `json:"keyArn,omitempty"`
	Alg    string `json:"alg,omitempty"`
	Region string `json:"region,omitempty"`
}

type GCPKMSSigner struct {
	KeyName string `json:"keyName,omitempty"`
	Alg     string `json:"alg,omitempty"`
}

type AzureKVSigner struct {
	KeyID string `json:"keyId,omitempty"`
	Alg   string `json:"alg,omitempty"`
}

func DefaultConfigPath() string {
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "kanebitsu", "cli.yaml")
	}
	return ""
}

func LoadConfig(path string, mustExist bool) (*Config, error) {
	cfg := &Config{}
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, fs.ErrNotExist) && !mustExist {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	if err := yaml.UnmarshalStrict(data, cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

func (c *Config) expandPaths() {
	for _, p := range []*string{&c.Socket, &c.TLS.Cert, &c.TLS.Key, &c.TLS.CA, &c.Webhook.CA, &c.Webhook.Cert, &c.Webhook.Key} {
		*p = expandHome(*p)
	}
	if c.Signer.SSH != nil {
		c.Signer.SSH.KeyFile = expandHome(c.Signer.SSH.KeyFile)
	}
	if c.Signer.MLDSA != nil {
		c.Signer.MLDSA.KeyFile = expandHome(c.Signer.MLDSA.KeyFile)
	}
	for i := range c.Identities {
		c.Identities[i] = expandHome(c.Identities[i])
	}
}

func (w WebhookConfig) tlsSettings() (adminclient.WebhookTLS, error) {
	s := adminclient.WebhookTLS{CA: w.CA, ServerCertSHA256: w.ServerCertSHA256, Cert: w.Cert, Key: w.Key}
	if w.ServerCertSHA256 != "" {
		pin, err := adminclient.ParsePin(w.ServerCertSHA256)
		if err != nil {
			return s, fmt.Errorf("webhook.serverCertSHA256: %w", err)
		}
		s.ServerCertSHA256 = hex.EncodeToString(pin)
	}
	if (w.Cert == "") != (w.Key == "") {
		return s, errors.New("webhook.cert and webhook.key must be set together")
	}
	for _, f := range []struct{ name, path string }{{"webhook.ca", w.CA}, {"webhook.cert", w.Cert}, {"webhook.key", w.Key}} {
		if f.path == "" {
			continue
		}
		if _, err := os.Stat(f.path); err != nil {
			return s, fmt.Errorf("%s: %w", f.name, err)
		}
	}
	return s, nil
}

func splitList(in []string) []string {
	var out []string
	for _, s := range in {
		for _, part := range strings.Split(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func readJSONOrYAML(path string, out any) error {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return err
	}
	if err := yaml.UnmarshalStrict(data, out); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
