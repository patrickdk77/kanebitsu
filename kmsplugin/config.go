package kmsplugin

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

const DefaultConfigPath = "/etc/kanebitsu/kms.yaml"

const schemeHTTP = "http"

const (
	GenerationStoreFile  = "file"
	GenerationStoreTPMNV = "tpm-nv"
)

var DefaultUnlockOrder = []string{api.SlotTypeTPM, api.SlotTypeAWSKMS, api.SlotTypeTang, api.SlotTypeAge, api.SlotTypePassword}

var knownSlotTypes = []string{
	api.SlotTypeTPM, api.SlotTypeAWSKMS, api.SlotTypeGCPKMS, api.SlotTypeAzureKV,
	api.SlotTypeTang, api.SlotTypeAge, api.SlotTypePassword,
}

type Config struct {
	Cluster          string         `json:"cluster"`
	Node             string         `json:"node"`
	StateDir         string         `json:"stateDir"`
	KMSSocket        string         `json:"kmsSocket"`
	KMSAllowUIDs     []uint32       `json:"kmsAllowUIDs"`
	AdminSocket      string         `json:"adminSocket"`
	PeerListen       string         `json:"peerListen"`
	TLS              TLSConfig      `json:"tls"`
	Peers            []string       `json:"peers"`
	AdminNames       []string       `json:"adminNames"`
	PeerNames        []string       `json:"peerNames"`
	BootstrapSigners api.SignerSet  `json:"bootstrapSigners"`
	UnlockOrder      []string       `json:"unlockOrder"`
	TPM              TPMConfig      `json:"tpm"`
	AWSKMS           AWSKMSConfig   `json:"awskms"`
	GCPKMS           *GCPKMSConfig  `json:"gcpkms"`
	AzureKV          *AzureKVConfig `json:"azurekv"`
	Tang             TangConfig     `json:"tang"`
	GenerationStore  string         `json:"generationStore"`
}

type TLSConfig struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
	CA   string `json:"ca"`
}

type TPMConfig struct {
	Device  string `json:"device"`
	PCRs    []int  `json:"pcrs"`
	NVIndex uint32 `json:"nvIndex"`
}

type AWSKMSConfig struct {
	Region string `json:"region"`
}

type GCPKMSConfig struct {
	CredentialsFile string `json:"credentialsFile"`
}

type AzureKVConfig struct {
	TenantID           string `json:"tenantId"`
	ClientID           string `json:"clientId"`
	FederatedTokenFile string `json:"federatedTokenFile"`
}

type TangConfig struct {
	Wait    Duration     `json:"wait"`
	CAFile  string       `json:"caFile"`
	Servers []TangServer `json:"servers"`
}

// TangServer holds the TLS settings for one webhook or Tang server, matched
// by the scheme, host and port of URL.
type TangServer struct {
	URL              string `json:"url"`
	CA               string `json:"ca"`
	ServerCertSHA256 string `json:"serverCertSHA256"`
	Cert             string `json:"cert"`
	Key              string `json:"key"`
}

type Duration struct {
	time.Duration
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"10m\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	return ParseConfig(b)
}

func ParseConfig(b []byte) (*Config, error) {
	var c Config
	if err := yaml.UnmarshalStrict(b, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.SetDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) SetDefaults() {
	if c.StateDir == "" {
		c.StateDir = "/var/lib/kanebitsu"
	}
	if c.KMSSocket == "" {
		c.KMSSocket = "/var/run/kmsplugin/kanebitsu.sock"
	}
	if c.KMSAllowUIDs == nil {
		c.KMSAllowUIDs = []uint32{0}
	}
	if c.AdminSocket == "" {
		c.AdminSocket = "/run/kanebitsu/admin.sock"
	}
	if c.UnlockOrder == nil {
		c.UnlockOrder = slices.Clone(DefaultUnlockOrder)
	}
	if c.TPM.Device == "" {
		c.TPM.Device = "/dev/tpmrm0"
	}
	if c.GenerationStore == "" {
		c.GenerationStore = GenerationStoreFile
	}
	for i := range c.Tang.Servers {
		pin := &c.Tang.Servers[i].ServerCertSHA256
		if b, err := tangslot.ParsePin(*pin); err == nil {
			*pin = hex.EncodeToString(b)
		}
	}
}

func (c *Config) Validate() error {
	var errs []error
	if c.Cluster == "" {
		errs = append(errs, errors.New("cluster is required"))
	}
	if c.Node == "" {
		errs = append(errs, errors.New("node is required"))
	}
	if len(c.KMSAllowUIDs) == 0 {
		errs = append(errs, errors.New("kmsAllowUIDs is empty, so nothing could use the KMS socket"))
	}
	seen := map[string]bool{}
	for _, t := range c.UnlockOrder {
		if !slices.Contains(knownSlotTypes, t) {
			errs = append(errs, fmt.Errorf("unlockOrder: unknown slot type %q", t))
		}
		if seen[t] {
			errs = append(errs, fmt.Errorf("unlockOrder: %q listed twice", t))
		}
		seen[t] = true
	}
	switch c.GenerationStore {
	case GenerationStoreFile:
	case GenerationStoreTPMNV:
		if c.TPM.NVIndex == 0 {
			errs = append(errs, errors.New("generationStore tpm-nv needs tpm.nvIndex"))
		}
	default:
		errs = append(errs, fmt.Errorf("generationStore must be %q or %q", GenerationStoreFile, GenerationStoreTPMNV))
	}
	if c.PeerListen != "" || len(c.Peers) > 0 {
		if c.TLS.Cert == "" || c.TLS.Key == "" || c.TLS.CA == "" {
			errs = append(errs, errors.New("peerListen and peers need tls.cert, tls.key and tls.ca"))
		}
	}
	if err := validateSigners(c.BootstrapSigners); err != nil {
		errs = append(errs, fmt.Errorf("bootstrapSigners: %w", err))
	}
	seenServer := map[string]int{}
	for i, s := range c.Tang.Servers {
		key, err := s.validate()
		if err != nil {
			errs = append(errs, fmt.Errorf("tang.servers[%d]: %w", i, err))
			continue
		}
		if j, ok := seenServer[key]; ok {
			errs = append(errs, fmt.Errorf("tang.servers[%d]: %s is already in tang.servers[%d]", i, key, j))
		}
		seenServer[key] = i
	}
	return errors.Join(errs...)
}

// validate checks one entry and returns the scheme://host:port it matches.
func (s TangServer) validate() (string, error) {
	u, err := url.Parse(s.URL)
	if err != nil {
		return "", fmt.Errorf("url: %w", err)
	}
	if (u.Scheme != schemeHTTP && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("url %q must be http or https with a host and no user, query or fragment", s.URL)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{schemeHTTP: "80", "https": "443"}[u.Scheme]
	}
	key := u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
	if u.Scheme == schemeHTTP && (s.CA != "" || s.ServerCertSHA256 != "" || s.Cert != "" || s.Key != "") {
		return "", fmt.Errorf("url %q is plain http, so ca, serverCertSHA256, cert and key do not apply", s.URL)
	}
	if s.ServerCertSHA256 != "" {
		if b, err := hex.DecodeString(s.ServerCertSHA256); err != nil || len(b) != 32 {
			return "", fmt.Errorf("serverCertSHA256 must be 64 hex characters, the SHA-256 of the server certificate's DER")
		}
	}
	if (s.Cert == "") != (s.Key == "") {
		return "", errors.New("cert and key must be set together")
	}
	for _, f := range []struct{ name, path string }{{"ca", s.CA}, {"cert", s.Cert}, {"key", s.Key}} {
		if f.path == "" {
			continue
		}
		fi, err := os.Stat(f.path)
		if err != nil {
			return "", fmt.Errorf("%s: %w", f.name, err)
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("%s: %s is not a regular file", f.name, f.path)
		}
	}
	return key, nil
}

func validateSigners(s api.SignerSet) error {
	if len(s.Keys) == 0 {
		return errors.New("no keys")
	}
	if s.Threshold < 1 || s.Threshold > len(s.Keys) {
		return fmt.Errorf("threshold %d must be between 1 and %d", s.Threshold, len(s.Keys))
	}
	ids := map[string]bool{}
	for _, k := range s.Keys {
		if k.ID == "" {
			return errors.New("signer key without id")
		}
		if ids[k.ID] {
			return fmt.Errorf("signer id %q listed twice", k.ID)
		}
		ids[k.ID] = true
		switch k.Type {
		case api.SignerTypeSSH, api.SignerTypeAWSKMS, api.SignerTypeGCPKMS, api.SignerTypeAzureKV, api.SignerTypeMLDSA:
		default:
			return fmt.Errorf("signer %q: unknown type %q", k.ID, k.Type)
		}
		if k.Public == "" {
			return fmt.Errorf("signer %q: public key is empty", k.ID)
		}
	}
	return nil
}
