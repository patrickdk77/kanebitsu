package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/pqtls"
	"github.com/patrickdk77/kanebitsu/slots/tpm"
)

const (
	ApprovalAuto    = "auto"
	ApprovalManual  = "manual"
	AttestRequired  = "required"
	AttestOptional  = "optional"
	ClientAuthNone  = "none"
	ClientAuthAdmin = "admin"
	ClientAuthAll   = "all"
	DefaultListen   = ":8443"
	DefaultKeyDir   = "/var/lib/kanebitsu-webhook/keys"
	DefaultGenFile  = "/var/lib/kanebitsu-webhook/generation"
	chainTimeout    = 10 * time.Second
	maxChainBody    = 64 << 20
	maxPCR          = 23
)

type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"10m\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

type TLSConfig struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
	CA   string `json:"ca"`
}

type ListenTLS struct {
	TLSConfig
	ClientAuth  string   `json:"clientAuth"`
	AdminNames  []string `json:"adminNames"`
	ClientNames []string `json:"clientNames"`
}

type ChainConfig struct {
	File    string    `json:"file"`
	Masters []string  `json:"masters"`
	TLS     TLSConfig `json:"tls"`
}

type Config struct {
	Cluster          string        `json:"cluster"`
	Listen           string        `json:"listen"`
	TLS              ListenTLS     `json:"tls"`
	KeyDir           string        `json:"keyDir"`
	GenerationFile   string        `json:"generationFile"`
	Chain            ChainConfig   `json:"chain"`
	BootstrapSigners api.SignerSet `json:"bootstrapSigners"`
	Approval         string        `json:"approval"`
	Attest           string        `json:"attest"`
	Hold             Duration      `json:"hold"`
	Notify           []string      `json:"notify"`
	ExpectedPCRs     PCRValues     `json:"expectedPCRs"`
}

type PCRValues map[int][]byte

func (p *PCRValues) UnmarshalJSON(b []byte) error {
	var raw map[string]string
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("expectedPCRs must map PCR indexes to hex strings: %w", err)
	}
	out := PCRValues{}
	for k, v := range raw {
		i, err := strconv.Atoi(k)
		if err != nil || i < 0 || i > maxPCR {
			return fmt.Errorf("expectedPCRs: PCR %q is not an index from 0 to %d", k, maxPCR)
		}
		hexv := strings.TrimPrefix(strings.TrimPrefix(v, "0x"), "0X")
		d, err := hex.DecodeString(hexv)
		if err != nil || len(d) != sha256.Size {
			return fmt.Errorf("expectedPCRs: PCR %d needs a %d-byte SHA-256 value in hex", i, sha256.Size)
		}
		out[i] = d
	}
	*p = out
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
	var root yaml.Node
	if err := yaml.Unmarshal(b, &root); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	pcrsAsText(&root)
	var doc any
	if err := root.Decode(&doc); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	j, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg := &Config{}
	dec := json.NewDecoder(bytes.NewReader(j))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg.defaults()
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return cfg, nil
}

// YAML reads a PCR value such as 64 zeros as an integer, so every key and
// value under expectedPCRs stays the text that was written.
func pcrsAsText(root *yaml.Node) {
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return
	}
	top := root.Content[0].Content
	for i := 0; i+1 < len(top); i += 2 {
		if top[i].Value != "expectedPCRs" || top[i+1].Kind != yaml.MappingNode {
			continue
		}
		for _, n := range top[i+1].Content {
			if n.Kind == yaml.ScalarNode {
				n.Tag = "!!str"
			}
		}
	}
}

func (c *Config) defaults() {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.KeyDir == "" {
		c.KeyDir = DefaultKeyDir
	}
	if c.GenerationFile == "" {
		c.GenerationFile = DefaultGenFile
	}
	if c.Approval == "" {
		c.Approval = ApprovalManual
	}
	if c.Attest == "" {
		c.Attest = AttestRequired
	}
	if c.Hold.Duration == 0 {
		c.Hold.Duration = DefaultHold
	}
	c.TLS.ClientAuth = c.TLS.clientAuth()
}

func (t ListenTLS) clientAuth() string {
	switch {
	case t.ClientAuth != "":
		return t.ClientAuth
	case t.CA != "":
		return ClientAuthAdmin
	default:
		return ClientAuthNone
	}
}

func (c *Config) validate() error {
	if c.Cluster == "" {
		return errors.New("cluster is required")
	}
	if c.Approval != ApprovalAuto && c.Approval != ApprovalManual {
		return fmt.Errorf("approval must be %q or %q", ApprovalAuto, ApprovalManual)
	}
	if c.Attest != AttestRequired && c.Attest != AttestOptional {
		return fmt.Errorf("attest must be %q or %q", AttestRequired, AttestOptional)
	}
	if c.Hold.Duration < 0 {
		return errors.New("hold must be positive")
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		return errors.New("tls needs both cert and key")
	}
	if c.TLS.CA != "" && c.TLS.Cert == "" {
		return errors.New("tls.ca needs tls.cert and tls.key")
	}
	switch c.TLS.ClientAuth {
	case ClientAuthNone:
		if len(c.TLS.AdminNames) > 0 || len(c.TLS.ClientNames) > 0 {
			return errors.New("tls.adminNames and tls.clientNames need tls.clientAuth admin or all")
		}
	case ClientAuthAdmin, ClientAuthAll:
		if c.TLS.CA == "" {
			return fmt.Errorf("tls.clientAuth %s needs tls.ca", c.TLS.ClientAuth)
		}
		if len(c.TLS.AdminNames) == 0 {
			return fmt.Errorf("tls.clientAuth %s needs tls.adminNames", c.TLS.ClientAuth)
		}
		if c.TLS.ClientAuth == ClientAuthAll && len(c.TLS.ClientNames) == 0 {
			return errors.New("tls.clientAuth all needs tls.clientNames")
		}
		if c.TLS.ClientAuth == ClientAuthAdmin && len(c.TLS.ClientNames) > 0 {
			return errors.New("tls.clientNames needs tls.clientAuth all")
		}
		if slices.Contains(c.TLS.AdminNames, "") || slices.Contains(c.TLS.ClientNames, "") {
			return errors.New("tls.adminNames and tls.clientNames may not hold an empty name")
		}
	default:
		return fmt.Errorf("tls.clientAuth must be %q, %q or %q", ClientAuthNone, ClientAuthAdmin, ClientAuthAll)
	}
	if (c.Chain.File == "") == (len(c.Chain.Masters) == 0) {
		return errors.New("chain needs exactly one of file or masters")
	}
	if len(c.Chain.Masters) > 0 && (c.Chain.TLS.Cert == "" || c.Chain.TLS.Key == "" || c.Chain.TLS.CA == "") {
		return errors.New("chain.masters needs chain.tls cert, key and ca")
	}
	if c.BootstrapSigners.Threshold < 1 || c.BootstrapSigners.Threshold > len(c.BootstrapSigners.Keys) {
		return errors.New("bootstrapSigners needs 1 <= threshold <= number of keys")
	}
	if err := keyring.ValidateSignerSet(c.BootstrapSigners); err != nil {
		return fmt.Errorf("bootstrapSigners: %w", err)
	}
	return nil
}

// WithClientAuth returns o with the client certificate checks from c.TLS.
func (o Options) WithClientAuth(c *Config) Options {
	mode := c.TLS.clientAuth()
	o.RequireClientCert = mode != ClientAuthNone
	o.ClientCertAll = mode == ClientAuthAll
	o.AdminNames = slices.Clone(c.TLS.AdminNames)
	o.ClientNames = slices.Clone(c.TLS.ClientNames)
	return o
}

func (c *Config) AttestationVerifier() api.AttestationVerifier {
	return tpm.NewVerifierWithConfig(tpm.VerifierConfig{ExpectedPCRs: c.ExpectedPCRs})
}

func (c *Config) ServerTLS() (*tls.Config, error) {
	if c.TLS.Cert == "" {
		return nil, nil
	}
	auth := tls.NoClientCert
	switch c.TLS.clientAuth() {
	case ClientAuthAdmin:
		auth = tls.VerifyClientCertIfGiven
	case ClientAuthAll:
		auth = tls.RequireAndVerifyClientCert
	}
	return pqtls.ServerConfig(pqtls.Files{Cert: c.TLS.Cert, Key: c.TLS.Key, CA: c.TLS.CA}, auth)
}

func (c *Config) ChainSource() (ChainSource, error) {
	if c.Chain.File != "" {
		return FileSource{Path: c.Chain.File}, nil
	}
	tc, err := pqtls.ClientConfig(pqtls.Files{Cert: c.Chain.TLS.Cert, Key: c.Chain.TLS.Key, CA: c.Chain.TLS.CA}, "")
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: chainTimeout, Transport: &http.Transport{TLSClientConfig: tc}}
	return &MasterSource{URLs: c.Chain.Masters, Client: client}, nil
}

type FileSource struct{ Path string }

func (f FileSource) Chains(ctx context.Context) ([][]api.SignedRecord, error) {
	b, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, err
	}
	c, err := DecodeChain(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path, err)
	}
	return [][]api.SignedRecord{c}, nil
}

func DecodeChain(b []byte) ([]api.SignedRecord, error) {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '[' {
		var c []api.SignedRecord
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, err
		}
		return c, nil
	}
	var cr api.ChainResponse
	if err := json.Unmarshal(b, &cr); err != nil {
		return nil, err
	}
	return cr.Chain, nil
}

type MasterSource struct {
	URLs   []string
	Client *http.Client
}

func (m *MasterSource) Chains(ctx context.Context) ([][]api.SignedRecord, error) {
	out := make([][]api.SignedRecord, len(m.URLs))
	errs := make([]error, len(m.URLs))
	var wg sync.WaitGroup
	for i, u := range m.URLs {
		wg.Go(func() {
			out[i], errs[i] = m.fetch(ctx, u)
		})
	}
	wg.Wait()
	var chains [][]api.SignedRecord
	for _, c := range out {
		if c != nil {
			chains = append(chains, c)
		}
	}
	if len(chains) == 0 {
		return nil, errors.Join(errs...)
	}
	return chains, nil
}

func (m *MasterSource) fetch(ctx context.Context, base string) (_ []api.SignedRecord, err error) {
	u := strings.TrimRight(base, "/") + api.AdminPathChain
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, resp.Body.Close())
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxChainBody))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", u, err)
	}
	c, err := DecodeChain(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", u, err)
	}
	if c == nil {
		c = []api.SignedRecord{}
	}
	return c, nil
}
