package wire

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/kmsplugin"
	"github.com/patrickdk77/kanebitsu/pqtls"
	"github.com/patrickdk77/kanebitsu/slots/tpm"
)

type namedSlot string

func (s namedSlot) Type() string { return string(s) }
func (s namedSlot) Wrap(ctx context.Context, req api.SlotRequest, secret []byte, op *api.OperatorInput) ([]byte, error) {
	return nil, errors.New("test slot")
}
func (s namedSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	return nil, errors.New("test slot")
}

type testTPM struct {
	closed bool
	nv     uint32
}

func (t *testTPM) NodeInfo() (api.NodeInfo, error) {
	return api.NodeInfo{Name: "m1", TPMWrapPub: "w", TPMAKPub: "a", TPMKEMPub: "k"}, nil
}
func (t *testTPM) Slot() api.Slot         { return namedSlot("tpm-device") }
func (t *testTPM) Attester() api.Attester { return nil }
func (t *testTPM) Close() error           { t.closed = true; return nil }
func (t *testTPM) GenerationStore(nv uint32) api.GenerationStore {
	t.nv = nv
	return &memGen{}
}

type memGen struct{ g uint64 }

func (m *memGen) Load() (uint64, error) { return m.g, nil }
func (m *memGen) Store(g uint64) error  { m.g = g; return nil }

type recorder struct {
	tpmCfg  tpm.Config
	tang    tangSetup
	genPath string
	env     map[string]string
	gcp     int
	azure   int
}

func fakeBackends(r *recorder, dev *testTPM, tpmErr error) backends {
	r.env = map[string]string{}
	return backends{
		openTPM: func(c tpm.Config) (nodeTPM, error) {
			r.tpmCfg = c
			if tpmErr != nil {
				return nil, tpmErr
			}
			return dev, nil
		},
		publicTPM: func() api.Slot { return namedSlot("tpm-public") },
		awsKMS: func(ctx context.Context, region string) (api.Slot, error) {
			return namedSlot("awskms-" + region), nil
		},
		gcpKMS: func(ctx context.Context) (api.Slot, error) {
			r.gcp++
			return namedSlot("gcpkms"), nil
		},
		azureKV: func(ctx context.Context) (api.Slot, error) {
			r.azure++
			return nil, errors.New("no azure credentials")
		},
		tang: func(c tangSetup) (api.Slot, error) {
			r.tang = c
			return namedSlot("tang"), nil
		},
		relay:    fakeWithRelay,
		age:      func() api.Slot { return namedSlot("age") },
		password: func() api.Slot { return nil },
		fileGen: func(path string) api.GenerationStore {
			r.genPath = path
			return &memGen{}
		},
		setenv: func(k, v string) error { r.env[k] = v; return nil },
	}
}

func testConfig(t *testing.T) *kmsplugin.Config {
	c := &kmsplugin.Config{Cluster: "c1", Node: "m1", StateDir: t.TempDir()}
	c.SetDefaults()
	c.TPM.PCRs = []int{7}
	c.AWSKMS.Region = "us-east-1"
	return c
}

func TestBuildRegistersBackends(t *testing.T) {
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	r := &recorder{}
	dev := &testTPM{}
	cfg := testConfig(t)
	cfg.GCPKMS = &kmsplugin.GCPKMSConfig{CredentialsFile: "/etc/kanebitsu/gcp.json"} //nolint:gosec // test credential file paths, not credentials
	cfg.AzureKV = &kmsplugin.AzureKVConfig{TenantID: "t", ClientID: "c", FederatedTokenFile: "/run/tok"}
	d, err := build(context.Background(), cfg, log, fakeBackends(r, dev, nil))
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(d.Slots))
	want := []string{"age", "awskms", "gcpkms", "tang", "tpm"}
	if !slices.Equal(got, want) {
		t.Fatalf("registry %v, want %v", got, want)
	}
	if d.Slots["tpm"] != namedSlot("tpm-device") || d.Slots["awskms"] != namedSlot("awskms-us-east-1") {
		t.Fatalf("slots %v", d.Slots)
	}
	if r.tpmCfg.Device != "/dev/tpmrm0" || r.tpmCfg.Node != "m1" || r.tpmCfg.StateDir != cfg.StateDir || !slices.Equal(r.tpmCfg.PCRs, []int{7}) {
		t.Fatalf("tpm config %+v", r.tpmCfg)
	}
	if r.genPath != filepath.Join(cfg.StateDir, "generation") {
		t.Fatalf("generation file %s", r.genPath)
	}
	if r.tang.Config.HTTPClient == nil {
		t.Fatal("tang has no HTTP client")
	}
	checkTangClient(t, r.tang.Config.HTTPClient, false)
	wantEnv := map[string]string{ //nolint:gosec // test credential file paths, not credentials
		"GOOGLE_APPLICATION_CREDENTIALS": "/etc/kanebitsu/gcp.json",
		"AZURE_TENANT_ID":                "t",
		"AZURE_CLIENT_ID":                "c",
		"AZURE_FEDERATED_TOKEN_FILE":     "/run/tok",
	}
	if !maps.Equal(r.env, wantEnv) {
		t.Fatalf("env %v", r.env)
	}
	ni, err := d.Node.NodeInfo()
	if err != nil || ni.TPMKEMPub != "k" {
		t.Fatalf("node info %+v %v", ni, err)
	}
	if r, ok := d.Relay.(tangRelay); !ok || r.tpm != namedSlot("tpm-device") || r.with == nil {
		t.Fatalf("relay %#v, want the tang hook and the TPM's slot", d.Relay)
	}
	if realBackends.relay == nil {
		t.Fatal("the real backends have no tang relay hook")
	}
	for _, typ := range []string{"azurekv", "password"} {
		if !strings.Contains(logs.String(), "type="+typ) {
			t.Errorf("no warning for missing %s backend", typ)
		}
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	if !dev.closed {
		t.Fatal("Close did not close the TPM")
	}
}

func TestBuildSkipsCloudWithoutSection(t *testing.T) {
	r := &recorder{}
	d, err := build(context.Background(), testConfig(t), slog.New(slog.DiscardHandler), fakeBackends(r, &testTPM{}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.gcp != 0 || r.azure != 0 || len(r.env) != 0 {
		t.Fatalf("built cloud clients without config: gcp %d azure %d env %v", r.gcp, r.azure, r.env)
	}
	if _, ok := d.Slots["gcpkms"]; ok {
		t.Fatal("gcpkms registered without its section")
	}
}

func TestBuildWithoutTPM(t *testing.T) {
	r := &recorder{}
	cfg := testConfig(t)
	d, err := build(context.Background(), cfg, slog.New(slog.DiscardHandler), fakeBackends(r, nil, errors.New("no device")))
	if err != nil {
		t.Fatal(err)
	}
	if d.Node != nil {
		t.Fatal("node info source set without a TPM")
	}
	if d.Relay != nil {
		t.Fatal("relay set without a TPM to open the inputs")
	}
	if d.Slots["tpm"] != namedSlot("tpm-public") {
		t.Fatalf("tpm slot %v, want the public wrap-only slot", d.Slots["tpm"])
	}
	if r.tang.Config.Attester != nil {
		t.Fatal("tang got an attester without a TPM")
	}

	cfg.GenerationStore = kmsplugin.GenerationStoreTPMNV
	cfg.TPM.NVIndex = 0x01805357
	if _, err = build(context.Background(), cfg, slog.New(slog.DiscardHandler), fakeBackends(r, nil, errors.New("no device"))); err == nil {
		t.Fatal("tpm-nv generation store without a TPM was accepted")
	}
	dev := &testTPM{}
	d, err = build(context.Background(), cfg, slog.New(slog.DiscardHandler), fakeBackends(r, dev, nil))
	if err != nil {
		t.Fatal(err)
	}
	if dev.nv != 0x01805357 || d.Generations == nil {
		t.Fatalf("tpm-nv index %x", dev.nv)
	}
}

func TestTangClientTLS(t *testing.T) {
	r := &recorder{}
	cfg := testConfig(t)
	if _, err := build(context.Background(), cfg, slog.New(slog.DiscardHandler), fakeBackends(r, &testTPM{}, nil)); err != nil {
		t.Fatal(err)
	}
	checkTangClient(t, r.tang.Config.HTTPClient, false)
	if r.tang.CARoots != nil {
		t.Fatal("tang CA roots set without tang.caFile")
	}

	ca, _, err := pqtls.NewCA("tang-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Tang.CAFile = filepath.Join(t.TempDir(), "ca.pem")
	if err = os.WriteFile(cfg.Tang.CAFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = build(context.Background(), cfg, slog.New(slog.DiscardHandler), fakeBackends(r, &testTPM{}, nil)); err != nil {
		t.Fatal(err)
	}
	checkTangClient(t, r.tang.Config.HTTPClient, false)
	if r.tang.CARoots == nil {
		t.Fatal("tang.caFile did not reach the tang slot")
	}

	if _, err = tangCARoots(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("missing CA file accepted")
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err = os.WriteFile(bad, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tangCARoots(bad); err == nil {
		t.Fatal("CA file without certificates accepted")
	}
	cfg.Tang.CAFile = bad
	if _, err := build(context.Background(), cfg, slog.New(slog.DiscardHandler), fakeBackends(r, &testTPM{}, nil)); err == nil {
		t.Fatal("build accepted a tang.caFile without certificates")
	}
}

// checkTangClient checks that the client handed to tangslot sets no TLS
// rules of its own, because tangslot picks them per server.
func checkTangClient(t *testing.T, c *http.Client, wantRoots bool) {
	t.Helper()
	tc := c.Transport.(*http.Transport).TLSClientConfig
	if tc == nil {
		tc = &tls.Config{}
	}
	if tc.MinVersion != 0 || tc.MaxVersion != 0 || len(tc.CurvePreferences) != 0 || tc.VerifyConnection != nil || len(tc.Certificates) != 0 {
		t.Fatalf("tang TLS config sets its own rules: %+v", tc)
	}
	if (tc.RootCAs != nil) != wantRoots {
		t.Fatalf("tang TLS roots set %v, want %v", tc.RootCAs != nil, wantRoots)
	}
}

func TestSubRegistry(t *testing.T) {
	reg := api.SlotRegistry{"tpm": namedSlot("a"), "awskms": namedSlot("b"), "tang": namedSlot("c")}
	got := slices.Sorted(maps.Keys(subRegistry(reg, []string{"tpm", "tang", "age"})))
	if !slices.Equal(got, []string{"tang", "tpm"}) {
		t.Fatalf("sub registry %v", got)
	}
}

func TestPassphraseOps(t *testing.T) {
	spec := &keyring.PolicySpec{Threshold: 1, Children: []keyring.PolicySpec{
		{Slot: &keyring.SlotSpec{Type: "tpm", Name: "m1", Params: map[string]string{"node": "m1"}}},
		{Threshold: 1, Children: []keyring.PolicySpec{
			{Slot: &keyring.SlotSpec{Type: "password", Name: "ops", Params: map[string]string{"name": "ops"}}},
		}},
	}}
	ops, err := passphraseOps(spec, map[string][]byte{"ops": []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	if string(ops["ops"].Passphrase) != "pw" || string(ops["password-ops"].Passphrase) != "pw" || len(ops) != 2 {
		t.Fatalf("ops %v", ops)
	}
	if _, err := passphraseOps(spec, nil); err == nil {
		t.Fatal("missing passphrase accepted")
	}
}

func TestBuildPassesTangServers(t *testing.T) {
	dir := t.TempDir()
	caPEM, caKey, err := pqtls.NewCA("webhook-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := pqtls.Issue(caPEM, caKey, pqtls.Request{CommonName: "m1", Client: true, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for n, b := range map[string][]byte{"ca.pem": caPEM, "tls.crt": cert, "tls.key": key, "bad-ca.pem": []byte("not pem")} {
		files[n] = filepath.Join(dir, n)
		if err = os.WriteFile(files[n], b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	servers := []kmsplugin.TangServer{
		{URL: "https://unlock.example:8443", CA: files["ca.pem"], ServerCertSHA256: strings.Repeat("ab", 32), Cert: files["tls.crt"], Key: files["tls.key"]},
		{URL: "http://tang.example"},
	}
	cfg := testConfig(t)
	cfg.Tang.Servers = servers
	cfg.BootstrapSigners = api.SignerSet{Threshold: 1, Keys: []api.SignerKey{{ID: "a", Type: api.SignerTypeSSH, Public: "k"}}}
	if err = cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := &recorder{}
	if _, err = build(context.Background(), cfg, slog.New(slog.DiscardHandler), fakeBackends(r, &testTPM{}, nil)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.tang.Servers, servers) {
		t.Fatalf("tang servers %+v, want %+v", r.tang.Servers, servers)
	}

	b := fakeBackends(&recorder{}, &testTPM{}, nil)
	b.tang = newTangSlot
	d, err := build(context.Background(), cfg, slog.New(slog.DiscardHandler), b)
	if err != nil {
		t.Fatal(err)
	}
	if s := d.Slots[api.SlotTypeTang]; s == nil || s.Type() != api.SlotTypeTang {
		t.Fatalf("tang slot with tang.servers: %v", s)
	}

	cfg.Tang.Servers[0].CA = files["bad-ca.pem"]
	var logs strings.Builder
	d, err = build(context.Background(), cfg, slog.New(slog.NewTextHandler(&logs, nil)), b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Slots[api.SlotTypeTang]; ok || !strings.Contains(logs.String(), "unlock.example:8443") {
		t.Fatalf("tangslot did not get the servers: tang registered with a CA file without certificates; log %q", logs.String())
	}
}
