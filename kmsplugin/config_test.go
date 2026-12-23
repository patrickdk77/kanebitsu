package kmsplugin

import (
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/patrickdk77/kanebitsu/api"
)

func TestSampleConfigParses(t *testing.T) {
	c, err := LoadConfig("../deploy/kms/kms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Cluster != "prod-east" || c.Node != "m1" || c.PeerListen != ":7443" || len(c.Peers) != 2 {
		t.Fatalf("sample: %+v", c)
	}
	if c.TPM.NVIndex != 0x01805357 || !slices.Equal(c.TPM.PCRs, []int{7}) || c.Tang.Wait.Duration != 11*time.Minute {
		t.Fatalf("sample tpm %+v tang %+v", c.TPM, c.Tang)
	}
	if c.BootstrapSigners.Threshold != 2 || c.BootstrapSigners.Keys[0].Type != api.SignerTypeMLDSA || c.BootstrapSigners.Keys[2].KeyARN == "" {
		t.Fatalf("sample signers %+v", c.BootstrapSigners)
	}
	for _, k := range c.BootstrapSigners.Keys {
		if k.Alg == "" {
			t.Fatalf("sample signer %s has no alg", k.ID)
		}
	}
	if c.GCPKMS != nil || c.AzureKV != nil {
		t.Fatal("sample turns on a cloud section that is commented out")
	}
}

func TestConfigDefaults(t *testing.T) {
	c, err := ParseConfig([]byte(`
cluster: c1
node: m1
bootstrapSigners:
  threshold: 1
  keys: [{id: a, type: ssh, public: "ssh-ed25519 AAAA a"}]
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.StateDir != "/var/lib/kanebitsu" || c.KMSSocket != "/var/run/kmsplugin/kanebitsu.sock" || c.AdminSocket != "/run/kanebitsu/admin.sock" {
		t.Fatalf("paths: %+v", c)
	}
	if !slices.Equal(c.KMSAllowUIDs, []uint32{0}) || !slices.Equal(c.UnlockOrder, DefaultUnlockOrder) {
		t.Fatalf("allow %v order %v", c.KMSAllowUIDs, c.UnlockOrder)
	}
	if c.TPM.Device != "/dev/tpmrm0" || c.GenerationStore != GenerationStoreFile || c.GCPKMS != nil || c.AzureKV != nil {
		t.Fatalf("tpm %+v store %s", c.TPM, c.GenerationStore)
	}

	c, err = ParseConfig([]byte(`
cluster: c1
node: m1
unlockOrder: [tpm, gcpkms, azurekv]
gcpkms: {}
azurekv: {clientId: x}
bootstrapSigners: {threshold: 1, keys: [{id: a, type: mldsa, public: QUJD}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.GCPKMS == nil || c.AzureKV == nil || c.AzureKV.ClientID != "x" {
		t.Fatalf("cloud sections %+v %+v", c.GCPKMS, c.AzureKV)
	}
}

func TestConfigValidation(t *testing.T) {
	base := "cluster: c1\nnode: m1\nbootstrapSigners: {threshold: 1, keys: [{id: a, type: ssh, public: k}]}\n"
	cases := map[string]string{
		"unknown field":             base + "kmsSocet: /x\n",
		"no cluster":                "node: m1\nbootstrapSigners: {threshold: 1, keys: [{id: a, type: ssh, public: k}]}\n",
		"unknown slot type":         base + "unlockOrder: [tpm, yubikey]\n",
		"duplicate slot type":       base + "unlockOrder: [tpm, tpm]\n",
		"tpm-nv without index":      base + "generationStore: tpm-nv\n",
		"bad generation store":      base + "generationStore: etcd\n",
		"peers without tls":         base + "peers: [https://m2.example:7443]\n",
		"empty allow list":          base + "kmsAllowUIDs: []\n",
		"signer threshold":          "cluster: c1\nnode: m1\nbootstrapSigners: {threshold: 2, keys: [{id: a, type: ssh, public: k}]}\n",
		"signer type":               "cluster: c1\nnode: m1\nbootstrapSigners: {threshold: 1, keys: [{id: a, type: gpg, public: k}]}\n",
		"no signers":                "cluster: c1\nnode: m1\n",
		"tang wait is not a string": base + "tang: {wait: 600}\n",
	}
	for name, y := range cases {
		if _, err := ParseConfig([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := ParseConfig([]byte(base + "generationStore: tpm-nv\ntpm: {nvIndex: 0x01805357}\nkmsAllowUIDs: [0, 1001]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if kmsSocketMode(c.KMSAllowUIDs) != 0o666 || kmsSocketMode([]uint32{0}) != 0o600 {
		t.Fatal("kms socket mode does not follow the allow list")
	}
}

const hardenChildEnv = "KANEBITSU_TEST_HARDEN_CHILD"

func TestHardenTurnsOffDumpable(t *testing.T) {
	if os.Getenv(hardenChildEnv) == "1" {
		var logs syncBuffer
		Harden(slog.New(slog.NewTextHandler(&logs, nil)))
		d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if d != 0 {
			t.Fatalf("dumpable is %d after Harden", d)
		}
		if strings.Contains(logs.String(), "PR_SET_DUMPABLE") {
			t.Fatalf("prctl failed: %s", logs.String())
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHardenTurnsOffDumpable$", "-test.count=1", "-test.v") //nolint:gosec // re-runs the test binary as a child to check PR_SET_DUMPABLE
	cmd.Env = append(os.Environ(), hardenChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestHardenTurnsOffDumpable") {
		t.Fatalf("hardened child: %v\n%s", err, out)
	}
	if d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || d == 0 {
		t.Fatalf("the test process itself is not dumpable: %d %v", d, err)
	}
}

func TestTangServers(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"ca.pem", "tls.crt", "tls.key"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := "cluster: c1\nnode: m1\nbootstrapSigners: {threshold: 1, keys: [{id: a, type: ssh, public: k}]}\n"
	pin := strings.Repeat("0a", 32)
	f := func(n string) string { return filepath.Join(dir, n) }
	server := func(fields string) string { return base + "tang:\n  servers:\n    - {" + fields + "}\n" }

	var pairs []string
	for i := 0; i < len(pin); i += 2 {
		pairs = append(pairs, strings.ToUpper(pin[i:i+2]))
	}
	openssl := strings.Join(pairs, ":")
	c, err := ParseConfig([]byte(base + "tang:\n  servers:\n" +
		"    - {url: \"https://unlock.example:8443/\", ca: " + f("ca.pem") + ", serverCertSHA256: \"" + openssl + "\", cert: " + f("tls.crt") + ", key: " + f("tls.key") + "}\n" +
		"    - {url: \"https://unlock.example\"}\n" +
		"    - {url: \"http://unlock.example\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := c.Tang.Servers
	if len(got) != 3 || got[0].ServerCertSHA256 != pin || got[0].Cert != f("tls.crt") || got[0].CA != f("ca.pem") {
		t.Fatalf("servers %+v", got)
	}
	for name, form := range map[string]string{
		"openssl output": "sha256 Fingerprint=" + openssl,
		"spaces":         strings.Join(pairs, " "),
		"plain upper":    strings.ToUpper(pin),
	} {
		c, err := ParseConfig([]byte(server(`url: "https://unlock.example", serverCertSHA256: "` + form + `"`)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := c.Tang.Servers[0].ServerCertSHA256; got != pin {
			t.Fatalf("%s: pin %q, want %q", name, got, pin)
		}
	}

	cases := map[string]string{
		"pin too short":          server(`url: "https://a.example", serverCertSHA256: "` + pin[:62] + `"`),
		"pin not hex":            server(`url: "https://a.example", serverCertSHA256: "` + strings.Repeat("zz", 32) + `"`),
		"cert without key":       server(`url: "https://a.example", cert: ` + f("tls.crt")),
		"key without cert":       server(`url: "https://a.example", key: ` + f("tls.key")),
		"missing ca file":        server(`url: "https://a.example", ca: ` + f("nope.pem")),
		"missing key file":       server(`url: "https://a.example", cert: ` + f("tls.crt") + `, key: ` + f("nope.key")),
		"ca is a directory":      server(`url: "https://a.example", ca: ` + dir),
		"tls settings on http":   server(`url: "http://a.example", ca: ` + f("ca.pem")),
		"no host":                server(`url: "https:///x"`),
		"other scheme":           server(`url: "ftp://a.example"`),
		"query in url":           server(`url: "https://a.example/?thp=abc"`),
		"same server twice":      base + "tang:\n  servers:\n    - {url: \"https://A.example\"}\n    - {url: \"https://a.example:443/tang\"}\n",
		"unknown server setting": server(`url: "https://a.example", caFile: ` + f("ca.pem")),
	}
	for name, y := range cases {
		if _, err := ParseConfig([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "tang.servers[") && name != "unknown server setting" {
			t.Errorf("%s: error does not name the entry: %v", name, err)
		}
	}
}

func TestNewRefusesABootstrapSetThatCannotVerify(t *testing.T) {
	f := newWorld().keyring("m1")
	cfg := &Config{Cluster: testCluster, Node: "m1", StateDir: t.TempDir(),
		BootstrapSigners: api.SignerSet{Threshold: 1, Keys: []api.SignerKey{{ID: "alice", Type: api.SignerTypeMLDSA, Public: "QUJD"}}}}
	cfg.SetDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	_, err := New(Options{Config: cfg, Keyring: f, Generations: &memGen{}})
	if err == nil || !strings.Contains(err.Error(), `bootstrapSigners: signer alice: unsupported mldsa signing algorithm ""`) {
		t.Fatalf("New with an mldsa signer without alg: %v", err)
	}
}
