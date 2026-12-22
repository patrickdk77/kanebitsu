package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/klog/v2"

	"github.com/patrickdk77/kanebitsu/nodeagent/source"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

const gcpAudience = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/prov"

var injectedOnlyInTests = map[string]bool{"Clock": true, "AWS": true, "GCP": true, "Azure": true}

func TestSourceConfigSetsEveryField(t *testing.T) {
	args := []string{
		"-node-name=node-a", "-namespace=kanebitsu", "-peer-service=peers", "-peer-port-name=peer",
		"-listen=:9443", "-tls-cert=/c", "-tls-key=/k", "-tls-ca=/ca", "-peer-names=node-x, node-y", "-default-region=eu-west-1",
		"-gcp-audience=" + gcpAudience, "-azure-tenant-id=tenant-1",
		"-allow-ttl=7m", "-check-interval=2m", "-per-pod-allow",
		"-peer-timeout=3s", "-snapshot-timeout=11s", "-start-timeout=31s", "-cloud-timeout=12s",
		"-kubeconfig=/kubeconfig",
	}
	o, err := parseFlags(args, envMap(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	client := fake.NewClientset()
	cfg := o.sourceConfig(log, client)

	v := reflect.ValueOf(cfg)
	for i := 0; i < v.NumField(); i++ {
		name := v.Type().Field(i).Name
		if injectedOnlyInTests[name] {
			if !v.Field(i).IsZero() {
				t.Errorf("%s is set; it should stay nil so the source uses the real client", name)
			}
			continue
		}
		if v.Field(i).IsZero() {
			t.Errorf("source.Config.%s is not set from any flag", name)
		}
	}

	want := source.Config{
		NodeName: "node-a", Namespace: "kanebitsu", PeerService: "peers", PeerPortName: "peer",
		ListenAddr: ":9443", TLSCertFile: "/c", TLSKeyFile: "/k", TLSCAFile: "/ca", PeerNames: []string{"node-x", "node-y"}, DefaultRegion: "eu-west-1",
		GCPAudience: gcpAudience, AzureTenantID: "tenant-1",
		AllowTTL: 7 * time.Minute, CheckInterval: 2 * time.Minute, PerPodAllow: true,
		PeerTimeout: 3 * time.Second, SnapshotTimeout: 11 * time.Second, StartTimeout: 31 * time.Second, CloudTimeout: 12 * time.Second,
		Kubeconfig: "/kubeconfig", Logger: log, KubeClient: client,
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("source config\n got %+v\nwant %+v", cfg, want)
	}
}

func TestDefaults(t *testing.T) {
	o, err := parseFlags(nil, envMap(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cfg := o.sourceConfig(nil, nil)
	want := source.Config{
		PeerService: "kanebitsu-node-peers", ListenAddr: ":8443",
		TLSCertFile: "/etc/kanebitsu-node/tls/tls.crt", TLSKeyFile: "/etc/kanebitsu-node/tls/tls.key", TLSCAFile: "/etc/kanebitsu-node/tls/ca.crt",
		PeerNames: []string{source.DefaultPeerName}, AllowTTL: 5 * time.Minute, CheckInterval: time.Minute,
		PeerTimeout: 2 * time.Second, SnapshotTimeout: 10 * time.Second, StartTimeout: 30 * time.Second, CloudTimeout: 10 * time.Second,
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("default source config\n got %+v\nwant %+v", cfg, want)
	}
	if o.endpoint != "unix:///csi/csi.sock" || o.stateDir != "/var/lib/kanebitsu-node" || o.logLevel != "info" {
		t.Errorf("defaults: endpoint %q state dir %q log level %q", o.endpoint, o.stateDir, o.logLevel)
	}
}

func TestEnvironment(t *testing.T) {
	env := map[string]string{
		"NODE_NAME":                  "node-b",
		"POD_NAMESPACE":              "kanebitsu",
		"AWS_DEFAULT_REGION":         "us-west-2",
		"KANEBITSU_PEER_PORT_NAME":   "peer",
		"KANEBITSU_PEER_NAMES":       "node-a,node-b",
		"KANEBITSU_GCP_AUDIENCE":     gcpAudience,
		"KANEBITSU_AZURE_TENANT_ID":  "tenant-2",
		"KANEBITSU_PEER_TIMEOUT":     "4s",
		"KANEBITSU_SNAPSHOT_TIMEOUT": "15s",
		"KANEBITSU_START_TIMEOUT":    "1m",
		"KANEBITSU_CLOUD_TIMEOUT":    "20s",
	}
	o, err := parseFlags(nil, envMap(env), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cfg := o.sourceConfig(nil, nil)
	if cfg.NodeName != "node-b" || cfg.Namespace != "kanebitsu" || cfg.DefaultRegion != "us-west-2" {
		t.Errorf("downward API and region: %q %q %q", cfg.NodeName, cfg.Namespace, cfg.DefaultRegion)
	}
	if cfg.PeerPortName != "peer" || cfg.GCPAudience != gcpAudience || cfg.AzureTenantID != "tenant-2" {
		t.Errorf("strings from env: %q %q %q", cfg.PeerPortName, cfg.GCPAudience, cfg.AzureTenantID)
	}
	if !reflect.DeepEqual(cfg.PeerNames, []string{"node-a", "node-b"}) {
		t.Errorf("peer names from env: %q", cfg.PeerNames)
	}
	if cfg.PeerTimeout != 4*time.Second || cfg.SnapshotTimeout != 15*time.Second || cfg.StartTimeout != time.Minute || cfg.CloudTimeout != 20*time.Second {
		t.Errorf("timeouts from env: %v %v %v %v", cfg.PeerTimeout, cfg.SnapshotTimeout, cfg.StartTimeout, cfg.CloudTimeout)
	}

	env["AWS_REGION"] = "us-east-2"
	o, err = parseFlags([]string{"-gcp-audience=//flag", "-peer-timeout=5s", "-node-name=node-c"}, envMap(env), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cfg = o.sourceConfig(nil, nil)
	if cfg.GCPAudience != "//flag" || cfg.PeerTimeout != 5*time.Second || cfg.NodeName != "node-c" {
		t.Errorf("flags must win over env: %q %v %q", cfg.GCPAudience, cfg.PeerTimeout, cfg.NodeName)
	}
	if cfg.DefaultRegion != "us-east-2" || cfg.AzureTenantID != "tenant-2" {
		t.Errorf("env not overridden by a flag: region %q tenant %q", cfg.DefaultRegion, cfg.AzureTenantID)
	}
}

func TestBadEnvironmentValue(t *testing.T) {
	var stderr strings.Builder
	_, err := parseFlags(nil, envMap(map[string]string{"KANEBITSU_CLOUD_TIMEOUT": "soon"}), &stderr)
	if err == nil || !strings.Contains(err.Error(), "KANEBITSU_CLOUD_TIMEOUT") {
		t.Fatalf("bad duration in env: %v", err)
	}
	if !strings.Contains(stderr.String(), "KANEBITSU_CLOUD_TIMEOUT") {
		t.Errorf("error not printed: %q", stderr.String())
	}
}

func TestKlogLinesAreJSON(t *testing.T) {
	var buf bytes.Buffer
	newLogger(&buf, slog.LevelInfo)
	t.Cleanup(klog.ClearLogger)
	klog.Warning("Neither --kubeconfig nor --master was specified.")
	klog.Flush()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "Neither --kubeconfig") {
		t.Fatalf("klog output through the agent logger: %q", buf.String())
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("klog line is not JSON: %v: %s", err, lines[0])
	}
}
