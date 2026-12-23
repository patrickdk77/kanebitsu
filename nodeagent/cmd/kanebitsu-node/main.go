package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/klog/v2"

	"github.com/patrickdk77/kanebitsu/nodeagent/driver"
	"github.com/patrickdk77/kanebitsu/nodeagent/fanotify"
	"github.com/patrickdk77/kanebitsu/nodeagent/reload"
	"github.com/patrickdk77/kanebitsu/nodeagent/source"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

type options struct {
	endpoint        string
	nodeName        string
	stateDir        string
	kubeconfig      string
	namespace       string
	peerService     string
	peerPortName    string
	listen          string
	tlsCert         string
	tlsKey          string
	tlsCA           string
	peerNames       string
	region          string
	gcpAudience     string
	azureTenantID   string
	allowTTL        time.Duration
	checkInterval   time.Duration
	perPodAllow     bool
	peerTimeout     time.Duration
	snapshotTimeout time.Duration
	startTimeout    time.Duration
	cloudTimeout    time.Duration
	logLevel        string
	showVersion     bool
}

type envFlag struct {
	flag string
	env  string
}

var envFlags = []envFlag{
	{"peer-port-name", "KANEBITSU_PEER_PORT_NAME"},
	{"peer-names", "KANEBITSU_PEER_NAMES"},
	{"gcp-audience", "KANEBITSU_GCP_AUDIENCE"},
	{"azure-tenant-id", "KANEBITSU_AZURE_TENANT_ID"},
	{"peer-timeout", "KANEBITSU_PEER_TIMEOUT"},
	{"snapshot-timeout", "KANEBITSU_SNAPSHOT_TIMEOUT"},
	{"start-timeout", "KANEBITSU_START_TIMEOUT"},
	{"cloud-timeout", "KANEBITSU_CLOUD_TIMEOUT"},
}

func envOr(getenv func(string) string, name, def string) string {
	if v := getenv(name); v != "" {
		return v
	}
	return def
}

func parseFlags(args []string, getenv func(string) string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("kanebitsu-node", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.endpoint, "endpoint", "unix:///csi/csi.sock", "CSI endpoint (unix socket)")
	fs.StringVar(&o.nodeName, "node-name", getenv("NODE_NAME"), "Kubernetes node name (default $NODE_NAME)")
	fs.StringVar(&o.stateDir, "state-dir", driver.DefaultStateDir, "directory for per-volume state files")
	fs.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig path; empty means in-cluster config")
	fs.StringVar(&o.namespace, "namespace", getenv("POD_NAMESPACE"), "namespace of the agent and its peer service (default $POD_NAMESPACE)")
	fs.StringVar(&o.peerService, "peer-service", "kanebitsu-node-peers", "headless service whose endpoints are the peer agents")
	fs.StringVar(&o.peerPortName, "peer-port-name", "", "name of the peer service port; empty means the first port ($KANEBITSU_PEER_PORT_NAME)")
	fs.StringVar(&o.listen, "listen", ":8443", "peer HTTPS listen address")
	fs.StringVar(&o.tlsCert, "tls-cert", "/etc/kanebitsu-node/tls/tls.crt", "peer TLS certificate")
	fs.StringVar(&o.tlsKey, "tls-key", "/etc/kanebitsu-node/tls/tls.key", "peer TLS key")
	fs.StringVar(&o.tlsCA, "tls-ca", "/etc/kanebitsu-node/tls/ca.crt", "CA that signs every peer certificate")
	fs.StringVar(&o.peerNames, "peer-names", source.DefaultPeerName, "comma-separated common names a peer certificate may carry ($KANEBITSU_PEER_NAMES)")
	fs.StringVar(&o.region, "default-region", envOr(getenv, "AWS_REGION", getenv("AWS_DEFAULT_REGION")), "AWS region for secrets without one")
	fs.StringVar(&o.gcpAudience, "gcp-audience", "", "GCP workload identity provider audience, the same as in the CSIDriver tokenRequests ($KANEBITSU_GCP_AUDIENCE)")
	fs.StringVar(&o.azureTenantID, "azure-tenant-id", "", "Azure tenant for service accounts without the azure.workload.identity/tenant-id annotation ($KANEBITSU_AZURE_TENANT_ID)")
	fs.DurationVar(&o.allowTTL, "allow-ttl", 5*time.Minute, "lifetime of an allow decision")
	fs.DurationVar(&o.checkInterval, "check-interval", time.Minute, "minimum time between cloud checks of one secret")
	fs.BoolVar(&o.perPodAllow, "per-pod-allow", false, "key allow decisions by pod UID as well")
	fs.DurationVar(&o.peerTimeout, "peer-timeout", 2*time.Second, "deadline for one update to one peer ($KANEBITSU_PEER_TIMEOUT)")
	fs.DurationVar(&o.snapshotTimeout, "snapshot-timeout", 10*time.Second, "deadline for one snapshot fetch from a peer ($KANEBITSU_SNAPSHOT_TIMEOUT)")
	fs.DurationVar(&o.startTimeout, "start-timeout", 30*time.Second, "how long start waits for the peer list and a snapshot ($KANEBITSU_START_TIMEOUT)")
	fs.DurationVar(&o.cloudTimeout, "cloud-timeout", 10*time.Second, "deadline for one cloud fetch or check, during a mount or a reload ($KANEBITSU_CLOUD_TIMEOUT)")
	fs.StringVar(&o.logLevel, "log-level", "info", "debug, info, warn or error")
	fs.BoolVar(&o.showVersion, "version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for _, ef := range envFlags {
		v := getenv(ef.env)
		if v == "" || set[ef.flag] {
			continue
		}
		if err := fs.Set(ef.flag, v); err != nil {
			err = fmt.Errorf("bad %s=%q: %w", ef.env, v, err)
			if _, werr := fmt.Fprintln(stderr, err); werr != nil {
				return nil, errors.Join(err, werr)
			}
			return nil, err
		}
	}
	return o, nil
}

func (o *options) sourceConfig(log *slog.Logger, client kubernetes.Interface) source.Config {
	return source.Config{
		NodeName:        o.nodeName,
		Namespace:       o.namespace,
		PeerService:     o.peerService,
		ListenAddr:      o.listen,
		TLSCertFile:     o.tlsCert,
		TLSKeyFile:      o.tlsKey,
		TLSCAFile:       o.tlsCA,
		PeerNames:       splitNames(o.peerNames),
		DefaultRegion:   o.region,
		AllowTTL:        o.allowTTL,
		CheckInterval:   o.checkInterval,
		PerPodAllow:     o.perPodAllow,
		Kubeconfig:      o.kubeconfig,
		GCPAudience:     o.gcpAudience,
		AzureTenantID:   o.azureTenantID,
		PeerPortName:    o.peerPortName,
		PeerTimeout:     o.peerTimeout,
		SnapshotTimeout: o.snapshotTimeout,
		StartTimeout:    o.startTimeout,
		CloudTimeout:    o.cloudTimeout,
		Logger:          log,
		KubeClient:      client,
	}
}

func splitNames(s string) []string {
	var names []string
	for _, n := range strings.Split(s, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	return names
}

func newLogger(w io.Writer, level slog.Level) *slog.Logger {
	log := slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
	klog.SetSlogLogger(log)
	return log
}

func run(args []string) int {
	o, err := parseFlags(args, os.Getenv, os.Stderr)
	if err != nil {
		return 2
	}
	if o.showVersion {
		fmt.Println(version)
		return 0
	}

	var level slog.Level
	if err = level.UnmarshalText([]byte(strings.ToLower(o.logLevel))); err != nil {
		fmt.Fprintf(os.Stderr, "bad -log-level: %v\n", err)
		return 2
	}
	log := newLogger(os.Stderr, level)
	if o.nodeName == "" {
		log.Error("-node-name or NODE_NAME is required")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var restCfg *rest.Config
	if o.kubeconfig == "" {
		restCfg, err = rest.InClusterConfig()
	} else {
		restCfg, err = clientcmd.BuildConfigFromFlags("", o.kubeconfig)
	}
	if err != nil {
		log.Error("kubernetes client config", "err", err)
		return 1
	}
	client, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		log.Error("kubernetes client", "err", err)
		return 1
	}

	src, err := source.New(ctx, o.sourceConfig(log, client))
	if err != nil {
		log.Error("secret source", "err", err)
		return 1
	}

	notifier, err := fanotify.New(log)
	if err != nil {
		log.Error("fanotify", "err", err)
		return 1
	}
	defer func() {
		if cerr := notifier.Close(); cerr != nil {
			log.Error("close fanotify", "err", cerr)
		}
	}()

	engine := reload.New(src, reload.SystemClock{}, log)
	d := driver.New(driver.Config{NodeID: o.nodeName, StateDir: o.stateDir, Version: version},
		src, engine, driver.TmpfsMounter{}, notifier, driver.KubeServiceAccounts{Client: client}, log)

	errc := make(chan error, 2)
	go func() { errc <- fmt.Errorf("fanotify loop: %w", notifier.Run(d.HandleEvent)) }()

	if err = d.Restore(); err != nil {
		log.Error("restore volume state", "err", err)
		return 1
	}

	lis, err := driver.Listen(ctx, o.endpoint)
	if err != nil {
		log.Error("listen", "endpoint", o.endpoint, "err", err)
		return 1
	}
	srv := driver.NewServer(d, log)
	go func() { errc <- fmt.Errorf("grpc: %w", srv.Serve(lis)) }()
	log.Info("kanebitsu-node started", "version", version, "node", o.nodeName, "endpoint", o.endpoint)

	code := 0
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errc:
		log.Error("stopped", "err", err)
		code = 1
	}
	stopped := make(chan struct{})
	go func() { srv.GracefulStop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		srv.Stop()
	}
	return code
}
