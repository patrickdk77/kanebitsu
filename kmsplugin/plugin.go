package kmsplugin

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/kmsplugin/peercred"
)

type Options struct {
	Config      *Config
	Keyring     Keyring
	Node        NodeInfoSource
	Generations api.GenerationStore
	Logger      *slog.Logger
	Relay       Relay
}

type Plugin struct {
	cfg   *Config
	kr    Keyring
	node  NodeInfoSource
	gens  api.GenerationStore
	log   *slog.Logger
	relay Relay

	adminUIDs   []uint32
	peerClient  *http.Client
	retryBase   time.Duration
	retryMax    time.Duration
	retryFor    time.Duration
	pullTimeout time.Duration
	now         func() time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	chainMu   sync.Mutex
	proposeMu sync.Mutex

	mu      sync.RWMutex
	chain   []api.SignedRecord
	record  *api.Record
	keys    map[string]*keyState
	active  string
	fwdGen  map[string]int
	changed chan struct{}

	srvMu  sync.Mutex
	closed bool
	https  []*http.Server
	grpcs  []*grpc.Server
}

func New(o Options) (*Plugin, error) {
	if o.Config == nil || o.Keyring == nil || o.Generations == nil {
		return nil, errors.New("kmsplugin: Config, Keyring and Generations are required")
	}
	if err := o.Keyring.ValidateSignerSet(o.Config.BootstrapSigners); err != nil {
		return nil, fmt.Errorf("bootstrapSigners: %w", err)
	}
	log := o.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	uids, err := adminSocketUIDs()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Plugin{
		cfg:         o.Config,
		kr:          o.Keyring,
		node:        o.Node,
		gens:        o.Generations,
		log:         log,
		relay:       o.Relay,
		adminUIDs:   uids,
		retryBase:   time.Second,
		retryMax:    30 * time.Second,
		retryFor:    10 * time.Minute,
		pullTimeout: 10 * time.Second,
		now:         time.Now,
		ctx:         ctx,
		cancel:      cancel,
		keys:        map[string]*keyState{},
		fwdGen:      map[string]int{},
		changed:     make(chan struct{}),
	}
	if t := o.Config.TLS; t.Cert != "" && t.Key != "" && t.CA != "" {
		tc, err := ClientTLSConfig(t)
		if err != nil {
			cancel()
			return nil, err
		}
		p.peerClient = &http.Client{
			Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true},
			Timeout:   30 * time.Second,
		}
	}
	return p, nil
}

// Init loads the stored chain, pulls the peers' chains, adopts the longest
// one that extends the stored chain and verifies, and starts unlocking.
func (p *Plugin) Init(ctx context.Context) error {
	if err := os.MkdirAll(p.cfg.StateDir, 0o700); err != nil {
		return err
	}
	stored, err := p.loadChain()
	if err != nil {
		return err
	}
	p.chainMu.Lock()
	defer p.chainMu.Unlock()
	chain, rec := p.adoptAtStart(ctx, stored)
	p.mu.Lock()
	p.chain = chain
	p.record = rec
	toWipe := p.reconcileLocked()
	p.mu.Unlock()
	wipeAll(toWipe)
	return nil
}

func (p *Plugin) Run(ctx context.Context) error {
	defer p.Close()
	if err := p.Init(ctx); err != nil {
		return err
	}
	errc := make(chan error, 3)

	kmsLn, err := peercred.ListenUnix(p.cfg.KMSSocket, kmsSocketMode(p.cfg.KMSAllowUIDs), 0o755)
	if err != nil {
		return fmt.Errorf("kms socket: %w", err)
	}
	go func() {
		errc <- fmt.Errorf("kms server: %w", p.ServeKMS(peercred.Wrap(kmsLn, p.cfg.KMSAllowUIDs, p.log)))
	}()

	adminLn, err := peercred.ListenUnix(p.cfg.AdminSocket, 0o600, 0o700)
	if err != nil {
		return fmt.Errorf("admin socket: %w", err)
	}
	go func() {
		errc <- fmt.Errorf("admin socket server: %w", p.ServeAdmin(peercred.Wrap(adminLn, p.adminUIDs, p.log), true))
	}()

	if p.cfg.PeerListen != "" {
		tc, err := ServerTLSConfig(p.cfg.TLS)
		if err != nil {
			return err
		}
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", p.cfg.PeerListen)
		if err != nil {
			return fmt.Errorf("peer listener: %w", err)
		}
		go func() {
			errc <- fmt.Errorf("peer server: %w", p.ServeAdmin(tls.NewListener(ln, tc), false))
		}()
	}
	p.log.Info("serving", "kmsSocket", p.cfg.KMSSocket, "adminSocket", p.cfg.AdminSocket, "peerListen", p.cfg.PeerListen)

	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		return err
	}
}

// Close stops the servers and background work and wipes every key.
func (p *Plugin) Close() {
	p.srvMu.Lock()
	if p.closed {
		p.srvMu.Unlock()
		return
	}
	p.closed = true
	grpcs, https := p.grpcs, p.https
	p.srvMu.Unlock()

	p.cancel()
	for _, s := range grpcs {
		s.Stop()
	}
	for _, s := range https {
		if err := s.Close(); err != nil {
			p.log.Warn("close admin server", "error", err)
		}
	}
	p.wg.Wait()

	p.mu.Lock()
	var toWipe []*loadedKey
	for id, ks := range p.keys {
		toWipe = append(toWipe, p.forgetLocked(ks)...)
		delete(p.keys, id)
	}
	p.active = ""
	p.bumpLocked()
	p.mu.Unlock()
	wipeAll(toWipe)
}

func (p *Plugin) trackHTTP(s *http.Server) bool {
	p.srvMu.Lock()
	defer p.srvMu.Unlock()
	if p.closed {
		return false
	}
	p.https = append(p.https, s)
	return true
}

func (p *Plugin) trackGRPC(s *grpc.Server) bool {
	p.srvMu.Lock()
	defer p.srvMu.Unlock()
	if p.closed {
		return false
	}
	p.grpcs = append(p.grpcs, s)
	return true
}

func (p *Plugin) goBackground(fn func()) bool {
	p.srvMu.Lock()
	defer p.srvMu.Unlock()
	if p.closed {
		return false
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		fn()
	}()
	return true
}

func (p *Plugin) bumpLocked() {
	close(p.changed)
	p.changed = make(chan struct{})
}

// adminSocketUIDs is root plus the plugin's own user. The socket file is
// 0600 and owned by that user, so nobody else can connect anyway, and a
// plugin running unprivileged (as in the end-to-end tests) stays reachable.
// Under systemd the plugin runs as root and this is UID 0 alone.
func adminSocketUIDs() ([]uint32, error) {
	uids := []uint32{0}
	euid := os.Geteuid()
	if euid < 0 || euid > math.MaxUint32 {
		return nil, fmt.Errorf("kmsplugin: effective uid %d is out of range", euid)
	}
	if euid != 0 {
		uids = append(uids, uint32(euid))
	}
	return uids, nil
}

func kmsSocketMode(uids []uint32) os.FileMode {
	for _, u := range uids {
		if u != 0 {
			return 0o666
		}
	}
	return 0o600
}

// Harden locks the process memory and turns off core dumps and ptrace by
// other users. A failed mlockall is logged and ignored.
func Harden(log *slog.Logger) {
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
		log.Warn("mlockall failed, key material may be swapped out", "error", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		log.Warn("prctl PR_SET_DUMPABLE failed", "error", err)
	}
}
