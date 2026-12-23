package source

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"k8s.io/client-go/kubernetes"

	"github.com/patrickdk77/kanebitsu/api"
)

type Config struct {
	NodeName      string
	Namespace     string
	PeerService   string
	ListenAddr    string
	TLSCertFile   string
	TLSKeyFile    string
	TLSCAFile     string
	PeerNames     []string
	DefaultRegion string
	AllowTTL      time.Duration
	CheckInterval time.Duration
	PerPodAllow   bool
	Kubeconfig    string

	GCPAudience   string
	AzureTenantID string

	PeerPortName    string
	PeerTimeout     time.Duration
	SnapshotTimeout time.Duration
	StartTimeout    time.Duration
	CloudTimeout    time.Duration

	Logger     *slog.Logger
	Clock      Clock
	AWS        AWS
	GCP        GCP
	Azure      Azure
	KubeClient kubernetes.Interface
}

const DefaultPeerName = "kanebitsu-node"

type Clock interface {
	Now() time.Time
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

type flight struct {
	done    chan struct{}
	waiters int
	by      decisionKey
	value   []byte
	changed bool
	err     error
}

type fetchFlight struct {
	done    chan struct{}
	waiters int
	fetched []byte
	newest  []byte
	err     error
}

type Agent struct {
	cfg       Config
	log       *slog.Logger
	clock     Clock
	providers map[string]Provider

	mu        sync.Mutex
	entries   map[Ref]*Entry
	used      map[Ref]time.Time
	decisions map[decisionKey]time.Time
	flights   map[Ref]*flight
	fetches   map[decisionKey]*fetchFlight
	lastSweep time.Time

	credMu     sync.Mutex
	creds      map[credKey]Credential
	credFlight singleflight.Group

	peers     *peerSet
	serverTLS *tls.Config
	client    *http.Client
	srv       *http.Server
	listener  net.Listener

	ctx       context.Context
	cancel    context.CancelFunc
	bg        sync.WaitGroup
	sending   sync.WaitGroup
	closeOnce sync.Once
}

var lockMemory = mlockall

func New(ctx context.Context, cfg Config) (api.SecretSource, error) {
	a, err := NewAgent(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return a, nil
}

// NewAgent builds the agent and starts its peer server and EndpointSlice
// watch. ctx bounds the agent's lifetime: canceling it stops both.
func NewAgent(ctx context.Context, cfg Config) (*Agent, error) {
	a, err := newAgent(cfg)
	if err != nil {
		return nil, err
	}
	if err := lockMemory(); err != nil {
		a.log.Warn("mlockall failed, secret values may be swapped to disk", "err", err)
	}
	if err := a.start(ctx); err != nil {
		return nil, errors.Join(err, a.Close())
	}
	return a, nil
}

func newAgent(cfg Config) (*Agent, error) {
	if cfg.AllowTTL <= 0 {
		cfg.AllowTTL = 5 * time.Minute
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = time.Minute
	}
	if cfg.PeerTimeout <= 0 {
		cfg.PeerTimeout = 2 * time.Second
	}
	if cfg.SnapshotTimeout <= 0 {
		cfg.SnapshotTimeout = 10 * time.Second
	}
	if cfg.StartTimeout <= 0 {
		cfg.StartTimeout = 30 * time.Second
	}
	if cfg.CloudTimeout <= 0 {
		cfg.CloudTimeout = 10 * time.Second
	}
	if len(cfg.PeerNames) == 0 {
		cfg.PeerNames = []string{DefaultPeerName}
	}
	if cfg.PeerService != "" && cfg.Namespace == "" {
		return nil, errors.New("source: Namespace is required with PeerService")
	}
	a := &Agent{
		cfg:       cfg,
		log:       cfg.Logger,
		clock:     cfg.Clock,
		entries:   map[Ref]*Entry{},
		used:      map[Ref]time.Time{},
		decisions: map[decisionKey]time.Time{},
		flights:   map[Ref]*flight{},
		fetches:   map[decisionKey]*fetchFlight{},
		creds:     map[credKey]Credential{},
		peers:     newPeerSet(cfg.NodeName),
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	if a.clock == nil {
		a.clock = realClock{}
	}
	if cfg.AWS == nil {
		s, err := newSDKAWS(context.Background(), nil)
		if err != nil {
			return nil, fmt.Errorf("source: aws config: %w", err)
		}
		cfg.AWS = s
	}
	if cfg.GCP == nil {
		cfg.GCP = newSDKGCP(nil)
	}
	if cfg.Azure == nil {
		cfg.Azure = newSDKAzure(nil)
	}
	a.providers = map[string]Provider{
		api.ProviderAWS:   &awsProvider{api: cfg.AWS, defaultRegion: cfg.DefaultRegion, clock: a.clock},
		api.ProviderGCP:   &gcpProvider{api: cfg.GCP, audience: cfg.GCPAudience},
		api.ProviderAzure: &azureProvider{api: cfg.Azure, defaultTenant: cfg.AzureTenantID},
	}
	if cfg.PeerService != "" || cfg.ListenAddr != "" {
		server, client, err := loadTLS(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.TLSCAFile, cfg.PeerNames)
		if err != nil {
			return nil, err
		}
		a.serverTLS = server
		a.client = newPeerClient(client)
	}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	return a, nil
}

func (a *Agent) start(ctx context.Context) error {
	stop := context.AfterFunc(ctx, a.cancel)
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		<-a.ctx.Done()
		stop()
		if a.srv != nil {
			if err := a.srv.Close(); err != nil {
				a.log.Warn("close peer server", "err", err)
			}
		}
	}()
	if a.cfg.ListenAddr != "" {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", a.cfg.ListenAddr)
		if err != nil {
			return fmt.Errorf("source: listen %s: %w", a.cfg.ListenAddr, err)
		}
		a.listener = ln
		a.srv = &http.Server{
			Handler:           a.Handler(),
			TLSConfig:         a.serverTLS,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       2 * time.Minute,
			ErrorLog:          slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
		}
		a.bg.Add(1)
		go func() {
			defer a.bg.Done()
			if err := a.srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.log.Error("peer server stopped", "err", err)
			}
		}()
	}
	if a.cfg.PeerService == "" {
		return nil
	}
	synced, err := a.startDiscovery()
	if err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(a.ctx, a.cfg.StartTimeout)
	defer cancel()
	if !waitSynced(sctx, synced) {
		a.log.Warn("endpointslice cache did not sync, starting without peers", "service", a.cfg.PeerService, "namespace", a.cfg.Namespace)
		return nil
	}
	a.copySnapshot(sctx)
	return nil
}

// Addr returns the peer listener's address, or nil when ListenAddr is empty.
func (a *Agent) Addr() net.Addr {
	if a.listener == nil {
		return nil
	}
	return a.listener.Addr()
}

func (a *Agent) Close() error {
	a.closeOnce.Do(func() {
		a.cancel()
		a.bg.Wait()
		a.sending.Wait()
	})
	return nil
}

func (a *Agent) resolve(pod api.PodIdentity, ref api.SecretRef) (Provider, Ref, error) {
	p, err := a.provider(ref.Provider)
	if err != nil {
		return nil, Ref{}, err
	}
	k, err := p.Resolve(ref)
	if err != nil {
		return nil, Ref{}, err
	}
	if ap, ok := p.(accountProvider); ok {
		if k.Account, err = ap.account(pod, k); err != nil {
			return nil, Ref{}, err
		}
	}
	return p, k, nil
}

func (a *Agent) decisionKey(pod api.PodIdentity, k Ref, principal string) decisionKey {
	d := decisionKey{
		Provider:       k.Provider,
		Namespace:      pod.Namespace,
		ServiceAccount: pod.ServiceAccount,
		Principal:      principal,
		Region:         k.Region,
		ID:             k.ID,
	}
	if a.cfg.PerPodAllow {
		d.PodUID = pod.UID
	}
	return d
}

func (a *Agent) Mount(ctx context.Context, pod api.PodIdentity, ref api.SecretRef) ([]byte, error) {
	p, k, err := a.resolve(pod, ref)
	if err != nil {
		return nil, err
	}
	principal, err := p.Principal(pod)
	if err != nil {
		return nil, err
	}
	dk := a.decisionKey(pod, k, principal)
	a.mu.Lock()
	now := a.clock.Now()
	if a.decisionLiveLocked(dk, now) {
		if e := a.entries[k]; e != nil && e.hasValue() {
			a.used[k] = now
			v := bytes.Clone(e.Value)
			a.mu.Unlock()
			return nonNil(v), nil
		}
	}
	f := a.joinFetchLocked(p, k, pod, dk, "fetched secret for mount")
	a.mu.Unlock()

	v, _, err := a.waitFetch(ctx, f)
	return v, err
}

func (a *Agent) joinFetchLocked(p Provider, k Ref, pod api.PodIdentity, dk decisionKey, msg string) *fetchFlight {
	f := a.fetches[dk]
	if f == nil {
		f = &fetchFlight{done: make(chan struct{})}
		a.fetches[dk] = f
		a.bg.Add(1)
		go a.runFetch(f, p, k, pod, dk, msg)
	}
	f.waiters++
	return f
}

func (a *Agent) runFetch(f *fetchFlight, p Provider, k Ref, pod api.PodIdentity, dk decisionKey, msg string) {
	defer a.bg.Done()
	defer func() {
		if r := recover(); r != nil {
			f.err = fmt.Errorf("source: panic fetching %s %s: %v", k.Provider, k.ID, r)
		}
		a.mu.Lock()
		delete(a.fetches, dk)
		a.mu.Unlock()
		close(f.done)
	}()
	ctx, cancel := context.WithTimeout(a.ctx, a.cfg.CloudTimeout)
	defer cancel()
	f.fetched, f.newest, f.err = a.fetchAs(ctx, p, k, pod, dk, msg)
}

func (a *Agent) waitFetch(ctx context.Context, f *fetchFlight) (fetched, newest []byte, err error) {
	select {
	case <-f.done:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	if f.err != nil {
		return nil, nil, f.err
	}
	return nonNil(bytes.Clone(f.fetched)), nonNil(bytes.Clone(f.newest)), nil
}

// fetchAs reads the secret as the pod, records the pod's allow decision,
// merges and broadcasts both. It returns the fetched value and the map's value
// after the merge.
func (a *Agent) fetchAs(ctx context.Context, p Provider, k Ref, pod api.PodIdentity, dk decisionKey, msg string) (fetched, newest []byte, err error) {
	cred, err := a.credentials(ctx, p, pod, k)
	if err != nil {
		return nil, nil, err
	}
	at := a.clock.Now()
	sv, err := p.Fetch(ctx, cred, k)
	if err != nil {
		return nil, nil, fmt.Errorf("%s fetch %s as %s/%s: %w", k.Provider, k.ID, pod.Namespace, pod.Name, err)
	}
	a.mu.Lock()
	pending := false
	if e := a.entries[k]; e != nil {
		pending = e.Pending
	}
	u := Update{
		Entries: []Entry{{
			Provider:    k.Provider,
			Region:      k.Region,
			Account:     k.Account,
			ID:          k.ID,
			Value:       sv.Value,
			VersionID:   sv.VersionID,
			ObservedAt:  at,
			ConfirmedAt: at,
			Pending:     pending,
		}},
		Decisions: []Decision{dk.decision(at)},
	}
	a.applyLocked(u)
	newest = bytes.Clone(a.entries[k].Value)
	a.mu.Unlock()
	a.log.Info(msg, "provider", k.Provider, "secret", k.ID, "region", k.Region, "version", sv.VersionID, "pod", pod.Namespace+"/"+pod.Name)
	a.broadcast(u)
	return nonNil(bytes.Clone(sv.Value)), nonNil(newest), nil
}

func (a *Agent) Reload(ctx context.Context, pod api.PodIdentity, ref api.SecretRef, current []byte, attempt int, previousRead time.Time) ([]byte, error) {
	p, k, err := a.resolve(pod, ref)
	if err != nil {
		return nil, err
	}
	if p.Pinned(k) {
		return current, nil
	}
	principal, perr := p.Principal(pod)
	var dk decisionKey
	if perr == nil {
		dk = a.decisionKey(pod, k, principal)
	}
	checked := false
	for {
		now := a.clock.Now()
		a.mu.Lock()
		e := a.entries[k]
		if e != nil {
			a.used[k] = now
		}
		if e != nil && e.hasValue() && !bytes.Equal(e.Value, current) {
			if perr != nil {
				a.mu.Unlock()
				return nil, perr
			}
			if a.decisionLiveLocked(dk, now) {
				v := bytes.Clone(e.Value)
				a.mu.Unlock()
				return nonNil(v), nil
			}
			f := a.joinFetchLocked(p, k, pod, dk, "fetched secret to prove access before serving a peer value")
			a.mu.Unlock()
			_, v, err := a.waitFetch(ctx, f)
			return v, err
		}
		if checked || attempt <= 1 {
			a.mu.Unlock()
			return current, nil
		}
		if e != nil && e.ConfirmedAt.After(previousRead) {
			a.mu.Unlock()
			return current, nil
		}
		if e != nil && e.LimitUntil.After(now) && !e.Pending {
			a.mu.Unlock()
			return current, nil
		}
		if perr != nil {
			a.mu.Unlock()
			return nil, perr
		}
		f := a.flights[k]
		if f == nil {
			f = &flight{done: make(chan struct{}), by: dk}
			a.flights[k] = f
			a.bg.Add(1)
			go a.runCheck(f, p, k, pod)
		}
		f.waiters++
		a.mu.Unlock()

		select {
		case <-f.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if f.err == nil && !f.changed {
			checked = true
			continue
		}
		if f.err != nil && f.by == dk {
			return nil, f.err
		}
		a.mu.Lock()
		if a.decisionLiveLocked(dk, a.clock.Now()) {
			a.mu.Unlock()
			if f.err != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				continue
			}
			return nonNil(bytes.Clone(f.value)), nil
		}
		pf := a.joinFetchLocked(p, k, pod, dk, "fetched secret to prove access after another identity's version check")
		a.mu.Unlock()
		_, v, err := a.waitFetch(ctx, pf)
		return v, err
	}
}

func (a *Agent) runCheck(f *flight, p Provider, k Ref, pod api.PodIdentity) {
	defer a.bg.Done()
	defer func() {
		if r := recover(); r != nil {
			f.err = fmt.Errorf("source: panic checking %s %s: %v", k.Provider, k.ID, r)
		}
		a.mu.Lock()
		delete(a.flights, k)
		a.mu.Unlock()
		close(f.done)
	}()
	ctx, cancel := context.WithTimeout(a.ctx, a.cfg.CloudTimeout)
	defer cancel()
	f.value, f.changed, f.err = a.check(ctx, p, k, pod)
}

func (a *Agent) check(ctx context.Context, p Provider, k Ref, pod api.PodIdentity) ([]byte, bool, error) {
	cred, err := a.credentials(ctx, p, pod, k)
	if err != nil {
		return nil, false, err
	}
	now := a.clock.Now()
	latest, err := p.Latest(ctx, cred, k)
	if err != nil {
		return nil, false, fmt.Errorf("%s version check %s as %s/%s: %w", k.Provider, k.ID, pod.Namespace, pod.Name, err)
	}

	a.mu.Lock()
	known := ""
	if e := a.entries[k]; e != nil && e.hasValue() {
		known = e.VersionID
	}
	a.mu.Unlock()

	if latest.VersionID != known {
		var sv SecretValue
		if latest.Value != nil {
			sv = *latest.Value
		} else if sv, err = p.Fetch(ctx, cred, k); err != nil {
			return nil, false, fmt.Errorf("%s fetch %s as %s/%s: %w", k.Provider, k.ID, pod.Namespace, pod.Name, err)
		}
		u := Update{
			Entries: []Entry{{
				Provider:    k.Provider,
				Region:      k.Region,
				Account:     k.Account,
				ID:          k.ID,
				Value:       sv.Value,
				VersionID:   sv.VersionID,
				ObservedAt:  now,
				ConfirmedAt: now,
				Pending:     false,
				LimitUntil:  now.Add(a.cfg.CheckInterval),
			}},
		}
		if principal, err := p.Principal(pod); err == nil {
			u.Decisions = []Decision{a.decisionKey(pod, k, principal).decision(now)}
		}
		a.apply(u)
		a.log.Info("secret version changed", "provider", k.Provider, "secret", k.ID, "region", k.Region, "old", known, "new", sv.VersionID)
		a.broadcast(u)
		return bytes.Clone(sv.Value), true, nil
	}

	c := Confirmation{Provider: k.Provider, Region: k.Region, Account: k.Account, ID: k.ID, ConfirmedAt: now}
	if latest.Pending {
		c.Pending = true
	} else {
		c.LimitUntil = now.Add(a.cfg.CheckInterval)
	}
	u := Update{Confirmations: []Confirmation{c}}
	a.apply(u)
	a.broadcast(u)
	return nil, false, nil
}

func (a *Agent) Forget(pod api.PodIdentity) {
	a.credMu.Lock()
	for k := range a.creds {
		if k.PodUID == pod.UID {
			delete(a.creds, k)
		}
	}
	a.credMu.Unlock()
	if !a.cfg.PerPodAllow {
		return
	}
	a.mu.Lock()
	for k := range a.decisions {
		if k.PodUID == pod.UID {
			delete(a.decisions, k)
		}
	}
	a.mu.Unlock()
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}
