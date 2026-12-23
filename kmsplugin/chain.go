package kmsplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	chainFile     = "chain.json"
	maxChainBytes = 64 << 20
)

func (p *Plugin) chainPath() string {
	return filepath.Join(p.cfg.StateDir, chainFile)
}

func (p *Plugin) loadChain() ([]api.SignedRecord, error) {
	b, err := os.ReadFile(p.chainPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cr api.ChainResponse
	if err := json.Unmarshal(b, &cr); err != nil {
		return nil, fmt.Errorf("parse %s: %w", p.chainPath(), err)
	}
	return cr.Chain, nil
}

func (p *Plugin) storeChain(chain []api.SignedRecord) error {
	b, err := json.Marshal(api.ChainResponse{Chain: chain})
	if err != nil {
		return err
	}
	return writeFileAtomic(p.chainPath(), b, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	closed, renamed := false, false
	defer func() {
		if err != nil && !renamed {
			if !closed {
				err = errors.Join(err, f.Close())
			}
			err = errors.Join(err, os.Remove(tmp))
		}
	}()
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	closed = true
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	renamed = true
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, d.Close())
	}()
	return d.Sync()
}

// extend returns cur followed by the records of push that come after it.
// push may start at any generation up to len(cur)+1; records that overlap cur
// must have the same body. It returns nil when push adds nothing.
func (p *Plugin) extend(cur, push []api.SignedRecord) ([]api.SignedRecord, error) {
	if len(push) == 0 {
		return nil, errorf(http.StatusBadRequest, "push holds no records")
	}
	first, err := p.kr.DecodeRecord(push[0].Body)
	if err != nil {
		return nil, errorf(http.StatusBadRequest, "decode record: %v", err)
	}
	if first.Generation == 0 {
		return nil, errorf(http.StatusBadRequest, "record has generation 0")
	}
	skip := first.Generation - 1
	if skip > uint64(len(cur)) {
		return nil, errorf(http.StatusConflict, "push starts at generation %d but the stored chain ends at %d", first.Generation, len(cur))
	}
	if skip > math.MaxInt {
		return nil, errorf(http.StatusBadRequest, "record generation %d is out of range", first.Generation)
	}
	start := int(skip)
	for i, r := range push {
		idx := start + i
		if idx < len(cur) && !bytes.Equal(cur[idx].Body, r.Body) {
			return nil, errorf(http.StatusConflict, "record %d differs from the stored chain, so the push does not extend it", idx+1)
		}
	}
	if start+len(push) <= len(cur) {
		return nil, nil
	}
	next := make([]api.SignedRecord, 0, start+len(push))
	next = append(next, cur...)
	next = append(next, push[len(cur)-start:]...)
	return next, nil
}

func (p *Plugin) verify(chain []api.SignedRecord) (*api.Record, error) {
	last, err := p.kr.DecodeRecord(chain[len(chain)-1].Body)
	if err != nil {
		return nil, err
	}
	if last.Cluster != p.cfg.Cluster {
		return nil, fmt.Errorf("chain belongs to cluster %q, this node is in %q", last.Cluster, p.cfg.Cluster)
	}
	rec, err := p.kr.VerifyChain(p.cfg.BootstrapSigners, chain, nil)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, errors.New("chain verification returned no record")
	}
	cur, err := p.gens.Load()
	if err != nil {
		return nil, fmt.Errorf("load generation: %w", err)
	}
	if cur > rec.Generation {
		return nil, fmt.Errorf("%w: chain ends at %d, store holds %d", api.ErrRollback, rec.Generation, cur)
	}
	return rec, nil
}

// Push verifies a pushed chain or chain suffix, stores it, forwards it to
// the peers and acts on the newest record. It reports whether anything
// changed; a push that adds nothing returns false and no error.
func (p *Plugin) Push(records []api.SignedRecord) (bool, error) {
	p.chainMu.Lock()
	defer p.chainMu.Unlock()
	p.mu.RLock()
	cur := p.chain
	verified := p.record != nil
	p.mu.RUnlock()

	next, err := p.extend(cur, records)
	if err != nil {
		return false, err
	}
	if next == nil {
		if verified {
			return false, nil
		}
		next = cur
	}
	if err = p.checkArchives(next); err != nil {
		return false, errorf(http.StatusBadRequest, "%v", err)
	}
	rec, err := p.verify(next)
	if errors.Is(err, api.ErrRollback) {
		return false, errorf(http.StatusConflict, "%v", err)
	}
	if err != nil {
		return false, errorf(http.StatusBadRequest, "chain does not verify: %v", err)
	}
	if err := p.storeChain(next); err != nil {
		return false, errorf(http.StatusInternalServerError, "store chain: %v", err)
	}
	if err := p.gens.Store(rec.Generation); err != nil {
		return false, errorf(http.StatusInternalServerError, "store generation: %v", err)
	}
	p.log.Info("stored chain", "generation", rec.Generation)
	p.forwardAll(next)

	p.mu.Lock()
	p.chain = next
	p.record = rec
	toWipe := p.reconcileLocked()
	p.mu.Unlock()
	wipeAll(toWipe)
	return true, nil
}

// checkArchives opens every archive blob that the newest record of chain
// adds or changes, with the wrapping key it names, and fails if one does
// not open. A blob whose wrapping key is not loaded here cannot be checked
// and passes.
func (p *Plugin) checkArchives(chain []api.SignedRecord) error {
	last, err := p.kr.DecodeRecord(chain[len(chain)-1].Body)
	if err != nil || last.Cluster != p.cfg.Cluster {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, e := range last.Keys {
		if e.State != api.KeyArchived || e.Archive == nil {
			continue
		}
		if ks := p.keys[e.ID]; ks != nil && ks.entry.Archive != nil && bytes.Equal(ks.entry.Check, e.Check) &&
			ks.entry.Archive.WrappedBy == e.Archive.WrappedBy && bytes.Equal(ks.entry.Archive.Sealed, e.Archive.Sealed) {
			continue
		}
		w := p.keys[e.Archive.WrappedBy]
		if w == nil || w.loaded == nil {
			p.log.Info("archive blob not checked on push, its wrapping key is not loaded here", "key", e.ID, "wrappedBy", e.Archive.WrappedBy)
			continue
		}
		var k Key
		err := w.loaded.use(func(wk Key) error {
			var err error
			k, err = p.kr.Unarchive(wk, p.cfg.Cluster, e)
			return err
		})
		if errors.Is(err, errKeyGone) {
			continue
		}
		if err == nil && (k == nil || k.ID() != e.ID) {
			err = errors.New("unarchive returned the wrong key")
		}
		if k != nil {
			k.Wipe()
		}
		if err != nil {
			p.log.Warn("refused push: archived key does not open", "key", e.ID, "wrappedBy", e.Archive.WrappedBy, "error", err)
			return fmt.Errorf("archived key %s does not open with key %s: %w", e.ID, e.Archive.WrappedBy, err)
		}
	}
	return nil
}

func (p *Plugin) adoptAtStart(ctx context.Context, stored []api.SignedRecord) ([]api.SignedRecord, *api.Record) {
	type cand struct {
		peer  string
		chain []api.SignedRecord
	}
	var cands []cand
	for _, r := range p.pullPeers(ctx) {
		if r.err != nil {
			p.log.Warn("could not fetch chain from peer", "peer", r.peer, "error", r.err)
			continue
		}
		if len(r.chain) == 0 {
			continue
		}
		next, err := p.extend(stored, r.chain)
		if err != nil {
			p.log.Warn("peer chain does not extend the stored chain", "peer", r.peer, "error", err)
			continue
		}
		if next != nil {
			cands = append(cands, cand{r.peer, next})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool { return len(cands[i].chain) > len(cands[j].chain) })
	for _, c := range cands {
		rec, err := p.verify(c.chain)
		if err != nil {
			p.log.Warn("peer chain does not verify", "peer", c.peer, "error", err)
			continue
		}
		if err := p.storeChain(c.chain); err != nil {
			p.log.Error("could not store adopted chain", "error", err)
		} else if err := p.gens.Store(rec.Generation); err != nil {
			p.log.Error("could not store the adopted chain's generation", "error", err)
		}
		p.log.Info("adopted chain from peer", "peer", c.peer, "generation", rec.Generation)
		return c.chain, rec
	}
	if len(stored) == 0 {
		p.log.Info("no chain yet, waiting for init")
		return nil, nil
	}
	rec, err := p.verify(stored)
	if err == nil {
		if err = p.gens.Store(rec.Generation); err != nil {
			err = fmt.Errorf("store generation: %w", err)
		}
	}
	if err != nil {
		p.log.Error("stored chain does not verify, running without keys until a valid chain arrives", "error", err)
		return stored, nil
	}
	p.log.Info("loaded stored chain", "generation", rec.Generation)
	return stored, rec
}

type pullResult struct {
	peer  string
	chain []api.SignedRecord
	err   error
}

var errNoPeerTLS = errors.New("peers need tls.cert, tls.key and tls.ca")

func (p *Plugin) pullPeers(ctx context.Context) []pullResult {
	res := make([]pullResult, len(p.cfg.Peers))
	var wg sync.WaitGroup
	for i, peer := range p.cfg.Peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, p.pullTimeout)
			defer cancel()
			chain, err := p.fetchChain(cctx, peer)
			res[i] = pullResult{peer: peer, chain: chain, err: err}
		}()
	}
	wg.Wait()
	return res
}

func peerURL(peer, path string) string {
	return strings.TrimRight(peer, "/") + path
}

func (p *Plugin) fetchChain(ctx context.Context, peer string) (_ []api.SignedRecord, err error) {
	if p.peerClient == nil {
		return nil, errNoPeerTLS
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, peerURL(peer, api.AdminPathChain), nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.peerClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, resp.Body.Close())
	}()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var cr api.ChainResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxChainBytes)).Decode(&cr); err != nil {
		return nil, err
	}
	return cr.Chain, nil
}

func (p *Plugin) forwardAll(chain []api.SignedRecord) {
	for _, peer := range p.cfg.Peers {
		p.mu.Lock()
		if p.fwdGen[peer] < len(chain) {
			p.fwdGen[peer] = len(chain)
		}
		p.mu.Unlock()
		p.goBackground(func() { p.forwardTo(peer, chain) })
	}
}

func (p *Plugin) superseded(peer string, gen int) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.fwdGen[peer] > gen
}

type permanentError struct{ error }

func (p *Plugin) forwardTo(peer string, chain []api.SignedRecord) {
	gen := len(chain)
	delay := p.retryBase
	deadline := time.Now().Add(p.retryFor)
	for attempt := 1; ; attempt++ {
		if p.superseded(peer, gen) || p.ctx.Err() != nil {
			return
		}
		err := p.pushTo(p.ctx, peer, chain)
		if err == nil {
			p.log.Debug("forwarded chain", "peer", peer, "generation", gen)
			return
		}
		var perm permanentError
		if errors.As(err, &perm) {
			p.log.Warn("peer refused forwarded chain", "peer", peer, "generation", gen, "error", err)
			return
		}
		if time.Now().Add(delay).After(deadline) {
			p.log.Warn("giving up forwarding chain", "peer", peer, "generation", gen, "attempts", attempt, "error", err)
			return
		}
		p.log.Info("forwarding chain failed, will retry", "peer", peer, "generation", gen, "in", delay, "error", err)
		t := time.NewTimer(delay)
		select {
		case <-t.C:
		case <-p.ctx.Done():
			t.Stop()
			return
		}
		delay = min(delay*2, p.retryMax)
	}
}

func (p *Plugin) pushTo(ctx context.Context, peer string, chain []api.SignedRecord) (err error) {
	if p.peerClient == nil {
		return permanentError{errNoPeerTLS}
	}
	body, err := json.Marshal(api.ChainPush{Records: chain})
	if err != nil {
		return permanentError{err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, peerURL(peer, api.AdminPathChain), bytes.NewReader(body))
	if err != nil {
		return permanentError{err}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.peerClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, resp.Body.Close())
	}()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	err = fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	if resp.StatusCode/100 == 4 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
		return permanentError{err}
	}
	return err
}
