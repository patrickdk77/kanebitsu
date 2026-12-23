package kmsplugin

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"sync"

	"github.com/patrickdk77/kanebitsu/api"
)

var errKeyGone = errors.New("key was dropped")

type loadedKey struct {
	mu    sync.RWMutex
	k     Key
	wiped bool
}

func (l *loadedKey) use(fn func(Key) error) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.wiped {
		return errKeyGone
	}
	return fn(l.k)
}

func (l *loadedKey) wipe() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.wiped {
		l.k.Wipe()
		l.wiped = true
	}
}

func wipeAll(ls []*loadedKey) {
	for _, l := range ls {
		l.wipe()
	}
}

type keyState struct {
	entry      api.KeyEntry
	loaded     *loadedKey
	via        []string
	err        string
	ops        map[string]*api.OperatorInput
	attempt    int
	bgCancel   context.CancelFunc
	retry      bool
	failedWith *loadedKey
	cache      *LeafCache
}

func wipeOps(ops map[string]*api.OperatorInput) {
	for _, op := range ops {
		clear(op.Passphrase)
		clear(op.Secret)
	}
}

func copyOps(ops map[string]*api.OperatorInput) map[string]*api.OperatorInput {
	out := make(map[string]*api.OperatorInput, len(ops))
	for id, op := range ops {
		out[id] = &api.OperatorInput{Passphrase: bytes.Clone(op.Passphrase), Secret: bytes.Clone(op.Secret)}
	}
	return out
}

func (p *Plugin) forgetLocked(ks *keyState) []*loadedKey {
	if ks.bgCancel != nil {
		ks.bgCancel()
		ks.bgCancel = nil
	}
	wipeOps(ks.ops)
	ks.ops = nil
	ks.dropCacheLocked()
	if ks.loaded == nil {
		return nil
	}
	l := ks.loaded
	ks.loaded = nil
	return []*loadedKey{l}
}

// reconcileLocked brings the key table in line with p.record and returns
// the keys to wipe once p.mu is released.
func (p *Plugin) reconcileLocked() []*loadedKey {
	var toWipe []*loadedKey
	seen := map[string]bool{}
	p.active = ""
	if p.record != nil {
		for _, e := range p.record.Keys {
			seen[e.ID] = true
			if e.State == api.KeyActive {
				p.active = e.ID
			}
			ks := p.keys[e.ID]
			if ks == nil {
				ks = &keyState{entry: e}
				p.keys[e.ID] = ks
				p.startUnlockLocked(e.ID, ks)
				continue
			}
			changed := !reflect.DeepEqual(ks.entry, e)
			if ks.loaded != nil && !bytes.Equal(ks.entry.Check, e.Check) {
				p.log.Warn("check value of a loaded key changed, unlocking it again", "key", e.ID)
				toWipe = append(toWipe, ks.loaded)
				ks.loaded = nil
				ks.via = nil
			}
			if !bytes.Equal(ks.entry.Check, e.Check) {
				ks.dropCacheLocked()
			} else if changed {
				ks.cache.prune(p.cfg.Cluster, e)
			}
			ks.entry = e
			if changed && ks.loaded == nil {
				if ks.bgCancel != nil {
					ks.retry = true
				} else {
					p.startUnlockLocked(e.ID, ks)
				}
			}
		}
	}
	for id, ks := range p.keys {
		if !seen[id] {
			toWipe = append(toWipe, p.forgetLocked(ks)...)
			delete(p.keys, id)
			p.log.Info("forgot key dropped from the record", "key", id)
		}
	}
	p.unarchiveLocked()
	p.bumpLocked()
	return toWipe
}

func (p *Plugin) startUnlockLocked(id string, ks *keyState) {
	if ks.entry.State == api.KeyArchived || ks.loaded != nil || ks.bgCancel != nil {
		return
	}
	if ks.entry.Policy == nil {
		ks.err = "key entry has no policy"
		return
	}
	ctx, cancel := context.WithCancel(p.ctx)
	ks.attempt++
	attempt := ks.attempt
	entry := ks.entry
	cache := ks.leafCacheLocked()
	if !p.goBackground(func() { p.autoUnlock(ctx, id, attempt, entry, cache) }) {
		cancel()
		return
	}
	ks.bgCancel = cancel
}

func slotTypes(n *api.PolicyNode, out map[string]string) {
	if n == nil {
		return
	}
	if n.Slot != nil {
		out[n.Slot.ID] = n.Slot.Type
	}
	for i := range n.Children {
		slotTypes(&n.Children[i], out)
	}
}

// autoUnlock tries the automatic slots in passes. Pass i may use the first
// i+1 types of unlockOrder, so a key that the TPM alone can open never
// reaches AWS or a human approver. A pass runs only when its new type occurs
// in the key's policy. Secrets that slots return stay in cache, so a later
// pass does not ask the same backend again. A webhook that refused or timed
// out has answered for this attempt, so later passes leave the tang slots out.
func (p *Plugin) autoUnlock(ctx context.Context, id string, attempt int, entry api.KeyEntry, cache *LeafCache) {
	present := map[string]bool{}
	byID := map[string]string{}
	slotTypes(entry.Policy, byID)
	for _, t := range byID {
		present[t] = true
	}
	var lastErr, answer error
	answered := map[string]bool{}
	for i, t := range p.cfg.UnlockOrder {
		if !present[t] || answered[t] {
			continue
		}
		order := make([]string, 0, i+1)
		for _, o := range p.cfg.UnlockOrder[:i+1] {
			if !answered[o] {
				order = append(order, o)
			}
		}
		k, err := p.tryUnlock(ctx, id, order, entry, cache)
		if err == nil {
			p.install(id, entry, k)
			p.finishAttempt(id, attempt, nil)
			return
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, api.ErrDenied) || errors.Is(err, api.ErrUnavailable) {
			answered[api.SlotTypeTang] = true
			if answer == nil {
				answer = err
			}
		}
	}
	if answer != nil && !errors.Is(lastErr, answer) {
		lastErr = errors.Join(answer, lastErr)
	}
	if lastErr == nil {
		lastErr = errors.New("no slot type in unlockOrder occurs in this key's policy")
	}
	if ctx.Err() == nil {
		p.log.Warn("key not unlocked with the automatic slots", "key", id, "error", lastErr)
	}
	p.finishAttempt(id, attempt, lastErr)
}

func (p *Plugin) finishAttempt(id string, attempt int, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ks := p.keys[id]
	if ks == nil || ks.attempt != attempt {
		return
	}
	if ks.bgCancel != nil {
		ks.bgCancel()
		ks.bgCancel = nil
	}
	if ks.loaded == nil && err != nil && !errors.Is(err, context.Canceled) {
		ks.err = err.Error()
	}
	if ks.retry {
		ks.retry = false
		p.startUnlockLocked(id, ks)
	}
	p.bumpLocked()
}

func (p *Plugin) install(id string, entry api.KeyEntry, k Key) bool {
	if k == nil {
		return false
	}
	if k.ID() != id {
		p.log.Error("keyring returned the wrong key", "want", id, "got", k.ID())
		k.Wipe()
		return false
	}
	p.mu.Lock()
	ks := p.keys[id]
	if ks == nil || ks.loaded != nil || !bytes.Equal(ks.entry.Check, entry.Check) {
		p.mu.Unlock()
		k.Wipe()
		return false
	}
	ks.loaded = &loadedKey{k: k}
	ks.via = slices.Clone(k.Used())
	ks.err = ""
	wipeOps(ks.ops)
	ks.ops = nil
	ks.dropCacheLocked()
	if ks.bgCancel != nil {
		ks.bgCancel()
		ks.bgCancel = nil
	}
	p.logUnlock(entry, ks.via)
	p.unarchiveLocked()
	p.bumpLocked()
	p.mu.Unlock()
	return true
}

func (p *Plugin) logUnlock(e api.KeyEntry, used []string) {
	types := map[string]string{}
	slotTypes(e.Policy, types)
	tpm := false
	for _, s := range used {
		if types[s] == api.SlotTypeTPM {
			tpm = true
		}
	}
	p.log.Info("unlocked key", "key", e.ID, "state", e.State, "slots", used)
	if !tpm {
		p.log.Warn("key unlocked without any tpm slot", "key", e.ID, "slots", used)
	}
}

// unarchiveLocked opens every archived key whose wrapping key is loaded,
// repeating so that archives wrapped by archived keys open too.
func (p *Plugin) unarchiveLocked() {
	for progress := true; progress; {
		progress = false
		for id, ks := range p.keys {
			e := ks.entry
			if e.State != api.KeyArchived || ks.loaded != nil || e.Archive == nil {
				continue
			}
			w := p.keys[e.Archive.WrappedBy]
			if w == nil || w.loaded == nil || ks.failedWith == w.loaded {
				continue
			}
			var k Key
			err := w.loaded.use(func(wk Key) error {
				var err error
				k, err = p.kr.Unarchive(wk, p.cfg.Cluster, e)
				return err
			})
			if err == nil && (k == nil || k.ID() != id) {
				if k != nil {
					k.Wipe()
				}
				err = errors.New("unarchive returned the wrong key")
			}
			if err != nil {
				ks.err = err.Error()
				ks.failedWith = w.loaded
				p.log.Error("could not unarchive key", "key", id, "wrappedBy", e.Archive.WrappedBy, "error", err)
				continue
			}
			ks.loaded = &loadedKey{k: k}
			ks.via = []string{"archive:" + e.Archive.WrappedBy}
			ks.err = ""
			ks.failedWith = nil
			p.log.Info("unarchived key", "key", id, "wrappedBy", e.Archive.WrappedBy)
			progress = true
		}
	}
}

func (p *Plugin) loadedHandle(id string) *loadedKey {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if ks := p.keys[id]; ks != nil {
		return ks.loaded
	}
	return nil
}

func findSlot(n *api.PolicyNode, id string) *api.SlotEntry {
	if n == nil {
		return nil
	}
	if n.Slot != nil && n.Slot.ID == id {
		return n.Slot
	}
	for i := range n.Children {
		if s := findSlot(&n.Children[i], id); s != nil {
			return s
		}
	}
	return nil
}

// Unlock records operator input for one slot and retries the key with every
// type in unlockOrder. While an automatic attempt for the key is still
// running, tang is left out so the webhook does not get a second request,
// but a tang secret already in the key's leaf cache still counts. An empty
// SlotID only retries.
func (p *Plugin) Unlock(ctx context.Context, req api.UnlockRequest) (api.Status, error) {
	defer clear(req.Passphrase)
	defer clear(req.Secret)
	p.mu.Lock()
	ks := p.keys[req.KeyID]
	if ks == nil {
		p.mu.Unlock()
		return api.Status{}, errorf(http.StatusNotFound, "unknown key %q", req.KeyID)
	}
	if ks.loaded != nil {
		p.mu.Unlock()
		return p.Status(), nil
	}
	if ks.entry.Policy == nil {
		p.mu.Unlock()
		return api.Status{}, errorf(http.StatusConflict, "key %s is archived and opens through key %s", req.KeyID, archivedBy(ks.entry))
	}
	if req.SlotID != "" {
		if findSlot(ks.entry.Policy, req.SlotID) == nil {
			p.mu.Unlock()
			return api.Status{}, errorf(http.StatusBadRequest, "key %s has no slot %q", req.KeyID, req.SlotID)
		}
		ks.setInputLocked(req.SlotID, &api.OperatorInput{Passphrase: bytes.Clone(req.Passphrase), Secret: bytes.Clone(req.Secret)})
	}
	types := slices.Clone(p.cfg.UnlockOrder)
	if ks.bgCancel != nil || req.SlotID != "" {
		types = slices.DeleteFunc(types, func(t string) bool { return t == api.SlotTypeTang })
	}
	entry := ks.entry
	cache := ks.leafCacheLocked()
	p.mu.Unlock()

	k, err := p.tryUnlock(ctx, req.KeyID, types, entry, cache)
	if err != nil {
		p.log.Info("operator unlock did not open the key yet", "key", req.KeyID, "slot", req.SlotID, "error", err)
		p.mu.Lock()
		if cur := p.keys[req.KeyID]; cur == ks && ks.loaded == nil {
			ks.err = err.Error()
			p.bumpLocked()
		}
		p.mu.Unlock()
	} else {
		p.install(req.KeyID, entry, k)
	}
	return p.Status(), nil
}

func archivedBy(e api.KeyEntry) string {
	if e.Archive == nil {
		return "(none)"
	}
	return e.Archive.WrappedBy
}

func (p *Plugin) Status() api.Status {
	p.mu.RLock()
	defer p.mu.RUnlock()
	st := api.Status{Node: p.cfg.Node, Cluster: p.cfg.Cluster, Keys: []api.KeyStatus{}}
	if p.record == nil {
		return st
	}
	st.Generation = p.record.Generation
	st.Active = p.active
	for _, e := range p.record.Keys {
		k := api.KeyStatus{ID: e.ID, State: e.State}
		if ks := p.keys[e.ID]; ks != nil {
			k.Loaded = ks.loaded != nil
			k.UnlockedVia = slices.Clone(ks.via)
			k.Error = ks.err
		}
		st.Keys = append(st.Keys, k)
		if k.Loaded || e.Policy == nil {
			continue
		}
		for _, ps := range p.kr.PendingOperatorSlots(e) {
			if slices.Contains(p.cfg.UnlockOrder, ps.Type) {
				st.Pending = append(st.Pending, ps)
			}
		}
	}
	return st
}
