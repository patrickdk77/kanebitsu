package kmsplugin

import (
	"bytes"
	"context"
	"slices"
	"sync"

	"github.com/patrickdk77/kanebitsu/api"
)

// relaySlotID is the slot ID an admin seals a relayed input to: the
// operator slot and the hash of the tang request that carried it.
func relaySlotID(slotID, requestHash string) string {
	return "relay-v1/" + slotID + "/" + requestHash
}

// relayIDs lists the operator slots of entry that admins can answer
// through a tang approval, the same ones Status lists as pending. It is
// empty for a key without a tang slot.
func (p *Plugin) relayIDs(entry api.KeyEntry) []string {
	hasTang := false
	eachSlot(entry.Policy, func(s *api.SlotEntry) { hasTang = hasTang || s.Type == api.SlotTypeTang })
	if !hasTang {
		return nil
	}
	var ids []string
	for _, ps := range p.kr.PendingOperatorSlots(entry) {
		if slices.Contains(p.cfg.UnlockOrder, ps.Type) {
			ids = append(ids, ps.SlotID)
		}
	}
	return ids
}

// setInputLocked replaces the operator input for one slot and forgets the
// secret cached for it, so the next try uses the new input.
func (ks *keyState) setInputLocked(slotID string, op *api.OperatorInput) {
	if ks.ops == nil {
		ks.ops = map[string]*api.OperatorInput{}
	}
	if old := ks.ops[slotID]; old != nil {
		wipeOps(map[string]*api.OperatorInput{"": old})
	}
	ks.ops[slotID] = op
	ks.cache.Forget(slotID)
}

func (ks *keyState) leafCacheLocked() *LeafCache {
	if ks.cache == nil {
		ks.cache = &LeafCache{}
	}
	return ks.cache
}

func (ks *keyState) dropCacheLocked() {
	ks.cache.Wipe()
	ks.cache = nil
}

// tryUnlock runs one keyring unlock of key id with the operator input held
// for it. When tang may be asked, the request names the key's operator
// slots, and inputs that come back with the approval become operator input.
// If any arrived, the unlock runs again at once with only the operator slot
// types, so the new inputs meet the secrets cached from the first run and
// no backend is asked twice.
func (p *Plugin) tryUnlock(ctx context.Context, id string, types []string, entry api.KeyEntry, cache *LeafCache) (Key, error) {
	var (
		mu       sync.Mutex
		gotTypes []string
	)
	uctx := ctx
	if p.relay != nil && slices.Contains(types, api.SlotTypeTang) {
		if ids := p.relayIDs(entry); len(ids) > 0 {
			uctx = p.relay.WithRelay(ctx, ids, func(requestHash string, inputs []api.SealedInput) {
				got := p.acceptInputs(ctx, id, entry, ids, requestHash, inputs)
				mu.Lock()
				gotTypes = append(gotTypes, got...)
				mu.Unlock()
			})
		}
	}
	k, err := p.unlockWith(uctx, id, types, entry, cache)
	mu.Lock()
	retry := slices.DeleteFunc(slices.Clone(types), func(t string) bool { return !slices.Contains(gotTypes, t) })
	mu.Unlock()
	if err == nil || len(retry) == 0 || ctx.Err() != nil {
		return k, err
	}
	k2, err2 := p.unlockWith(ctx, id, retry, entry, cache)
	if err2 != nil {
		return nil, err
	}
	return k2, nil
}

func (p *Plugin) unlockWith(ctx context.Context, id string, types []string, entry api.KeyEntry, cache *LeafCache) (Key, error) {
	p.mu.RLock()
	var ops map[string]*api.OperatorInput
	if ks := p.keys[id]; ks != nil {
		ops = copyOps(ks.ops)
	}
	p.mu.RUnlock()
	k, err := p.kr.Unlock(ctx, types, p.cfg.Cluster, entry, ops, cache)
	wipeOps(ops)
	return k, err
}

// acceptInputs opens each relayed input with this node's tpm slot, bound
// to the operator slot and the request hash, and keeps it as operator
// input for the key. It returns the slot types that got input.
func (p *Plugin) acceptInputs(ctx context.Context, id string, entry api.KeyEntry, listed []string, requestHash string, inputs []api.SealedInput) []string {
	var got []string
	for _, in := range inputs {
		slot := findSlot(entry.Policy, in.SlotID)
		if slot == nil || !slices.Contains(listed, in.SlotID) {
			p.log.Warn("refused relayed operator input for a slot the request did not name", "key", id, "slot", in.SlotID)
			continue
		}
		req := api.SlotRequest{
			Cluster: p.cfg.Cluster,
			KeyID:   id,
			SlotID:  relaySlotID(in.SlotID, requestHash),
			Params:  map[string]string{"node": p.cfg.Node},
		}
		secret, err := p.relay.Open(ctx, req, in.Sealed)
		if err != nil {
			p.log.Warn("refused relayed operator input", "key", id, "slot", in.SlotID, "error", err)
			continue
		}
		op := &api.OperatorInput{Secret: secret}
		if slot.Type == api.SlotTypePassword {
			op = &api.OperatorInput{Passphrase: secret}
		}
		p.mu.Lock()
		ks := p.keys[id]
		ok := ks != nil && ks.loaded == nil && bytes.Equal(ks.entry.Check, entry.Check)
		if ok {
			ks.setInputLocked(in.SlotID, op)
		}
		p.mu.Unlock()
		if !ok {
			clear(secret)
			continue
		}
		p.log.Info("accepted relayed operator input", "key", id, "slot", in.SlotID)
		got = append(got, slot.Type)
	}
	return got
}
