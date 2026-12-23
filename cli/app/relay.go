package app

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/patrickdk77/kanebitsu/api"
)

const relaySlotPrefix = "relay-v1/"

const hybridSealVersion = 0x02

var requestHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func relaySlotID(slotID, requestHash string) string {
	return relaySlotPrefix + slotID + "/" + requestHash
}

func (a *App) relayInputs(ctx context.Context, progress *progressWriter, p api.PendingUnlock, chainFile string, passwordSlots []string) ([]api.SealedInput, error) {
	if a.cfg.BootstrapSigners == nil {
		return nil, errors.New("relaying admin keys needs bootstrapSigners in the config or --bootstrap-signers, to verify the chain")
	}
	if !requestHashPattern.MatchString(p.RequestHash) {
		return nil, fmt.Errorf("%s: the pending entry has no valid request hash (%q), so inputs cannot be bound to the request", p.ID, p.RequestHash)
	}
	for _, sid := range passwordSlots {
		if !slices.Contains(p.Context.Operator, sid) {
			return nil, fmt.Errorf("--password-slot %s: %s does not list it as an operator slot", sid, p.ID)
		}
	}
	chain, err := a.loadChain(ctx, chainFile)
	if err != nil {
		return nil, fmt.Errorf("fetch the chain: %w", err)
	}
	rec, err := a.verifiedRecord(chain)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, errors.New("verify the chain: empty chain")
	}
	uc := p.Context
	if uc.Cluster != rec.Cluster {
		return nil, fmt.Errorf("%s names cluster %q, the verified chain is for %q", p.ID, uc.Cluster, rec.Cluster)
	}
	ni := nodeIndex(rec.Nodes, uc.Node)
	if ni < 0 {
		return nil, fmt.Errorf("node %s is not in the verified record (generation %d)", uc.Node, rec.Generation)
	}
	node := rec.Nodes[ni]
	if node.TPMKEMPub == "" {
		return nil, fmt.Errorf("node %s has no ML-KEM key (tpmKemPub) in the verified record, and relayed inputs are sealed with the post-quantum hybrid only", node.Name)
	}
	ki := keyIndex(rec.Keys, uc.KeyID)
	if ki < 0 || rec.Keys[ki].Policy == nil {
		return nil, fmt.Errorf("key %s has no policy in the verified record (generation %d)", uc.KeyID, rec.Generation)
	}
	key := rec.Keys[ki]
	if _, tang := findSlotParent(key.Policy, uc.SlotID); tang == nil || tang.Slot.Type != api.SlotTypeTang {
		return nil, fmt.Errorf("key %s has no tang slot %s in the verified record", key.ID, uc.SlotID)
	}
	var leaves []*api.SlotEntry
	for _, sid := range uc.Operator {
		if slices.ContainsFunc(leaves, func(s *api.SlotEntry) bool { return s.ID == sid }) {
			continue
		}
		_, leaf := findSlotParent(key.Policy, sid)
		if leaf == nil {
			return nil, fmt.Errorf("key %s has no slot %s in the verified record", key.ID, sid)
		}
		leaves = append(leaves, leaf.Slot)
	}
	for _, sid := range passwordSlots {
		i := slices.IndexFunc(leaves, func(s *api.SlotEntry) bool { return s.ID == sid })
		if leaves[i].Type != api.SlotTypePassword {
			return nil, fmt.Errorf("--password-slot %s: in key %s it is of type %s, not password", sid, key.ID, leaves[i].Type)
		}
	}
	var out []api.SealedInput
	for _, slot := range leaves {
		sid := slot.ID
		secret, err := a.relaySecret(progress, p.ID, rec.Cluster, key.ID, slot, passwordSlots)
		if err != nil {
			return nil, err
		}
		if secret == nil {
			continue
		}
		sealed, err := a.deps.RelaySeal.Wrap(ctx, api.SlotRequest{
			Cluster: rec.Cluster,
			KeyID:   key.ID,
			SlotID:  relaySlotID(sid, p.RequestHash),
			Params:  map[string]string{"node": node.Name, "pub": node.TPMWrapPub, "kem": node.TPMKEMPub},
		}, secret, nil)
		clear(secret)
		if err != nil {
			return nil, fmt.Errorf("seal %s to node %s: %w", sid, node.Name, err)
		}
		if len(sealed) == 0 || sealed[0] != hybridSealVersion {
			return nil, fmt.Errorf("seal %s to node %s: the result is not the hybrid format", sid, node.Name)
		}
		out = append(out, api.SealedInput{SlotID: sid, Sealed: sealed})
	}
	return out, nil
}

func (a *App) relaySecret(out *progressWriter, pendingID, cluster, keyID string, slot *api.SlotEntry, passwordSlots []string) ([]byte, error) {
	switch {
	case slot.Type == api.SlotTypeAge && len(a.cfg.Identities) == 0:
		out.printf("%s: %s skipped: no --identity given\n", pendingID, slot.ID)
	case slot.Type == api.SlotTypeAge:
		secret, err := a.deps.AgeDecrypt(a.cfg.Identities, api.SlotRequest{Cluster: cluster, KeyID: keyID, SlotID: slot.ID, Params: slot.Params}, slot.Wrapped)
		if err != nil {
			out.printf("%s: %s skipped: %v\n", pendingID, slot.ID, err)
			return nil, nil
		}
		return secret, nil
	case slot.Type == api.SlotTypePassword && slices.Contains(passwordSlots, slot.ID):
		pw, err := a.deps.Prompt.Password(fmt.Sprintf("Passphrase for %s/%s (password:%s): ", keyID, slot.ID, slot.Params["name"]))
		if err != nil {
			return nil, fmt.Errorf("passphrase for %s: %w", slot.ID, err)
		}
		if len(pw) == 0 {
			out.printf("%s: %s skipped: empty passphrase\n", pendingID, slot.ID)
			return nil, nil
		}
		return pw, nil
	case slot.Type == api.SlotTypePassword:
		out.printf("%s: %s skipped: a password slot is relayed only with --password-slot %s\n", pendingID, slot.ID, slot.ID)
	default:
		out.printf("%s: %s skipped: only age and password slots are relayed, not %s\n", pendingID, slot.ID, slot.Type)
	}
	return nil, nil
}
