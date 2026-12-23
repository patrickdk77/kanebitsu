package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
)

var keyIDPattern = regexp.MustCompile(`^k[0-9]{8}-[0-9a-f]{8}$`)

var policySlotTypes = []string{
	api.SlotTypeTPM, api.SlotTypeAWSKMS, api.SlotTypeTang, api.SlotTypeAge,
	api.SlotTypePassword, api.SlotTypeGCPKMS, api.SlotTypeAzureKV,
}

type shapeSlot string

func (s shapeSlot) Type() string { return string(s) }

func (shapeSlot) Wrap(context.Context, api.SlotRequest, []byte, *api.OperatorInput) ([]byte, error) {
	return []byte{0}, nil
}

func (shapeSlot) Unwrap(context.Context, api.SlotRequest, []byte, *api.OperatorInput) ([]byte, error) {
	return nil, errors.New("shape slot cannot unwrap")
}

// expectedTree runs keyring.NewKey with placeholder slots, so node IDs, slot
// IDs and params come out exactly as the plugin's keyring makes them.
func expectedTree(cluster string, nodes []api.NodeInfo, spec *keyring.PolicySpec) (*api.PolicyNode, error) {
	reg := api.SlotRegistry{}
	for _, t := range policySlotTypes {
		reg[t] = shapeSlot(t)
	}
	u, entry, err := keyring.NewKey(context.Background(), reg, cluster, nodes, spec, nil)
	if err != nil {
		return nil, err
	}
	u.Wipe()
	return entry.Policy, nil
}

func checkProposal(prev, next *api.Record, req api.ProposeRequest) ([]string, error) {
	if prev == nil {
		return checkInit(next, req)
	}
	if req.Action == api.ProposeInit {
		return nil, errors.New("init needs an empty chain")
	}
	if next.Format != prev.Format {
		return nil, fmt.Errorf("format changes from %d to %d", prev.Format, next.Format)
	}
	if next.Cluster != prev.Cluster {
		return nil, fmt.Errorf("cluster changes from %q to %q", prev.Cluster, next.Cluster)
	}
	if next.Generation != prev.Generation+1 {
		return nil, fmt.Errorf("generation %d does not follow %d", next.Generation, prev.Generation)
	}
	exp, err := cloneRecord(prev)
	if err != nil {
		return nil, err
	}
	exp.Generation, exp.Parent, exp.Created = next.Generation, next.Parent, next.Created
	c := &actionCheck{prev: prev, exp: exp, next: next, req: req}
	if err := c.apply(); err != nil {
		return nil, fmt.Errorf("%s: %w", req.Action, err)
	}
	if d := recordDiff(exp, next); d != "" {
		return nil, fmt.Errorf("it changes more than %s implies: %s", req.Action, d)
	}
	if err := keyring.ValidateRecord(next); err != nil {
		return nil, fmt.Errorf("invalid record: %w", err)
	}
	return c.lines, nil
}

func checkInit(next *api.Record, req api.ProposeRequest) ([]string, error) {
	switch {
	case req.Action != api.ProposeInit:
		return nil, fmt.Errorf("%s needs a chain, and the chain is empty", req.Action)
	case req.Signers == nil:
		return nil, errors.New("init: no signer set requested")
	case next.Format != api.RecordFormat:
		return nil, fmt.Errorf("init: format %d, want %d", next.Format, api.RecordFormat)
	case next.Generation != 1 || next.Parent != "":
		return nil, fmt.Errorf("init: generation %d with parent %q, want generation 1 without a parent", next.Generation, next.Parent)
	case !sameJSON(next.Signers, *req.Signers):
		return nil, fmt.Errorf("init: the signer set is %s, the request asks for %s", describeSigners(next.Signers), describeSigners(*req.Signers))
	case len(next.Nodes) != 1 || next.Nodes[0].Name == "":
		return nil, fmt.Errorf("init: %d nodes, want the proposing node alone", len(next.Nodes))
	case len(next.Keys) != 1:
		return nil, fmt.Errorf("init: %d keys, want one", len(next.Keys))
	}
	k := next.Keys[0]
	if err := checkNewKey(k, api.KeyActive, nil, next.Cluster, next.Nodes, req.Policy); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	if err := keyring.ValidateRecord(next); err != nil {
		return nil, fmt.Errorf("invalid record: %w", err)
	}
	return []string{
		fmt.Sprintf("init cluster %s with node %s", next.Cluster, describeNode(next.Nodes[0])),
		"signers " + describeSigners(next.Signers),
		fmt.Sprintf("active key %s with policy %s (slots %s)", k.ID, keyring.FormatPolicy(k.Policy), strings.Join(slotIDsOf(k.Policy), ", ")),
	}, nil
}

func checkNewKey(k api.KeyEntry, state api.KeyState, prev *api.Record, cluster string, nodes []api.NodeInfo, policy string) error {
	switch {
	case !keyIDPattern.MatchString(k.ID):
		return fmt.Errorf("new key id %q is not k, a UTC date, a dash and 8 hex characters", k.ID)
	case prev != nil && keyIndex(prev.Keys, k.ID) >= 0:
		return fmt.Errorf("new key id %s is already in the newest record", k.ID)
	case k.State != state:
		return fmt.Errorf("new key %s is %s, want %s", k.ID, k.State, state)
	case k.Archive != nil:
		return fmt.Errorf("new key %s carries an archive blob", k.ID)
	case len(k.Check) != sha256.Size:
		return fmt.Errorf("new key %s has a %d byte check value", k.ID, len(k.Check))
	case policy == "":
		return errors.New("no policy requested")
	}
	spec, err := keyring.ParsePolicy(policy)
	if err != nil {
		return err
	}
	want, err := expectedTree(cluster, nodes, spec)
	if err != nil {
		return err
	}
	if err := samePolicy(want, k.Policy); err != nil {
		return fmt.Errorf("new key %s: %w", k.ID, err)
	}
	return nil
}

type actionCheck struct {
	prev, exp, next *api.Record
	req             api.ProposeRequest
	lines           []string
}

func (c *actionCheck) say(format string, args ...any) {
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
}

func (c *actionCheck) key() (*api.KeyEntry, error) {
	if c.req.KeyID == "" {
		return nil, errors.New("no key id requested")
	}
	i := keyIndex(c.exp.Keys, c.req.KeyID)
	if i < 0 {
		return nil, fmt.Errorf("key %s is not in the newest record", c.req.KeyID)
	}
	return &c.exp.Keys[i], nil
}

func (c *actionCheck) apply() error {
	switch c.req.Action {
	case api.ProposeStage:
		return c.stage()
	case api.ProposeActivate:
		return c.activate()
	case api.ProposeRetire:
		return c.retire()
	case api.ProposeArchive:
		return c.archive()
	case api.ProposeDrop:
		return c.drop()
	case api.ProposeAddSlot:
		return c.addSlot()
	case api.ProposeRemoveSlot:
		return c.removeSlot()
	case api.ProposeAddNode:
		return c.addNode()
	case api.ProposeRemoveNode:
		return c.removeNode()
	case api.ProposeSetSigners:
		return c.setSigners()
	}
	return fmt.Errorf("unknown action %q", c.req.Action)
}

func (c *actionCheck) stage() error {
	if len(c.next.Keys) != len(c.prev.Keys)+1 {
		return fmt.Errorf("the proposal has %d keys, the newest record %d, and stage adds one", len(c.next.Keys), len(c.prev.Keys))
	}
	k := c.next.Keys[len(c.next.Keys)-1]
	if err := checkNewKey(k, api.KeyStaged, c.prev, c.prev.Cluster, c.prev.Nodes, c.req.Policy); err != nil {
		return err
	}
	c.exp.Keys = append(c.exp.Keys, k)
	c.say("stage key %s with policy %s (slots %s)", k.ID, keyring.FormatPolicy(k.Policy), strings.Join(slotIDsOf(k.Policy), ", "))
	return nil
}

func (c *actionCheck) activate() error {
	k, err := c.key()
	if err != nil {
		return err
	}
	if k.State != api.KeyStaged && k.State != api.KeyRetiring {
		return fmt.Errorf("key %s is %s, and only a staged or retiring key can become active", k.ID, k.State)
	}
	c.say("activate key %s (was %s)", k.ID, k.State)
	for i := range c.exp.Keys {
		if c.exp.Keys[i].State == api.KeyActive {
			c.exp.Keys[i].State = api.KeyRetiring
			c.say("key %s goes from active to retiring", c.exp.Keys[i].ID)
		}
	}
	k.State = api.KeyActive
	return nil
}

func (c *actionCheck) retire() error {
	k, err := c.key()
	if err != nil {
		return err
	}
	if k.State != api.KeyStaged {
		return fmt.Errorf("key %s is %s, and only a staged key can be retired", k.ID, k.State)
	}
	k.State = api.KeyRetiring
	c.say("retire key %s (was staged)", k.ID)
	return nil
}

func (c *actionCheck) archive() error {
	k, err := c.key()
	if err != nil {
		return err
	}
	if k.State == api.KeyActive {
		return fmt.Errorf("key %s is active", k.ID)
	}
	a := slices.IndexFunc(c.exp.Keys, func(e api.KeyEntry) bool { return e.State == api.KeyActive })
	if a < 0 {
		return errors.New("the newest record has no active key")
	}
	activeID := c.exp.Keys[a].ID
	if k.Archive != nil && k.Archive.WrappedBy == activeID {
		return fmt.Errorf("key %s is already archived under %s", k.ID, activeID)
	}
	i := keyIndex(c.next.Keys, k.ID)
	if i < 0 {
		return fmt.Errorf("the proposal drops key %s", k.ID)
	}
	got := c.next.Keys[i]
	if got.State != api.KeyArchived || got.Policy != nil || got.Archive == nil || got.Archive.WrappedBy != activeID || len(got.Archive.Sealed) == 0 {
		return fmt.Errorf("key %s is not archived under the active key %s in the proposal", k.ID, activeID)
	}
	c.say("archive key %s (was %s) under the active key %s", k.ID, k.State, activeID)
	k.State, k.Policy, k.Archive = api.KeyArchived, nil, &api.Archived{WrappedBy: activeID, Sealed: got.Archive.Sealed}
	return nil
}

func (c *actionCheck) drop() error {
	k, err := c.key()
	if err != nil {
		return err
	}
	if k.State == api.KeyActive {
		return fmt.Errorf("key %s is active", k.ID)
	}
	for _, e := range c.exp.Keys {
		if e.Archive != nil && e.Archive.WrappedBy == k.ID {
			return fmt.Errorf("key %s still wraps archived key %s", k.ID, e.ID)
		}
	}
	c.say("drop key %s (was %s)", k.ID, k.State)
	c.exp.Keys = slices.DeleteFunc(c.exp.Keys, func(e api.KeyEntry) bool { return e.ID == c.req.KeyID })
	return nil
}

func (c *actionCheck) addSlot() error {
	k, err := c.key()
	if err != nil {
		return err
	}
	if k.Policy == nil {
		return fmt.Errorf("key %s has no policy", k.ID)
	}
	parentID := c.req.ParentNode
	if parentID == "" {
		parentID = "r"
	}
	parent := findPolicyNode(k.Policy, parentID)
	if parent == nil {
		return fmt.Errorf("key %s has no node %s", k.ID, parentID)
	}
	if parent.Slot != nil {
		return fmt.Errorf("node %s of key %s is a slot, not a group", parentID, k.ID)
	}
	spec, err := keyring.ParseSlot(c.req.Slot)
	if err != nil {
		return err
	}
	leaf, err := expectedTree(c.prev.Cluster, c.prev.Nodes, &keyring.PolicySpec{Slot: spec})
	if err != nil {
		return err
	}
	idx := uint64(0)
	for _, ch := range parent.Children {
		if v, err := strconv.ParseUint(strings.TrimPrefix(ch.ID, parentID+"."), 10, 32); err == nil && v >= idx {
			idx = v + 1
		}
	}
	if parent.NextIndex > 0 && uint64(parent.NextIndex) > idx {
		idx = uint64(parent.NextIndex)
	}
	want := api.PolicyNode{
		ID:   parentID + "." + strconv.FormatUint(idx, 10),
		Slot: &api.SlotEntry{ID: nextSlotID(k.Policy, leaf.Slot.Type, leaf.Slot.Params), Type: leaf.Slot.Type, Params: leaf.Slot.Params},
	}
	i := keyIndex(c.next.Keys, k.ID)
	if i < 0 {
		return fmt.Errorf("the proposal drops key %s", k.ID)
	}
	got := findPolicyNode(c.next.Keys[i].Policy, want.ID)
	if got == nil {
		return fmt.Errorf("the proposal has no node %s under group %s", want.ID, parentID)
	}
	if err := samePolicy(&want, got); err != nil {
		return err
	}
	parent.Children = append(parent.Children, *got)
	parent.NextIndex = int(idx) + 1
	c.say("key %s: add slot %s (%s) as node %s, so group %s becomes %d of %d",
		k.ID, want.Slot.ID, keyring.FormatPolicy(got), want.ID, parentID, parent.Threshold, len(parent.Children))
	return nil
}

func (c *actionCheck) removeSlot() error {
	k, err := c.key()
	if err != nil {
		return err
	}
	if k.Policy == nil {
		return fmt.Errorf("key %s has no policy", k.ID)
	}
	parent, leaf := findSlotParent(k.Policy, c.req.SlotID)
	if leaf == nil {
		return fmt.Errorf("key %s has no slot %q", k.ID, c.req.SlotID)
	}
	desc := keyring.FormatPolicy(leaf)
	if err := keyring.RemoveSlot(k, c.req.SlotID); err != nil {
		return err
	}
	c.say("key %s: remove slot %s (%s), so group %s becomes %d of %d", k.ID, c.req.SlotID, desc, parent.ID, parent.Threshold, len(parent.Children))
	return nil
}

func (c *actionCheck) addNode() error {
	n := c.req.Node
	if n == nil || n.Name == "" {
		return errors.New("no node requested")
	}
	if nodeIndex(c.exp.Nodes, n.Name) >= 0 {
		return fmt.Errorf("node %s is already in the newest record", n.Name)
	}
	c.exp.Nodes = append(c.exp.Nodes, *n)
	c.say("add node %s", describeNode(*n))
	return nil
}

func (c *actionCheck) removeNode() error {
	if c.req.Node == nil || c.req.Node.Name == "" {
		return errors.New("no node requested")
	}
	i := nodeIndex(c.exp.Nodes, c.req.Node.Name)
	if i < 0 {
		return fmt.Errorf("node %s is not in the newest record", c.req.Node.Name)
	}
	c.exp.Nodes = slices.Delete(c.exp.Nodes, i, i+1)
	c.say("remove node %s", c.req.Node.Name)
	return nil
}

func (c *actionCheck) setSigners() error {
	if c.req.Signers == nil {
		return errors.New("no signer set requested")
	}
	c.say("signers %s become %s", describeSigners(c.exp.Signers), describeSigners(*c.req.Signers))
	for _, nk := range c.req.Signers.Keys {
		for _, ok := range c.exp.Signers.Keys {
			if ok.ID == nk.ID && !sameJSON(ok, nk) {
				c.say("signer %s changes key: %s becomes %s", nk.ID, describeSigner(ok), describeSigner(nk))
			}
		}
	}
	c.exp.Signers = *c.req.Signers
	return nil
}

func inferRequest(prev, next *api.Record) (api.ProposeRequest, error) {
	if prev == nil {
		req := api.ProposeRequest{Action: api.ProposeInit, Signers: &next.Signers}
		if len(next.Keys) == 1 {
			req.Policy = keyring.FormatPolicy(next.Keys[0].Policy)
		}
		return req, nil
	}
	if !sameJSON(prev.Signers, next.Signers) {
		return api.ProposeRequest{Action: api.ProposeSetSigners, Signers: &next.Signers}, nil
	}
	for _, n := range next.Nodes {
		if nodeIndex(prev.Nodes, n.Name) < 0 {
			return api.ProposeRequest{Action: api.ProposeAddNode, Node: &n}, nil
		}
	}
	for _, n := range prev.Nodes {
		if nodeIndex(next.Nodes, n.Name) < 0 {
			return api.ProposeRequest{Action: api.ProposeRemoveNode, Node: &api.NodeInfo{Name: n.Name}}, nil
		}
	}
	for _, k := range next.Keys {
		if keyIndex(prev.Keys, k.ID) < 0 {
			return api.ProposeRequest{Action: api.ProposeStage, Policy: keyring.FormatPolicy(k.Policy)}, nil
		}
	}
	for _, k := range prev.Keys {
		if keyIndex(next.Keys, k.ID) < 0 {
			return api.ProposeRequest{Action: api.ProposeDrop, KeyID: k.ID}, nil
		}
	}
	var policyChanged *api.KeyEntry
	for _, k := range next.Keys {
		old := prev.Keys[keyIndex(prev.Keys, k.ID)]
		switch {
		case k.State == api.KeyActive && old.State != api.KeyActive:
			return api.ProposeRequest{Action: api.ProposeActivate, KeyID: k.ID}, nil
		case k.State == api.KeyArchived && !sameJSON(old.Archive, k.Archive):
			return api.ProposeRequest{Action: api.ProposeArchive, KeyID: k.ID}, nil
		case k.State == api.KeyRetiring && old.State == api.KeyStaged:
			return api.ProposeRequest{Action: api.ProposeRetire, KeyID: k.ID}, nil
		case policyChanged == nil && old.Policy != nil && k.Policy != nil && !sameJSON(old.Policy, k.Policy):
			policyChanged = &k
		}
	}
	if policyChanged != nil {
		old := prev.Keys[keyIndex(prev.Keys, policyChanged.ID)].Policy
		oldIDs, newIDs := slotIDsOf(old), slotIDsOf(policyChanged.Policy)
		for _, id := range newIDs {
			if !slices.Contains(oldIDs, id) {
				parent, leaf := findSlotParent(policyChanged.Policy, id)
				if parent == nil {
					break
				}
				return api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: policyChanged.ID, ParentNode: parent.ID, Slot: keyring.FormatPolicy(leaf)}, nil
			}
		}
		for _, id := range oldIDs {
			if !slices.Contains(newIDs, id) {
				return api.ProposeRequest{Action: api.ProposeRemoveSlot, KeyID: policyChanged.ID, SlotID: id}, nil
			}
		}
	}
	if d := recordDiff(&api.Record{Format: next.Format, Cluster: next.Cluster, Generation: next.Generation, Parent: next.Parent, Created: next.Created,
		Signers: prev.Signers, Nodes: prev.Nodes, Keys: prev.Keys}, next); d != "" {
		return api.ProposeRequest{}, fmt.Errorf("no single action explains the change: %s", d)
	}
	return api.ProposeRequest{}, errors.New("the record changes nothing")
}

func cloneRecord(r *api.Record) (*api.Record, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var out api.Record
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func sameJSON(a, b any) bool {
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(ja, jb)
}

func recordDiff(want, got *api.Record) string {
	if sameJSON(want, got) {
		return ""
	}
	var d []string
	if want.Format != got.Format || want.Cluster != got.Cluster || want.Generation != got.Generation || want.Parent != got.Parent {
		d = append(d, "the record header differs")
	}
	if !sameJSON(want.Signers, got.Signers) {
		d = append(d, "the signer set becomes "+describeSigners(got.Signers))
	}
	nodes := len(d)
	for _, n := range got.Nodes {
		if i := nodeIndex(want.Nodes, n.Name); i < 0 {
			d = append(d, "node "+n.Name+" is added")
		} else if !sameJSON(want.Nodes[i], n) {
			d = append(d, "node "+n.Name+" changes")
		}
	}
	for _, n := range want.Nodes {
		if nodeIndex(got.Nodes, n.Name) < 0 {
			d = append(d, "node "+n.Name+" is removed")
		}
	}
	if len(d) == nodes && !sameJSON(want.Nodes, got.Nodes) {
		d = append(d, "the node list changes order")
	}
	keys := len(d)
	for _, k := range got.Keys {
		if i := keyIndex(want.Keys, k.ID); i < 0 {
			d = append(d, "key "+k.ID+" is added")
		} else if !sameJSON(want.Keys[i], k) {
			d = append(d, keyDiff(&want.Keys[i], &k))
		}
	}
	for _, k := range want.Keys {
		if keyIndex(got.Keys, k.ID) < 0 {
			d = append(d, "key "+k.ID+" is removed")
		}
	}
	if len(d) == keys && !sameJSON(want.Keys, got.Keys) {
		d = append(d, "the key list changes order")
	}
	if len(d) == 0 {
		d = append(d, "the record differs")
	}
	return strings.Join(d, "; ")
}

func keyDiff(want, got *api.KeyEntry) string {
	var parts []string
	if want.State != got.State {
		parts = append(parts, fmt.Sprintf("state %s, want %s", got.State, want.State))
	}
	if !bytes.Equal(want.Check, got.Check) {
		parts = append(parts, "check value changes")
	}
	if !sameJSON(want.Archive, got.Archive) {
		parts = append(parts, "archive blob changes")
	}
	if !sameJSON(want.Policy, got.Policy) {
		parts = append(parts, policyDiff(want.Policy, got.Policy))
	}
	return "key " + want.ID + ": " + strings.Join(parts, ", ")
}

func policyDiff(want, got *api.PolicyNode) string {
	switch {
	case want == nil && got == nil:
		return ""
	case want == nil:
		return "a policy is added"
	case got == nil:
		return "the policy is removed"
	case want.ID != got.ID:
		return fmt.Sprintf("node %s becomes %s", want.ID, got.ID)
	case (want.Slot == nil) != (got.Slot == nil):
		return fmt.Sprintf("node %s changes between slot and group", want.ID)
	case want.Slot != nil:
		if !sameJSON(want.Slot, got.Slot) {
			return fmt.Sprintf("slot %s at node %s changes", want.Slot.ID, want.ID)
		}
		return ""
	case want.Threshold != got.Threshold || len(want.Children) != len(got.Children):
		return fmt.Sprintf("group %s is %d of %d, want %d of %d", got.ID, got.Threshold, len(got.Children), want.Threshold, len(want.Children))
	}
	for i := range want.Children {
		if s := policyDiff(&want.Children[i], &got.Children[i]); s != "" {
			return s
		}
	}
	if want.NextIndex != got.NextIndex {
		return fmt.Sprintf("group %s has nextIndex %d, want %d", got.ID, got.NextIndex, want.NextIndex)
	}
	return ""
}

func samePolicy(want, got *api.PolicyNode) error {
	if got == nil {
		return errors.New("no policy")
	}
	if got.ID != want.ID {
		return fmt.Errorf("node %s has id %s", want.ID, got.ID)
	}
	if want.Slot != nil {
		w, g := want.Slot, got.Slot
		switch {
		case g == nil || len(got.Children) != 0 || got.Threshold != 0:
			return fmt.Errorf("node %s is not a slot, the request asks for %s", want.ID, keyring.FormatPolicy(want))
		case g.Type != w.Type:
			return fmt.Errorf("node %s holds a %s slot, the request asks for %s", want.ID, g.Type, w.Type)
		case g.ID != w.ID:
			return fmt.Errorf("node %s holds slot id %s, want %s", want.ID, g.ID, w.ID)
		case !maps.Equal(g.Params, w.Params):
			return fmt.Errorf("slot %s: %s", w.ID, paramDiff(g.Params, w.Params))
		case len(g.Wrapped) == 0:
			return fmt.Errorf("slot %s has no wrapped secret", w.ID)
		}
		return nil
	}
	if got.Slot != nil {
		return fmt.Errorf("node %s is a %s slot, the request asks for a group", want.ID, got.Slot.Type)
	}
	if got.Threshold != want.Threshold || len(got.Children) != len(want.Children) {
		return fmt.Errorf("group %s is %d of %d, the request asks for %d of %d", want.ID, got.Threshold, len(got.Children), want.Threshold, len(want.Children))
	}
	if got.NextIndex != want.NextIndex {
		return fmt.Errorf("group %s has nextIndex %d, want %d", want.ID, got.NextIndex, want.NextIndex)
	}
	for i := range want.Children {
		if err := samePolicy(&want.Children[i], &got.Children[i]); err != nil {
			return err
		}
	}
	return nil
}

func paramDiff(got, want map[string]string) string {
	all := maps.Clone(want)
	if all == nil {
		all = map[string]string{}
	}
	maps.Copy(all, got)
	for _, k := range slices.Sorted(maps.Keys(all)) {
		g, gok := got[k]
		w, wok := want[k]
		switch {
		case gok && !wok:
			return fmt.Sprintf("extra param %s=%s", k, shortValue(g))
		case !gok && wok:
			return fmt.Sprintf("param %s is missing, want %s", k, shortValue(w))
		case g != w:
			return fmt.Sprintf("param %s is %s, want %s", k, shortValue(g), shortValue(w))
		}
	}
	return "params differ"
}

func shortValue(s string) string {
	if len(s) <= 48 {
		return strconv.QuoteToASCII(s)
	}
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%s... (%d bytes, sha256 %x)", strconv.QuoteToASCII(s[:16]), len(s), sum[:6])
}

func nextSlotID(root *api.PolicyNode, typ string, params map[string]string) string {
	switch typ {
	case api.SlotTypeTPM:
		return typ + "-" + params["node"]
	case api.SlotTypePassword:
		return typ + "-" + params["name"]
	}
	next := 0
	walkSlots(root, func(_, n *api.PolicyNode) {
		if rest, ok := strings.CutPrefix(n.Slot.ID, n.Slot.Type+"-"); ok && n.Slot.Type == typ {
			if v, err := strconv.Atoi(rest); err == nil && v >= next {
				next = v + 1
			}
		}
	})
	return typ + "-" + strconv.Itoa(next)
}

func walkSlots(n *api.PolicyNode, f func(parent, leaf *api.PolicyNode)) {
	var walk func(parent, n *api.PolicyNode)
	walk = func(parent, n *api.PolicyNode) {
		if n.Slot != nil {
			f(parent, n)
			return
		}
		for i := range n.Children {
			walk(n, &n.Children[i])
		}
	}
	if n != nil {
		walk(nil, n)
	}
}

func slotIDsOf(p *api.PolicyNode) []string {
	var ids []string
	walkSlots(p, func(_, n *api.PolicyNode) { ids = append(ids, n.Slot.ID) })
	return ids
}

func findSlotParent(root *api.PolicyNode, slotID string) (parent, leaf *api.PolicyNode) {
	walkSlots(root, func(p, n *api.PolicyNode) {
		if leaf == nil && n.Slot.ID == slotID {
			parent, leaf = p, n
		}
	})
	return parent, leaf
}

func findPolicyNode(n *api.PolicyNode, id string) *api.PolicyNode {
	if n == nil {
		return nil
	}
	if n.ID == id {
		return n
	}
	for i := range n.Children {
		if f := findPolicyNode(&n.Children[i], id); f != nil {
			return f
		}
	}
	return nil
}

func keyIndex(keys []api.KeyEntry, id string) int {
	return slices.IndexFunc(keys, func(k api.KeyEntry) bool { return k.ID == id })
}

func nodeIndex(nodes []api.NodeInfo, name string) int {
	return slices.IndexFunc(nodes, func(n api.NodeInfo) bool { return n.Name == name })
}

func describeSigners(ss api.SignerSet) string {
	ids := make([]string, len(ss.Keys))
	for i, k := range ss.Keys {
		ids[i] = describeSigner(k)
	}
	return fmt.Sprintf("%d of [%s]", ss.Threshold, strings.Join(ids, ", "))
}

func describeSigner(k api.SignerKey) string {
	s := k.ID + " (" + k.Type + " " + signerFingerprint(k)
	if k.KeyARN != "" {
		s += " " + k.KeyARN
	}
	if k.KeyName != "" {
		s += " " + k.KeyName
	}
	return s + ")"
}

func signerFingerprint(k api.SignerKey) string {
	raw := []byte(k.Public)
	if k.Type == api.SignerTypeSSH {
		if f := strings.Fields(k.Public); len(f) >= 2 {
			if b, err := base64.StdEncoding.DecodeString(f[1]); err == nil {
				raw = b
			}
		}
	} else if b, err := base64.StdEncoding.DecodeString(k.Public); err == nil {
		raw = b
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func describeNode(n api.NodeInfo) string {
	kem := "no ML-KEM key"
	if n.TPMKEMPub != "" {
		kem = "ML-KEM key " + keyFingerprint(n.TPMKEMPub)
	}
	return fmt.Sprintf("%s (wrap key %s, attestation key %s, %s)", n.Name, keyFingerprint(n.TPMWrapPub), keyFingerprint(n.TPMAKPub), kem)
}

func keyFingerprint(b64 string) string {
	if b64 == "" {
		return noneText
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		raw = []byte(b64)
	}
	return Fingerprint(raw)
}
