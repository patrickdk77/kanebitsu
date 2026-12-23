package keyring

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/share"

	"github.com/patrickdk77/kanebitsu/api"
)

var errWiped = errors.New("key material was wiped")

type PolicySpec struct {
	Threshold int
	Children  []PolicySpec
	Slot      *SlotSpec
}

type SlotSpec struct {
	Type   string
	Name   string
	Params map[string]string
}

type Unlocked struct {
	mu      sync.RWMutex
	keyID   string
	k       []byte
	sealKey []byte
	root    kyber.Scalar
	groups  map[string]kyber.Scalar
	report  UnlockReport
	wiped   bool
}

type UnlockReport struct {
	KeyID  string
	Used   []string
	Errors map[string]string
}

type UnlockError struct {
	KeyID   string
	Report  UnlockReport
	Pending []api.PendingSlot
	causes  []error
	msg     string
}

func (e *UnlockError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "unlock key %s: %s", e.KeyID, e.msg)
	for _, id := range slices.Sorted(maps.Keys(e.Report.Errors)) {
		fmt.Fprintf(&b, "; %s: %s", id, e.Report.Errors[id])
	}
	return b.String()
}

func (e *UnlockError) Unwrap() []error { return e.causes }

func newUnlocked(id string, k []byte, root kyber.Scalar, groups map[string]kyber.Scalar, rep UnlockReport) *Unlocked {
	return &Unlocked{
		keyID:   id,
		k:       k,
		sealKey: deriveKey(k, "kanebitsu seal v1"),
		root:    root,
		groups:  groups,
		report:  rep,
	}
}

func (u *Unlocked) KeyID() string { return u.keyID }

func (u *Unlocked) Report() UnlockReport {
	u.mu.RLock()
	defer u.mu.RUnlock()
	r := u.report
	r.Used = slices.Clone(r.Used)
	r.Errors = maps.Clone(r.Errors)
	return r
}

func (u *Unlocked) Wipe() {
	u.mu.Lock()
	defer u.mu.Unlock()
	clear(u.k)
	clear(u.sealKey)
	if u.root != nil {
		u.root.Zero()
	}
	for _, s := range u.groups {
		s.Zero()
	}
	u.k, u.sealKey, u.root, u.groups = nil, nil, nil, nil
	u.wiped = true
}

func normalizedParams(s SlotSpec) map[string]string {
	p := maps.Clone(s.Params)
	if p == nil {
		p = map[string]string{}
	}
	switch s.Type {
	case api.SlotTypeTPM:
		if p["node"] == "" {
			p["node"] = s.Name
		}
	case api.SlotTypePassword:
		if p["name"] == "" {
			p["name"] = s.Name
		}
	}
	return p
}

func slotName(typ string, p map[string]string) string {
	switch typ {
	case api.SlotTypeTPM:
		return p["node"]
	case api.SlotTypePassword:
		return p["name"]
	}
	return ""
}

func slotParams(spec SlotSpec, nodes []api.NodeInfo) (map[string]string, error) {
	if !knownSlotType(spec.Type) {
		return nil, fmt.Errorf("unknown slot type %q", spec.Type)
	}
	p := normalizedParams(spec)
	switch spec.Type {
	case api.SlotTypeTPM:
		if err := checkName(p["node"]); err != nil {
			return nil, fmt.Errorf("tpm node: %w", err)
		}
		i := slices.IndexFunc(nodes, func(n api.NodeInfo) bool { return n.Name == p["node"] })
		if i < 0 {
			return nil, fmt.Errorf("tpm node %q is not in the record", p["node"])
		}
		if nodes[i].TPMWrapPub == "" {
			return nil, fmt.Errorf("tpm node %q has no wrap key", p["node"])
		}
		p["pub"] = nodes[i].TPMWrapPub
		if nodes[i].TPMKEMPub != "" {
			p["kem"] = nodes[i].TPMKEMPub
		} else {
			delete(p, "kem")
		}
	case api.SlotTypePassword:
		if err := checkName(p["name"]); err != nil {
			return nil, fmt.Errorf("password name: %w", err)
		}
	}
	return p, nil
}

type slotIDs struct {
	used map[string]bool
	next map[string]int
}

func newSlotIDs(root *api.PolicyNode) *slotIDs {
	ids := &slotIDs{used: map[string]bool{}, next: map[string]int{}}
	walkLeaves(root, func(n *api.PolicyNode) {
		ids.used[n.Slot.ID] = true
		if rest, ok := strings.CutPrefix(n.Slot.ID, n.Slot.Type+"-"); ok {
			if v, err := strconv.Atoi(rest); err == nil && v >= ids.next[n.Slot.Type] {
				ids.next[n.Slot.Type] = v + 1
			}
		}
	})
	return ids
}

func (s *slotIDs) assign(typ string, params map[string]string) (string, error) {
	var id string
	if name := slotName(typ, params); name != "" {
		id = typ + "-" + name
	} else {
		id = typ + "-" + strconv.Itoa(s.next[typ])
		s.next[typ]++
	}
	if s.used[id] {
		return "", fmt.Errorf("slot id %s is already in use", id)
	}
	s.used[id] = true
	return id, nil
}

func walkLeaves(n *api.PolicyNode, f func(*api.PolicyNode)) {
	if n == nil {
		return
	}
	if n.Slot != nil {
		f(n)
		return
	}
	for i := range n.Children {
		walkLeaves(&n.Children[i], f)
	}
}

func buildTree(spec *PolicySpec, id string, nodes []api.NodeInfo, ids *slotIDs) (api.PolicyNode, error) {
	if spec == nil {
		return api.PolicyNode{}, errors.New("nil policy")
	}
	if spec.Slot != nil {
		if len(spec.Children) != 0 || spec.Threshold != 0 {
			return api.PolicyNode{}, fmt.Errorf("node %s: slot with children or threshold", id)
		}
		p, err := slotParams(*spec.Slot, nodes)
		if err != nil {
			return api.PolicyNode{}, fmt.Errorf("node %s: %w", id, err)
		}
		sid, err := ids.assign(spec.Slot.Type, p)
		if err != nil {
			return api.PolicyNode{}, fmt.Errorf("node %s: %w", id, err)
		}
		return api.PolicyNode{ID: id, Slot: &api.SlotEntry{ID: sid, Type: spec.Slot.Type, Params: p}}, nil
	}
	if spec.Threshold < 1 || spec.Threshold > len(spec.Children) {
		return api.PolicyNode{}, fmt.Errorf("node %s: threshold %d with %d children", id, spec.Threshold, len(spec.Children))
	}
	n := api.PolicyNode{ID: id, Threshold: spec.Threshold}
	for i := range spec.Children {
		c, err := buildTree(&spec.Children[i], id+"."+strconv.Itoa(i), nodes, ids)
		if err != nil {
			return api.PolicyNode{}, err
		}
		n.Children = append(n.Children, c)
	}
	return n, nil
}

func lookupOp(ops map[string]*api.OperatorInput, slot *api.SlotEntry) *api.OperatorInput {
	if op, ok := ops[slot.ID]; ok {
		return op
	}
	if slot.Type == api.SlotTypePassword {
		return ops[slot.Params["name"]]
	}
	return nil
}

func wrapLeaf(ctx context.Context, reg api.SlotRegistry, cluster, keyID string, slot *api.SlotEntry, secret kyber.Scalar, op *api.OperatorInput) error {
	b, ok := reg[slot.Type]
	if !ok || b == nil {
		return fmt.Errorf("slot %s: no backend for type %s", slot.ID, slot.Type)
	}
	req := api.SlotRequest{Cluster: cluster, KeyID: keyID, SlotID: slot.ID, Params: maps.Clone(slot.Params)}
	sb := scalarBytes(secret)
	defer clear(sb)
	w, err := b.Wrap(ctx, req, sb, op)
	if err != nil {
		return fmt.Errorf("slot %s: wrap: %w", slot.ID, err)
	}
	slot.Wrapped = w
	return nil
}

func wrapTree(ctx context.Context, reg api.SlotRegistry, cluster, keyID string, n *api.PolicyNode, secret kyber.Scalar, groups map[string]kyber.Scalar, ops map[string]*api.OperatorInput) error {
	if n.Slot != nil {
		return wrapLeaf(ctx, reg, cluster, keyID, n.Slot, secret, lookupOp(ops, n.Slot))
	}
	groups[n.ID] = secret.Clone()
	p, err := groupPoly(secret, n.ID, n.Threshold)
	if err != nil {
		return err
	}
	defer wipePoly(p)
	for i := range n.Children {
		c := &n.Children[i]
		idx, err := childIndex(n.ID, c.ID)
		if err != nil {
			return err
		}
		cs := p.Eval(idx).V
		err = wrapTree(ctx, reg, cluster, keyID, c, cs, groups, ops)
		cs.Zero()
		if err != nil {
			return err
		}
	}
	return nil
}

func NewKey(ctx context.Context, reg api.SlotRegistry, cluster string, nodes []api.NodeInfo, spec *PolicySpec, ops map[string]*api.OperatorInput) (*Unlocked, api.KeyEntry, error) {
	if cluster == "" {
		return nil, api.KeyEntry{}, errors.New("new key: empty cluster")
	}
	id, err := newKeyID()
	if err != nil {
		return nil, api.KeyEntry{}, err
	}
	tree, err := buildTree(spec, rootNodeID, nodes, newSlotIDs(nil))
	if err != nil {
		return nil, api.KeyEntry{}, fmt.Errorf("new key: %w", err)
	}
	s := randomScalar()
	groups := map[string]kyber.Scalar{}
	if err := wrapTree(ctx, reg, cluster, id, &tree, s, groups, ops); err != nil {
		s.Zero()
		for _, g := range groups {
			g.Zero()
		}
		return nil, api.KeyEntry{}, fmt.Errorf("new key: %w", err)
	}
	k := rootKey(s)
	entry := api.KeyEntry{ID: id, State: api.KeyStaged, Check: checkValue(k, id), Policy: &tree}
	return newUnlocked(id, k, s, groups, UnlockReport{KeyID: id}), entry, nil
}

type unlocker struct {
	ctx     context.Context
	reg     api.SlotRegistry
	cluster string
	keyID   string
	ops     map[string]*api.OperatorInput
	errs    map[string]string
	causes  []error
	pending []api.PendingSlot
	groups  map[string]kyber.Scalar
}

func (u *unlocker) fail(id string, err error) {
	u.errs[id] = err.Error()
	u.causes = append(u.causes, err)
}

func (u *unlocker) node(n *api.PolicyNode) (kyber.Scalar, []string, error) {
	if n.Slot != nil {
		return u.leaf(n.Slot)
	}
	var shares []*share.PriShare
	var used []string
	defer func() {
		for _, s := range shares {
			s.V.Zero()
		}
	}()
	for i := range n.Children {
		if len(shares) == n.Threshold {
			break
		}
		c := &n.Children[i]
		idx, err := childIndex(n.ID, c.ID)
		if err != nil {
			return nil, nil, err
		}
		s, cu, err := u.node(c)
		if err != nil {
			continue
		}
		shares = append(shares, &share.PriShare{I: idx, V: s})
		used = append(used, cu...)
	}
	if len(shares) < n.Threshold {
		err := fmt.Errorf("group %s opened %d of %d needed children", n.ID, len(shares), n.Threshold)
		u.errs[n.ID] = err.Error()
		return nil, nil, err
	}
	th := n.Threshold
	if th < 0 || th > math.MaxUint32 {
		err := fmt.Errorf("group %s: threshold %d is out of range", n.ID, th)
		u.errs[n.ID] = err.Error()
		return nil, nil, err
	}
	t := uint32(th)
	poly, err := share.RecoverPriPoly(suite, shares, t, t)
	if err != nil {
		u.fail(n.ID, err)
		return nil, nil, err
	}
	defer wipePoly(poly)
	secret := poly.Secret().Clone()
	want, err := groupPoly(secret, n.ID, n.Threshold)
	if err != nil {
		secret.Zero()
		u.fail(n.ID, err)
		return nil, nil, err
	}
	defer wipePoly(want)
	if !want.Equal(poly) {
		secret.Zero()
		err := fmt.Errorf("group %s: the shares of %s do not agree", n.ID, strings.Join(used, ", "))
		u.fail(n.ID, err)
		return nil, nil, err
	}
	u.groups[n.ID] = secret.Clone()
	return secret, used, nil
}

func (u *unlocker) leaf(slot *api.SlotEntry) (kyber.Scalar, []string, error) {
	if err := u.ctx.Err(); err != nil {
		u.fail(slot.ID, err)
		return nil, nil, err
	}
	b, ok := u.reg[slot.Type]
	if !ok || b == nil {
		err := fmt.Errorf("no backend for type %s", slot.Type)
		u.fail(slot.ID, err)
		return nil, nil, err
	}
	req := api.SlotRequest{Cluster: u.cluster, KeyID: u.keyID, SlotID: slot.ID, Params: maps.Clone(slot.Params)}
	out, err := b.Unwrap(u.ctx, req, slot.Wrapped, lookupOp(u.ops, slot))
	if err != nil {
		u.fail(slot.ID, err)
		if errors.Is(err, api.ErrOperatorRequired) {
			u.pending = append(u.pending, pendingSlot(u.keyID, slot))
		}
		return nil, nil, err
	}
	s, err := decodeShare(out)
	clear(out)
	if err != nil {
		u.fail(slot.ID, err)
		return nil, nil, err
	}
	return s, []string{slot.ID}, nil
}

func pendingSlot(keyID string, s *api.SlotEntry) api.PendingSlot {
	return api.PendingSlot{KeyID: keyID, SlotID: s.ID, Type: s.Type, Params: maps.Clone(s.Params), Wrapped: slices.Clone(s.Wrapped)}
}

func Unlock(ctx context.Context, reg api.SlotRegistry, cluster string, entry api.KeyEntry, ops map[string]*api.OperatorInput) (*Unlocked, error) {
	if entry.Policy == nil {
		return nil, fmt.Errorf("unlock key %s: no policy (archived keys open with Unarchive)", entry.ID)
	}
	if err := ValidatePolicy(&entry); err != nil {
		return nil, fmt.Errorf("unlock: %w", err)
	}
	ul := &unlocker{
		ctx: ctx, reg: reg, cluster: cluster, keyID: entry.ID, ops: ops,
		errs: map[string]string{}, groups: map[string]kyber.Scalar{},
	}
	wipeGroups := func() {
		for _, g := range ul.groups {
			g.Zero()
		}
	}
	s, used, err := ul.node(entry.Policy)
	rep := UnlockReport{KeyID: entry.ID, Used: used, Errors: ul.errs}
	if err != nil {
		wipeGroups()
		return nil, &UnlockError{KeyID: entry.ID, Report: rep, Pending: ul.pending, causes: ul.causes, msg: "policy not satisfied"}
	}
	k := rootKey(s)
	if !hmac.Equal(checkValue(k, entry.ID), entry.Check) {
		clear(k)
		s.Zero()
		wipeGroups()
		return nil, &UnlockError{KeyID: entry.ID, Report: rep, Pending: ul.pending, causes: []error{ErrCheckMismatch}, msg: ErrCheckMismatch.Error()}
	}
	return newUnlocked(entry.ID, k, s, ul.groups, rep), nil
}

func PendingOperatorSlots(entry api.KeyEntry) []api.PendingSlot {
	var out []api.PendingSlot
	walkLeaves(entry.Policy, func(n *api.PolicyNode) {
		if n.Slot.Type == api.SlotTypeAge || n.Slot.Type == api.SlotTypePassword {
			out = append(out, pendingSlot(entry.ID, n.Slot))
		}
	})
	return out
}

func findPath(n *api.PolicyNode, id string) []*api.PolicyNode {
	if n.ID == id {
		return []*api.PolicyNode{n}
	}
	if !strings.HasPrefix(id, n.ID+".") {
		return nil
	}
	for i := range n.Children {
		if p := findPath(&n.Children[i], id); p != nil {
			return append([]*api.PolicyNode{n}, p...)
		}
	}
	return nil
}

func (u *Unlocked) groupSecret(path []*api.PolicyNode) (kyber.Scalar, error) {
	s := u.root.Clone()
	for i := 1; i < len(path); i++ {
		parent, child := path[i-1], path[i]
		if g, ok := u.groups[child.ID]; ok {
			s.Zero()
			s = g.Clone()
			continue
		}
		idx, err := childIndex(parent.ID, child.ID)
		if err != nil {
			s.Zero()
			return nil, err
		}
		next, err := childShare(s, parent.ID, parent.Threshold, idx)
		s.Zero()
		if err != nil {
			return nil, err
		}
		s = next
	}
	return s, nil
}

func (u *Unlocked) AddSlot(ctx context.Context, reg api.SlotRegistry, cluster string, nodes []api.NodeInfo, entry *api.KeyEntry, parentNode string, spec SlotSpec, op *api.OperatorInput) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.wiped {
		return errWiped
	}
	if entry == nil || entry.ID != u.keyID {
		return fmt.Errorf("add slot: entry is not key %s", u.keyID)
	}
	if u.root == nil {
		return fmt.Errorf("add slot: key %s was opened from its archive and has no policy secrets", u.keyID)
	}
	if err := ValidatePolicy(entry); err != nil {
		return fmt.Errorf("add slot: %w", err)
	}
	path := findPath(entry.Policy, parentNode)
	if path == nil {
		return fmt.Errorf("add slot: key %s has no node %q", entry.ID, parentNode)
	}
	parent := path[len(path)-1]
	if parent.Slot != nil {
		return fmt.Errorf("add slot: node %s is a slot, not a group", parentNode)
	}
	params, err := slotParams(spec, nodes)
	if err != nil {
		return fmt.Errorf("add slot: %w", err)
	}
	sid, err := newSlotIDs(entry.Policy).assign(spec.Type, params)
	if err != nil {
		return fmt.Errorf("add slot: %w", err)
	}
	var idx uint32
	for _, c := range parent.Children {
		ci, cerr := childIndex(parent.ID, c.ID)
		if cerr != nil {
			return cerr
		}
		if ci >= idx {
			idx = ci + 1
		}
	}
	if next := parent.NextIndex; next > int(idx) {
		if next < 0 || next > math.MaxUint32 {
			return fmt.Errorf("add slot: group %s next index %d is out of range", parent.ID, next)
		}
		idx = uint32(next)
	}
	gs, err := u.groupSecret(path)
	if err != nil {
		return fmt.Errorf("add slot: %w", err)
	}
	cs, err := childShare(gs, parent.ID, parent.Threshold, idx)
	gs.Zero()
	if err != nil {
		return fmt.Errorf("add slot: %w", err)
	}
	defer cs.Zero()
	slot := &api.SlotEntry{ID: sid, Type: spec.Type, Params: params}
	if err := wrapLeaf(ctx, reg, cluster, entry.ID, slot, cs, op); err != nil {
		return fmt.Errorf("add slot: %w", err)
	}
	parent.Children = append(parent.Children, api.PolicyNode{ID: parent.ID + "." + strconv.FormatUint(uint64(idx), 10), Slot: slot})
	parent.NextIndex = int(idx) + 1
	return nil
}

func RemoveSlot(entry *api.KeyEntry, slotID string) error {
	if entry == nil || entry.Policy == nil {
		return errors.New("remove slot: key has no policy")
	}
	if entry.Policy.Slot != nil {
		return fmt.Errorf("remove slot: %s is the only slot of key %s", slotID, entry.ID)
	}
	var parent *api.PolicyNode
	pos := -1
	var find func(n *api.PolicyNode)
	find = func(n *api.PolicyNode) {
		for i := range n.Children {
			c := &n.Children[i]
			if c.Slot != nil && c.Slot.ID == slotID {
				parent, pos = n, i
				return
			}
			find(c)
		}
	}
	find(entry.Policy)
	if parent == nil {
		return fmt.Errorf("remove slot: key %s has no slot %s", entry.ID, slotID)
	}
	if len(parent.Children)-1 < parent.Threshold {
		return fmt.Errorf("remove slot: group %s needs %d children and would keep %d", parent.ID, parent.Threshold, len(parent.Children)-1)
	}
	for _, c := range parent.Children {
		ci, err := childIndex(parent.ID, c.ID)
		if err != nil {
			return fmt.Errorf("remove slot: %w", err)
		}
		if int(ci) >= parent.NextIndex {
			parent.NextIndex = int(ci) + 1
		}
	}
	parent.Children = slices.Delete(parent.Children, pos, pos+1)
	return nil
}
