package kmsplugin

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

// Propose returns the unsigned record that would follow the newest one. It
// stores nothing.
func (p *Plugin) Propose(ctx context.Context, req api.ProposeRequest) (*api.ProposeResponse, error) {
	defer func() {
		for _, pw := range req.Passphrases {
			clear(pw)
		}
	}()
	p.proposeMu.Lock()
	defer p.proposeMu.Unlock()

	p.mu.RLock()
	chainLen := len(p.chain)
	var last []byte
	if chainLen > 0 {
		last = p.chain[chainLen-1].Body
	}
	verified := p.record != nil
	p.mu.RUnlock()

	if req.Action == api.ProposeInit {
		return p.proposeInit(ctx, req, chainLen)
	}
	if !verified {
		return nil, errorf(http.StatusConflict, "no verified chain on this node, propose init first")
	}
	next, err := p.kr.DecodeRecord(last)
	if err != nil {
		return nil, errorf(http.StatusInternalServerError, "decode newest record: %v", err)
	}
	next.Generation++
	next.Parent = p.kr.BodyHash(last)
	next.Created = p.now().UTC().Truncate(time.Second)

	switch req.Action {
	case api.ProposeStage:
		err = p.proposeStage(ctx, req, next)
	case api.ProposeActivate:
		err = p.proposeActivate(req, next)
	case api.ProposeRetire:
		err = proposeRetire(req, next)
	case api.ProposeArchive:
		err = p.proposeArchive(req, next)
	case api.ProposeDrop:
		err = proposeDrop(req, next)
	case api.ProposeAddSlot:
		err = p.proposeAddSlot(ctx, req, next)
	case api.ProposeRemoveSlot:
		err = p.proposeRemoveSlot(req, next)
	case api.ProposeAddNode:
		err = proposeAddNode(req, next)
	case api.ProposeRemoveNode:
		err = proposeRemoveNode(req, next)
	case api.ProposeSetSigners:
		err = proposeSetSigners(req, next)
	default:
		err = errorf(http.StatusBadRequest, "unknown action %q", req.Action)
	}
	if err != nil {
		return nil, err
	}
	return p.finishProposal(next)
}

func (p *Plugin) finishProposal(r *api.Record) (*api.ProposeResponse, error) {
	if err := p.kr.ValidateRecord(r); err != nil {
		return nil, errorf(http.StatusBadRequest, "proposed record is invalid: %v", err)
	}
	body, err := p.kr.EncodeRecord(r)
	if err != nil {
		return nil, errorf(http.StatusInternalServerError, "encode record: %v", err)
	}
	return &api.ProposeResponse{Record: *r, Signed: api.SignedRecord{Body: body, Signatures: []api.Signature{}}}, nil
}

func (p *Plugin) proposeInit(ctx context.Context, req api.ProposeRequest, chainLen int) (*api.ProposeResponse, error) {
	if chainLen != 0 {
		return nil, errorf(http.StatusConflict, "init needs an empty chain, this node holds %d records", chainLen)
	}
	if req.Policy == "" {
		return nil, errorf(http.StatusBadRequest, "init needs a policy")
	}
	if req.Signers == nil {
		return nil, errorf(http.StatusBadRequest, "init needs a signer set")
	}
	if err := validateSigners(*req.Signers); err != nil {
		return nil, errorf(http.StatusBadRequest, "signers: %v", err)
	}
	ni := api.NodeInfo{Name: p.cfg.Node}
	if p.node != nil {
		var err error
		if ni, err = p.node.NodeInfo(); err != nil {
			return nil, errorf(http.StatusServiceUnavailable, "node info: %v", err)
		}
		if ni.Name == "" {
			ni.Name = p.cfg.Node
		}
	}
	nodes := []api.NodeInfo{ni}
	k, entry, err := p.kr.NewKey(ctx, p.cfg.Cluster, nodes, req.Policy, req.Passphrases)
	if err != nil {
		return nil, errorf(http.StatusBadRequest, "new key: %v", err)
	}
	k.Wipe()
	entry.State = api.KeyActive
	return p.finishProposal(&api.Record{
		Format:     api.RecordFormat,
		Cluster:    p.cfg.Cluster,
		Generation: 1,
		Created:    p.now().UTC().Truncate(time.Second),
		Signers:    *req.Signers,
		Nodes:      nodes,
		Keys:       []api.KeyEntry{entry},
	})
}

func keyIndex(r *api.Record, id string) (int, error) {
	if id == "" {
		return -1, errorf(http.StatusBadRequest, "keyId is required")
	}
	i := slices.IndexFunc(r.Keys, func(e api.KeyEntry) bool { return e.ID == id })
	if i < 0 {
		return -1, errorf(http.StatusNotFound, "unknown key %q", id)
	}
	return i, nil
}

func activeIndex(r *api.Record) int {
	return slices.IndexFunc(r.Keys, func(e api.KeyEntry) bool { return e.State == api.KeyActive })
}

func (p *Plugin) notLoaded(id string) error {
	return errorf(http.StatusConflict, "key %s is not loaded on node %s", id, p.cfg.Node)
}

func (p *Plugin) proposeStage(ctx context.Context, req api.ProposeRequest, next *api.Record) error {
	if req.Policy == "" {
		return errorf(http.StatusBadRequest, "stage needs a policy")
	}
	k, entry, err := p.kr.NewKey(ctx, next.Cluster, next.Nodes, req.Policy, req.Passphrases)
	if err != nil {
		return errorf(http.StatusBadRequest, "new key: %v", err)
	}
	k.Wipe()
	if _, err := keyIndex(next, entry.ID); err == nil {
		return errorf(http.StatusInternalServerError, "new key id %s is already in the record", entry.ID)
	}
	entry.State = api.KeyStaged
	next.Keys = append(next.Keys, entry)
	return nil
}

func (p *Plugin) proposeActivate(req api.ProposeRequest, next *api.Record) error {
	i, err := keyIndex(next, req.KeyID)
	if err != nil {
		return err
	}
	switch next.Keys[i].State {
	case api.KeyStaged, api.KeyRetiring:
	case api.KeyActive:
		return errorf(http.StatusConflict, "key %s is already active", req.KeyID)
	default:
		return errorf(http.StatusConflict, "key %s is %s and cannot be activated", req.KeyID, next.Keys[i].State)
	}
	if p.loadedHandle(req.KeyID) == nil {
		return p.notLoaded(req.KeyID)
	}
	for j := range next.Keys {
		if next.Keys[j].State == api.KeyActive {
			next.Keys[j].State = api.KeyRetiring
		}
	}
	next.Keys[i].State = api.KeyActive
	return nil
}

func proposeRetire(req api.ProposeRequest, next *api.Record) error {
	i, err := keyIndex(next, req.KeyID)
	if err != nil {
		return err
	}
	switch next.Keys[i].State {
	case api.KeyStaged:
		next.Keys[i].State = api.KeyRetiring
		return nil
	case api.KeyActive:
		return errorf(http.StatusConflict, "key %s is active; activate another key, which retires this one", req.KeyID)
	default:
		return errorf(http.StatusConflict, "key %s is already %s", req.KeyID, next.Keys[i].State)
	}
}

func (p *Plugin) proposeArchive(req api.ProposeRequest, next *api.Record) error {
	i, err := keyIndex(next, req.KeyID)
	if err != nil {
		return err
	}
	a := activeIndex(next)
	if a < 0 {
		return errorf(http.StatusConflict, "archive needs an active key")
	}
	if a == i {
		return errorf(http.StatusConflict, "key %s is active and cannot be archived", req.KeyID)
	}
	activeID := next.Keys[a].ID
	if e := next.Keys[i]; e.Archive != nil && e.Archive.WrappedBy == activeID {
		return errorf(http.StatusConflict, "key %s is already archived under the active key", req.KeyID)
	}
	al := p.loadedHandle(activeID)
	if al == nil {
		return p.notLoaded(activeID)
	}
	ol := p.loadedHandle(req.KeyID)
	if ol == nil {
		return p.notLoaded(req.KeyID)
	}
	var arch *api.Archived
	err = al.use(func(ak Key) error {
		return ol.use(func(ok Key) error {
			var aerr error
			arch, aerr = p.kr.Archive(ak, next.Cluster, ok)
			return aerr
		})
	})
	if err != nil {
		return errorf(http.StatusInternalServerError, "archive: %v", err)
	}
	next.Keys[i].State = api.KeyArchived
	next.Keys[i].Policy = nil
	next.Keys[i].Archive = arch
	return nil
}

func proposeDrop(req api.ProposeRequest, next *api.Record) error {
	i, err := keyIndex(next, req.KeyID)
	if err != nil {
		return err
	}
	if next.Keys[i].State == api.KeyActive {
		return errorf(http.StatusConflict, "key %s is active and cannot be dropped", req.KeyID)
	}
	for _, e := range next.Keys {
		if e.Archive != nil && e.Archive.WrappedBy == req.KeyID {
			return errorf(http.StatusConflict, "key %s still wraps archived key %s; archive %s under the active key first", req.KeyID, e.ID, e.ID)
		}
	}
	next.Keys = slices.Delete(next.Keys, i, i+1)
	return nil
}

func (p *Plugin) proposeAddSlot(ctx context.Context, req api.ProposeRequest, next *api.Record) error {
	i, err := keyIndex(next, req.KeyID)
	if err != nil {
		return err
	}
	if next.Keys[i].Policy == nil {
		return errorf(http.StatusConflict, "key %s is archived and has no slots", req.KeyID)
	}
	if req.Slot == "" {
		return errorf(http.StatusBadRequest, "add-slot needs a slot")
	}
	parent := req.ParentNode
	if parent == "" {
		parent = "r"
	}
	lk := p.loadedHandle(req.KeyID)
	if lk == nil {
		return p.notLoaded(req.KeyID)
	}
	err = lk.use(func(k Key) error {
		return p.kr.AddSlot(ctx, k, next.Cluster, next.Nodes, &next.Keys[i], parent, req.Slot, req.Passphrases)
	})
	if err != nil {
		return errorf(http.StatusBadRequest, "add slot: %v", err)
	}
	return nil
}

func (p *Plugin) proposeRemoveSlot(req api.ProposeRequest, next *api.Record) error {
	i, err := keyIndex(next, req.KeyID)
	if err != nil {
		return err
	}
	e := &next.Keys[i]
	if e.Policy == nil {
		return errorf(http.StatusConflict, "key %s is archived and has no slots", req.KeyID)
	}
	if req.SlotID == "" {
		return errorf(http.StatusBadRequest, "remove-slot needs a slotId")
	}
	if findSlot(e.Policy, req.SlotID) == nil {
		return errorf(http.StatusNotFound, "key %s has no slot %q", req.KeyID, req.SlotID)
	}
	if err := p.kr.RemoveSlot(e, req.SlotID); err != nil {
		return errorf(http.StatusConflict, "%v", err)
	}
	return nil
}

func proposeAddNode(req api.ProposeRequest, next *api.Record) error {
	if req.Node == nil || req.Node.Name == "" {
		return errorf(http.StatusBadRequest, "add-node needs node info with a name")
	}
	if slices.ContainsFunc(next.Nodes, func(n api.NodeInfo) bool { return n.Name == req.Node.Name }) {
		return errorf(http.StatusConflict, "node %s is already in the record", req.Node.Name)
	}
	next.Nodes = append(next.Nodes, *req.Node)
	return nil
}

func proposeRemoveNode(req api.ProposeRequest, next *api.Record) error {
	if req.Node == nil || req.Node.Name == "" {
		return errorf(http.StatusBadRequest, "remove-node needs node.name")
	}
	i := slices.IndexFunc(next.Nodes, func(n api.NodeInfo) bool { return n.Name == req.Node.Name })
	if i < 0 {
		return errorf(http.StatusNotFound, "node %s is not in the record", req.Node.Name)
	}
	next.Nodes = slices.Delete(next.Nodes, i, i+1)
	return nil
}

func proposeSetSigners(req api.ProposeRequest, next *api.Record) error {
	if req.Signers == nil {
		return errorf(http.StatusBadRequest, "set-signers needs a signer set")
	}
	if err := validateSigners(*req.Signers); err != nil {
		return errorf(http.StatusBadRequest, "signers: %v", err)
	}
	next.Signers = *req.Signers
	return nil
}
