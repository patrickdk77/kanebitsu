package kmsplugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"slices"
	"sync"

	"github.com/patrickdk77/kanebitsu/api"
)

// LeafCache holds the secrets that slots returned while one key is being
// unlocked, so a later try reuses them instead of calling the backend
// again. It lives in memory only. A nil *LeafCache caches nothing.
type LeafCache struct {
	mu     sync.Mutex
	leaves map[string]cachedLeaf
	wiped  bool
}

type cachedLeaf struct {
	typ    string
	fp     [sha256.Size]byte
	secret []byte
}

func leafFingerprint(typ string, req api.SlotRequest, wrapped []byte) [sha256.Size]byte {
	h := sha256.New()
	field := func(b []byte) {
		h.Write(binary.AppendUvarint(nil, uint64(len(b))))
		h.Write(b)
	}
	field(req.AAD())
	field([]byte(typ))
	h.Write(binary.AppendUvarint(nil, uint64(len(req.Params))))
	for _, k := range slices.Sorted(maps.Keys(req.Params)) {
		field([]byte(k))
		field([]byte(req.Params[k]))
	}
	field(wrapped)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// Get returns a copy of the secret cached for the slot that req names. It
// misses when the slot's type, params or wrapped bytes differ from the
// ones the secret came from.
func (c *LeafCache) Get(typ string, req api.SlotRequest, wrapped []byte) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	fp := leafFingerprint(typ, req, wrapped)
	c.mu.Lock()
	defer c.mu.Unlock()
	l, ok := c.leaves[req.SlotID]
	if !ok || l.fp != fp {
		return nil, false
	}
	return bytes.Clone(l.secret), true
}

// Put keeps a copy of the secret that the slot named by req returned. A
// wiped cache drops it.
func (c *LeafCache) Put(typ string, req api.SlotRequest, wrapped, secret []byte) {
	if c == nil {
		return
	}
	fp := leafFingerprint(typ, req, wrapped)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wiped {
		return
	}
	if c.leaves == nil {
		c.leaves = map[string]cachedLeaf{}
	}
	if old, ok := c.leaves[req.SlotID]; ok {
		clear(old.secret)
	}
	c.leaves[req.SlotID] = cachedLeaf{typ: typ, fp: fp, secret: bytes.Clone(secret)}
}

// HasType reports whether the cache holds a secret from a slot of type typ.
func (c *LeafCache) HasType(typ string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.leaves {
		if l.typ == typ {
			return true
		}
	}
	return false
}

// Forget wipes the secret cached for one slot.
func (c *LeafCache) Forget(slotID string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.leaves[slotID]; ok {
		clear(l.secret)
		delete(c.leaves, slotID)
	}
}

// Wipe zeroes every cached secret. Later Puts are dropped.
func (c *LeafCache) Wipe() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.leaves {
		clear(l.secret)
	}
	c.leaves = nil
	c.wiped = true
}

// Len returns the number of cached secrets.
func (c *LeafCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.leaves)
}

// prune wipes the secrets of slots that entry no longer holds exactly as
// they were when the secret was cached.
func (c *LeafCache) prune(cluster string, entry api.KeyEntry) {
	if c == nil {
		return
	}
	keep := map[string][sha256.Size]byte{}
	eachSlot(entry.Policy, func(s *api.SlotEntry) {
		req := api.SlotRequest{Cluster: cluster, KeyID: entry.ID, SlotID: s.ID, Params: s.Params}
		keep[s.ID] = leafFingerprint(s.Type, req, s.Wrapped)
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, l := range c.leaves {
		if fp, ok := keep[id]; !ok || fp != l.fp {
			clear(l.secret)
			delete(c.leaves, id)
		}
	}
}

func eachSlot(n *api.PolicyNode, fn func(*api.SlotEntry)) {
	if n == nil {
		return
	}
	if n.Slot != nil {
		fn(n.Slot)
	}
	for i := range n.Children {
		eachSlot(&n.Children[i], fn)
	}
}
