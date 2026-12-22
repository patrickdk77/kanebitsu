package kmsplugin

import (
	"context"

	"github.com/patrickdk77/kanebitsu/api"
)

// Key is one unlocked root key K. Seal and Open may run concurrently; Wipe
// is called only after every Seal, Open and AddSlot call on the key returned.
type Key interface {
	ID() string
	Used() []string
	Seal(plaintext, aad []byte) ([]byte, error)
	Open(ciphertext, aad []byte) ([]byte, error)
	Wipe()
}

// Keyring is the plugin's view of the keyring module and the slot backends.
// Unlock may call the backends of only the slot types listed in types. It
// takes the secret of any slot that cache holds from cache instead of its
// backend, whatever the slot's type, and puts every secret a backend returns
// into cache. Passphrases are keyed by the NAME of each password leaf.
type Keyring interface {
	EncodeRecord(r *api.Record) ([]byte, error)
	DecodeRecord(body []byte) (*api.Record, error)
	BodyHash(body []byte) string
	ValidateRecord(r *api.Record) error
	VerifyChain(bootstrap api.SignerSet, chain []api.SignedRecord, gen api.GenerationStore) (*api.Record, error)
	ValidateSignerSet(ss api.SignerSet) error
	Unlock(ctx context.Context, types []string, cluster string, entry api.KeyEntry, ops map[string]*api.OperatorInput, cache *LeafCache) (Key, error)
	PendingOperatorSlots(entry api.KeyEntry) []api.PendingSlot
	NewKey(ctx context.Context, cluster string, nodes []api.NodeInfo, policy string, passphrases map[string][]byte) (Key, api.KeyEntry, error)
	AddSlot(ctx context.Context, k Key, cluster string, nodes []api.NodeInfo, entry *api.KeyEntry, parentNode, slot string, passphrases map[string][]byte) error
	RemoveSlot(entry *api.KeyEntry, slotID string) error
	Archive(active Key, cluster string, old Key) (*api.Archived, error)
	Unarchive(active Key, cluster string, entry api.KeyEntry) (Key, error)
}

type NodeInfoSource interface {
	NodeInfo() (api.NodeInfo, error)
}

// Relay carries operator input that admins sealed to this node and that
// the webhook hands back with a tang approval.
type Relay interface {
	// WithRelay returns a context under which a tang slot names
	// operatorSlotIDs in its unlock context and, when the request is
	// approved, passes the returned inputs to deliver before its Unwrap
	// returns. requestHash is the hex SHA-256 of the unlock header value
	// and the request body that this node sent.
	WithRelay(ctx context.Context, operatorSlotIDs []string, deliver func(requestHash string, inputs []api.SealedInput)) context.Context
	// Open unwraps one sealed input with this node's tpm slot.
	Open(ctx context.Context, req api.SlotRequest, sealed []byte) ([]byte, error)
}
