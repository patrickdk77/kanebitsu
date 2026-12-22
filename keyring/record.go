package keyring

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/patrickdk77/kanebitsu/api"
)

func EncodeRecord(r *api.Record) ([]byte, error) {
	if r == nil {
		return nil, errors.New("nil record")
	}
	return json.Marshal(r)
}

func DecodeRecord(body []byte) (*api.Record, error) {
	var r api.Record
	if err := decodeStrict(body, &r); err != nil {
		return nil, fmt.Errorf("decode record: %w", err)
	}
	return &r, nil
}

func decodeStrict(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func ValidateRecord(r *api.Record) error {
	if r == nil {
		return errors.New("nil record")
	}
	if r.Format != api.RecordFormat {
		return fmt.Errorf("record format %d, want %d", r.Format, api.RecordFormat)
	}
	if r.Cluster == "" {
		return errors.New("record has no cluster")
	}
	if r.Generation < 1 {
		return errors.New("record generation must be at least 1")
	}
	if err := ValidateSignerSet(r.Signers); err != nil {
		return fmt.Errorf("record signers: %w", err)
	}
	names := map[string]bool{}
	for _, n := range r.Nodes {
		if n.Name == "" {
			return errors.New("node with empty name")
		}
		if names[n.Name] {
			return fmt.Errorf("duplicate node %q", n.Name)
		}
		names[n.Name] = true
	}
	ids := map[string]bool{}
	active := 0
	for i := range r.Keys {
		k := &r.Keys[i]
		if k.ID == "" {
			return errors.New("key with empty id")
		}
		if ids[k.ID] {
			return fmt.Errorf("duplicate key %q", k.ID)
		}
		ids[k.ID] = true
		if len(k.Check) != sha256.Size {
			return fmt.Errorf("key %s: check value has %d bytes, want %d", k.ID, len(k.Check), sha256.Size)
		}
		switch k.State {
		case api.KeyActive:
			active++
			fallthrough
		case api.KeyStaged, api.KeyRetiring:
			if k.Archive != nil {
				return fmt.Errorf("key %s: state %s must not carry an archive blob", k.ID, k.State)
			}
			if err := ValidatePolicy(k); err != nil {
				return err
			}
		case api.KeyArchived:
			if k.Policy != nil {
				return fmt.Errorf("key %s: archived key must not carry a policy", k.ID)
			}
			if k.Archive == nil || k.Archive.WrappedBy == "" || len(k.Archive.Sealed) == 0 {
				return fmt.Errorf("key %s: archived key needs wrappedBy and sealed", k.ID)
			}
			if k.Archive.WrappedBy == k.ID {
				return fmt.Errorf("key %s: archived under itself", k.ID)
			}
		default:
			return fmt.Errorf("key %s: unknown state %q", k.ID, k.State)
		}
	}
	if active > 1 {
		return fmt.Errorf("record has %d active keys", active)
	}
	return nil
}

func ValidatePolicy(entry *api.KeyEntry) error {
	if entry.Policy == nil {
		return fmt.Errorf("key %s: no policy", entry.ID)
	}
	if entry.Policy.ID != rootNodeID {
		return fmt.Errorf("key %s: root node id %q, want %q", entry.ID, entry.Policy.ID, rootNodeID)
	}
	slots := map[string]bool{}
	if err := validateNode(entry.Policy, slots); err != nil {
		return fmt.Errorf("key %s: %w", entry.ID, err)
	}
	return nil
}

const rootNodeID = "r"

func validateNode(n *api.PolicyNode, slots map[string]bool) error {
	if n.Slot != nil {
		if len(n.Children) != 0 || n.Threshold != 0 || n.NextIndex != 0 {
			return fmt.Errorf("node %s: leaf has children, threshold or nextIndex", n.ID)
		}
		s := n.Slot
		if s.ID == "" {
			return fmt.Errorf("node %s: slot has no id", n.ID)
		}
		if slots[s.ID] {
			return fmt.Errorf("duplicate slot id %q", s.ID)
		}
		slots[s.ID] = true
		if !knownSlotType(s.Type) {
			return fmt.Errorf("slot %s: unknown type %q", s.ID, s.Type)
		}
		return nil
	}
	if len(n.Children) == 0 {
		return fmt.Errorf("node %s: group without children", n.ID)
	}
	if n.Threshold < 1 || n.Threshold > len(n.Children) {
		return fmt.Errorf("node %s: threshold %d with %d children", n.ID, n.Threshold, len(n.Children))
	}
	if n.NextIndex < 0 || int64(n.NextIndex) >= math.MaxUint32 {
		return fmt.Errorf("node %s: nextIndex %d out of range", n.ID, n.NextIndex)
	}
	seen := map[uint32]bool{}
	for i := range n.Children {
		c := &n.Children[i]
		idx, err := childIndex(n.ID, c.ID)
		if err != nil {
			return err
		}
		if seen[idx] {
			return fmt.Errorf("node %s: duplicate child id %s", n.ID, c.ID)
		}
		seen[idx] = true
		if err := validateNode(c, slots); err != nil {
			return err
		}
	}
	return nil
}

func childIndex(parentID, childID string) (uint32, error) {
	rest, ok := strings.CutPrefix(childID, parentID+".")
	if !ok || rest == "" || (len(rest) > 1 && rest[0] == '0') {
		return 0, fmt.Errorf("child id %q does not extend %q", childID, parentID)
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("child id %q does not extend %q", childID, parentID)
		}
	}
	v, err := strconv.ParseUint(rest, 10, 32)
	if err != nil || v >= math.MaxUint32 {
		return 0, fmt.Errorf("child id %q: index out of range", childID)
	}
	return uint32(v), nil
}

func knownSlotType(t string) bool {
	switch t {
	case api.SlotTypeTPM, api.SlotTypeAWSKMS, api.SlotTypeTang, api.SlotTypeAge, api.SlotTypePassword,
		api.SlotTypeGCPKMS, api.SlotTypeAzureKV:
		return true
	}
	return false
}
