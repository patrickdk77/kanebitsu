package api

import (
	"context"
	"errors"
	"time"
)

const RecordFormat = 1

type KeyState string

const (
	KeyStaged   KeyState = "staged"
	KeyActive   KeyState = "active"
	KeyRetiring KeyState = "retiring"
	KeyArchived KeyState = "archived"
)

type Record struct {
	Format     int        `json:"format"`
	Cluster    string     `json:"cluster"`
	Generation uint64     `json:"generation"`
	Parent     string     `json:"parent,omitempty"`
	Created    time.Time  `json:"created"`
	Signers    SignerSet  `json:"signers"`
	Nodes      []NodeInfo `json:"nodes"`
	Keys       []KeyEntry `json:"keys"`
}

type SignerSet struct {
	Threshold int         `json:"threshold"`
	Keys      []SignerKey `json:"keys"`
}

type SignerKey struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Public  string `json:"public"`
	KeyARN  string `json:"keyArn,omitempty"`
	KeyName string `json:"keyName,omitempty"`
	Alg     string `json:"alg,omitempty"`
}

const (
	SignerTypeSSH     = "ssh"
	SignerTypeAWSKMS  = "awskms"
	SignerTypeGCPKMS  = "gcpkms"
	SignerTypeAzureKV = "azurekv"
	SignerTypeMLDSA   = "mldsa"
)

type NodeInfo struct {
	Name       string `json:"name"`
	TPMWrapPub string `json:"tpmWrapPub"`
	TPMAKPub   string `json:"tpmAkPub"`
	TPMKEMPub  string `json:"tpmKemPub,omitempty"`
}

type KeyEntry struct {
	ID      string      `json:"id"`
	State   KeyState    `json:"state"`
	Check   []byte      `json:"check"`
	Policy  *PolicyNode `json:"policy,omitempty"`
	Archive *Archived   `json:"archive,omitempty"`
}

type Archived struct {
	WrappedBy string `json:"wrappedBy"`
	Sealed    []byte `json:"sealed"`
}

type PolicyNode struct {
	ID        string       `json:"id"`
	Threshold int          `json:"t,omitempty"`
	Children  []PolicyNode `json:"children,omitempty"`
	Slot      *SlotEntry   `json:"slot,omitempty"`
	NextIndex int          `json:"nextIndex,omitempty"`
}

type SlotEntry struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Params  map[string]string `json:"params,omitempty"`
	Wrapped []byte            `json:"wrapped"`
}

type SignedRecord struct {
	Body       []byte      `json:"body"`
	Signatures []Signature `json:"signatures"`
}

type Signature struct {
	SignerID string `json:"signer"`
	Sig      []byte `json:"sig"`
}

const (
	NamespaceRecord   = "kanebitsu-record-v1"
	NamespaceApproval = "kanebitsu-approval-v1"
)

type Signer interface {
	ID() string
	Sign(ctx context.Context, namespace string, msg []byte) ([]byte, error)
}

const (
	SlotTypeTPM      = "tpm"
	SlotTypeAWSKMS   = "awskms"
	SlotTypeTang     = "tang"
	SlotTypeAge      = "age"
	SlotTypePassword = "password"
	SlotTypeGCPKMS   = "gcpkms"
	SlotTypeAzureKV  = "azurekv"
)

type SlotRequest struct {
	Cluster string
	KeyID   string
	SlotID  string
	Params  map[string]string
}

func (r SlotRequest) AAD() []byte {
	b := []byte("kanebitsu-slot-v1")
	for _, s := range []string{r.Cluster, r.KeyID, r.SlotID} {
		b = append(b, 0)
		b = append(b, s...)
	}
	return b
}

type OperatorInput struct {
	Passphrase []byte
	Secret     []byte
}

type Slot interface {
	Type() string
	Wrap(ctx context.Context, req SlotRequest, secret []byte, op *OperatorInput) ([]byte, error)
	Unwrap(ctx context.Context, req SlotRequest, wrapped []byte, op *OperatorInput) ([]byte, error)
}

var (
	ErrOperatorRequired = errors.New("slot needs operator input")
	ErrNotThisNode      = errors.New("slot belongs to another node")
	ErrUnavailable      = errors.New("slot backend unavailable")
	ErrDenied           = errors.New("unlock denied")
	ErrRollback         = errors.New("record generation is older than the last accepted one")
)

type SlotRegistry map[string]Slot

type GenerationStore interface {
	Load() (uint64, error)
	Store(gen uint64) error
}

type Attestation struct {
	Node   string         `json:"node"`
	Quote  []byte         `json:"quote"`
	Sig    []byte         `json:"sig"`
	PCRs   map[int][]byte `json:"pcrs,omitempty"`
	PCRAlg string         `json:"pcrAlg,omitempty"`
}

type Attester interface {
	Node() string
	Attest(ctx context.Context, nonce []byte) (Attestation, error)
}

type AttestationVerifier interface {
	Verify(att Attestation, nonce []byte, node NodeInfo) error
}
