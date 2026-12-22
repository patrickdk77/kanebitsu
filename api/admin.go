package api

import "time"

const (
	AdminPathStatus   = "/v1/status"
	AdminPathUnlock   = "/v1/unlock"
	AdminPathChain    = "/v1/chain"
	AdminPathPropose  = "/v1/propose"
	AdminPathNodeInfo = "/v1/node-info"
)

type Status struct {
	Node       string        `json:"node"`
	Cluster    string        `json:"cluster"`
	Generation uint64        `json:"generation"`
	Active     string        `json:"active,omitempty"`
	Keys       []KeyStatus   `json:"keys"`
	Pending    []PendingSlot `json:"pending,omitempty"`
}

type KeyStatus struct {
	ID          string   `json:"id"`
	State       KeyState `json:"state"`
	Loaded      bool     `json:"loaded"`
	UnlockedVia []string `json:"unlockedVia,omitempty"`
	Error       string   `json:"error,omitempty"`
}

type PendingSlot struct {
	KeyID   string            `json:"keyId"`
	SlotID  string            `json:"slotId"`
	Type    string            `json:"type"`
	Params  map[string]string `json:"params,omitempty"`
	Wrapped []byte            `json:"wrapped,omitempty"`
}

type UnlockRequest struct {
	KeyID      string `json:"keyId"`
	SlotID     string `json:"slotId"`
	Passphrase []byte `json:"passphrase,omitempty"`
	Secret     []byte `json:"secret,omitempty"`
}

type UnlockResponse struct {
	Status Status `json:"status"`
}

const (
	ProposeInit       = "init"
	ProposeStage      = "stage"
	ProposeActivate   = "activate"
	ProposeRetire     = "retire"
	ProposeArchive    = "archive"
	ProposeDrop       = "drop"
	ProposeAddSlot    = "add-slot"
	ProposeRemoveSlot = "remove-slot"
	ProposeAddNode    = "add-node"
	ProposeRemoveNode = "remove-node"
	ProposeSetSigners = "set-signers"
)

type ProposeRequest struct {
	Action      string            `json:"action"`
	KeyID       string            `json:"keyId,omitempty"`
	Policy      string            `json:"policy,omitempty"`
	ParentNode  string            `json:"parentNode,omitempty"`
	SlotID      string            `json:"slotId,omitempty"`
	Slot        string            `json:"slot,omitempty"`
	Node        *NodeInfo         `json:"node,omitempty"`
	Signers     *SignerSet        `json:"signers,omitempty"`
	Passphrases map[string][]byte `json:"passphrases,omitempty"`
}

type ProposeResponse struct {
	Record Record       `json:"record"`
	Signed SignedRecord `json:"signed"`
}

type ChainResponse struct {
	Chain []SignedRecord `json:"chain"`
}

type ChainPush struct {
	Records []SignedRecord `json:"records"`
}

const (
	WebhookPathChallenge = "/v1/challenge"
	WebhookPathPending   = "/v1/pending"
	WebhookPathApprove   = "/v1/approve"
	WebhookHeaderNonce   = "X-Kanebitsu-Nonce"
	WebhookHeaderAttest  = "X-Kanebitsu-Attestation"
	WebhookHeaderUnlock  = "X-Kanebitsu-Unlock"
	WebhookPathKEM       = "/v1/kem"
	WebhookHeaderKEM     = "X-Kanebitsu-KEM"
	WebhookHeaderInputs  = "X-Kanebitsu-Inputs"
)

type ChallengeResponse struct {
	Nonce   []byte    `json:"nonce"`
	Expires time.Time `json:"expires"`
}

type UnlockContext struct {
	Cluster  string   `json:"cluster"`
	Node     string   `json:"node"`
	KeyID    string   `json:"keyId"`
	SlotID   string   `json:"slotId"`
	Operator []string `json:"operator,omitempty"`
}

type PendingUnlock struct {
	ID          string        `json:"id"`
	Context     UnlockContext `json:"context"`
	Received    time.Time     `json:"received"`
	Attested    bool          `json:"attested"`
	Remote      string        `json:"remote"`
	Approval    []byte        `json:"approval,omitempty"`
	Signers     []string      `json:"signers,omitempty"`
	RequestHash string        `json:"requestHash,omitempty"`
}

type Approval struct {
	ID          string    `json:"id"`
	Decision    string    `json:"decision"`
	Expires     time.Time `json:"expires"`
	Cluster     string    `json:"cluster,omitempty"`
	RequestHash string    `json:"requestHash,omitempty"`
}

const (
	DecisionApprove = "approve"
	DecisionDeny    = "deny"
)

type SignedApproval struct {
	Body       []byte        `json:"body"`
	Signatures []Signature   `json:"signatures"`
	Inputs     []SealedInput `json:"inputs,omitempty"`
}

type SealedInput struct {
	SlotID string `json:"slotId"`
	Sealed []byte `json:"sealed"`
}
