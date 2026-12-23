package driver

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	DriverName      = "secrets.kanebitsu"
	TokenAudience   = "sts.amazonaws.com" //nolint:gosec // a token audience name, not a credential
	RoleAnnotation  = "eks.amazonaws.com/role-arn"
	AzureAudience   = "api://AzureADTokenExchange"
	DefaultFileMode = os.FileMode(0o440)

	AttrSecrets  = "secrets"
	AttrRegion   = "region"
	AttrFileMode = "fileMode"
	AttrRoleARN  = "roleArn"

	AttrPodName        = "csi.storage.k8s.io/pod.name"
	AttrPodNamespace   = "csi.storage.k8s.io/pod.namespace"
	AttrPodUID         = "csi.storage.k8s.io/pod.uid"
	AttrEphemeral      = "csi.storage.k8s.io/ephemeral"
	AttrServiceAccount = "csi.storage.k8s.io/serviceAccount.name"
	AttrTokens         = "csi.storage.k8s.io/serviceAccount.tokens" //nolint:gosec // the CSI attribute key for tokens, not a credential
)

type VolumeAttributes struct {
	Pod           api.PodIdentity
	Refs          []api.SecretRef
	FileMode      os.FileMode
	EmptyAudience bool
}

func ParseAttributes(attrs map[string]string) (VolumeAttributes, error) {
	var va VolumeAttributes
	pod := api.PodIdentity{
		Namespace:      attrs[AttrPodNamespace],
		Name:           attrs[AttrPodName],
		UID:            attrs[AttrPodUID],
		ServiceAccount: attrs[AttrServiceAccount],
		RoleARN:        strings.TrimSpace(attrs[AttrRoleARN]),
	}
	for k, v := range map[string]string{
		AttrPodNamespace:   pod.Namespace,
		AttrPodName:        pod.Name,
		AttrPodUID:         pod.UID,
		AttrServiceAccount: pod.ServiceAccount,
	} {
		if v == "" {
			return va, fmt.Errorf("volume attribute %s is missing; the CSIDriver needs podInfoOnMount: true", k)
		}
	}
	tokens, _, err := ParseTokens(attrs)
	if err != nil {
		return va, err
	}
	pod.Tokens, pod.Token, pod.TokenExpiry = tokens.All, tokens.AWS, tokens.AWSExpiry

	refs, err := parseRefs(attrs[AttrSecrets], strings.TrimSpace(attrs[AttrRegion]))
	if err != nil {
		return va, err
	}
	mode, err := parseFileMode(attrs[AttrFileMode])
	if err != nil {
		return va, err
	}
	return VolumeAttributes{Pod: pod, Refs: refs, FileMode: mode, EmptyAudience: tokens.EmptyAudience}, nil
}

func parseRefs(raw, region string) ([]api.SecretRef, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("volume attribute %s is missing", AttrSecrets)
	}
	var refs []api.SecretRef
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&refs); err != nil {
		return nil, fmt.Errorf("volume attribute %s: %w", AttrSecrets, err)
	}
	if len(refs) == 0 {
		return nil, fmt.Errorf("volume attribute %s lists no secrets", AttrSecrets)
	}
	seen := map[string]bool{}
	for i := range refs {
		r := &refs[i]
		if r.ID == "" {
			return nil, fmt.Errorf("volume attribute %s: entry %d has no id", AttrSecrets, i)
		}
		switch p := strings.ToLower(strings.TrimSpace(r.Provider)); p {
		case "", api.ProviderAWS:
			r.Provider = api.ProviderAWS
		case api.ProviderGCP, api.ProviderAzure:
			r.Provider = p
		default:
			return nil, fmt.Errorf("volume attribute %s: entry %d has unknown provider %q", AttrSecrets, i, r.Provider)
		}
		if err := validFileName(r.File); err != nil {
			return nil, fmt.Errorf("volume attribute %s: entry %d: %w", AttrSecrets, i, err)
		}
		if seen[r.File] {
			return nil, fmt.Errorf("volume attribute %s: file %q appears twice", AttrSecrets, r.File)
		}
		seen[r.File] = true
		if r.Region == "" && r.Provider == api.ProviderAWS {
			r.Region = region
		}
	}
	return refs, nil
}

func validFileName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("file name %q must be a plain file name", name)
	}
	return nil
}

func parseFileMode(raw string) (os.FileMode, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultFileMode, nil
	}
	m, err := strconv.ParseUint(raw, 8, 32)
	if err != nil || m > 0o777 {
		return 0, fmt.Errorf("volume attribute %s=%q is not an octal permission mode", AttrFileMode, raw)
	}
	return os.FileMode(m), nil
}

func needsRole(refs []api.SecretRef) bool {
	for _, r := range refs {
		if r.Provider == api.ProviderAWS {
			return true
		}
	}
	return false
}

type serviceAccountToken struct {
	Token               string    `json:"token"`
	ExpirationTimestamp time.Time `json:"expirationTimestamp"`
}

type Tokens struct {
	All           map[string]string
	AWS           string
	AWSExpiry     time.Time
	EmptyAudience bool
}

func ParseTokens(attrs map[string]string) (Tokens, bool, error) {
	raw := attrs[AttrTokens]
	if raw == "" {
		return Tokens{}, false, nil
	}
	var parsed map[string]serviceAccountToken
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return Tokens{}, false, fmt.Errorf("volume attribute %s: %w", AttrTokens, err)
	}
	t := Tokens{All: map[string]string{}}
	for aud, tok := range parsed {
		if aud == "" {
			t.EmptyAudience = true
			continue
		}
		if tok.Token != "" {
			t.All[aud] = tok.Token
		}
	}
	if len(t.All) == 0 {
		return Tokens{EmptyAudience: t.EmptyAudience}, false, nil
	}
	if aws, ok := parsed[TokenAudience]; ok {
		t.AWS, t.AWSExpiry = aws.Token, aws.ExpirationTimestamp
	}
	return t, true, nil
}

func parseMountGroup(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	g, err := strconv.ParseUint(raw, 10, 31)
	if err != nil {
		return 0, fmt.Errorf("volume mount group %q is not a numeric group ID", raw)
	}
	return int(g), nil
}
