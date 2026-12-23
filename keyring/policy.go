package keyring

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/patrickdk77/kanebitsu/api"
)

const maxPolicyDepth = 32

const paramAttest = "attest"

type policyParser struct {
	s   string
	pos int
}

func ParsePolicy(expr string) (*PolicySpec, error) {
	p := &policyParser{s: expr}
	spec, err := p.policy(0)
	if err != nil {
		return nil, err
	}
	if err := p.end(); err != nil {
		return nil, err
	}
	return spec, nil
}

func ParseSlot(expr string) (*SlotSpec, error) {
	p := &policyParser{s: expr}
	p.ws()
	if p.pos < len(p.s) && isDigit(p.s[p.pos]) {
		return nil, p.errorf("expected a slot, found a group")
	}
	s, err := p.leaf()
	if err != nil {
		return nil, err
	}
	if err := p.end(); err != nil {
		return nil, err
	}
	return s, nil
}

func (p *policyParser) errorf(format string, args ...any) error {
	return fmt.Errorf("policy: offset %d: %s", p.pos, fmt.Sprintf(format, args...))
}

func (p *policyParser) ws() {
	for p.pos < len(p.s) && isSpace(p.s[p.pos]) {
		p.pos++
	}
}

func (p *policyParser) end() error {
	p.ws()
	if p.pos != len(p.s) {
		return p.errorf("unexpected %q", p.s[p.pos:])
	}
	return nil
}

func (p *policyParser) policy(depth int) (*PolicySpec, error) {
	if depth >= maxPolicyDepth {
		return nil, p.errorf("nested more than %d levels", maxPolicyDepth)
	}
	p.ws()
	if p.pos >= len(p.s) {
		return nil, p.errorf("expected a group or a slot")
	}
	if isDigit(p.s[p.pos]) {
		return p.group(depth)
	}
	s, err := p.leaf()
	if err != nil {
		return nil, err
	}
	return &PolicySpec{Slot: s}, nil
}

func (p *policyParser) group(depth int) (*PolicySpec, error) {
	start := p.pos
	for p.pos < len(p.s) && isDigit(p.s[p.pos]) {
		p.pos++
	}
	t, err := strconv.Atoi(p.s[start:p.pos])
	if err != nil {
		return nil, p.errorf("bad threshold %q", p.s[start:p.pos])
	}
	p.ws()
	if !strings.HasPrefix(p.s[p.pos:], "of") {
		return nil, p.errorf(`expected "of"`)
	}
	p.pos += 2
	p.ws()
	if p.pos >= len(p.s) || p.s[p.pos] != '[' {
		return nil, p.errorf(`expected "["`)
	}
	p.pos++
	g := &PolicySpec{Threshold: t}
	for {
		c, err := p.policy(depth + 1)
		if err != nil {
			return nil, err
		}
		g.Children = append(g.Children, *c)
		p.ws()
		if p.pos >= len(p.s) {
			return nil, p.errorf(`expected "," or "]"`)
		}
		if p.s[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.s[p.pos] == ']' {
			p.pos++
			break
		}
		return nil, p.errorf(`expected "," or "]", found %q`, p.s[p.pos])
	}
	if t < 1 || t > len(g.Children) {
		return nil, fmt.Errorf("policy: group at offset %d: threshold %d with %d children", start, t, len(g.Children))
	}
	return g, nil
}

func (p *policyParser) leaf() (*SlotSpec, error) {
	start := p.pos
	for p.pos < len(p.s) && p.s[p.pos] >= 'a' && p.s[p.pos] <= 'z' {
		p.pos++
	}
	typ := p.s[start:p.pos]
	if typ == "" {
		if p.pos < len(p.s) {
			return nil, p.errorf("expected a slot type, found %q", p.s[p.pos])
		}
		return nil, p.errorf("expected a slot type")
	}
	p.ws()
	if p.pos >= len(p.s) || p.s[p.pos] != ':' {
		return nil, p.errorf(`expected ":" after %q`, typ)
	}
	p.pos++
	vstart := p.pos
	depth := 0
scan:
	for ; p.pos < len(p.s); p.pos++ {
		switch p.s[p.pos] {
		case '[':
			depth++
		case ']':
			if depth == 0 {
				break scan
			}
			depth--
		case ',':
			if depth == 0 {
				break scan
			}
		}
	}
	value := strings.Trim(p.s[vstart:p.pos], " \t\r\n")
	s, err := newSlotSpec(typ, value)
	if err != nil {
		return nil, fmt.Errorf("policy: offset %d: %w", start, err)
	}
	return s, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func newSlotSpec(typ, value string) (*SlotSpec, error) {
	if value == "" {
		return nil, fmt.Errorf("%s slot has an empty value", typ)
	}
	for _, r := range value {
		if r > unicode.MaxASCII || unicode.IsSpace(r) || unicode.IsControl(r) {
			return nil, fmt.Errorf("%s slot value %q contains whitespace, control or non-ASCII characters", typ, value)
		}
	}
	switch typ {
	case api.SlotTypeTPM:
		if err := checkName(value); err != nil {
			return nil, fmt.Errorf("tpm node: %w", err)
		}
		return &SlotSpec{Type: typ, Name: value, Params: map[string]string{"node": value}}, nil
	case api.SlotTypeAWSKMS:
		return &SlotSpec{Type: typ, Params: map[string]string{"keyArn": value}}, nil
	case api.SlotTypeTang:
		params, err := tangParams(value)
		if err != nil {
			return nil, err
		}
		return &SlotSpec{Type: typ, Params: params}, nil
	case api.SlotTypeGCPKMS:
		if err := checkGCPKeyName(value); err != nil {
			return nil, err
		}
		return &SlotSpec{Type: typ, Params: map[string]string{"keyName": value}}, nil
	case api.SlotTypeAzureKV:
		if err := checkAzureKeyID(value); err != nil {
			return nil, err
		}
		return &SlotSpec{Type: typ, Params: map[string]string{"keyId": value}}, nil
	case api.SlotTypeAge:
		if !strings.HasPrefix(value, "age1") {
			return nil, fmt.Errorf("age recipient %q does not start with age1", value)
		}
		if !strings.HasPrefix(value, "age1pq1") && strings.Count(value, "1") == 1 {
			return nil, fmt.Errorf("age recipient %q: X25519 age recipients (age1...) are not post-quantum: use an age1pq1 recipient", value)
		}
		return &SlotSpec{Type: typ, Params: map[string]string{"recipient": value}}, nil
	case api.SlotTypePassword:
		if err := checkName(value); err != nil {
			return nil, fmt.Errorf("password name: %w", err)
		}
		return &SlotSpec{Type: typ, Name: value, Params: map[string]string{"name": value}}, nil
	}
	return nil, fmt.Errorf("unknown slot type %q", typ)
}

func checkName(s string) error {
	if s == "" || len(s) > 253 {
		return fmt.Errorf("%q must be 1 to 253 characters", s)
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '.' && r != '_' {
			return fmt.Errorf("%q may only hold letters, digits, '-', '.' and '_'", s)
		}
	}
	return nil
}

func checkGCPKeyName(v string) error {
	parts := strings.Split(v, "/")
	if len(parts) != 8 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "keyRings" || parts[6] != "cryptoKeys" {
		return fmt.Errorf("gcpkms key %q is not projects/P/locations/L/keyRings/R/cryptoKeys/K", v)
	}
	for _, p := range parts {
		if p == "" {
			return fmt.Errorf("gcpkms key %q has an empty path segment", v)
		}
	}
	return nil
}

func checkAzureKeyID(v string) error {
	u, err := url.Parse(v)
	if err != nil {
		return fmt.Errorf("azurekv key id: %w", err)
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil ||
		len(parts) != 3 || parts[0] != "keys" || parts[1] == "" || parts[2] == "" {
		return fmt.Errorf("azurekv key id %q is not https://VAULT.vault.azure.net/keys/NAME/VERSION", v)
	}
	return nil
}

func tangParams(value string) (map[string]string, error) {
	u, err := url.Parse(value)
	if err != nil {
		return nil, fmt.Errorf("tang url: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("tang url %q needs http or https and a host", value)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("tang url query: %w", err)
	}
	params := map[string]string{paramAttest: "tpm"}
	for _, k := range []string{"thp", "kem", paramAttest} {
		v, ok := q[k]
		if !ok {
			continue
		}
		if len(v) != 1 || v[0] == "" {
			return nil, fmt.Errorf("tang url: %s must appear once with a value", k)
		}
		params[k] = v[0]
		q.Del(k)
	}
	if a := params[paramAttest]; a != "tpm" && a != "none" {
		return nil, fmt.Errorf("tang url: attest must be tpm or none, not %q", a)
	}
	u.RawQuery = q.Encode()
	params["url"] = u.String()
	return params, nil
}

func FormatPolicy(p *api.PolicyNode) string {
	if p == nil {
		return ""
	}
	var b strings.Builder
	formatNode(&b, p)
	return b.String()
}

func formatNode(b *strings.Builder, n *api.PolicyNode) {
	if n.Slot != nil {
		b.WriteString(formatSlot(n.Slot.Type, n.Slot.Params))
		return
	}
	fmt.Fprintf(b, "%d of [", n.Threshold)
	for i := range n.Children {
		if i > 0 {
			b.WriteString(", ")
		}
		formatNode(b, &n.Children[i])
	}
	b.WriteString("]")
}

func formatSlot(typ string, params map[string]string) string {
	switch typ {
	case api.SlotTypeTPM:
		return typ + ":" + params["node"]
	case api.SlotTypeAWSKMS:
		return typ + ":" + params["keyArn"]
	case api.SlotTypeGCPKMS:
		return typ + ":" + params["keyName"]
	case api.SlotTypeAzureKV:
		return typ + ":" + params["keyId"]
	case api.SlotTypeAge:
		return typ + ":" + params["recipient"]
	case api.SlotTypePassword:
		return typ + ":" + params["name"]
	case api.SlotTypeTang:
		raw := params["url"]
		u, err := url.Parse(raw)
		if err != nil {
			return typ + ":" + raw
		}
		q := u.Query()
		for _, k := range []string{"thp", "kem", paramAttest} {
			if v := params[k]; v != "" {
				q.Set(k, v)
			}
		}
		u.RawQuery = q.Encode()
		return typ + ":" + u.String()
	}
	return typ + ":"
}
