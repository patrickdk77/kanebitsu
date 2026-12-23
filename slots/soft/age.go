package soft

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/plugin"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	ageMaxPlaintext    = 1 << 20
	ageMaxIdentityFile = 1 << 24
)

type ageSlot struct{}

func NewAgeSlot() api.Slot { return ageSlot{} }

func (ageSlot) Type() string { return api.SlotTypeAge }

var errNoOperatorUI = errors.New("no operator terminal on this host")

var ageWrapUI = &plugin.ClientUI{
	DisplayMessage: func(name, message string) error { return nil },
	RequestValue: func(name, prompt string, secret bool) (string, error) {
		return "", errNoOperatorUI
	},
	Confirm: func(name, prompt, yes, no string) (bool, error) {
		return false, errNoOperatorUI
	},
}

func parseAgeRecipient(s string, ui *plugin.ClientUI) (age.Recipient, error) {
	switch {
	case strings.HasPrefix(s, "age1pq1"):
		return age.ParseHybridRecipient(s)
	case strings.HasPrefix(s, "age1") && strings.Count(s, "1") > 1:
		return plugin.NewRecipient(s, ui)
	case strings.HasPrefix(s, "age1"):
		return nil, errors.New("X25519 age recipients (age1...) are not post-quantum: use an age1pq1 recipient")
	}
	return nil, errors.New("unknown age recipient type")
}

func (ageSlot) Wrap(ctx context.Context, req api.SlotRequest, secret []byte, _ *api.OperatorInput) ([]byte, error) {
	rs := req.Params["recipient"]
	if rs == "" {
		return nil, errors.New("age slot: params.recipient is empty")
	}
	r, err := parseAgeRecipient(rs, ageWrapUI)
	if err != nil {
		return nil, fmt.Errorf("age slot: recipient: %w", err)
	}
	pt, err := bindAAD(req.AAD(), secret)
	if err != nil {
		return nil, fmt.Errorf("age slot: %w", err)
	}
	defer clear(pt)

	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		return nil, fmt.Errorf("age slot: encrypt: %w", err)
	}
	if _, err := w.Write(pt); err != nil {
		return nil, fmt.Errorf("age slot: encrypt: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("age slot: encrypt: %w", err)
	}
	return out.Bytes(), nil
}

func (ageSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	if op == nil || len(op.Secret) == 0 {
		return nil, api.ErrOperatorRequired
	}
	return bytes.Clone(op.Secret), nil
}

func AgeDecrypt(identityFiles []string, req api.SlotRequest, wrapped []byte) ([]byte, error) {
	ui := plugin.NewTerminalUI(
		func(format string, v ...any) { fmt.Fprintf(os.Stderr, "kanebitsu: "+format+"\n", v...) },
		func(format string, v ...any) { fmt.Fprintf(os.Stderr, "kanebitsu: warning: "+format+"\n", v...) },
	)
	return ageDecrypt(identityFiles, ui, req, wrapped)
}

func ageDecrypt(identityFiles []string, ui *plugin.ClientUI, req api.SlotRequest, wrapped []byte) ([]byte, error) {
	if len(identityFiles) == 0 {
		return nil, errors.New("age: no identity files given")
	}
	var ids []age.Identity
	for _, name := range identityFiles {
		got, err := readAgeIdentityFile(name, ui)
		if err != nil {
			return nil, err
		}
		ids = append(ids, got...)
	}
	r, err := age.Decrypt(bytes.NewReader(wrapped), ids...)
	if err != nil {
		return nil, fmt.Errorf("age: decrypt: %w", err)
	}
	pt, err := io.ReadAll(io.LimitReader(r, ageMaxPlaintext+1))
	if err != nil {
		return nil, fmt.Errorf("age: decrypt: %w", err)
	}
	defer clear(pt)
	if len(pt) > ageMaxPlaintext {
		return nil, errors.New("age: plaintext too large")
	}
	secret, err := openAAD(pt, req.AAD())
	if err != nil {
		return nil, fmt.Errorf("age: %w", err)
	}
	return secret, nil
}

func readAgeIdentityFile(name string, ui *plugin.ClientUI) (ids []age.Identity, err error) {
	f, err := os.Open(filepath.Clean(name)) //nolint:gosec // the operator names the identity file, which may be a symlink anywhere
	if err != nil {
		return nil, fmt.Errorf("age: open identity file: %w", err)
	}
	defer func() {
		err = errors.Join(err, f.Close())
	}()
	ids, err = parseAgeIdentities(f, ui)
	if err != nil {
		return nil, fmt.Errorf("age: identity file %s: %w", name, err)
	}
	return ids, nil
}

func parseAgeIdentities(f io.Reader, ui *plugin.ClientUI) ([]age.Identity, error) {
	var ids []age.Identity
	lr := &io.LimitedReader{R: f, N: ageMaxIdentityFile + 1}
	sc := bufio.NewScanner(lr)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !utf8.ValidString(line) {
			return nil, errors.New("not valid UTF-8")
		}
		id, err := parseAgeIdentity(line, ui)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		ids = append(ids, id)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if lr.N == 0 {
		return nil, errors.New("file too long")
	}
	if len(ids) == 0 {
		return nil, errors.New("no identities found")
	}
	return ids, nil
}

func parseAgeIdentity(s string, ui *plugin.ClientUI) (age.Identity, error) {
	switch {
	case strings.HasPrefix(s, "AGE-PLUGIN-"):
		return plugin.NewIdentity(s, ui)
	case strings.HasPrefix(s, "AGE-SECRET-KEY-1"):
		return age.ParseX25519Identity(s)
	case strings.HasPrefix(s, "AGE-SECRET-KEY-PQ-1"):
		return age.ParseHybridIdentity(s)
	}
	return nil, errors.New("unknown identity type")
}
