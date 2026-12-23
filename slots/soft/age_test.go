package soft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"

	"github.com/patrickdk77/kanebitsu/api"
)

const testPluginName = "kanebitsutest"

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "age-plugin-"+testPluginName {
		os.Exit(runTestAgePlugin())
	}
	os.Exit(m.Run())
}

func runTestAgePlugin() int {
	p, err := plugin.New(testPluginName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	p.HandleRecipient(func(data []byte) (age.Recipient, error) {
		return age.ParseHybridRecipient(string(data))
	})
	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		return age.ParseHybridIdentity(string(data))
	})
	return p.Main()
}

func ageRequest(recipient string) api.SlotRequest {
	return api.SlotRequest{
		Cluster: "c1",
		KeyID:   "k20261221-3fa9c1d2",
		SlotID:  "age-2",
		Params:  map[string]string{"recipient": recipient},
	}
}

func writeIdentityFile(t *testing.T, lines ...string) string {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("# created: test\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	p := filepath.Join(t.TempDir(), "identity.txt")
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	x25519TestIdentity      = "AGE-SECRET-KEY-1H6ZDEC5SED8CR9YVWFUL5ADSSJ0HDZ7AZUFJEY3ZFTP56S8SFHFQPGCUPC"
	x25519OtherTestIdentity = "AGE-SECRET-KEY-1H933NNREAUKCMUSDDMC778NA4V6MFHKJKJ7SJ4Q4DXDQ53YUDWFQM726DL"
)

func parseX25519TestIdentity(t *testing.T, s string) *age.X25519Identity {
	t.Helper()
	id, err := age.ParseX25519Identity(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAgeWrapRefusesX25519(t *testing.T) {
	r := parseX25519TestIdentity(t, x25519TestIdentity).Recipient().String()
	w, err := NewAgeSlot().Wrap(context.Background(), ageRequest(r), []byte("secret"), nil)
	if err == nil || !strings.Contains(err.Error(), "X25519 age recipients (age1...) are not post-quantum: use an age1pq1 recipient") {
		t.Fatalf("wrap to X25519 recipient %s: %d bytes, %v", r, len(w), err)
	}
}

func TestAgeOpensX25519Slot(t *testing.T) {
	id := parseX25519TestIdentity(t, x25519TestIdentity)
	req := ageRequest(id.Recipient().String())
	secret := []byte("0123456789abcdef0123456789abcdef")
	pt, err := bindAAD(req.AAD(), secret)
	if err != nil {
		t.Fatal(err)
	}
	var w bytes.Buffer
	encryptTo(t, &w, id.Recipient(), pt)

	idFile := writeIdentityFile(t, x25519TestIdentity)
	got, err := AgeDecrypt([]string{idFile}, req, w.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("got %x", got)
	}

	otherFile := writeIdentityFile(t, x25519OtherTestIdentity)
	if _, err = AgeDecrypt([]string{otherFile}, req, w.Bytes()); err == nil {
		t.Fatal("decrypted with the wrong identity")
	}
	got, err = AgeDecrypt([]string{otherFile, idFile}, req, w.Bytes())
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("second identity file not tried: %v", err)
	}
}

func TestAgeRoundTripHybrid(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s := NewAgeSlot()
	if s.Type() != api.SlotTypeAge {
		t.Fatalf("type %q", s.Type())
	}
	req := ageRequest(id.Recipient().String())
	w, err := s.Wrap(context.Background(), req, []byte("pq secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(w, []byte("age-encryption.org/v1\n")) {
		t.Fatalf("wrapped is not a binary age file: %q", w[:min(len(w), 30)])
	}
	got, err := AgeDecrypt([]string{writeIdentityFile(t, id.String())}, req, w)
	if err != nil || string(got) != "pq secret" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestAgeWrongAAD(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	req := ageRequest(id.Recipient().String())
	w, err := NewAgeSlot().Wrap(context.Background(), req, []byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	idFile := writeIdentityFile(t, id.String())
	for name, mod := range map[string]func(*api.SlotRequest){
		"cluster": func(r *api.SlotRequest) { r.Cluster = "c2" },
		"key":     func(r *api.SlotRequest) { r.KeyID = "k20261221-00000000" },
		"slot":    func(r *api.SlotRequest) { r.SlotID = "age-3" },
	} {
		r := req
		mod(&r)
		if got, err := AgeDecrypt([]string{idFile}, r, w); err == nil {
			t.Errorf("%s changed: decrypted %q", name, got)
		}
	}

	var forged bytes.Buffer
	encryptTo(t, &forged, id.Recipient(), []byte{0x00, 0x05, 'h', 'e', 'l', 'l', 'o', 's'})
	if _, err := AgeDecrypt([]string{idFile}, req, forged.Bytes()); err == nil {
		t.Error("decrypted a payload with a foreign AAD")
	}
	forged.Reset()
	encryptTo(t, &forged, id.Recipient(), []byte{0xff, 0xff, 'x'})
	if _, err := AgeDecrypt([]string{idFile}, req, forged.Bytes()); err == nil {
		t.Error("decrypted a payload with a truncated AAD")
	}
}

func encryptTo(t *testing.T, dst io.Writer, r age.Recipient, pt []byte) {
	t.Helper()
	enc, err := age.Encrypt(dst, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = enc.Write(pt); err != nil {
		t.Fatal(err)
	}
	if err = enc.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAgeUnwrapNeedsOperator(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	req := ageRequest(id.Recipient().String())
	s := NewAgeSlot()
	w, err := s.Wrap(context.Background(), req, []byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []*api.OperatorInput{nil, {}, {Passphrase: []byte("pw")}} {
		if _, err = s.Unwrap(context.Background(), req, w, op); !errors.Is(err, api.ErrOperatorRequired) {
			t.Fatalf("op %+v: err = %v, want ErrOperatorRequired", op, err)
		}
	}
	got, err := s.Unwrap(context.Background(), req, w, &api.OperatorInput{Secret: []byte("delivered")})
	if err != nil || string(got) != "delivered" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestAgeBadParams(t *testing.T) {
	s := NewAgeSlot()
	for _, r := range []string{"", "ssh-ed25519 AAAA", "age1notbech32"} {
		if _, err := s.Wrap(context.Background(), ageRequest(r), []byte("x"), nil); err == nil {
			t.Errorf("recipient %q accepted", r)
		}
	}
	if _, err := AgeDecrypt(nil, ageRequest(""), []byte("x")); err == nil {
		t.Error("no identity files accepted")
	}
	bad := writeIdentityFile(t, "not an identity")
	if _, err := AgeDecrypt([]string{bad}, ageRequest(""), []byte("x")); err == nil {
		t.Error("bad identity file accepted")
	}
}

func installTestAgePlugin(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("cannot find the test binary to act as age-plugin-%s: %v", testPluginName, err)
	}
	dir := t.TempDir()
	if err := os.Symlink(exe, filepath.Join(dir, "age-plugin-"+testPluginName)); err != nil {
		t.Skipf("cannot install age-plugin-%s: %v", testPluginName, err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestAgePluginRoundTrip(t *testing.T) {
	installTestAgePlugin(t)
	native, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipient := plugin.EncodeRecipient(testPluginName, []byte(native.Recipient().String()))
	identity := plugin.EncodeIdentity(testPluginName, []byte(native.String()))
	if recipient == "" || identity == "" {
		t.Fatal("plugin encoding failed")
	}
	req := ageRequest(recipient)
	s := NewAgeSlot()
	w, err := s.Wrap(context.Background(), req, []byte("plugin secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Unwrap(context.Background(), req, w, nil); !errors.Is(err, api.ErrOperatorRequired) {
		t.Fatalf("unwrap without secret: %v", err)
	}
	idFile := writeIdentityFile(t, identity)
	got, err := AgeDecrypt([]string{idFile}, req, w)
	if err != nil || string(got) != "plugin secret" {
		t.Fatalf("got %q %v", got, err)
	}
	r := req
	r.SlotID = "age-9"
	if _, err := AgeDecrypt([]string{idFile}, r, w); err == nil {
		t.Fatal("plugin path accepted a wrong AAD")
	}
}

func TestAgePluginMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	native, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipient := plugin.EncodeRecipient("kanebitsuabsent", []byte(native.Recipient().String()))
	if _, err := NewAgeSlot().Wrap(context.Background(), ageRequest(recipient), []byte("x"), nil); err == nil {
		t.Fatal("wrap to a missing plugin succeeded")
	}
}

func TestAgeHardwarePlugin(t *testing.T) {
	idFile := os.Getenv("KANEBITSU_TEST_AGE_PLUGIN_IDENTITY")
	recipient := os.Getenv("KANEBITSU_TEST_AGE_PLUGIN_RECIPIENT")
	if idFile == "" || recipient == "" {
		t.Skip("needs an installed age plugin and a hardware token: set KANEBITSU_TEST_AGE_PLUGIN_IDENTITY and KANEBITSU_TEST_AGE_PLUGIN_RECIPIENT")
	}
	req := ageRequest(recipient)
	w, err := NewAgeSlot().Wrap(context.Background(), req, []byte("hw secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := AgeDecrypt([]string{idFile}, req, w)
	if err != nil || string(got) != "hw secret" {
		t.Fatalf("got %q %v", got, err)
	}
}
