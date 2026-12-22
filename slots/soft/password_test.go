package soft

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/patrickdk77/kanebitsu/api"
)

func passwordRequest() api.SlotRequest {
	return api.SlotRequest{
		Cluster: "c1",
		KeyID:   "k20261221-3fa9c1d2",
		SlotID:  "password-ops",
		Params:  map[string]string{"name": "ops"},
	}
}

func TestPasswordRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := NewPasswordSlot()
	if s.Type() != api.SlotTypePassword {
		t.Fatalf("type %q", s.Type())
	}
	req := passwordRequest()
	secret := []byte("0123456789abcdef0123456789abcdef")
	op := &api.OperatorInput{Passphrase: []byte("correct horse battery staple")}
	w, err := s.Wrap(ctx, req, secret, op)
	if err != nil {
		t.Fatal(err)
	}
	wantHdr := []byte{1, 0, 0, 0, 3, 0, 1, 0, 0, 4}
	if !bytes.HasPrefix(w, wantHdr) {
		t.Fatalf("header %x, want %x", w[:10], wantHdr)
	}
	if len(w) != 10+16+12+len(secret)+16 {
		t.Fatalf("wrapped length %d", len(w))
	}
	got, err := s.Unwrap(ctx, req, w, &api.OperatorInput{Passphrase: []byte("correct horse battery staple")})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("got %x", got)
	}
	w2, err := s.Wrap(ctx, req, secret, op)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(w[10:38], w2[10:38]) {
		t.Fatal("salt and nonce repeated")
	}
}

func TestPasswordWrongPassphrase(t *testing.T) {
	ctx := context.Background()
	s := NewPasswordSlot()
	req := passwordRequest()
	w, err := s.Wrap(ctx, req, []byte("secret"), &api.OperatorInput{Passphrase: []byte("right")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Unwrap(ctx, req, w, &api.OperatorInput{Passphrase: []byte("wrong")}); !errors.Is(err, errPasswordOpen) {
		t.Fatalf("err = %v, want wrong passphrase", err)
	}
	r := req
	r.SlotID = "password-other"
	if _, err := s.Unwrap(ctx, r, w, &api.OperatorInput{Passphrase: []byte("right")}); !errors.Is(err, errPasswordOpen) {
		t.Fatalf("other slot ID: err = %v, want open failure", err)
	}
}

func TestPasswordMissingPassphrase(t *testing.T) {
	ctx := context.Background()
	s := NewPasswordSlot()
	req := passwordRequest()
	for _, op := range []*api.OperatorInput{nil, {}, {Secret: []byte("s")}} {
		if _, err := s.Wrap(ctx, req, []byte("secret"), op); !errors.Is(err, api.ErrOperatorRequired) {
			t.Fatalf("wrap op %+v: err = %v", op, err)
		}
	}
	w, err := s.Wrap(ctx, req, []byte("secret"), &api.OperatorInput{Passphrase: []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []*api.OperatorInput{nil, {}, {Secret: []byte("s")}} {
		if _, err := s.Unwrap(ctx, req, w, op); !errors.Is(err, api.ErrOperatorRequired) {
			t.Fatalf("unwrap op %+v: err = %v", op, err)
		}
	}
}

func TestPasswordTampered(t *testing.T) {
	ctx := context.Background()
	s := NewPasswordSlot()
	req := passwordRequest()
	pw := []byte("pw")
	w, err := s.Wrap(ctx, req, []byte("secret"), &api.OperatorInput{Passphrase: pw})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]int{
		"version":    0,
		"time":       4,
		"memory":     7,
		"threads":    9,
		"salt":       10,
		"nonce":      26,
		"ciphertext": 38,
		"tag":        len(w) - 1,
	}
	for name, i := range cases {
		b := bytes.Clone(w)
		b[i] ^= 0x01
		if _, err := s.Unwrap(ctx, req, b, &api.OperatorInput{Passphrase: pw}); err == nil {
			t.Errorf("%s byte flipped: unwrap succeeded", name)
		}
	}
	for _, n := range []int{0, 1, 37, 38, len(w) - 1} {
		if _, err := s.Unwrap(ctx, req, w[:n], &api.OperatorInput{Passphrase: pw}); err == nil {
			t.Errorf("truncated to %d: unwrap succeeded", n)
		}
	}
	zeroT := bytes.Clone(w)
	copy(zeroT[1:5], []byte{0, 0, 0, 0})
	if _, err := s.Unwrap(ctx, req, zeroT, &api.OperatorInput{Passphrase: pw}); err == nil {
		t.Error("t=0 accepted")
	}
	zeroP := bytes.Clone(w)
	zeroP[9] = 0
	if _, err := s.Unwrap(ctx, req, zeroP, &api.OperatorInput{Passphrase: pw}); err == nil {
		t.Error("p=0 accepted")
	}
}
