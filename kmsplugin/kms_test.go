package kmsplugin

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	kmsapi "k8s.io/kms/apis/v2"

	"github.com/patrickdk77/kanebitsu/api"
)

func wantCode(t *testing.T, err error, code codes.Code) {
	t.Helper()
	if status.Code(err) != code {
		t.Fatalf("got %v, want code %v", err, code)
	}
}

func TestKMSStatusEncryptDecrypt(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	release := make(chan struct{})
	w.blockOn[api.SlotTypeTPM] = release
	ns := nodes("m1")
	active := f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1")
	retiring := f.entry("k20261221-0000000b", api.KeyRetiring, ns, "tpm:m1")
	staged := f.entry("k20261221-0000000c", api.KeyStaged, ns, "tpm:m1")
	old := f.entry("k20261221-0000000d", api.KeyRetiring, ns, "tpm:m1")
	archived := f.archived(old, active)
	chain := newChain(f).add(ns, active, retiring, staged, archived)

	e := newEnv(t, f, chain, nil)
	e.init()
	c := e.serveKMS([]uint32{myUID})
	ctx := context.Background()

	st, err := c.Status(ctx, &kmsapi.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthz == "ok" || st.KeyId != "" || st.Version != "v2" {
		t.Fatalf("status before the active key loaded: %+v", st)
	}
	_, err = c.Encrypt(ctx, &kmsapi.EncryptRequest{Plaintext: []byte("seed"), Uid: "u0"})
	wantCode(t, err, codes.Unavailable)
	_, err = c.Decrypt(ctx, &kmsapi.DecryptRequest{KeyId: archived.ID, Ciphertext: []byte("x")})
	wantCode(t, err, codes.Unavailable)

	close(release)
	e.waitLoaded(active.ID, retiring.ID, staged.ID, archived.ID)

	st, err = c.Status(ctx, &kmsapi.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthz != "ok" || st.KeyId != active.ID || st.Version != "v2" {
		t.Fatalf("status after load: %+v", st)
	}

	enc, err := c.Encrypt(ctx, &kmsapi.EncryptRequest{Plaintext: []byte("dek seed"), Uid: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	if enc.KeyId != active.ID {
		t.Fatalf("encrypt used key %s, want %s", enc.KeyId, active.ID)
	}
	dec, err := c.Decrypt(ctx, &kmsapi.DecryptRequest{KeyId: enc.KeyId, Ciphertext: enc.Ciphertext, Uid: "u2", Annotations: enc.Annotations})
	if err != nil {
		t.Fatal(err)
	}
	if string(dec.Plaintext) != "dek seed" {
		t.Fatalf("decrypt returned %q", dec.Plaintext)
	}

	for _, id := range []string{retiring.ID, staged.ID, archived.ID} {
		ct := w.sealWith(id, []byte("old "+id), kmsAAD(testCluster, id))
		dec, decErr := c.Decrypt(ctx, &kmsapi.DecryptRequest{KeyId: id, Ciphertext: ct, Uid: "u3"})
		if decErr != nil {
			t.Fatalf("decrypt with %s: %v", id, decErr)
		}
		if string(dec.Plaintext) != "old "+id {
			t.Fatalf("decrypt with %s returned %q", id, dec.Plaintext)
		}
	}

	_, err = c.Decrypt(ctx, &kmsapi.DecryptRequest{KeyId: "k20261221-ffffffff", Ciphertext: enc.Ciphertext})
	wantCode(t, err, codes.NotFound)
	_, err = c.Decrypt(ctx, &kmsapi.DecryptRequest{KeyId: retiring.ID, Ciphertext: enc.Ciphertext})
	wantCode(t, err, codes.InvalidArgument)
	_, err = c.Decrypt(ctx, &kmsapi.DecryptRequest{Ciphertext: enc.Ciphertext})
	wantCode(t, err, codes.InvalidArgument)
}

func TestKMSPeerCredDeny(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	chain := newChain(f).add(ns, f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1"))
	e := newEnv(t, f, chain, nil)
	e.init()
	e.waitLoaded("k20261221-0000000a")
	c := e.serveKMS([]uint32{myUID + 1})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := c.Status(ctx, &kmsapi.StatusRequest{})
	if code := status.Code(err); code != codes.Unavailable && code != codes.DeadlineExceeded {
		t.Fatalf("status from a uid outside the allow list: %v", err)
	}
	if len(e.logs.lines("closing connection from a uid not allowed")) == 0 {
		t.Fatalf("no denial logged:\n%s", e.logs.String())
	}
	if !strings.Contains(e.logs.String(), "uid=") {
		t.Fatal("denial log has no uid")
	}
}
