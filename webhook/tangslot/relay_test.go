package tangslot

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

type relaySeen struct {
	mu     sync.Mutex
	unlock string
	body   []byte
	uc     map[string]any
}

func relayServer(t *testing.T, inputsHeader string, status int) (*httptest.Server, *relaySeen) {
	t.Helper()
	_, ks := stockTang(t)
	seen := &relaySeen{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.WebhookPathChallenge, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewEncoder(w).Encode(api.ChallengeResponse{Nonce: []byte("nonce-0123456789"), Expires: time.Now().Add(time.Minute)}); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("POST /rec/{kid}", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		unlock := r.Header.Get(api.WebhookHeaderUnlock)
		raw, _ := base64.StdEncoding.DecodeString(unlock)
		var uc map[string]any
		if unlock != "" {
			if err := json.Unmarshal(raw, &uc); err != nil {
				t.Error(err)
			}
		}
		seen.mu.Lock()
		seen.unlock, seen.body, seen.uc = unlock, body, uc
		seen.mu.Unlock()
		if status != http.StatusOK {
			w.Header().Set(api.WebhookHeaderInputs, inputsHeader)
			http.Error(w, "no", status)
			return
		}
		out, err := ks.Recover(r.PathValue("kid"), body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if inputsHeader != "" {
			w.Header().Set(api.WebhookHeaderInputs, inputsHeader)
		}
		if _, err := w.Write(out); err != nil { //nolint:gosec // the fake Tang writes a JWK as application/jose+json, not HTML
			t.Error(err)
		}
	})
	es := httptest.NewServer(mux)
	t.Cleanup(es.Close)
	return es, seen
}

type relayCalls struct {
	mu    sync.Mutex
	hash  []string
	input [][]api.SealedInput
}

func (c *relayCalls) deliver(hash string, in []api.SealedInput) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hash = append(c.hash, hash)
	c.input = append(c.input, in)
}

func TestRelayContext(t *testing.T) {
	ts, _ := stockTang(t)
	wrapped, err := New(Config{HTTPClient: ts.Client()}).Wrap(context.Background(), request(ts.URL, stockSignThp, AttestNone), []byte("s3cret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	inputs := []api.SealedInput{{SlotID: "age-1", Sealed: []byte("sealed-1")}, {SlotID: "age-2", Sealed: []byte{0, 1, 2}}}
	b, _ := json.Marshal(inputs)
	header := base64.StdEncoding.EncodeToString(b)
	ids := []string{"age-1", "age-2"}

	t.Run("relay", func(t *testing.T) {
		es, seen := relayServer(t, header, http.StatusOK)
		calls := &relayCalls{}
		passed := slices.Clone(ids)
		ctx := WithRelay(context.Background(), passed, calls.deliver)
		passed[0] = "changed"
		s := New(Config{HTTPClient: es.Client(), Attester: echoAttester{"m1"}})
		got, err := s.Unwrap(ctx, request(es.URL, stockSignThp, AttestTPM), wrapped, nil)
		if err != nil || string(got) != "s3cret" {
			t.Fatalf("unwrap: %q %v", got, err)
		}
		if op, _ := json.Marshal(seen.uc["operator"]); string(op) != `["age-1","age-2"]` {
			t.Fatalf("operator in the unlock context: %s", op)
		}
		sum := sha256.Sum256(append([]byte(seen.unlock), seen.body...))
		want := hex.EncodeToString(sum[:])
		if RequestHash(seen.unlock, seen.body) != want {
			t.Fatal("RequestHash differs from SHA-256 of unlock header and body")
		}
		if len(calls.hash) != 1 || calls.hash[0] != want || !reflect.DeepEqual(calls.input[0], inputs) {
			t.Fatalf("deliver calls %v %v, want one with %s %v", calls.hash, calls.input, want, inputs)
		}
	})

	t.Run("no relay", func(t *testing.T) {
		es, seen := relayServer(t, header, http.StatusOK)
		s := New(Config{HTTPClient: es.Client(), Attester: echoAttester{"m1"}})
		if _, err := s.Unwrap(context.Background(), request(es.URL, stockSignThp, AttestTPM), wrapped, nil); err != nil {
			t.Fatal(err)
		}
		if _, ok := seen.uc["operator"]; ok || len(seen.uc) != 4 {
			t.Fatalf("unlock context without relay: %v", seen.uc)
		}
	})

	t.Run("empty ids", func(t *testing.T) {
		es, seen := relayServer(t, "", http.StatusOK)
		calls := &relayCalls{}
		s := New(Config{HTTPClient: es.Client(), Attester: echoAttester{"m1"}})
		if _, err := s.Unwrap(WithRelay(context.Background(), nil, calls.deliver), request(es.URL, stockSignThp, AttestTPM), wrapped, nil); err != nil {
			t.Fatal(err)
		}
		if _, ok := seen.uc["operator"]; ok || len(calls.hash) != 0 {
			t.Fatalf("unlock context %v, deliver calls %v", seen.uc, calls.hash)
		}
	})

	t.Run("denied", func(t *testing.T) {
		es, _ := relayServer(t, header, http.StatusForbidden)
		calls := &relayCalls{}
		s := New(Config{HTTPClient: es.Client(), Attester: echoAttester{"m1"}})
		_, err := s.Unwrap(WithRelay(context.Background(), ids, calls.deliver), request(es.URL, stockSignThp, AttestTPM), wrapped, nil)
		if !errors.Is(err, api.ErrDenied) || len(calls.hash) != 0 {
			t.Fatalf("got %v and %d deliver calls", err, len(calls.hash))
		}
	})

	t.Run("bad header", func(t *testing.T) {
		for _, h := range []string{"not base64!", base64.StdEncoding.EncodeToString([]byte(`{"slotId":"age-1"}`))} {
			es, _ := relayServer(t, h, http.StatusOK)
			calls := &relayCalls{}
			s := New(Config{HTTPClient: es.Client(), Attester: echoAttester{"m1"}})
			_, err := s.Unwrap(WithRelay(context.Background(), ids, calls.deliver), request(es.URL, stockSignThp, AttestTPM), wrapped, nil)
			if err == nil || !strings.Contains(err.Error(), "bad "+api.WebhookHeaderInputs) || len(calls.hash) != 0 {
				t.Fatalf("header %q: got %v and %d deliver calls", h, err, len(calls.hash))
			}
		}
	})
}
