package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/webhook/internal/tang"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

type recCapture struct {
	mu      sync.Mutex
	unlock  string
	body    []byte
	status  int
	inputs  string
	hasHdr  bool
	answers int
}

func (c *recCapture) transport(next http.RoundTripper) http.RoundTripper {
	return rtFunc(func(r *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(r.URL.Path, "/rec/") {
			return next.RoundTrip(r)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		r = r.Clone(r.Context())
		r.Body = io.NopCloser(bytes.NewReader(body))
		c.mu.Lock()
		c.unlock, c.body = r.Header.Get(api.WebhookHeaderUnlock), body
		c.mu.Unlock()
		resp, err := next.RoundTrip(r)
		if resp != nil {
			c.mu.Lock()
			c.status, c.answers = resp.StatusCode, c.answers+1
			_, c.hasHdr = resp.Header[api.WebhookHeaderInputs]
			c.inputs = resp.Header.Get(api.WebhookHeaderInputs)
			c.mu.Unlock()
		}
		return resp, err
	})
}

func (c *recCapture) request() (string, []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unlock, c.body
}

type delivered struct {
	mu       sync.Mutex
	hashes   []string
	inputs   [][]api.SealedInput
	returned bool
	late     bool
}

func (d *delivered) deliver(hash string, in []api.SealedInput) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.late = d.late || d.returned
	d.hashes = append(d.hashes, hash)
	d.inputs = append(d.inputs, in)
}

func (e *env) relayAsync(w []byte, ids []string, rt http.RoundTripper) (chan result, *delivered) {
	d := &delivered{}
	ctx := tangslot.WithRelay(context.Background(), ids, d.deliver)
	out := make(chan result, 1)
	go func() {
		s, err := e.slot(fakeAttester{node: "m1"}, rt).Unwrap(ctx, e.req(tangslot.AttestTPM), w, nil)
		d.mu.Lock()
		d.returned = true
		d.mu.Unlock()
		out <- result{s, err}
	}()
	return out, d
}

func withInputs(sa api.SignedApproval, in ...api.SealedInput) api.SignedApproval {
	sa.Inputs = in
	return sa
}

func in(slot, sealed string) api.SealedInput {
	return api.SealedInput{SlotID: slot, Sealed: []byte(sealed)}
}

func TestRelayRoundTrip(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	rc := &recCapture{}
	ids := []string{"age-1", "age-2", "age-1"}
	res, d := e.relayAsync(w, ids, rc.transport(e.client.Transport))
	p := <-pend

	unlock, body := rc.request()
	sum := sha256.Sum256(append([]byte(unlock), body...))
	hash := hex.EncodeToString(sum[:])
	list := e.pendingList()
	if len(list) != 1 || !slices.Equal(list[0].Context.Operator, ids) || list[0].RequestHash != hash || p.RequestHash != hash {
		t.Fatalf("pending %+v, want operator %v and request hash %s", list, ids, hash)
	}
	if got := tangslot.RequestHash(unlock, body); got != hash {
		t.Fatalf("tangslot.RequestHash %s, server %s", got, hash)
	}

	exp := e.clock.Now().Add(10 * time.Minute)
	if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, exp, "alice"), in("age-1", "a1-old"), in("tang-0", "not named"), in("age-9", "not named"))); code != http.StatusAccepted {
		t.Fatalf("alice: %d %s", code, msg)
	} else if !strings.Contains(msg, `"requestHash":"`+hash+`"`) {
		t.Fatalf("202 answer %s lacks the request hash", msg)
	}
	e.stillPending(p.ID, res)
	if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, exp, "bob"), in("age-2", "b2"), in("age-1", "a1"))); code != http.StatusOK {
		t.Fatalf("bob: %d %s", code, msg)
	}
	r := <-res
	if r.err != nil || !bytes.Equal(r.secret, secret) {
		t.Fatalf("unwrap: %v", r.err)
	}
	want := []api.SealedInput{in("age-1", "a1"), in("age-2", "b2")}
	if len(d.hashes) != 1 || d.late || d.hashes[0] != hash || !reflect.DeepEqual(d.inputs[0], want) {
		t.Fatalf("deliver calls %v %v late %v, want one before return with %s %v", d.hashes, d.inputs, d.late, hash, want)
	}
	got, err := tang.ParseInputsHeader(rc.inputs)
	if rc.status != http.StatusOK || err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("response %d header %q: %v", rc.status, rc.inputs, err)
	}
}

func TestRelayDropsUnnamedSlots(t *testing.T) {
	t.Run("relay", func(t *testing.T) {
		e, pend := holdEnv(t, 30*time.Second, nil)
		rc := &recCapture{}
		res, d := e.relayAsync(e.wrap(tangslot.AttestTPM, secret), []string{"age-1"}, rc.transport(e.client.Transport))
		p := <-pend
		if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, e.clock.Now().Add(time.Minute), "alice", "bob"), in("age-2", "x"), in("password-a", "y"), in("", "z"))); code != http.StatusOK {
			t.Fatalf("approve: %d %s", code, msg)
		}
		if r := <-res; r.err != nil {
			t.Fatal(r.err)
		}
		if rc.hasHdr || len(d.hashes) != 0 {
			t.Fatalf("inputs header %v %q, %d deliver calls", rc.hasHdr, rc.inputs, len(d.hashes))
		}
	})
	t.Run("no relay", func(t *testing.T) {
		e, pend := holdEnv(t, 30*time.Second, nil)
		rc := &recCapture{}
		w := e.wrap(tangslot.AttestTPM, secret)
		res := make(chan result, 1)
		go func() {
			s, err := e.slot(fakeAttester{node: "m1"}, rc.transport(e.client.Transport)).Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil)
			res <- result{s, err}
		}()
		p := <-pend
		if len(p.Context.Operator) != 0 {
			t.Fatalf("operator %v without a relay context", p.Context.Operator)
		}
		if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, e.clock.Now().Add(time.Minute), "alice", "bob"), in("age-1", "x"))); code != http.StatusOK {
			t.Fatalf("approve: %d %s", code, msg)
		}
		if r := <-res; r.err != nil {
			t.Fatal(r.err)
		}
		if rc.hasHdr {
			t.Fatalf("inputs header %q for a request that named no slots", rc.inputs)
		}
	})
}

func TestRelayNoInputsOnDenyOrTimeout(t *testing.T) {
	t.Run("deny", func(t *testing.T) {
		e, pend := holdEnv(t, 30*time.Second, nil)
		rc := &recCapture{}
		res, d := e.relayAsync(e.wrap(tangslot.AttestTPM, secret), []string{"age-1"}, rc.transport(e.client.Transport))
		p := <-pend
		exp := e.clock.Now().Add(time.Minute)
		if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionDeny, exp, "alice"), in("age-1", "a1"))); code != http.StatusAccepted {
			t.Fatalf("alice: %d %s", code, msg)
		}
		if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionDeny, exp, "bob"), in("age-1", "a1"))); code != http.StatusOK {
			t.Fatalf("bob: %d %s", code, msg)
		}
		if r := <-res; !errors.Is(r.err, api.ErrDenied) {
			t.Fatalf("got %v, want ErrDenied", r.err)
		}
		if rc.status != http.StatusForbidden || rc.hasHdr || len(d.hashes) != 0 {
			t.Fatalf("status %d, inputs header %v, %d deliver calls", rc.status, rc.hasHdr, len(d.hashes))
		}
	})
	t.Run("timeout", func(t *testing.T) {
		e, pend := holdEnv(t, time.Second, nil)
		rc := &recCapture{}
		res, d := e.relayAsync(e.wrap(tangslot.AttestTPM, secret), []string{"age-1"}, rc.transport(e.client.Transport))
		p := <-pend
		if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, e.clock.Now().Add(time.Minute), "alice"), in("age-1", "a1"))); code != http.StatusAccepted {
			t.Fatalf("alice: %d %s", code, msg)
		}
		if r := <-res; !errors.Is(r.err, api.ErrUnavailable) {
			t.Fatalf("got %v, want the hold timeout", r.err)
		}
		if rc.status != http.StatusServiceUnavailable || rc.hasHdr || len(d.hashes) != 0 {
			t.Fatalf("status %d, inputs header %v, %d deliver calls", rc.status, rc.hasHdr, len(d.hashes))
		}
	})
}

func TestRelayInputCaps(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, nil)
	var ids []string
	for i := 0; i <= maxInputs; i++ {
		ids = append(ids, fmt.Sprintf("age-%d", i))
	}
	res, d := e.relayAsync(e.wrap(tangslot.AttestTPM, secret), ids, nil)
	p := <-pend
	exp := e.clock.Now().Add(10 * time.Minute)
	body := approvalBody(p, api.DecisionApprove, exp)

	full := make([]api.SealedInput, 0, maxInputs)
	for _, id := range ids[:maxInputs] {
		full = append(full, in(id, "v-"+id))
	}
	if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, exp, "alice"), full...)); code != http.StatusAccepted {
		t.Fatalf("%d inputs: %d %s", maxInputs, code, msg)
	}
	if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, exp, "alice"), in("age-0", "replaced"))); code != http.StatusAccepted {
		t.Fatalf("replacing an input at the count cap: %d %s", code, msg)
	}
	if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, exp, "alice"), in("tang-0", strings.Repeat("u", maxInputBytes)))); code != http.StatusAccepted {
		t.Fatalf("unnamed input at the caps: %d %s", code, msg)
	}
	if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, exp, "bob"), in(ids[maxInputs], "one too many"))); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("input %d: %d %s", maxInputs+1, code, msg)
	}
	e.wantPending(p.ID, body, "alice")
	big := in("age-1", strings.Repeat("x", maxInputBytes))
	if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, exp, "bob"), big)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("inputs over %d bytes: %d %s", maxInputBytes, code, msg)
	}
	e.wantPending(p.ID, body, "alice")

	total := 0
	for _, x := range full[2:] {
		total += len(x.SlotID) + len(x.Sealed)
	}
	room := maxInputBytes - total - len("age-0") - len("replaced") - len("age-1")
	fits := in("age-1", strings.Repeat("y", room))
	if code, msg := e.approve(withInputs(signedApproval(p, api.DecisionApprove, exp, "bob"), fits)); code != http.StatusOK {
		t.Fatalf("inputs of exactly %d bytes: %d %s", maxInputBytes, code, msg)
	}
	if r := <-res; r.err != nil {
		t.Fatal(r.err)
	}
	want := append([]api.SealedInput{in("age-0", "replaced"), fits}, full[2:]...)
	if len(d.inputs) != 1 || !reflect.DeepEqual(d.inputs[0], want) {
		t.Fatalf("delivered %d calls, want the %d kept inputs", len(d.inputs), len(want))
	}
}

func TestRelayOperatorCoveredByAttestation(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	cases := map[string]struct {
		relay []string
		edit  func(*api.UnlockContext)
	}{
		"operator added":         {[]string{"age-1"}, func(uc *api.UnlockContext) { uc.Operator = append(uc.Operator, "age-2") }},
		"operator swapped":       {[]string{"age-1"}, func(uc *api.UnlockContext) { uc.Operator = []string{"age-2"} }},
		"operator removed":       {[]string{"age-1"}, func(uc *api.UnlockContext) { uc.Operator = nil }},
		"operator without relay": {nil, func(uc *api.UnlockContext) { uc.Operator = []string{"age-1"} }},
	}
	for name, c := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		d := &delivered{}
		if c.relay != nil {
			ctx = tangslot.WithRelay(ctx, c.relay, d.deliver)
		}
		_, err := e.slot(fakeAttester{node: "m1"}, e.swapUnlock(c.edit)).Unwrap(ctx, e.req(tangslot.AttestTPM), w, nil)
		cancel()
		if !errors.Is(err, api.ErrDenied) || len(d.hashes) != 0 {
			t.Errorf("%s: got %v and %d deliver calls, want ErrDenied", name, err, len(d.hashes))
		}
	}
	if len(pend) != 0 || len(e.pendingIDs()) != 0 {
		t.Fatal("a request with a changed operator list reached the pending list")
	}
}

func TestRequestHashUnattested(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, func(o *Options) { o.RequireAttest = false })
	w := e.wrap(tangslot.AttestNone, secret)
	rc := &recCapture{}
	res := make(chan result, 1)
	go func() {
		s, err := e.slot(nil, rc.transport(e.client.Transport)).Unwrap(context.Background(), e.req(tangslot.AttestNone), w, nil)
		res <- result{s, err}
	}()
	p := <-pend
	unlock, body := rc.request()
	sum := sha256.Sum256(body)
	if want := hex.EncodeToString(sum[:]); unlock != "" || p.RequestHash != want || tangslot.RequestHash("", body) != want || p.Attested {
		t.Fatalf("unattested request hash %s attested %v, want %s", p.RequestHash, p.Attested, want)
	}
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, e.clock.Now().Add(time.Minute), "alice", "bob")); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, msg)
	}
	if r := <-res; r.err != nil {
		t.Fatal(r.err)
	}
}
