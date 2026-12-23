package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/webhook/internal/tang"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

func doRequest(t *testing.T, c *http.Client, method, url, contentType string, body io.Reader) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return c.Do(req)
}

func closeBody(t *testing.T, resp *http.Response) {
	t.Helper()
	if err := resp.Body.Close(); err != nil {
		t.Error(err)
	}
}

func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

type memGen struct {
	mu   sync.Mutex
	g    uint64
	hash string
}

func (m *memGen) Load() (uint64, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.g, m.hash, nil
}

func (m *memGen) Store(g uint64, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.g > g {
		return api.ErrRollback
	}
	m.g, m.hash = g, hash
	return nil
}

type fakeRecords struct{}

func (fakeRecords) VerifyChain(bootstrap api.SignerSet, chain []api.SignedRecord, gen api.GenerationStore) (*api.Record, error) {
	var rec api.Record
	if err := json.Unmarshal(chain[len(chain)-1].Body, &rec); err != nil {
		return nil, err
	}
	if rec.Generation != uint64(len(chain)) {
		return nil, errors.New("generation does not match chain length")
	}
	if err := gen.Store(rec.Generation); err != nil {
		return nil, err
	}
	return &rec, nil
}

func fakeSig(id string, body []byte) []byte {
	h := sha256.Sum256(append([]byte(id+"\x00"), body...))
	return h[:]
}

func (fakeRecords) VerifySignature(key api.SignerKey, namespace string, msg, sig []byte) error {
	if namespace != api.NamespaceApproval {
		return fmt.Errorf("namespace %q", namespace)
	}
	if !bytes.Equal(sig, fakeSig(key.ID, msg)) {
		return fmt.Errorf("signer %s: bad signature", key.ID)
	}
	return nil
}

type staticChain struct {
	mu     sync.Mutex
	chains [][]api.SignedRecord
	err    error
}

func (s *staticChain) Chains(ctx context.Context) ([][]api.SignedRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chains, s.err
}

func (s *staticChain) set(chains [][]api.SignedRecord, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chains, s.err = chains, err
}

type fakeAttester struct {
	node    string
	corrupt bool
}

func (a fakeAttester) Node() string { return a.node }

func (a fakeAttester) Attest(ctx context.Context, nonce []byte) (api.Attestation, error) {
	q := append([]byte(nil), nonce...)
	if a.corrupt {
		q[0] ^= 1
	}
	return api.Attestation{Node: a.node, Quote: q, Sig: []byte("sig")}, nil
}

type fakeVerifier struct{}

func (fakeVerifier) Verify(att api.Attestation, nonce []byte, node api.NodeInfo) error {
	if node.TPMAKPub != "ak-"+att.Node {
		return errors.New("wrong AK")
	}
	if !bytes.Equal(att.Quote, nonce) {
		return errors.New("qualifying data mismatch")
	}
	return nil
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var signers = api.SignerSet{Threshold: 2, Keys: []api.SignerKey{
	{ID: "alice", Type: api.SignerTypeSSH, Public: "ssh-ed25519 AAAA alice"},
	{ID: "bob", Type: api.SignerTypeSSH, Public: "ssh-ed25519 AAAA bob"},
	{ID: "carol", Type: api.SignerTypeSSH, Public: "ssh-ed25519 AAAA carol"},
}}

var testNodes = []api.NodeInfo{{Name: "m1", TPMWrapPub: "wrap-m1", TPMAKPub: "ak-m1"}}

func chainOf(t *testing.T, gen uint64) []api.SignedRecord {
	t.Helper()
	return chainWith(t, gen, signers, testNodes)
}

func chainWith(t *testing.T, gen uint64, ss api.SignerSet, nodes []api.NodeInfo) []api.SignedRecord {
	t.Helper()
	var c []api.SignedRecord
	for g := uint64(1); g <= gen; g++ {
		body, err := json.Marshal(api.Record{
			Format:     api.RecordFormat,
			Cluster:    "c1",
			Generation: g,
			Signers:    ss,
			Nodes:      nodes,
		})
		if err != nil {
			t.Fatal(err)
		}
		c = append(c, api.SignedRecord{Body: body})
	}
	return c
}

type env struct {
	t      *testing.T
	srv    *Server
	ts     *httptest.Server
	thp    string
	clock  *fakeClock
	gen    *memGen
	chain  *staticChain
	keys   string
	base   string
	client *http.Client
	ca     *pki
}

func newEnv(t *testing.T, edit func(*Options)) *env {
	t.Helper()
	return newEnvTLS(t, edit, nil)
}

func newEnvTLS(t *testing.T, edit func(*Options), serve func(*env, http.Handler)) *env {
	t.Helper()
	e := &env{t: t, keys: t.TempDir(), clock: &fakeClock{t: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}, gen: &memGen{}}
	keys, created, err := LoadKeyDir(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(created) != 3 {
		t.Fatalf("created %v", created)
	}
	e.chain = &staticChain{chains: [][]api.SignedRecord{chainOf(t, 3)}}
	opts := Options{
		Keys:          keys,
		Chain:         e.chain,
		Cluster:       "c1",
		Bootstrap:     signers,
		Generation:    e.gen,
		Records:       fakeRecords{},
		Attestation:   fakeVerifier{},
		AutoApprove:   true,
		RequireAttest: true,
		Hold:          5 * time.Second,
		Logger:        slog.New(slog.NewTextHandler(t.Output(), nil)),
	}
	if edit != nil {
		edit(&opts)
	}
	e.srv, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.now = e.clock.Now
	if serve != nil {
		serve(e, e.srv.Handler())
	} else {
		e.ts = httptest.NewServer(e.srv.Handler())
		e.client = e.ts.Client()
	}
	t.Cleanup(e.ts.Close)
	e.thp = keys.SigningThumbprints()[0]
	e.base = e.ts.URL
	return e
}

func (e *env) req(attest string) api.SlotRequest {
	return api.SlotRequest{
		Cluster: "c1",
		KeyID:   "k20261221-3fa9c1d2",
		SlotID:  "tang-0",
		Params:  map[string]string{"url": e.base, "thp": e.thp, "attest": attest},
	}
}

func (e *env) slot(att api.Attester, rt http.RoundTripper) api.Slot {
	c := e.client
	if rt != nil {
		c = &http.Client{Transport: rt}
	}
	return tangslot.New(tangslot.Config{HTTPClient: c, Attester: att})
}

func (e *env) wrap(attest string, secret []byte) []byte {
	e.t.Helper()
	w, err := e.slot(nil, nil).Wrap(context.Background(), e.req(attest), secret, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return w
}

func (e *env) swapUnlock(edit func(*api.UnlockContext)) http.RoundTripper {
	return rtFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/rec/") {
			var uc api.UnlockContext
			if err := decodeHeaderJSON(r.Header.Get(api.WebhookHeaderUnlock), &uc); err != nil {
				return nil, err
			}
			edit(&uc)
			b, err := json.Marshal(uc)
			if err != nil {
				return nil, err
			}
			r = r.Clone(r.Context())
			r.Header.Set(api.WebhookHeaderUnlock, base64.StdEncoding.EncodeToString(b))
		}
		return e.client.Transport.RoundTrip(r)
	})
}

func (e *env) pendingIDs() []string {
	e.t.Helper()
	resp, err := doRequest(e.t, e.client, http.MethodGet, e.ts.URL+api.WebhookPathPending, "", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	defer closeBody(e.t, resp)
	var list []api.PendingUnlock
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		e.t.Fatal(err)
	}
	ids := make([]string, 0, len(list))
	for _, p := range list {
		ids = append(ids, p.ID)
	}
	return ids
}

func (e *env) pendingList() []api.PendingUnlock {
	e.t.Helper()
	resp, err := doRequest(e.t, e.client, http.MethodGet, e.ts.URL+api.WebhookPathPending, "", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	defer closeBody(e.t, resp)
	var list []api.PendingUnlock
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		e.t.Fatal(err)
	}
	return list
}

func (e *env) wantPending(id string, body []byte, signers ...string) {
	e.t.Helper()
	list := e.pendingList()
	if len(list) != 1 || list[0].ID != id {
		e.t.Fatalf("pending %+v, want only %s", list, id)
	}
	if !bytes.Equal(list[0].Approval, body) || !slices.Equal(list[0].Signers, signers) {
		e.t.Fatalf("pending approval %q signers %v, want %q %v", list[0].Approval, list[0].Signers, body, signers)
	}
}

func (e *env) approve(sa api.SignedApproval) (int, string) {
	e.t.Helper()
	b, _ := json.Marshal(sa)
	resp, err := doRequest(e.t, e.client, http.MethodPost, e.ts.URL+api.WebhookPathApprove, "application/json", bytes.NewReader(b))
	if err != nil {
		e.t.Fatal(err)
	}
	defer closeBody(e.t, resp)
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func approvalBody(p api.PendingUnlock, decision string, exp time.Time) []byte {
	body, _ := json.Marshal(api.Approval{ID: p.ID, Decision: decision, Expires: exp, Cluster: p.Context.Cluster, RequestHash: p.RequestHash})
	return body
}

func signedApproval(p api.PendingUnlock, decision string, exp time.Time, by ...string) api.SignedApproval {
	body := approvalBody(p, decision, exp)
	sa := api.SignedApproval{Body: body}
	for _, s := range by {
		sa.Signatures = append(sa.Signatures, api.Signature{SignerID: s, Sig: fakeSig(s, body)})
	}
	return sa
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var secret = []byte("0123456789abcdef0123456789abcdef")

func TestRoundTripAttestNoneAutoApproval(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.RequireAttest = false })
	w := e.wrap(tangslot.AttestNone, secret)
	got, err := e.slot(nil, nil).Unwrap(context.Background(), e.req(tangslot.AttestNone), w, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("secret mismatch")
	}
}

func TestWrapRefusesWrongThumbprint(t *testing.T) {
	e := newEnv(t, nil)
	other, err := tang.GenerateKey(tang.AlgSign)
	if err != nil {
		t.Fatal(err)
	}
	otherThp, _ := other.Thumbprint(crypto.SHA256)
	for _, thp := range []string{otherThp, "", "AAAA"} {
		req := e.req(tangslot.AttestNone)
		req.Params["thp"] = thp
		if _, err = e.slot(nil, nil).Wrap(context.Background(), req, secret, nil); err == nil {
			t.Errorf("thp %q: wrap succeeded", thp)
		}
	}

	impostorKeys, _, err := LoadKeyDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	impostor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, werr := w.Write(impostorKeys.DefaultAdvertisement()); werr != nil {
			t.Error(werr)
		}
	}))
	defer impostor.Close()
	req := e.req(tangslot.AttestNone)
	req.Params["url"] = impostor.URL
	if _, err := e.slot(nil, nil).Wrap(context.Background(), req, secret, nil); err == nil || !strings.Contains(err.Error(), "not signed by trusted key") {
		t.Fatalf("impostor advertisement: %v", err)
	}
}

func TestAttestTPMAutoApproval(t *testing.T) {
	e := newEnv(t, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	got, err := e.slot(fakeAttester{node: "m1"}, nil).Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("secret mismatch")
	}
	if g, _, _ := e.gen.Load(); g != 3 {
		t.Fatalf("generation store holds %d", g)
	}
}

func TestAttestationRefusals(t *testing.T) {
	e := newEnv(t, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	cases := map[string]struct {
		att    api.Attester
		attest string
		edit   func(*api.SlotRequest)
	}{
		"unattested when required": {nil, tangslot.AttestNone, nil},
		"bad quote":                {fakeAttester{node: "m1", corrupt: true}, tangslot.AttestTPM, nil},
		"unknown node":             {fakeAttester{node: "m9"}, tangslot.AttestTPM, nil},
		"wrong cluster":            {fakeAttester{node: "m1"}, tangslot.AttestTPM, func(r *api.SlotRequest) { r.Cluster = "c2" }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			req := e.req(c.attest)
			if c.edit != nil {
				c.edit(&req)
			}
			_, err := e.slot(c.att, nil).Unwrap(context.Background(), req, w, nil)
			if !errors.Is(err, api.ErrDenied) {
				t.Fatalf("got %v, want ErrDenied", err)
			}
		})
	}
}

func TestNonceWrong(t *testing.T) {
	e := newEnv(t, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/rec/") {
			r = r.Clone(r.Context())
			n := make([]byte, 32)
			_, _ = rand.Read(n)
			r.Header.Set(api.WebhookHeaderNonce, base64.StdEncoding.EncodeToString(n))
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	_, err := e.slot(fakeAttester{node: "m1"}, rt).Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil)
	if !errors.Is(err, api.ErrDenied) {
		t.Fatalf("got %v, want ErrDenied", err)
	}
}

func TestNonceReused(t *testing.T) {
	e := newEnv(t, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	var hdr http.Header
	var body []byte
	var path string
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/rec/") {
			body, _ = io.ReadAll(r.Body)
			hdr, path = r.Header.Clone(), r.URL.Path
			r = r.Clone(r.Context())
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	if _, err := e.slot(fakeAttester{node: "m1"}, rt).Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil); err != nil {
		t.Fatal(err)
	}
	replay, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.ts.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	replay.Header = hdr
	resp, err := e.client.Do(replay)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("replay got %d, want 403", resp.StatusCode)
	}
}

func TestNonceExpired(t *testing.T) {
	e := newEnv(t, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := http.DefaultTransport.RoundTrip(r)
		if r.URL.Path == api.WebhookPathChallenge {
			e.clock.Add(NonceTTL + time.Second)
		}
		return resp, err
	})
	_, err := e.slot(fakeAttester{node: "m1"}, rt).Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil)
	if !errors.Is(err, api.ErrDenied) {
		t.Fatalf("got %v, want ErrDenied", err)
	}
}

func holdEnv(t *testing.T, hold time.Duration, edit func(*Options)) (*env, chan api.PendingUnlock) {
	ch := make(chan api.PendingUnlock, 16)
	e := newEnv(t, func(o *Options) {
		o.AutoApprove = false
		o.Hold = hold
		if edit != nil {
			edit(o)
		}
	})
	e.srv.onPending = func(p api.PendingUnlock) { ch <- p }
	return e, ch
}

type result struct {
	secret []byte
	err    error
}

func (e *env) unwrapAsync(w []byte) chan result {
	out := make(chan result, 1)
	go func() {
		s, err := e.slot(fakeAttester{node: "m1"}, nil).Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil)
		out <- result{s, err}
	}()
	return out
}

func TestApprovalHoldThenApprove(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	res := e.unwrapAsync(w)
	p := <-pend

	resp, err := doRequest(t, e.client, http.MethodGet, e.ts.URL+api.WebhookPathPending, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var list []api.PendingUnlock
	err = json.NewDecoder(resp.Body).Decode(&list)
	closeBody(t, resp)
	if err != nil || len(list) != 1 {
		t.Fatalf("pending list %v %v", list, err)
	}
	want := api.UnlockContext{Cluster: "c1", Node: "m1", KeyID: "k20261221-3fa9c1d2", SlotID: "tang-0"}
	if list[0].ID != p.ID || !list[0].Attested || !reflect.DeepEqual(list[0].Context, want) {
		t.Fatalf("pending entry %+v", list[0])
	}

	exp := e.clock.Now().Add(10 * time.Minute)
	badSig := signedApproval(p, api.DecisionApprove, exp, "alice")
	badSig.Signatures[0].Sig = fakeSig("alice", []byte("other body"))
	refusals := map[string]struct {
		sa   api.SignedApproval
		want int
	}{
		"expired approval":        {signedApproval(p, api.DecisionApprove, e.clock.Now().Add(-time.Second), "alice", "bob"), http.StatusForbidden},
		"approval expiring now":   {signedApproval(p, api.DecisionApprove, e.clock.Now(), "alice", "bob"), http.StatusForbidden},
		"approval for another ID": {signedApproval(api.PendingUnlock{ID: "ffffffffffffffff", Context: p.Context, RequestHash: p.RequestHash}, api.DecisionApprove, exp, "alice", "bob"), http.StatusNotFound},
		"unknown decision":        {signedApproval(p, "maybe", exp, "alice", "bob"), http.StatusBadRequest},
		"signer outside the set":  {signedApproval(p, api.DecisionDeny, exp, "mallory"), http.StatusForbidden},
		"bad signature":           {badSig, http.StatusForbidden},
		"no signatures":           {signedApproval(p, api.DecisionApprove, exp.Add(time.Second)), http.StatusForbidden},
	}
	for name, c := range refusals {
		if code, msg := e.approve(c.sa); code != c.want {
			t.Errorf("%s: got %d %s, want %d", name, code, msg, c.want)
		}
	}
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, exp, "alice", "bob")); code != http.StatusOK {
		t.Fatalf("approval: %d %s", code, msg)
	}
	r := <-res
	if r.err != nil || !bytes.Equal(r.secret, secret) {
		t.Fatalf("unwrap after approval: %v", r.err)
	}
	if code, _ := e.approve(signedApproval(p, api.DecisionApprove, exp, "alice", "bob")); code != http.StatusNotFound {
		t.Fatalf("second approval of the same entry: %d", code)
	}
}

func TestApprovalDeny(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, nil)
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	if code, msg := e.approve(signedApproval(p, api.DecisionDeny, e.clock.Now().Add(time.Minute), "bob", "carol")); code != http.StatusOK {
		t.Fatalf("deny: %d %s", code, msg)
	}
	if r := <-res; !errors.Is(r.err, api.ErrDenied) {
		t.Fatalf("got %v, want ErrDenied", r.err)
	}
}

func TestHoldTimeout(t *testing.T) {
	e, pend := holdEnv(t, 200*time.Millisecond, nil)
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	if r := <-res; !errors.Is(r.err, api.ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable", r.err)
	}
	if code, _ := e.approve(signedApproval(p, api.DecisionApprove, e.clock.Now().Add(time.Minute), "alice", "bob")); code != http.StatusNotFound {
		t.Fatalf("approval after timeout: %d", code)
	}
}

func TestHoldOutlivesReadTimeout(t *testing.T) {
	old := readTimeout
	readTimeout = 100 * time.Millisecond
	t.Cleanup(func() { readTimeout = old })
	e, pend := holdEnv(t, 700*time.Millisecond, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := NewHTTPServer("", e.srv.Handler(), nil)
	serveErr := make(chan error, 1)
	go func() { serveErr <- hs.Serve(ln) }()
	t.Cleanup(func() {
		if cerr := hs.Close(); cerr != nil {
			t.Error(cerr)
		}
		if serr := <-serveErr; !errors.Is(serr, http.ErrServerClosed) {
			t.Error(serr)
		}
	})
	e.base = "http://" + ln.Addr().String()
	res := e.unwrapAsync(w)
	<-pend
	r := <-res
	if !errors.Is(r.err, api.ErrUnavailable) || !strings.Contains(r.err.Error(), "hold time ran out") {
		t.Fatalf("got %v, want the hold timeout", r.err)
	}
}

func TestNotifyCommand(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "notify.sh")
	out := filepath.Join(dir, "env.txt")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nenv | grep '^KANEBITSU_' | sort > \"$1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	e, pend := holdEnv(t, 30*time.Second, func(o *Options) { o.Notify = []string{"/bin/sh", script, out} })
	e.srv.onNotify = func(id string, err error) { done <- err }
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	if err := <-done; err != nil {
		t.Fatalf("notify: %v", err)
	}
	b, err := openTestRoot(t, dir).ReadFile("env.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"KANEBITSU_ATTESTED=true",
		"KANEBITSU_CLUSTER=c1",
		"KANEBITSU_KEY=k20261221-3fa9c1d2",
		"KANEBITSU_NODE=m1",
		"KANEBITSU_PENDING_ID=" + p.ID,
		"KANEBITSU_SLOT=tang-0",
	}, "\n") + "\n"
	if string(b) != want {
		t.Fatalf("notify env:\n%s\nwant:\n%s", b, want)
	}
	e.approve(signedApproval(p, api.DecisionDeny, e.clock.Now().Add(time.Minute), "alice", "bob"))
	<-res
}

func TestRecRequestValidation(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.RequireAttest = false })
	priv, _ := tang.GenerateKey(tang.AlgExchange)
	privJSON, _ := priv.MarshalJSON()
	var exchThp string
	for t2 := range e.srv.opts.Keys.exchByThp {
		exchThp = t2
		break
	}
	cases := map[string]struct {
		kid  string
		body string
		want int
	}{
		"unknown kid":     {"AAAA", "{}", http.StatusNotFound},
		"signing kid":     {e.thp, "{}", http.StatusNotFound},
		"not json":        {exchThp, "nope", http.StatusBadRequest},
		"private request": {exchThp, string(privJSON), http.StatusBadRequest},
	}
	for name, c := range cases {
		resp, err := doRequest(t, e.client, http.MethodPost, e.ts.URL+"/rec/"+c.kid, tang.ContentTypeJWK, strings.NewReader(c.body))
		if err != nil {
			t.Fatal(err)
		}
		closeBody(t, resp)
		if resp.StatusCode != c.want {
			t.Errorf("%s: got %d, want %d", name, resp.StatusCode, c.want)
		}
	}
	resp, err := doRequest(t, e.client, http.MethodGet, e.ts.URL+"//adv/", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != tang.ContentTypeJWS {
		t.Fatalf("//adv/: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}

func TestRefreshKeepsNewestRecord(t *testing.T) {
	e := newEnv(t, nil)
	if rec, err := e.srv.Refresh(context.Background()); err != nil || rec.Generation != 3 {
		t.Fatalf("refresh: %v %v", rec, err)
	}
	e.chain.set([][]api.SignedRecord{chainOf(t, 2)}, nil)
	if rec, err := e.srv.Refresh(context.Background()); err != nil || rec.Generation != 3 {
		t.Fatalf("older chain replaced the record: %v %v", rec, err)
	}
	e.chain.set(nil, errors.New("masters down"))
	if rec, err := e.srv.Refresh(context.Background()); err != nil || rec.Generation != 3 {
		t.Fatalf("fetch error dropped the record: %v %v", rec, err)
	}
	e.chain.set([][]api.SignedRecord{chainOf(t, 2), chainOf(t, 5)}, nil)
	if rec, err := e.srv.Refresh(context.Background()); err != nil || rec.Generation != 5 {
		t.Fatalf("newer chain not adopted: %v %v", rec, err)
	}
}

func TestNoRecordMeansUnavailable(t *testing.T) {
	e := newEnv(t, nil)
	e.chain.set(nil, errors.New("masters down"))
	_, err := e.slot(fakeAttester{node: "m1"}, nil).Unwrap(context.Background(), e.req(tangslot.AttestTPM), e.wrap(tangslot.AttestTPM, secret), nil)
	if !errors.Is(err, api.ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable", err)
	}
}

type keyringRecords struct{ fakeRecords }

func (keyringRecords) VerifySignature(key api.SignerKey, namespace string, msg, sig []byte) error {
	return keyring.VerifySignature(key, namespace, msg, sig)
}

type mldsaAdmin struct {
	id   string
	priv *mldsa.PrivateKey
}

func newAdmins(t *testing.T, ids ...string) ([]*mldsaAdmin, api.SignerSet) {
	t.Helper()
	admins := make([]*mldsaAdmin, 0, len(ids))
	ss := api.SignerSet{Threshold: 2}
	for _, id := range ids {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		admins = append(admins, &mldsaAdmin{id: id, priv: priv})
		ss.Keys = append(ss.Keys, api.SignerKey{ID: id, Type: api.SignerTypeMLDSA, Alg: "ML-DSA-65", Public: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())})
	}
	return admins, ss
}

func (a *mldsaAdmin) ID() string { return a.id }

func (a *mldsaAdmin) Sign(_ context.Context, namespace string, msg []byte) ([]byte, error) {
	m := sha512.Sum512(append([]byte(namespace+"\x00"), msg...))
	return a.priv.Sign(nil, m[:], nil)
}

func signBy(t *testing.T, body []byte, admins ...*mldsaAdmin) api.SignedApproval {
	t.Helper()
	sa := api.SignedApproval{Body: body}
	for _, a := range admins {
		sig, err := keyring.SignApproval(context.Background(), a, body)
		if err != nil {
			t.Fatal(err)
		}
		sa.Signatures = append(sa.Signatures, sig)
	}
	return sa
}

func (e *env) stillPending(id string, res chan result) {
	e.t.Helper()
	select {
	case r := <-res:
		e.t.Fatalf("request answered early: %v", r.err)
	default:
	}
	if ids := e.pendingIDs(); len(ids) != 1 || ids[0] != id {
		e.t.Fatalf("pending %v, want [%s]", ids, id)
	}
}

func TestApprovalsCollectAcrossPosts(t *testing.T) {
	admins, ss := newAdmins(t, "alice", "bob", "carol")
	alice, bob, carol := admins[0], admins[1], admins[2]
	e, pend := holdEnv(t, 30*time.Second, func(o *Options) {
		o.Records = keyringRecords{}
		o.Bootstrap = ss
	})
	e.chain.set([][]api.SignedRecord{chainWith(t, 3, ss, testNodes)}, nil)
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend

	exp := e.clock.Now().Add(10 * time.Minute)
	body := approvalBody(p, api.DecisionApprove, exp)
	if code, msg := e.approve(signBy(t, approvalBody(p, api.DecisionApprove, e.clock.Now().Add(-time.Second)), alice, bob)); code != http.StatusForbidden {
		t.Fatalf("expired approval: %d %s", code, msg)
	}
	e.stillPending(p.ID, res)

	code, msg := e.approve(signBy(t, body, alice))
	if code != http.StatusAccepted {
		t.Fatalf("first signature: %d %s", code, msg)
	}
	var got api.PendingUnlock
	if err := json.Unmarshal([]byte(msg), &got); err != nil || got.ID != p.ID {
		t.Fatalf("first signature response %q: %v", msg, err)
	}
	e.stillPending(p.ID, res)

	if code, msg := e.approve(signBy(t, body, alice)); code != http.StatusAccepted {
		t.Fatalf("alice again: %d %s", code, msg)
	}
	if code, msg := e.approve(signBy(t, body, alice, alice)); code != http.StatusAccepted {
		t.Fatalf("alice twice in one post: %d %s", code, msg)
	}
	e.stillPending(p.ID, res)

	other := approvalBody(p, api.DecisionApprove, exp.Add(time.Second))
	if code, msg := e.approve(signBy(t, other, bob)); code != http.StatusConflict {
		t.Fatalf("differing body: %d %s", code, msg)
	}
	if code, msg := e.approve(signBy(t, approvalBody(p, api.DecisionDeny, exp), bob, carol)); code != http.StatusConflict {
		t.Fatalf("differing body with a full threshold: %d %s", code, msg)
	}
	forged := signBy(t, body, alice)
	forged.Signatures[0].SignerID = "bob"
	if code, msg := e.approve(forged); code != http.StatusForbidden {
		t.Fatalf("alice's signature under bob's ID: %d %s", code, msg)
	}
	e.stillPending(p.ID, res)

	if code, msg := e.approve(signBy(t, body, bob)); code != http.StatusOK {
		t.Fatalf("second signer: %d %s", code, msg)
	}
	r := <-res
	if r.err != nil || !bytes.Equal(r.secret, secret) {
		t.Fatalf("unwrap after approval: %v", r.err)
	}
	if code, _ := e.approve(signBy(t, body, carol)); code != http.StatusNotFound {
		t.Fatalf("third signer after the decision: %d", code)
	}
}

func TestApprovalExpiresDuringCollection(t *testing.T) {
	e, pend := holdEnv(t, time.Second, nil)
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	exp := e.clock.Now().Add(time.Minute)
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, exp, "alice")); code != http.StatusAccepted {
		t.Fatalf("first signature: %d %s", code, msg)
	}
	e.clock.Add(time.Minute)
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, exp, "bob")); code != http.StatusForbidden {
		t.Fatalf("second signature after expiry: %d %s", code, msg)
	}
	if r := <-res; !errors.Is(r.err, api.ErrUnavailable) {
		t.Fatalf("got %v, want the hold timeout", r.err)
	}
}

func TestApprovalCountsNewestSignerSet(t *testing.T) {
	e, pend := holdEnv(t, time.Minute, nil)
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	exp := e.clock.Now().Add(10 * time.Minute)
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, exp, "alice")); code != http.StatusAccepted {
		t.Fatalf("alice: %d %s", code, msg)
	}
	rotated := api.SignerSet{Threshold: 2, Keys: []api.SignerKey{signers.Keys[1], signers.Keys[2], {ID: "dave", Type: api.SignerTypeSSH, Public: "ssh-ed25519 AAAA dave"}}}
	e.chain.set([][]api.SignedRecord{append(chainOf(t, 3), chainWith(t, 4, rotated, testNodes)[3])}, nil)
	e.clock.Add(recordMaxAge)
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, exp, "bob")); code != http.StatusAccepted {
		t.Fatalf("bob after alice left the signer set: %d %s", code, msg)
	}
	e.stillPending(p.ID, res)
	e.wantPending(p.ID, approvalBody(p, api.DecisionApprove, exp), "bob")
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, exp, "carol")); code != http.StatusOK {
		t.Fatalf("carol: %d %s", code, msg)
	}
	if r := <-res; r.err != nil {
		t.Fatal(r.err)
	}
}

func TestAttestationBindsUnlockContext(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	for name, edit := range map[string]func(*api.UnlockContext){
		"other key":  func(uc *api.UnlockContext) { uc.KeyID = "k20261221-00000000" },
		"other slot": func(uc *api.UnlockContext) { uc.SlotID = "tang-1" },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := e.slot(fakeAttester{node: "m1"}, e.swapUnlock(edit)).Unwrap(ctx, e.req(tangslot.AttestTPM), w, nil)
		cancel()
		if !errors.Is(err, api.ErrDenied) {
			t.Errorf("%s: got %v, want ErrDenied", name, err)
		}
	}
	if len(pend) != 0 || len(e.pendingIDs()) != 0 {
		t.Fatal("a request with a swapped unlock context reached the pending list")
	}

	res := make(chan result, 1)
	go func() {
		s, err := e.slot(fakeAttester{node: "m1"}, e.swapUnlock(func(*api.UnlockContext) {})).Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil)
		res <- result{s, err}
	}()
	p := <-pend
	if p.Context.KeyID != "k20261221-3fa9c1d2" || p.Context.SlotID != "tang-0" {
		t.Fatalf("pending context %+v", p.Context)
	}
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, e.clock.Now().Add(time.Minute), "alice", "bob")); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, msg)
	}
	if r := <-res; r.err != nil || !bytes.Equal(r.secret, secret) {
		t.Fatalf("unchanged context: %v", r.err)
	}
}

func TestPendingShowsStoredApproval(t *testing.T) {
	admins, ss := newAdmins(t, "alice", "bob", "carol")
	alice, bob := admins[0], admins[1]
	e, pend := holdEnv(t, 30*time.Second, func(o *Options) {
		o.Records = keyringRecords{}
		o.Bootstrap = ss
	})
	e.chain.set([][]api.SignedRecord{chainWith(t, 3, ss, testNodes)}, nil)
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	e.wantPending(p.ID, nil)

	body := approvalBody(p, api.DecisionApprove, e.clock.Now().Add(10*time.Minute))
	code, msg := e.approve(signBy(t, body, alice))
	if code != http.StatusAccepted {
		t.Fatalf("alice: %d %s", code, msg)
	}
	var got api.PendingUnlock
	if err := json.Unmarshal([]byte(msg), &got); err != nil || !bytes.Equal(got.Approval, body) || !slices.Equal(got.Signers, []string{"alice"}) {
		t.Fatalf("202 response %s: %v", msg, err)
	}
	e.wantPending(p.ID, body, "alice")

	stored := e.pendingList()[0].Approval
	code, msg = e.approve(signBy(t, stored, bob))
	if code != http.StatusOK {
		t.Fatalf("bob signing the stored body: %d %s", code, msg)
	}
	if err := json.Unmarshal([]byte(msg), &got); err != nil || !slices.Equal(got.Signers, []string{"alice", "bob"}) {
		t.Fatalf("200 response %s: %v", msg, err)
	}
	if r := <-res; r.err != nil || !bytes.Equal(r.secret, secret) {
		t.Fatalf("unwrap: %v", r.err)
	}
}

func TestExpiredApprovalBodyReplaced(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, nil)
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	first := e.clock.Now().Add(10 * time.Second)
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, first, "alice")); code != http.StatusAccepted {
		t.Fatalf("alice: %d %s", code, msg)
	}
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, first.Add(time.Second), "bob")); code != http.StatusConflict {
		t.Fatalf("differing body while the stored one is live: %d %s", code, msg)
	}
	e.clock.Add(10 * time.Second)
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, first, "bob")); code != http.StatusForbidden {
		t.Fatalf("expired stored body: %d %s", code, msg)
	}
	e.wantPending(p.ID, nil)

	second := e.clock.Now().Add(15 * time.Second)
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, second, "bob")); code != http.StatusAccepted {
		t.Fatalf("new body after expiry: %d %s", code, msg)
	}
	e.stillPending(p.ID, res)
	e.wantPending(p.ID, approvalBody(p, api.DecisionApprove, second), "bob")
	if code, msg := e.approve(signedApproval(p, api.DecisionDeny, second, "alice", "carol")); code != http.StatusConflict {
		t.Fatalf("differing body against the live replacement: %d %s", code, msg)
	}
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, second, "carol")); code != http.StatusOK {
		t.Fatalf("carol: %d %s", code, msg)
	}
	if r := <-res; r.err != nil || !bytes.Equal(r.secret, secret) {
		t.Fatalf("unwrap: %v", r.err)
	}
}

func TestApproveBodyLimit(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, nil)
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	b, err := json.Marshal(signedApproval(p, api.DecisionApprove, e.clock.Now().Add(time.Minute), "alice", "bob"))
	if err != nil {
		t.Fatal(err)
	}
	post := func(body []byte) (int, string) {
		t.Helper()
		resp, err := doRequest(t, e.client, http.MethodPost, e.ts.URL+api.WebhookPathApprove, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer closeBody(t, resp)
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
	padded := func(n int) []byte {
		return append(slices.Clone(b), bytes.Repeat([]byte(" "), n-len(b))...)
	}
	open := []byte(`{"body":"`)
	for name, body := range map[string][]byte{
		"valid approval padded one byte past the limit": padded(maxApproveBody + 1),
		"string cut by the limit":                       append(open, bytes.Repeat([]byte("A"), maxApproveBody+1-len(open))...),
	} {
		code, msg := post(body)
		if code != http.StatusRequestEntityTooLarge || !strings.Contains(msg, fmt.Sprintf("approval larger than %d bytes", maxApproveBody)) {
			t.Errorf("%s: got %d %s, want 413", name, code, msg)
		}
	}
	e.stillPending(p.ID, res)
	e.wantPending(p.ID, nil)

	if code, msg := post(padded(maxApproveBody)); code != http.StatusOK {
		t.Fatalf("approval padded to exactly the limit: %d %s", code, msg)
	}
	if r := <-res; r.err != nil || !bytes.Equal(r.secret, secret) {
		t.Fatalf("unwrap: %v", r.err)
	}
}

func TestApprovalBoundToRequest(t *testing.T) {
	e, pend := holdEnv(t, 30*time.Second, nil)
	res := e.unwrapAsync(e.wrap(tangslot.AttestTPM, secret))
	p := <-pend
	if p.RequestHash == "" || p.Context.Cluster != "c1" {
		t.Fatalf("pending entry %+v", p)
	}
	exp := e.clock.Now().Add(time.Minute)
	otherRequest, otherCluster := p, p
	otherRequest.RequestHash = strings.Repeat("0", 64)
	otherCluster.Context.Cluster = "c2"
	for name, q := range map[string]api.PendingUnlock{
		"other request":         otherRequest,
		"other cluster":         otherCluster,
		"no cluster or request": {ID: p.ID},
	} {
		if code, msg := e.approve(signedApproval(q, api.DecisionApprove, exp, "alice", "bob")); code != http.StatusForbidden {
			t.Errorf("%s: got %d %s, want 403", name, code, msg)
		}
	}
	e.stillPending(p.ID, res)
	e.wantPending(p.ID, nil)
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, exp, "alice", "bob")); code != http.StatusOK {
		t.Fatalf("approval for the pending request: %d %s", code, msg)
	}
	if r := <-res; r.err != nil || !bytes.Equal(r.secret, secret) {
		t.Fatalf("unwrap: %v", r.err)
	}
}

func TestApprovalExpiryCappedAtHold(t *testing.T) {
	const hold = 30 * time.Second
	e, pend := holdEnv(t, hold, nil)
	w := e.wrap(tangslot.AttestTPM, secret)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := make(chan result, 1)
	go func() {
		s, err := e.slot(fakeAttester{node: "m1"}, nil).Unwrap(ctx, e.req(tangslot.AttestTPM), w, nil)
		res <- result{s, err}
	}()
	p := <-pend
	far := e.clock.Now().Add(365 * 24 * time.Hour)
	if code, msg := e.approve(signedApproval(p, api.DecisionDeny, far, "alice")); code != http.StatusAccepted {
		t.Fatalf("alice: %d %s", code, msg)
	}
	e.wantPending(p.ID, approvalBody(p, api.DecisionDeny, far), "alice")
	e.clock.Add(hold)
	e.wantPending(p.ID, nil)
	if code, msg := e.approve(signedApproval(p, api.DecisionApprove, far, "bob")); code != http.StatusForbidden || !strings.Contains(msg, "hold time") {
		t.Fatalf("body after the hold ran out: %d %s", code, msg)
	}
	cancel()
	if r := <-res; r.err == nil {
		t.Fatal("canceled request answered")
	}
}
