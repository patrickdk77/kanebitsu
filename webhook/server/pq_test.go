package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

func newPQEnv(t *testing.T, edit func(*Options)) *env {
	t.Helper()
	ca := newPKI(t, "webhook-ca")
	cert, key := ca.issue(t, "webhook", true)
	tc, err := (&Config{TLS: ListenTLS{TLSConfig: TLSConfig{Cert: cert, Key: key}}}).ServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	return newEnvTLS(t, edit, func(e *env, h http.Handler) {
		e.ts = httptest.NewUnstartedServer(h)
		e.ts.TLS = tc
		e.ts.StartTLS()
		e.client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.pool}}}
		e.ca = ca
	})
}

func (e *env) hybridReq(attest string) api.SlotRequest {
	r := e.req(attest)
	r.Params["kem"] = e.srv.opts.Keys.KEMThumbprint()
	return r
}

func TestHybridRoundTrip(t *testing.T) {
	e := newPQEnv(t, nil)
	s := e.slot(fakeAttester{node: "m1"}, nil)
	w, err := s.Wrap(context.Background(), e.hybridReq(tangslot.AttestTPM), secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w[0] != 2 {
		t.Fatalf("hybrid slot has wrapped version %d", w[0])
	}
	got, err := s.Unwrap(context.Background(), e.hybridReq(tangslot.AttestTPM), w, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("secret mismatch")
	}

	if _, err := s.Unwrap(context.Background(), e.req(tangslot.AttestTPM), w, nil); err == nil {
		t.Fatal("hybrid wrap opened without the kem param")
	}
	strip := rtFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := e.client.Transport.RoundTrip(r)
		if err == nil {
			resp.Header.Del(api.WebhookHeaderKEM)
		}
		return resp, err
	})
	if _, err := e.slot(fakeAttester{node: "m1"}, strip).Unwrap(context.Background(), e.hybridReq(tangslot.AttestTPM), w, nil); err == nil {
		t.Fatal("hybrid slot opened without the ML-KEM secret")
	}
	forge := rtFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := e.client.Transport.RoundTrip(r)
		if err == nil && resp.Header.Get(api.WebhookHeaderKEM) != "" {
			resp.Header.Set(api.WebhookHeaderKEM, base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
		}
		return resp, err
	})
	if _, err := e.slot(fakeAttester{node: "m1"}, forge).Unwrap(context.Background(), e.hybridReq(tangslot.AttestTPM), w, nil); err == nil {
		t.Fatal("hybrid slot opened with a wrong ML-KEM secret")
	}
}

func TestHybridSecretOnlyAfterApproval(t *testing.T) {
	e := newPQEnv(t, func(o *Options) { o.AutoApprove = false; o.Hold = 30 * time.Second })
	pend := make(chan api.PendingUnlock, 1)
	e.srv.onPending = func(p api.PendingUnlock) { pend <- p }
	w, err := e.slot(nil, nil).Wrap(context.Background(), e.hybridReq(tangslot.AttestTPM), secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	kemSeen := make(chan string, 2)
	watch := rtFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := e.client.Transport.RoundTrip(r)
		if err == nil && strings.HasPrefix(r.URL.Path, "/rec/") {
			kemSeen <- resp.Status + " " + resp.Header.Get(api.WebhookHeaderKEM)
		}
		return resp, err
	})
	run := func() chan result {
		out := make(chan result, 1)
		go func() {
			s, err := e.slot(fakeAttester{node: "m1"}, watch).Unwrap(context.Background(), e.hybridReq(tangslot.AttestTPM), w, nil)
			out <- result{s, err}
		}()
		return out
	}

	res := run()
	p := <-pend
	e.approve(signedApproval(p, api.DecisionDeny, e.clock.Now().Add(time.Minute), "alice", "bob"))
	if r := <-res; !errors.Is(r.err, api.ErrDenied) {
		t.Fatalf("got %v, want ErrDenied", r.err)
	}
	if got := <-kemSeen; got != "403 Forbidden " {
		t.Fatalf("denied response carried %q", got)
	}

	res = run()
	p = <-pend
	e.approve(signedApproval(p, api.DecisionApprove, e.clock.Now().Add(time.Minute), "alice", "bob"))
	if r := <-res; r.err != nil || !bytes.Equal(r.secret, secret) {
		t.Fatalf("approved unwrap: %v", r.err)
	}
	if got := <-kemSeen; !strings.HasPrefix(got, "200 OK ") || len(got) <= len("200 OK ") {
		t.Fatalf("approved response %q has no ML-KEM secret", got)
	}
}

func TestHybridWrongPinRefused(t *testing.T) {
	e := newPQEnv(t, nil)
	r := e.hybridReq(tangslot.AttestNone)
	r.Params["kem"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := e.slot(nil, nil).Wrap(context.Background(), r, secret, nil); err == nil || !strings.Contains(err.Error(), "pins") {
		t.Fatalf("wrong kem pin: %v", err)
	}
	plain := newEnv(t, nil)
	pr := plain.req(tangslot.AttestNone)
	pr.Params["kem"] = plain.srv.opts.Keys.KEMThumbprint()
	if _, err := plain.slot(nil, nil).Wrap(context.Background(), pr, secret, nil); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("kem pin over http: %v", err)
	}
}

func TestClassicalSlotOnPQServer(t *testing.T) {
	e := newPQEnv(t, func(o *Options) { o.RequireAttest = false })
	s := e.slot(nil, nil)
	w, err := s.Wrap(context.Background(), e.req(tangslot.AttestNone), secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w[0] != 1 {
		t.Fatalf("classical slot has wrapped version %d", w[0])
	}
	got, err := s.Unwrap(context.Background(), e.req(tangslot.AttestNone), w, nil)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("classical unwrap: %v", err)
	}
	if _, err := s.Unwrap(context.Background(), e.hybridReq(tangslot.AttestNone), w, nil); err == nil {
		t.Fatal("classical wrap accepted a kem param")
	}
}

func TestKEMThumbprint(t *testing.T) {
	e := newPQEnv(t, nil)
	got, err := tangslot.KEMThumbprint(context.Background(), e.ts.URL, e.client)
	if err != nil || got != e.srv.opts.Keys.KEMThumbprint() {
		t.Fatalf("KEMThumbprint %q %v", got, err)
	}
	thps, err := tangslot.Thumbprints(context.Background(), e.ts.URL, e.client)
	if err != nil || len(thps) != 1 || thps[0] != e.thp {
		t.Fatalf("Thumbprints %v %v", thps, err)
	}
}

func TestTLSRefusesClassicalPeers(t *testing.T) {
	e := newPQEnv(t, nil)
	pool := e.client.Transport.(*http.Transport).TLSClientConfig.RootCAs
	dial := func(c *tls.Config) error {
		c.RootCAs = pool
		resp, err := doRequest(t, &http.Client{Transport: &http.Transport{TLSClientConfig: c}}, http.MethodGet, e.ts.URL+"/adv", "", nil)
		if err == nil {
			closeBody(t, resp)
		}
		return err
	}
	if err := dial(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}}); err == nil {
		t.Fatal("classical-only client completed the handshake")
	}
	if err := dial(&tls.Config{MaxVersion: tls.VersionTLS12}); err == nil { //nolint:gosec // a TLS 1.2 client the server must refuse
		t.Fatal("TLS 1.2 client completed the handshake")
	}
	if err := dial(&tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}); err != nil {
		t.Fatalf("hybrid client: %v", err)
	}

	classical := httptest.NewUnstartedServer(e.srv.Handler())
	classical.TLS = e.ts.TLS.Clone()
	classical.TLS.MinVersion = tls.VersionTLS12
	classical.TLS.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	classical.StartTLS()
	defer classical.Close()
	r := e.req(tangslot.AttestNone)
	r.Params["url"] = classical.URL
	_, err := e.slot(nil, nil).Wrap(context.Background(), r, secret, nil)
	if !errors.Is(err, api.ErrUnavailable) || !strings.Contains(err.Error(), "tls") {
		t.Fatalf("tang slot against a classical-only server: %v", err)
	}
	if _, err := tangslot.Thumbprints(context.Background(), classical.URL, e.client); err == nil {
		t.Fatal("Thumbprints completed a classical handshake")
	}
}

func TestHybridRotatedKEMKey(t *testing.T) {
	e := newPQEnv(t, nil)
	w, err := e.slot(fakeAttester{node: "m1"}, nil).Wrap(context.Background(), e.hybridReq(tangslot.AttestTPM), secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := e.srv.opts.Keys.KEMThumbprint()
	if err = os.Rename(filepath.Join(e.keys, old+kemSuffix), filepath.Join(e.keys, "."+old+kemSuffix)); err != nil {
		t.Fatal(err)
	}
	keys, created, err := LoadKeyDir(e.keys)
	if err != nil || len(created) != 1 {
		t.Fatalf("reload: %v %v", created, err)
	}
	if keys.KEMThumbprint() == old {
		t.Fatal("hidden ML-KEM key is still advertised")
	}
	e2 := newPQEnv(t, func(o *Options) { o.Keys = keys })
	e2.thp = e.thp
	r := e2.req(tangslot.AttestTPM)
	r.Params["kem"] = old
	got, err := e2.slot(fakeAttester{node: "m1"}, nil).Unwrap(context.Background(), r, w, nil)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("unwrap through a rotated ML-KEM key: %v", err)
	}
}
