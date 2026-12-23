package tangslot

import (
	"bytes"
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
	"testing"
	"time"

	tanggo "github.com/anatol/tang.go"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	stockKeys    = "../testdata/tangkeys"
	stockSignThp = "D9PhbUsoRR8X7JplTtba1ZEhgg_NKf_5waxK9k_gjLg"
	stockExchThp = "dFS8kG4bYnFTimBT8X6z-CuOpiKzrQeqeSdPV8GA_5M"
)

func stockTang(t *testing.T) (*httptest.Server, *tanggo.KeySet) {
	t.Helper()
	ks, err := tanggo.ReadKeys(stockKeys)
	if err != nil {
		t.Fatal(err)
	}
	srv := tanggo.NewServer()
	srv.Keys = ks
	ts := httptest.NewServer(srv.Handler)
	t.Cleanup(ts.Close)
	return ts, ks
}

func request(url, thp, attest string) api.SlotRequest {
	return api.SlotRequest{
		Cluster: "c1",
		KeyID:   "k20261221-3fa9c1d2",
		SlotID:  "tang-0",
		Params:  map[string]string{"url": url, "thp": thp, "attest": attest},
	}
}

func TestRoundTripAgainstThirdPartyTang(t *testing.T) {
	ts, _ := stockTang(t)
	s := New(Config{HTTPClient: ts.Client()})
	secret := []byte("0123456789abcdef0123456789abcdef")
	req := request(ts.URL+"/?thp=ignored", stockSignThp, AttestNone)
	wrapped, err := s.Wrap(context.Background(), req, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Unwrap(context.Background(), req, wrapped, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("secret mismatch")
	}

	other := req
	other.SlotID = "tang-1"
	if _, err := s.Unwrap(context.Background(), other, wrapped, nil); err == nil || !strings.Contains(err.Error(), "AAD") {
		t.Fatalf("unwrap under a different slot ID: %v", err)
	}
}

func TestWrapRefusesUntrustedThumbprint(t *testing.T) {
	ts, _ := stockTang(t)
	s := New(Config{HTTPClient: ts.Client()})
	for _, thp := range []string{"", stockExchThp, "Gf9gc2pdFn4J0I2Ix9zNvd_2nqIr6MD-UaaSmqxSzcI"} {
		if _, err := s.Wrap(context.Background(), request(ts.URL, thp, AttestNone), []byte("s"), nil); err == nil {
			t.Errorf("thp %q: wrap succeeded", thp)
		}
	}
}

func TestThumbprints(t *testing.T) {
	ts, _ := stockTang(t)
	got, err := Thumbprints(context.Background(), ts.URL+"/", ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != stockSignThp {
		t.Fatalf("thumbprints %v", got)
	}
	kem, err := KEMThumbprint(context.Background(), ts.URL, ts.Client())
	if err != nil || kem != "" {
		t.Fatalf("stock tang kem thumbprint %q %v", kem, err)
	}
}

func TestUnwrapErrorMapping(t *testing.T) {
	ts, _ := stockTang(t)
	s := New(Config{HTTPClient: ts.Client()})
	wrapped, err := s.Wrap(context.Background(), request(ts.URL, stockSignThp, AttestNone), []byte("s"), nil)
	if err != nil {
		t.Fatal(err)
	}
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Error(w, "nope", code) }
	}
	cases := []struct {
		name    string
		handler http.Handler
		want    error
	}{
		{"403", status(http.StatusForbidden), api.ErrDenied},
		{"503", status(http.StatusServiceUnavailable), api.ErrUnavailable},
		{"500", status(http.StatusInternalServerError), api.ErrUnavailable},
		{"timeout", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Error(err)
			}
			<-r.Context().Done()
		}), api.ErrUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			es := httptest.NewServer(c.handler)
			defer es.Close()
			defer es.CloseClientConnections()
			s := New(Config{HTTPClient: es.Client(), Wait: 100 * time.Millisecond})
			_, err := s.Unwrap(context.Background(), request(es.URL, stockSignThp, AttestNone), wrapped, nil)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	t.Run("400", func(t *testing.T) {
		es := httptest.NewServer(status(http.StatusBadRequest))
		defer es.Close()
		_, err := New(Config{HTTPClient: es.Client()}).Unwrap(context.Background(), request(es.URL, stockSignThp, AttestNone), wrapped, nil)
		if err == nil || errors.Is(err, api.ErrDenied) || errors.Is(err, api.ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("refused", func(t *testing.T) {
		es := httptest.NewServer(status(http.StatusOK))
		url := es.URL
		es.Close()
		_, err := New(Config{}).Unwrap(context.Background(), request(url, stockSignThp, AttestNone), wrapped, nil)
		if !errors.Is(err, api.ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
}

type echoAttester struct{ node string }

func (a echoAttester) Node() string { return a.node }

func (a echoAttester) Attest(ctx context.Context, nonce []byte) (api.Attestation, error) {
	return api.Attestation{Node: a.node, Quote: append([]byte(nil), nonce...)}, nil
}

func TestUnwrapAttestationHeaders(t *testing.T) {
	ts, ks := stockTang(t)
	wrapped, err := New(Config{HTTPClient: ts.Client()}).Wrap(context.Background(), request(ts.URL, stockSignThp, AttestNone), []byte("s3cret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte("server-nonce-0123456789abcdef!!")
	var seen api.UnlockContext
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.WebhookPathChallenge, func(w http.ResponseWriter, r *http.Request) {
		if encErr := json.NewEncoder(w).Encode(api.ChallengeResponse{Nonce: nonce, Expires: time.Now().Add(time.Minute)}); encErr != nil {
			t.Error(encErr)
		}
	})
	mux.HandleFunc("POST /rec/{kid}", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n, _ := base64.StdEncoding.DecodeString(r.Header.Get(api.WebhookHeaderNonce))
		uc, _ := base64.StdEncoding.DecodeString(r.Header.Get(api.WebhookHeaderUnlock))
		ab, _ := base64.StdEncoding.DecodeString(r.Header.Get(api.WebhookHeaderAttest))
		var att api.Attestation
		digest := sha256.Sum256(slices.Concat(nonce, []byte(r.Header.Get(api.WebhookHeaderUnlock)), body))
		if json.Unmarshal(uc, &seen) != nil || json.Unmarshal(ab, &att) != nil || !bytes.Equal(n, nonce) ||
			!bytes.Equal(att.Quote, digest[:]) {
			http.Error(w, "bad attestation", http.StatusForbidden)
			return
		}
		out, recErr := ks.Recover(r.PathValue("kid"), body)
		if recErr != nil {
			http.Error(w, recErr.Error(), http.StatusBadRequest)
			return
		}
		if _, werr := w.Write(out); werr != nil { //nolint:gosec // the fake Tang writes a JWK as application/jose+json, not HTML
			t.Error(werr)
		}
	})
	es := httptest.NewServer(mux)
	defer es.Close()

	req := request(es.URL, stockSignThp, AttestTPM)
	if _, err = New(Config{HTTPClient: es.Client()}).Unwrap(context.Background(), req, wrapped, nil); err == nil {
		t.Fatal("attest=tpm without an attester succeeded")
	}
	got, err := New(Config{HTTPClient: es.Client(), Attester: echoAttester{"m1"}}).Unwrap(context.Background(), req, wrapped, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "s3cret" {
		t.Fatal("secret mismatch")
	}
	want := api.UnlockContext{Cluster: "c1", Node: "m1", KeyID: req.KeyID, SlotID: req.SlotID}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("unlock context %+v", seen)
	}
}

func TestBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://unlock.example/?thp=AbC&attest=tpm": "https://unlock.example",
		"http://h.example:8080/tang/":                "http://h.example:8080/tang",
		"https://h.example?":                         "https://h.example",
	} {
		got, err := BaseURL(in)
		if err != nil || got != want {
			t.Errorf("BaseURL(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "ftp://h.example", "h.example:80"} {
		if _, err := BaseURL(in); err == nil {
			t.Errorf("BaseURL(%q) accepted", in)
		}
	}
}

func TestParsePin(t *testing.T) {
	sum := sha256.Sum256([]byte("server leaf"))
	pin := hex.EncodeToString(sum[:])
	pairs := make([]string, sha256.Size)
	for i := range pairs {
		pairs[i] = pin[2*i : 2*i+2]
	}
	colons := strings.Join(pairs, ":")
	spaces := strings.Join(pairs, " ")
	for _, good := range []string{
		pin,
		strings.ToUpper(pin),
		colons,
		strings.ToUpper(colons),
		spaces,
		strings.ToUpper(spaces),
		strings.Join(pairs, ": "),
		" " + colons + "\n",
		"\t" + spaces + "\r\n",
		"sha256 Fingerprint=" + strings.ToUpper(colons),
		"SHA256 Fingerprint=" + strings.ToUpper(colons) + "\n",
	} {
		got, err := ParsePin(good)
		if err != nil || !bytes.Equal(got, sum[:]) {
			t.Errorf("pin %q: %x %v", good, got, err)
		}
		if _, err := (ServerTLS{URL: "https://unlock.example", ServerCertSHA256: good}).TLSConfig(nil); err != nil {
			t.Errorf("TLSConfig with pin %q: %v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		pin[:63],
		pin + "ab",
		strings.Repeat("zz", sha256.Size),
		colons[:len(colons)-3],
		colons + ":ab",
		strings.Join(pairs[:31], " "),
		"sha256 Fingerprint=",
		"zz:" + colons[3:],
	} {
		if _, err := ParsePin(bad); err == nil {
			t.Errorf("pin %q accepted", bad)
		}
	}
}
