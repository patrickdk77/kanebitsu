package kmsplugin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

func basicEnv(t *testing.T, mutate func(*Config)) (*env, []api.SignedRecord) {
	t.Helper()
	w := newWorld()
	f := w.keyring("m1")
	ns := nodes("m1")
	chain := newChain(f).add(ns, f.entry("k20261221-0000000a", api.KeyActive, ns, "tpm:m1"))
	e := newEnv(t, f, chain, mutate)
	e.init()
	e.waitLoaded("k20261221-0000000a")
	return e, chain
}

func TestAdminUnixSocket(t *testing.T) {
	e, chain := basicEnv(t, nil)
	c := e.serveAdmin()

	var st api.Status
	if code, body := doJSON(t, c, "GET", unixBase+api.AdminPathStatus, nil, &st); code != 200 {
		t.Fatalf("status: %d %s", code, body)
	}
	if st.Node != "m1" || st.Cluster != testCluster || st.Generation != 1 || st.Active != "k20261221-0000000a" {
		t.Fatalf("status %+v", st)
	}
	if len(st.Keys) != 1 || !st.Keys[0].Loaded || len(st.Keys[0].UnlockedVia) != 1 || st.Keys[0].UnlockedVia[0] != "tpm-m1" {
		t.Fatalf("key status %+v", st.Keys)
	}

	var cr api.ChainResponse
	if code, body := doJSON(t, c, "GET", unixBase+api.AdminPathChain, nil, &cr); code != 200 {
		t.Fatalf("chain: %d %s", code, body)
	}
	if len(cr.Chain) != 1 || string(cr.Chain[0].Body) != string(chain[0].Body) {
		t.Fatalf("chain %+v", cr.Chain)
	}

	var ni api.NodeInfo
	if code, body := doJSON(t, c, "GET", unixBase+api.AdminPathNodeInfo, nil, &ni); code != 200 || ni.Name != "m1" || ni.TPMWrapPub != "wrap-m1" || ni.TPMKEMPub != "kem-m1" {
		t.Fatalf("node-info: %d %s %+v", code, body, ni)
	}

	var pr api.ProposeResponse
	req := api.ProposeRequest{Action: api.ProposeAddNode, Node: &api.NodeInfo{Name: "m2", TPMWrapPub: "wrap-m2", TPMAKPub: "ak-m2"}}
	if code, body := doJSON(t, c, "POST", unixBase+api.AdminPathPropose, req, &pr); code != 200 || pr.Record.Generation != 2 {
		t.Fatalf("propose: %d %s", code, body)
	}

	if code, _ := doJSON(t, c, "POST", unixBase+api.AdminPathUnlock, api.UnlockRequest{KeyID: "k20261221-ffffffff"}, nil); code != http.StatusNotFound {
		t.Fatalf("unlock of an unknown key: %d", code)
	}
	if code, _ := doJSON(t, c, "DELETE", unixBase+api.AdminPathChain, nil, nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE chain: %d", code)
	}
}

func TestAdminUnixSocketRefusesOtherUID(t *testing.T) {
	e, _ := basicEnv(t, nil)
	e.p.adminUIDs = []uint32{myUID + 1}
	c := e.serveAdmin()
	resp, err := doRequest(t, c, http.MethodGet, unixBase+api.AdminPathStatus, "", nil)
	if err == nil {
		closeBody(t, resp)
		t.Fatalf("admin socket answered a uid outside the allow list: %s", resp.Status)
	}
	if len(e.logs.lines("closing connection from a uid not allowed")) == 0 {
		t.Fatal("no denial logged")
	}
}

func TestAdminMTLS(t *testing.T) {
	dir := shortDir(t)
	pki := newPKI(t, dir, "test-ca")
	other := newPKI(t, dir, "other-ca")
	tlsFiles := pki.files(t, "m1")
	e, chain := basicEnv(t, func(c *Config) {
		c.PeerListen = "127.0.0.1:0"
		c.TLS = tlsFiles
		c.AdminNames = []string{"alice"}
		c.PeerNames = []string{"m2"}
	})
	base := e.servePeer()

	admin := pki.client(t, "alice", pki)
	peer := pki.client(t, "m2", pki)
	stranger := pki.client(t, "mallory", pki)
	foreign := other.client(t, "alice", pki)

	push := api.ChainPush{Records: chain}
	addNode := api.ProposeRequest{Action: api.ProposeAddNode, Node: &api.NodeInfo{Name: "m3"}}
	unlock := api.UnlockRequest{KeyID: "k20261221-0000000a"}

	cases := []struct {
		name   string
		client *http.Client
		method string
		path   string
		body   any
		want   int
	}{
		{"admin status", admin, "GET", api.AdminPathStatus, nil, 200},
		{"admin chain", admin, "GET", api.AdminPathChain, nil, 200},
		{"admin push", admin, "POST", api.AdminPathChain, push, 200},
		{"admin node-info", admin, "GET", api.AdminPathNodeInfo, nil, 200},
		{"admin propose", admin, "POST", api.AdminPathPropose, addNode, 200},
		{"admin unlock", admin, "POST", api.AdminPathUnlock, unlock, 200},
		{"peer chain", peer, "GET", api.AdminPathChain, nil, 200},
		{"peer push", peer, "POST", api.AdminPathChain, push, 200},
		{"peer status", peer, "GET", api.AdminPathStatus, nil, 403},
		{"peer node-info", peer, "GET", api.AdminPathNodeInfo, nil, 403},
		{"peer propose", peer, "POST", api.AdminPathPropose, addNode, 403},
		{"peer unlock", peer, "POST", api.AdminPathUnlock, unlock, 403},
		{"stranger chain", stranger, "GET", api.AdminPathChain, nil, 403},
		{"stranger push", stranger, "POST", api.AdminPathChain, push, 403},
		{"stranger status", stranger, "GET", api.AdminPathStatus, nil, 403},
	}
	for _, tc := range cases {
		code, body := doJSON(t, tc.client, tc.method, base+tc.path, tc.body, nil)
		if code != tc.want {
			t.Errorf("%s: got %d %q, want %d", tc.name, code, body, tc.want)
		}
	}

	if resp, err := doRequest(t, foreign, http.MethodGet, base+api.AdminPathStatus, "", nil); err == nil {
		closeBody(t, resp)
		t.Fatalf("certificate from another CA got %s", resp.Status)
	}
	noCert := &http.Client{Transport: &http.Transport{TLSClientConfig: admin.Transport.(*http.Transport).TLSClientConfig.Clone()}}
	noCert.Transport.(*http.Transport).TLSClientConfig.Certificates = nil
	if resp, err := doRequest(t, noCert, http.MethodGet, base+api.AdminPathChain, "", nil); err == nil {
		closeBody(t, resp)
		t.Fatalf("client without a certificate got %s", resp.Status)
	}
	if len(e.logs.lines("refused admin request")) == 0 {
		t.Fatal("refusals not logged")
	}

	resp, err := doRequest(t, admin, http.MethodGet, base+api.AdminPathStatus, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.TLS.Version != tls.VersionTLS13 || !slices.Contains(HybridCurves, resp.TLS.CurveID) {
		t.Fatalf("negotiated version %x curve %v", resp.TLS.Version, resp.TLS.CurveID)
	}

	classical := func(mod func(*tls.Config)) *http.Client {
		tc := admin.Transport.(*http.Transport).TLSClientConfig.Clone()
		mod(tc)
		return &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
	}
	for name, c := range map[string]*http.Client{
		"X25519 only":    classical(func(tc *tls.Config) { tc.CurvePreferences = []tls.CurveID{tls.X25519} }),
		"P-256 only":     classical(func(tc *tls.Config) { tc.CurvePreferences = []tls.CurveID{tls.CurveP256} }),
		"TLS 1.2 client": classical(func(tc *tls.Config) { tc.MaxVersion = tls.VersionTLS12 }), //nolint:gosec // a TLS 1.2 client the admin listener must refuse
	} {
		if resp, err := doRequest(t, c, http.MethodGet, base+api.AdminPathStatus, "", nil); err == nil {
			closeBody(t, resp)
			t.Errorf("%s finished the handshake: %s", name, resp.Status)
		}
	}
}

func TestAdminRefusesECDSAClientCert(t *testing.T) {
	dir := shortDir(t)
	pki := newPKI(t, dir, "test-ca")
	srvFiles := pki.files(t, "m1")
	e, _ := basicEnv(t, func(c *Config) {
		c.PeerListen = "127.0.0.1:0"
		c.TLS = srvFiles
		c.AdminNames = []string{"alice"}
	})
	base := e.servePeer()

	if code, body := doJSON(t, pki.client(t, "alice", pki), "GET", base+api.AdminPathStatus, nil, nil); code != 200 {
		t.Fatalf("ML-DSA admin certificate: %d %s", code, body)
	}
	c, k := pki.issueECDSA(t, "alice")
	ecdsaAdmin := pki.clientWith(t, c, k)
	if resp, err := doRequest(t, ecdsaAdmin, http.MethodGet, base+api.AdminPathStatus, "", nil); err == nil {
		closeBody(t, resp)
		t.Fatalf("ECDSA admin certificate from the trusted CA got %s", resp.Status)
	}

	cert, err := tls.LoadX509KeyPair(srvFiles.Cert, srvFiles.Key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pki.pem)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	ts.StartTLS()
	defer ts.Close()
	resp, err := doRequest(t, ecdsaAdmin, http.MethodGet, ts.URL+"/", "", nil)
	if err != nil {
		t.Fatalf("control: a server without the ML-DSA rule refused the ECDSA certificate too: %v", err)
	}
	closeBody(t, resp)
}

func TestPeerClientRefusesClassicalServer(t *testing.T) {
	dir := shortDir(t)
	pki := newPKI(t, dir, "test-ca")
	files := pki.files(t, "m1")
	srvFiles := pki.files(t, "m2")
	mldsaCert, err := tls.LoadX509KeyPair(srvFiles.Cert, srvFiles.Key)
	if err != nil {
		t.Fatal(err)
	}
	ec, ek := pki.issueECDSA(t, "m2")
	ecdsaCert, err := tls.X509KeyPair(ec, ek)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(cert tls.Certificate, curves []tls.CurveID) string {
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if encErr := json.NewEncoder(w).Encode(api.ChainResponse{Chain: []api.SignedRecord{}}); encErr != nil {
				t.Error(encErr)
			}
		}))
		ts.TLS = &tls.Config{
			Certificates:     []tls.Certificate{cert},
			CurvePreferences: curves,
		}
		ts.StartTLS()
		t.Cleanup(ts.Close)
		return ts.URL
	}
	classicalCurves := serve(mldsaCert, []tls.CurveID{tls.X25519, tls.CurveP256})
	ecdsaServer := serve(ecdsaCert, HybridCurves)
	good := serve(mldsaCert, HybridCurves)

	w := newWorld()
	e := newEnv(t, w.keyring("m1"), nil, func(c *Config) {
		c.TLS = files
		c.Peers = []string{good}
	})
	if _, err := e.p.fetchChain(t.Context(), classicalCurves); err == nil {
		t.Error("peer client finished a handshake with a classical-only server")
	}
	if _, err := e.p.fetchChain(t.Context(), ecdsaServer); err == nil {
		t.Error("peer client accepted an ECDSA server certificate")
	}
	if _, err := e.p.fetchChain(t.Context(), good); err != nil {
		t.Errorf("control: ML-DSA server with hybrid groups: %v", err)
	}
}

func TestRunAdminSocketAllowsOwnUser(t *testing.T) {
	w := newWorld()
	f := w.keyring("m1")
	e := newEnv(t, f, nil, nil)
	p, err := New(Options{Config: e.cfg, Keyring: f, Node: fakeNode{"m1"}, Generations: &memGen{}})
	if err != nil {
		t.Fatal(err)
	}
	want := []int{0}
	if uid := os.Geteuid(); uid != 0 {
		want = append(want, uid)
	}
	got := make([]int, 0, len(p.adminUIDs))
	for _, u := range p.adminUIDs {
		got = append(got, int(u))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("admin socket UIDs %v, want %v", p.adminUIDs, want)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("run stopped: %v", err)
		default:
		}
		if fi, err := os.Stat(e.cfg.AdminSocket); err == nil && fi.Mode().Perm() == 0o600 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("admin socket did not appear")
		}
	}
	if code, body := doJSON(t, unixClient(e.cfg.AdminSocket), "GET", unixBase+api.AdminPathStatus, nil, nil); code != 200 {
		t.Fatalf("status over the admin socket as the plugin's own user: %d %s", code, body)
	}
}
