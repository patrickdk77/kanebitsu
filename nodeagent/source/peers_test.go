package source

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

func endpointSlice(name, node, addr string, port int32) *discoveryv1.EndpointSlice {
	portName := "peer"
	ready := true
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "kanebitsu",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "kanebitsu-peers"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{addr},
			NodeName:   &node,
			Conditions: discoveryv1.EndpointConditions{Ready: &ready},
		}},
		Ports: []discoveryv1.EndpointPort{{Name: &portName, Port: &port}},
	}
}

type peerAgent struct {
	*env
	ts   *httptest.Server
	port int32
}

// newPeerAgent builds an agent that loads its certificate from files and
// serves its handler on an httptest TLS server with the agent's own mTLS
// config. The listener exists before the agent starts, so the EndpointSlice
// can name it up front.
func newPeerAgent(t *testing.T, pki *testPKI, node string, kube *fake.Clientset, clock *fakeClock) *peerAgent {
	t.Helper()
	certFile, keyFile, caFile := pki.files(t, DefaultPeerName)
	cloud := newFakeCloud(clock)
	e := newEnv(t, func(c *Config) {
		c.NodeName = node
		c.Namespace = "kanebitsu"
		c.PeerService = "kanebitsu-peers"
		c.PeerPortName = "peer"
		c.TLSCertFile, c.TLSKeyFile, c.TLSCAFile = certFile, keyFile, caFile
		c.KubeClient = kube
		c.Clock = clock
		c.AWS = fakeAWSAPI{cloud}
		c.GCP = fakeGCPAPI{cloud}
		c.Azure = fakeAzureAPI{cloud}
		c.StartTimeout = 10 * time.Second
	})
	e.clock = clock
	e.cloud = cloud
	ts := httptest.NewUnstartedServer(e.a.Handler())
	ts.TLS = e.a.serverTLS
	_, portStr, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseInt(portStr, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	return &peerAgent{env: e, ts: ts, port: int32(port)}
}

func TestTwoAgentsExchangeSnapshotAndUpdates(t *testing.T) {
	pki := newPKI(t, "peer-ca")
	clock := newFakeClock()
	kube := fake.NewClientset()
	a := newPeerAgent(t, pki, "node-a", kube, clock)
	b := newPeerAgent(t, pki, "node-b", kube, clock)
	for _, p := range []*peerAgent{a, b} {
		_, err := kube.DiscoveryV1().EndpointSlices("kanebitsu").Create(context.Background(),
			endpointSlice("peers-"+p.a.cfg.NodeName, p.a.cfg.NodeName, "127.0.0.1", p.port), metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		p.ts.StartTLS()
		t.Cleanup(p.ts.Close)
	}

	cases := cloudCases()
	for _, cc := range cases {
		a.cloud.put("db", "v1", "one-"+cc.name)
		got, err := a.a.Mount(context.Background(), cc.pod("u1"), cc.ref)
		mustBytes(t, got, err, "one-"+cc.name)
	}
	if n := len(a.a.peers.others()); n != 0 {
		t.Fatalf("agent a has %d peers before start", n)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.a.start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.a.start(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*peerAgent{a, b} {
		others := p.a.peers.others()
		if len(others) != 1 || strings.Contains(others[0].node, p.a.cfg.NodeName) {
			t.Fatalf("%s peers = %+v", p.a.cfg.NodeName, others)
		}
	}

	for _, cc := range cases {
		got, err := b.a.Mount(context.Background(), cc.pod("u2"), cc.ref)
		mustBytes(t, got, err, "one-"+cc.name)
	}
	if x, n := b.calls(); x != 0 || n != 0 {
		t.Fatalf("b called the cloud after copying the snapshot: exchange=%d api=%d", x, n)
	}

	clock.Advance(10 * time.Second)
	for _, cc := range cases {
		b.cloud.put("db", "v1", "one-"+cc.name)
		b.cloud.put("db", "v2", "two-"+cc.name)
		got, err := b.a.Reload(context.Background(), cc.pod("u2"), cc.ref, []byte("one-"+cc.name), 2, t0.Add(time.Second))
		mustBytes(t, got, err, "two-"+cc.name)
	}
	b.a.sending.Wait()
	before, _ := a.calls()
	for _, cc := range cases {
		got, err := a.a.Reload(context.Background(), cc.pod("u1"), cc.ref, []byte("one-"+cc.name), 1, time.Time{})
		mustBytes(t, got, err, "two-"+cc.name)
		ent := a.entry(cc.key)
		if !ent.ConfirmedAt.Equal(clock.Now()) || !ent.LimitUntil.Equal(clock.Now().Add(time.Minute)) {
			t.Fatalf("%s: update did not carry confirmation and limit: %+v", cc.name, ent)
		}
	}
	if after, _ := a.calls(); after != before {
		t.Fatal("a called the cloud to learn a value b broadcast")
	}

	clock.Advance(2 * time.Minute)
	cc := cases[0]
	a.cloud.put("db", "v2", "two-aws")
	got, err := a.a.Reload(context.Background(), cc.pod("u1"), cc.ref, []byte("two-aws"), 2, t0.Add(30*time.Second))
	mustBytes(t, got, err, "two-aws")
	a.a.sending.Wait()
	if ent := b.entry(cc.key); !ent.ConfirmedAt.Equal(clock.Now()) {
		t.Fatalf("confirmation from a did not reach b: %+v", ent)
	}
}

func TestPeerRejectsForeignCertificates(t *testing.T) {
	pki := newPKI(t, "peer-ca")
	other := newPKI(t, "other-ca")
	e := newEnv(t, nil)
	server, _ := pki.tls(t, DefaultPeerName)
	ts := httptest.NewUnstartedServer(e.a.Handler())
	ts.TLS = server
	ts.StartTLS()
	defer ts.Close()

	get := func(conf *tls.Config) (*http.Response, error) {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: conf}, Timeout: 5 * time.Second}
		return doRequest(t, c, http.MethodGet, ts.URL+PathSnapshot, "", nil)
	}
	_, good := pki.tls(t, DefaultPeerName)
	resp, err := get(good)
	if err != nil {
		t.Fatalf("peer with CA certificate: %v", err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("peer with CA certificate: %s", resp.Status)
	}

	_, foreign := other.tls(t, DefaultPeerName)
	foreign.VerifyConnection = nil
	if resp, err := get(foreign); err == nil {
		closeBody(t, resp)
		t.Fatalf("client with foreign certificate got %s", resp.Status)
	}

	noCert := good.Clone()
	noCert.Certificates, noCert.GetClientCertificate = nil, nil
	if resp, err := get(noCert); err == nil {
		closeBody(t, resp)
		t.Fatalf("client without certificate got %s", resp.Status)
	}

	_, client := pki.tls(t, DefaultPeerName)
	impostor, _ := other.tls(t, DefaultPeerName)
	fakeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	impostor.ClientAuth = tls.NoClientCert
	impostor.VerifyConnection = nil
	fakeSrv.TLS = impostor
	fakeSrv.StartTLS()
	defer fakeSrv.Close()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: client}, Timeout: 5 * time.Second}
	if resp, err := doRequest(t, c, http.MethodGet, fakeSrv.URL+PathSnapshot, "", nil); err == nil {
		closeBody(t, resp)
		t.Fatal("client trusted a server outside the CA")
	}
}

func TestHandlerRequiresClientCertificate(t *testing.T) {
	e := newEnv(t, nil)
	ts := httptest.NewServer(e.a.Handler())
	defer ts.Close()
	resp, err := doRequest(t, http.DefaultClient, http.MethodGet, ts.URL+PathSnapshot, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("plain HTTP got %s", resp.Status)
	}
}

func TestBroadcastDeadPeerDropped(t *testing.T) {
	pki := newPKI(t, "peer-ca")
	e := newEnv(t, func(c *Config) { c.PeerTimeout = 300 * time.Millisecond })

	var lc net.ListenConfig
	hang, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := hang.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, aerr := hang.Accept()
			if aerr != nil {
				return
			}
			accepted <- c
		}
	}()
	defer func() {
		for {
			select {
			case c := <-accepted:
				if cerr := c.Close(); cerr != nil {
					t.Error(cerr)
				}
			default:
				return
			}
		}
	}()
	refused, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusedAddr := refused.Addr().String()
	if err = refused.Close(); err != nil {
		t.Fatal(err)
	}

	live, updates := capturePeer(t, pki)
	e.withPeerClient(pki, hang.Addr().String(), refusedAddr, live)

	cc := cloudCases()[0]
	e.cloud.put("db", "v1", "one")
	start := time.Now()
	got, err := e.a.Mount(context.Background(), cc.pod("u1"), cc.ref)
	mustBytes(t, got, err, "one")
	if d := time.Since(start); d >= 300*time.Millisecond {
		t.Fatalf("Mount waited %v for broadcasts", d)
	}
	e.a.sending.Wait()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("broadcast to a dead peer took %v, want about the peer timeout", d)
	}
	us := drain(updates)
	if len(us) != 1 || len(us[0].Entries) != 1 || string(us[0].Entries[0].Value) != "one" {
		t.Fatalf("live peer got %+v", us)
	}

	e.clock.Advance(time.Hour)
	got, err = e.a.Mount(context.Background(), cc.pod("u1"), cc.ref)
	mustBytes(t, got, err, "one")
	e.a.sending.Wait()
	if us := drain(updates); len(us) != 1 {
		t.Fatalf("second broadcast reached the live peer %d times", len(us))
	}
}

func TestSnapshotSkipsDeadPeer(t *testing.T) {
	pki := newPKI(t, "peer-ca")
	src := newEnv(t, nil)
	src.cloud.put("db", "v1", "one")
	cc := cloudCases()[0]
	if _, err := src.a.Mount(context.Background(), cc.pod("u1"), cc.ref); err != nil {
		t.Fatal(err)
	}
	server, _ := pki.tls(t, DefaultPeerName)
	ts := httptest.NewUnstartedServer(src.a.Handler())
	ts.TLS = server
	ts.StartTLS()
	defer ts.Close()

	var lc net.ListenConfig
	refused, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := refused.Addr().String()
	if err = refused.Close(); err != nil {
		t.Fatal(err)
	}

	dst := newEnv(t, nil)
	dst.withPeerClient(pki)
	dst.a.peers.set("static", []peer{
		{addr: dead, node: "dead", ready: true},
		{addr: ts.Listener.Addr().String(), node: "src", ready: false},
	})
	if !dst.a.copySnapshot(context.Background()) {
		t.Fatal("snapshot not copied")
	}
	if ent := dst.entry(cc.key); string(ent.Value) != "one" {
		t.Fatalf("copied entry %+v", ent)
	}
	got, err := dst.a.Mount(context.Background(), cc.pod("u2"), cc.ref)
	mustBytes(t, got, err, "one")
	wantCalls(t, dst, 0, 0)
}

func TestPeerTimesCappedOnReceipt(t *testing.T) {
	pki := newPKI(t, "peer-ca")
	cc := cloudCases()[0]
	ahead := t0.Add(time.Hour)
	wantCapped := func(t *testing.T, what string, ent Entry, now time.Time, interval time.Duration) {
		t.Helper()
		if ent.ObservedAt.After(now) || ent.ConfirmedAt.After(now) || ent.LimitUntil.After(now.Add(interval)) {
			t.Errorf("%s: observedAt %v confirmedAt %v limitUntil %v, local now %v, CheckInterval %v",
				what, ent.ObservedAt, ent.ConfirmedAt, ent.LimitUntil, now, interval)
		}
	}

	src := newEnv(t, nil)
	src.clock.Advance(time.Hour)
	src.a.apply(Update{Entries: []Entry{{
		Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
		Value: []byte("fast"), VersionID: "v1", ObservedAt: ahead, ConfirmedAt: ahead, LimitUntil: ahead.Add(time.Minute),
	}}})
	server, client := pki.tls(t, DefaultPeerName)
	ts := httptest.NewUnstartedServer(src.a.Handler())
	ts.TLS = server
	ts.StartTLS()
	defer ts.Close()

	dst := newEnv(t, nil)
	dst.withPeerClient(pki, ts.Listener.Addr().String())
	if !dst.a.copySnapshot(context.Background()) {
		t.Fatal("snapshot not copied")
	}
	wantCapped(t, "snapshot entry", dst.entry(cc.key), dst.clock.Now(), dst.a.cfg.CheckInterval)

	dst.clock.Advance(dst.a.cfg.CheckInterval + time.Second)
	dst.cloud.put("db", "v2", "rotated")
	got, err := dst.a.Reload(context.Background(), cc.pod("u1"), cc.ref, []byte("fast"), 2, dst.clock.Now())
	mustBytes(t, got, err, "rotated")
	if ent := dst.entry(cc.key); string(ent.Value) != "rotated" {
		t.Errorf("a later local read lost to the fast node's value: %+v", ent)
	}

	recv := newEnv(t, nil)
	rts := httptest.NewUnstartedServer(recv.a.Handler())
	rts.TLS = server
	rts.StartTLS()
	defer rts.Close()
	far := t0.Add(24 * 365 * time.Hour)
	other := Ref{Provider: api.ProviderGCP, ID: "projects/p1/secrets/api"}
	body, err := json.Marshal(Update{
		Entries: []Entry{{
			Provider: cc.key.Provider, Region: cc.key.Region, Account: cc.key.Account, ID: cc.key.ID,
			Value: []byte("future"), VersionID: "v9", ObservedAt: far, ConfirmedAt: far, LimitUntil: far,
		}},
		Confirmations: []Confirmation{{Provider: other.Provider, ID: other.ID, ConfirmedAt: far, LimitUntil: far}},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := doRequest(t, newPeerClient(client), http.MethodPost, rts.URL+PathUpdate, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("update: %s", resp.Status)
	}
	wantCapped(t, "update entry", recv.entry(cc.key), recv.clock.Now(), recv.a.cfg.CheckInterval)
	wantCapped(t, "update confirmation", recv.entry(other), recv.clock.Now(), recv.a.cfg.CheckInterval)
}

func TestUpdateRejectsMalformed(t *testing.T) {
	pki := newPKI(t, "peer-ca")
	e := newEnv(t, nil)
	server, client := pki.tls(t, DefaultPeerName)
	ts := httptest.NewUnstartedServer(e.a.Handler())
	ts.TLS = server
	ts.StartTLS()
	defer ts.Close()
	c := newPeerClient(client)
	for _, body := range []string{`{`, `{"entries":[{"id":"x"}]}`, `{"decisions":[{"provider":"aws","id":"x"}]}`} {
		resp, err := doRequest(t, c, http.MethodPost, ts.URL+PathUpdate, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		closeBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("body %s: got %s", body, resp.Status)
		}
	}
}

func TestPeerTLSRequiresHybridKeyExchange(t *testing.T) {
	pki := newPKI(t, "peer-ca")
	server, client := pki.tls(t, DefaultPeerName)
	for _, c := range []*tls.Config{server, client} {
		if c.MinVersion != tls.VersionTLS13 || len(c.CurvePreferences) != 3 {
			t.Fatalf("peer TLS config: min version %x, groups %v", c.MinVersion, c.CurvePreferences)
		}
	}
	dial := func(serverConf, clientConf *tls.Config) (tls.ConnectionState, error) {
		cs, _, err := handshakeState(t, serverConf, clientConf)
		return cs, err
	}

	cs, err := dial(server, client)
	if err != nil {
		t.Fatalf("hybrid peers: %v", err)
	}
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated version %x group %v", cs.Version, cs.CurveID)
	}

	classical := client.Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	if _, err := dial(server, classical); err == nil {
		t.Fatal("classical-only client completed a handshake with a peer")
	}

	tls12 := classical.Clone()
	tls12.MinVersion, tls12.MaxVersion, tls12.CurvePreferences = tls.VersionTLS12, tls.VersionTLS12, nil
	if _, err := dial(server, tls12); err == nil {
		t.Fatal("TLS 1.2 client completed a handshake with a peer")
	}

	classicalServer := classical.Clone()
	classicalServer.ClientAuth = tls.RequireAnyClientCert
	if _, err := dial(classicalServer, client); err == nil {
		t.Fatal("peer client completed a handshake with a classical-only server")
	}

	for _, group := range pqtls.Curves {
		only := client.Clone()
		only.CurvePreferences = []tls.CurveID{group}
		cs, err := dial(server, only)
		if err != nil || cs.CurveID != group {
			t.Fatalf("group %v: negotiated %v, %v", group, cs.CurveID, err)
		}
	}
}

func signLeaf(t *testing.T, parent *x509.Certificate, parentKey crypto.Signer, pub any, isCA bool, cn string) []byte {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if isCA {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage, tmpl.ExtKeyUsage = true, true, x509.KeyUsageCertSign, nil
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func keyPEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func (p *testPKI) ca(t *testing.T) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	cb, _ := pem.Decode(p.caPEM)
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(p.caKeyPEM)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key.(crypto.Signer)
}

func handshake(t *testing.T, server, client *tls.Config) (serverErr, clientErr error) {
	t.Helper()
	_, serverErr, clientErr = handshakeState(t, server, client)
	return serverErr, clientErr
}

func handshakeState(t *testing.T, server, client *tls.Config) (_ tls.ConnectionState, serverErr, clientErr error) {
	t.Helper()
	var lc net.ListenConfig
	tcpLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := tls.NewListener(tcpLn, server)
	defer func() {
		if cerr := ln.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	type result struct{ handshake, close error }
	done := make(chan result, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			done <- result{handshake: aerr}
			return
		}
		herr := c.SetDeadline(time.Now().Add(5 * time.Second))
		if herr == nil {
			herr = c.(*tls.Conn).HandshakeContext(t.Context())
		}
		done <- result{handshake: herr, close: c.Close()}
	}()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: client}
	nc, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
	res := <-done
	if res.close != nil {
		t.Error(res.close)
	}
	if err != nil {
		return tls.ConnectionState{}, res.handshake, err
	}
	conn := nc.(*tls.Conn)
	cs := conn.ConnectionState()
	cerr := conn.Close()
	if res.handshake != nil {
		return cs, res.handshake, cerr
	}
	if cerr != nil {
		t.Error(cerr)
	}
	return cs, nil, nil
}

func TestPeerRefusesClassicalCertificates(t *testing.T) {
	pki := newPKI(t, "peer-ca")
	server, client := pki.tls(t, DefaultPeerName)
	if serr, cerr := handshake(t, server, client); serr != nil || cerr != nil {
		t.Fatalf("ML-DSA peers: server %v, client %v", serr, cerr)
	}

	caCert, caKey := pki.ca(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecLeaf, err := tls.X509KeyPair(signLeaf(t, caCert, caKey, &ecKey.PublicKey, false, DefaultPeerName), keyPEM(t, ecKey))
	if err != nil {
		t.Fatal(err)
	}

	ecClient := client.Clone()
	ecClient.Certificates = []tls.Certificate{ecLeaf}
	serr, _ := handshake(t, server, ecClient)
	if serr == nil || !strings.Contains(serr.Error(), "ML-DSA required") {
		t.Errorf("server accepted a client with an ECDSA certificate from the peer CA: %v", serr)
	}

	ecServer := server.Clone()
	ecServer.Certificates = []tls.Certificate{ecLeaf}
	if _, cerr := handshake(t, ecServer, client); cerr == nil || !strings.Contains(cerr.Error(), "ML-DSA required") {
		t.Errorf("client accepted a server with an ECDSA certificate from the peer CA: %v", cerr)
	}

	ecCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecCAPEM := signLeaf(t, nil, ecCAKey, &ecCAKey.PublicKey, true, "ecdsa-ca")
	cb, _ := pem.Decode(ecCAPEM)
	ecCA, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	load := func(cn string) (*tls.Config, *tls.Config) {
		t.Helper()
		sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		files := map[string][]byte{
			"tls.crt": signLeaf(t, ecCA, ecCAKey, sk.PublicKey(), false, cn),
			"tls.key": keyPEM(t, sk),
			"ca.crt":  ecCAPEM,
		}
		for name, data := range files {
			if err = os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s, c, err := loadTLS(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt"), []string{DefaultPeerName})
		if err != nil {
			t.Fatal(err)
		}
		return s, c
	}
	ecRootServer, _ := load(DefaultPeerName)
	_, ecRootClient := load(DefaultPeerName)
	serr, cerr := handshake(t, ecRootServer, ecRootClient)
	if cerr == nil || !strings.Contains(cerr.Error(), "chain certificate") {
		t.Errorf("client accepted a chain through an ECDSA CA: server %v, client %v", serr, cerr)
	}
	ecRootClient.VerifyConnection = nil
	if serr, _ := handshake(t, ecRootServer, ecRootClient); serr == nil || !strings.Contains(serr.Error(), "chain certificate") {
		t.Errorf("server accepted a chain through an ECDSA CA: %v", serr)
	}
}

func mldsaLeaf(t *testing.T, pki *testPKI, cn string, usages []x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	caCert, caKey := pki.ca(t)
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, sk.PublicKey(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM(t, sk))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestPeerRequiresPeerNameAndBothUsages(t *testing.T) {
	ctx := context.Background()
	pki := newPKI(t, "cluster-ca")
	e := newEnv(t, nil)
	e.cloud.put("db", "v1", "secret")
	cc := cloudCases()[0]
	if _, err := e.a.Mount(ctx, cc.pod("u1"), cc.ref); err != nil {
		t.Fatal(err)
	}
	server, client := pki.tls(t, DefaultPeerName)
	ts := httptest.NewUnstartedServer(e.a.Handler())
	ts.TLS = server
	ts.StartTLS()
	defer ts.Close()
	dst := newEnv(t, nil)
	dst.withPeerClient(pki)

	both := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	cases := []struct {
		name   string
		cn     string
		usages []x509.ExtKeyUsage
		reason string
	}{
		{"admin name", "kanebitsu-admin", both, "not in the peer names"},
		{"master name", "m1", both, "not in the peer names"},
		{"client usage only", DefaultPeerName, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, "incompatible key usage"},
		{"server usage only", DefaultPeerName, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, "incompatible key usage"},
		{"no extended usage", DefaultPeerName, nil, "must list both serverAuth and clientAuth"},
		{"any usage", DefaultPeerName, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, "must list both serverAuth and clientAuth"},
		{"peer name and both usages", DefaultPeerName, both, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := mldsaLeaf(t, pki, tc.cn, tc.usages)
			asClient := client.Clone()
			asClient.Certificates = []tls.Certificate{cert}
			asServer := server.Clone()
			asServer.Certificates = []tls.Certificate{cert}

			serr, _ := handshake(t, server, asClient)
			hc := newPeerClient(asClient)
			var snapStatus, updStatus int
			resp, snapErr := doRequest(t, hc, http.MethodGet, ts.URL+PathSnapshot, "", nil)
			if snapErr == nil {
				snapStatus = resp.StatusCode
				closeBody(t, resp)
			}
			planted := Ref{Provider: api.ProviderAWS, Region: "us-east-1", ID: "planted-" + tc.name}
			body, err := json.Marshal(Update{Entries: []Entry{{
				Provider: planted.Provider, Region: planted.Region, ID: planted.ID,
				Value: []byte("planted"), VersionID: "x", ObservedAt: t0,
			}}})
			if err != nil {
				t.Fatal(err)
			}
			resp, updErr := doRequest(t, hc, http.MethodPost, ts.URL+PathUpdate, "application/json", bytes.NewReader(body))
			if updErr == nil {
				updStatus = resp.StatusCode
				closeBody(t, resp)
			}
			e.a.mu.Lock()
			_, applied := e.a.entries[planted]
			e.a.mu.Unlock()

			fake := httptest.NewUnstartedServer(e.a.Handler())
			fake.TLS = asServer
			fake.StartTLS()
			defer fake.Close()
			addr := fake.Listener.Addr().String()
			_, fetchErr := dst.a.fetchSnapshot(ctx, addr)
			postErr := dst.a.postUpdate(ctx, addr, body)

			if tc.reason == "" {
				if serr != nil || snapErr != nil || snapStatus != http.StatusOK || updErr != nil || updStatus != http.StatusNoContent || !applied || fetchErr != nil || postErr != nil {
					t.Fatalf("peer certificate refused: handshake %v, snapshot %d %v, update %d %v applied %v, as server %v %v",
						serr, snapStatus, snapErr, updStatus, updErr, applied, fetchErr, postErr)
				}
				return
			}
			if serr == nil || !strings.Contains(serr.Error(), tc.reason) {
				t.Errorf("server handshake: %v, want %q", serr, tc.reason)
			}
			if snapErr == nil {
				t.Errorf("snapshot served to the client: %d", snapStatus)
			}
			if updErr == nil || applied {
				t.Errorf("update from the client: %d, applied %v", updStatus, applied)
			}
			for what, err := range map[string]error{"snapshot": fetchErr, "update": postErr} {
				if err == nil || !strings.Contains(err.Error(), tc.reason) {
					t.Errorf("%s from a server with this certificate: %v, want %q", what, err, tc.reason)
				}
			}
		})
	}
}

func TestPeerNamesConfig(t *testing.T) {
	pki := newPKI(t, "peer-ca")
	certFile, keyFile, caFile := pki.files(t, "node-x")
	e := newEnv(t, func(c *Config) {
		c.ListenAddr = "127.0.0.1:0"
		c.TLSCertFile, c.TLSKeyFile, c.TLSCAFile = certFile, keyFile, caFile
		c.PeerNames = []string{"node-x", "node-y"}
	})
	client := e.a.client.Transport.(*http.Transport).TLSClientConfig
	for _, cn := range []string{"node-x", "node-y", DefaultPeerName} {
		c := client.Clone()
		c.Certificates = []tls.Certificate{pki.issue(t, cn)}
		serr, cerr := handshake(t, e.a.serverTLS, c)
		if cn == DefaultPeerName {
			if serr == nil || !strings.Contains(serr.Error(), "not in the peer names") {
				t.Errorf("%s accepted with PeerNames set: %v", cn, serr)
			}
			continue
		}
		if serr != nil || cerr != nil {
			t.Errorf("%s: server %v, client %v", cn, serr, cerr)
		}
	}

	certFile, keyFile, caFile = pki.files(t, DefaultPeerName)
	d := newEnv(t, func(c *Config) {
		c.ListenAddr = "127.0.0.1:0"
		c.TLSCertFile, c.TLSKeyFile, c.TLSCAFile = certFile, keyFile, caFile
	})
	if len(d.a.cfg.PeerNames) != 1 || d.a.cfg.PeerNames[0] != DefaultPeerName {
		t.Fatalf("default peer names %q", d.a.cfg.PeerNames)
	}
	dc := d.a.client.Transport.(*http.Transport).TLSClientConfig
	if serr, cerr := handshake(t, d.a.serverTLS, dc); serr != nil || cerr != nil {
		t.Fatalf("default peer names: server %v, client %v", serr, cerr)
	}
}
