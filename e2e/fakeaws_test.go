package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	stageCurrent  = "AWSCURRENT"
	stagePending  = "AWSPENDING"
	stagePrevious = "AWSPREVIOUS"
)

type callKey struct {
	Agent, Role, Action, Result string
}

type fakeRole struct {
	arn      string
	subjects map[string]bool
	revoked  bool
}

type fakeSession struct {
	role, session, agent string
}

type fakeVersion struct {
	id, value string
	stages    []string
}

type fakeSecret struct {
	name, arn string
	readers   map[string]bool
	versions  []*fakeVersion
}

// fakeAWS serves STS AssumeRoleWithWebIdentity (awsQuery) and Secrets
// Manager GetSecretValue and DescribeSecret (awsJson1_1) over TLS. Agents
// reach it through per-agent CONNECT proxies, which tag each connection
// with the agent name.
type fakeAWS struct {
	t        *testing.T
	region   string
	review   func(token string) (string, error)
	mu       sync.Mutex
	roles    map[string]*fakeRole
	secrets  map[string]*fakeSecret
	keys     map[string]fakeSession
	calls    map[callKey]int
	hosts    map[string]int
	refused  []string
	holdGet  time.Duration
	nextKey  int
	nextVer  int
	srv      *http.Server
	ln       *chanListener
	proxies  []net.Listener
	conns    sync.WaitGroup
	tlsCert  tls.Certificate
	stsHost  string
	smHost   string
	accounts string
}

func newFakeAWS(t *testing.T, region string, cert tls.Certificate, review func(string) (string, error)) *fakeAWS {
	f := &fakeAWS{
		t: t, region: region, review: review, tlsCert: cert,
		roles: map[string]*fakeRole{}, secrets: map[string]*fakeSecret{},
		keys: map[string]fakeSession{}, calls: map[callKey]int{}, hosts: map[string]int{},
		stsHost: "sts." + region + ".amazonaws.com", smHost: "secretsmanager." + region + ".amazonaws.com",
		accounts: "111122223333",
	}
	f.ln = &chanListener{conns: make(chan net.Conn), done: make(chan struct{})}
	f.srv = &http.Server{
		Handler:           f,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tls.Conn); ok {
				if tg, ok := tc.NetConn().(*taggedConn); ok {
					ctx = context.WithValue(ctx, agentCtxKey{}, tg.agent)
				}
			}
			return ctx
		},
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- f.srv.ServeTLS(f.ln, "", "") }()
	t.Cleanup(func() {
		if cerr := f.srv.Close(); cerr != nil {
			t.Error(cerr)
		}
		if serr := <-serveErr; !errors.Is(serr, http.ErrServerClosed) {
			t.Error(serr)
		}
		for _, l := range f.proxies {
			if cerr := l.Close(); cerr != nil {
				t.Error(cerr)
			}
		}
		f.conns.Wait()
	})
	return f
}

type agentCtxKey struct{}

type taggedConn struct {
	net.Conn
	r     *bufio.Reader
	agent string
}

func (c *taggedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type chanListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

// proxy starts a CONNECT proxy for one agent. It only tunnels to the STS and
// Secrets Manager hosts of the test region and refuses everything else.
func (f *fakeAWS) proxy(agent string) string {
	var lc net.ListenConfig
	ln, err := lc.Listen(f.t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	f.proxies = append(f.proxies, ln)
	f.conns.Go(func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			f.conns.Go(func() { f.tunnel(agent, c) })
		}
	})
	return ln.Addr().String()
}

func (f *fakeAWS) tunnel(agent string, c net.Conn) {
	br := bufio.NewReader(c)
	if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		f.closeTunnel(c, err)
		return
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		f.closeTunnel(c, nil)
		return
	}
	if err = c.SetReadDeadline(time.Time{}); err != nil {
		f.closeTunnel(c, err)
		return
	}
	host := req.Host
	if req.Method != http.MethodConnect || (host != f.stsHost+":443" && host != f.smHost+":443") {
		f.mu.Lock()
		f.refused = append(f.refused, agent+" "+req.Method+" "+host)
		f.mu.Unlock()
		_, err = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		f.closeTunnel(c, err)
		return
	}
	if _, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		f.closeTunnel(c, nil)
		return
	}
	select {
	case f.ln.conns <- &taggedConn{Conn: c, r: br, agent: agent}:
	case <-f.ln.done:
		f.closeTunnel(c, nil)
	}
}

func (f *fakeAWS) closeTunnel(c net.Conn, err error) {
	if err = errors.Join(err, c.Close()); err != nil {
		f.t.Error(err)
	}
}

func (f *fakeAWS) addRole(arn string, subjects ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := &fakeRole{arn: arn, subjects: map[string]bool{}}
	for _, s := range subjects {
		r.subjects[s] = true
	}
	f.roles[arn] = r
}

// revoke refuses new sessions for the role and every call made with its
// existing session credentials, like a trust policy change plus IAM's
// "revoke active sessions".
func (f *fakeAWS) revoke(arn string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.roles[arn].revoked = true
}

func (f *fakeAWS) addSecret(name, value string, readers ...string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := &fakeSecret{name: name, arn: fmt.Sprintf("arn:aws:secretsmanager:%s:%s:secret:%s-AbCdEf", f.region, f.accounts, name), readers: map[string]bool{}}
	for _, r := range readers {
		s.readers[r] = true
	}
	f.secrets[name] = s
	return f.newVersionLocked(s, value, stageCurrent)
}

func (f *fakeAWS) newVersionLocked(s *fakeSecret, value, stage string) string {
	f.nextVer++
	id := fmt.Sprintf("%08d-0000-4000-8000-%012d", f.nextVer, f.nextVer)
	s.versions = append(s.versions, &fakeVersion{id: id, value: value, stages: []string{stage}})
	return id
}

// putPending adds a version labeled AWSPENDING, the first step of a
// rotation.
func (f *fakeAWS) putPending(name, value string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.newVersionLocked(f.secrets[name], value, stagePending)
}

// promote moves AWSCURRENT to version id, the old current version becomes
// AWSPREVIOUS and id loses AWSPENDING, the last step of a rotation.
func (f *fakeAWS) promote(name, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.secrets[name]
	for _, v := range s.versions {
		var st []string
		for _, x := range v.stages {
			if x != stagePrevious && (v.id != id || x != stagePending) && x != stageCurrent {
				st = append(st, x)
			}
			if x == stageCurrent && v.id != id {
				st = append(st, stagePrevious)
			}
		}
		if v.id == id {
			st = append(st, stageCurrent)
		}
		v.stages = st
	}
}

func (f *fakeAWS) putCurrent(name, value string) string {
	id := f.putPending(name, value)
	f.promote(name, id)
	return id
}

func (f *fakeAWS) setHoldGet(d time.Duration) {
	f.mu.Lock()
	f.holdGet = d
	f.mu.Unlock()
}

// count sums calls; an empty field matches any value.
func (f *fakeAWS) count(agent, role, action, result string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for k, v := range f.calls {
		if (agent == "" || k.Agent == agent) && (role == "" || k.Role == role) && (action == "" || k.Action == action) && (result == "" || k.Result == result) {
			n += v
		}
	}
	return n
}

func (f *fakeAWS) snapshotCounts() map[callKey]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[callKey]int, len(f.calls))
	for k, v := range f.calls {
		out[k] = v
	}
	return out
}

func (f *fakeAWS) table() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	lines := make([]string, 0, len(f.calls))
	for k, v := range f.calls {
		lines = append(lines, fmt.Sprintf("%-7s %-45s %-26s %-7s %d", k.Agent, k.Role, k.Action, k.Result, v))
	}
	sort.Strings(lines)
	hosts := make([]string, 0, len(f.hosts))
	for h, n := range f.hosts {
		hosts = append(hosts, fmt.Sprintf("%s=%d", h, n))
	}
	sort.Strings(hosts)
	return strings.Join(lines, "\n") + "\nhosts: " + strings.Join(hosts, " ") + "\nrefused CONNECTs: " + fmt.Sprint(len(f.refused), f.refused)
}

func (f *fakeAWS) hostList() (map[string]int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := map[string]int{}
	for k, v := range f.hosts {
		h[k] = v
	}
	return h, append([]string{}, f.refused...)
}

func (f *fakeAWS) record(agent, role, action, result string) {
	f.calls[callKey{agent, role, action, result}]++
}

func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	agent, _ := r.Context().Value(agentCtxKey{}).(string)
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	f.mu.Lock()
	f.hosts[host]++
	f.mu.Unlock()
	switch host {
	case f.stsHost:
		f.serveSTS(w, r, agent)
	case f.smHost:
		f.serveSM(w, r, agent)
	default:
		http.Error(w, "unknown host", http.StatusNotFound)
	}
}

type stsError struct {
	XMLName xml.Name `xml:"ErrorResponse"`
	Type    string   `xml:"Error>Type"`
	Code    string   `xml:"Error>Code"`
	Message string   `xml:"Error>Message"`
	ReqID   string   `xml:"RequestId"`
}

type stsResponse struct {
	XMLName      xml.Name `xml:"AssumeRoleWithWebIdentityResponse"`
	Xmlns        string   `xml:"xmlns,attr"`
	AccessKeyID  string   `xml:"AssumeRoleWithWebIdentityResult>Credentials>AccessKeyId"`
	SecretKey    string   `xml:"AssumeRoleWithWebIdentityResult>Credentials>SecretAccessKey"`
	SessionToken string   `xml:"AssumeRoleWithWebIdentityResult>Credentials>SessionToken"`
	Expiration   string   `xml:"AssumeRoleWithWebIdentityResult>Credentials>Expiration"`
	Subject      string   `xml:"AssumeRoleWithWebIdentityResult>SubjectFromWebIdentityToken"`
	Audience     string   `xml:"AssumeRoleWithWebIdentityResult>Audience"`
	RoleArn      string   `xml:"AssumeRoleWithWebIdentityResult>AssumedRoleUser>Arn"`
	RoleID       string   `xml:"AssumeRoleWithWebIdentityResult>AssumedRoleUser>AssumedRoleId"`
	ReqID        string   `xml:"ResponseMetadata>RequestId"`
}

func (f *fakeAWS) serveSTS(w http.ResponseWriter, r *http.Request, agent string) {
	fail := func(code int, c, msg string) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(code)
		if jerr := xml.NewEncoder(w).Encode(stsError{Type: "Sender", Code: c, Message: msg, ReqID: "e2e"}); jerr != nil {
			f.t.Error(jerr)
		}
	}
	if err := r.ParseForm(); err != nil || r.Method != http.MethodPost {
		fail(400, "InvalidRequest", "bad request")
		return
	}
	action, roleARN := r.PostForm.Get("Action"), r.PostForm.Get("RoleArn")
	if action != "AssumeRoleWithWebIdentity" {
		f.mu.Lock()
		f.record(agent, roleARN, action, "unexpected")
		f.mu.Unlock()
		fail(400, "InvalidAction", "only AssumeRoleWithWebIdentity is faked")
		return
	}
	session, token := r.PostForm.Get("RoleSessionName"), r.PostForm.Get("WebIdentityToken")
	subject, rerr := f.review(token)
	f.mu.Lock()
	defer f.mu.Unlock()
	role := f.roles[roleARN]
	switch {
	case rerr != nil:
		f.record(agent, roleARN, action, "badtoken")
		fail(400, "InvalidIdentityToken", rerr.Error())
		return
	case role == nil || !role.subjects[subject]:
		f.record(agent, roleARN, action, "denied")
		f.t.Logf("fake STS: %s denied %s session %s for %s", agent, roleARN, session, subject)
		fail(403, "AccessDenied", "Not authorized to perform sts:AssumeRoleWithWebIdentity")
		return
	case role.revoked:
		f.record(agent, roleARN, action, "denied")
		f.t.Logf("fake STS: %s denied %s session %s, role revoked", agent, roleARN, session)
		fail(403, "AccessDenied", "Not authorized to perform sts:AssumeRoleWithWebIdentity")
		return
	}
	f.nextKey++
	key := fmt.Sprintf("ASIAE2E%013d", f.nextKey)
	f.keys[key] = fakeSession{role: roleARN, session: session, agent: agent}
	f.record(agent, roleARN, action, "ok")
	f.t.Logf("fake STS: %s granted %s session %s as %s", agent, roleARN, session, key)
	w.Header().Set("Content-Type", "text/xml")
	if jerr := xml.NewEncoder(w).Encode(stsResponse{ //nolint:gosec // the fake STS answers in the STS format, which has SessionToken
		Xmlns:        "https://sts.amazonaws.com/doc/2011-06-15/",
		AccessKeyID:  key,
		SecretKey:    "e2e-secret-" + key,
		SessionToken: "e2e-session-" + key,
		Expiration:   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		Subject:      subject,
		Audience:     "sts.amazonaws.com",
		RoleArn:      strings.Replace(strings.Replace(roleARN, ":iam:", ":sts:", 1), ":role/", ":assumed-role/", 1) + "/" + session,
		RoleID:       "AROAE2E:" + session,
		ReqID:        "e2e",
	}); jerr != nil {
		f.t.Error(jerr)
	}
}

func (f *fakeAWS) serveSM(w http.ResponseWriter, r *http.Request, agent string) {
	fail := func(code int, typ, msg string) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(code)
		if jerr := json.NewEncoder(w).Encode(map[string]string{"__type": typ, "message": msg}); jerr != nil {
			f.t.Error(jerr)
		}
	}
	target := r.Header.Get("X-Amz-Target")
	action, ok := strings.CutPrefix(target, "secretsmanager.")
	if !ok || r.Method != http.MethodPost {
		fail(400, "UnknownOperationException", "bad target "+target)
		return
	}
	var in struct {
		SecretID     string `json:"SecretId"`
		VersionID    string `json:"VersionId"`
		VersionStage string `json:"VersionStage"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		fail(400, "SerializationException", err.Error())
		return
	}
	key := accessKeyFromAuth(r.Header.Get("Authorization"))
	f.mu.Lock()
	sess, known := f.keys[key]
	role := f.roles[sess.role]
	hold := f.holdGet
	if action == "GetSecretValue" && hold > 0 {
		f.mu.Unlock()
		time.Sleep(hold)
		f.mu.Lock()
	}
	defer f.mu.Unlock()
	if !known || role == nil {
		f.record(agent, "unknown-key", action, "denied")
		fail(400, "UnrecognizedClientException", "The security token included in the request is invalid.")
		return
	}
	if action != "GetSecretValue" && action != "DescribeSecret" {
		f.record(agent, sess.role, action, "unexpected")
		fail(400, "UnknownOperationException", action)
		return
	}
	s := f.secrets[in.SecretID]
	if s == nil {
		for _, x := range f.secrets {
			if x.arn == in.SecretID {
				s = x
			}
		}
	}
	switch {
	case role.revoked:
		f.record(agent, sess.role, action, "denied")
		fail(400, "AccessDeniedException", "session revoked")
		return
	case s == nil:
		f.record(agent, sess.role, action, "notfound")
		fail(400, "ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
		return
	case !s.readers[sess.role]:
		f.record(agent, sess.role, action, "denied")
		fail(400, "AccessDeniedException", "not allowed")
		return
	}
	f.record(agent, sess.role, action, "ok")
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	if action == "DescribeSecret" {
		stages := map[string][]string{}
		for _, v := range s.versions {
			if len(v.stages) > 0 {
				stages[v.id] = v.stages
			}
		}
		if jerr := json.NewEncoder(w).Encode(map[string]any{"ARN": s.arn, "Name": s.name, "VersionIdsToStages": stages}); jerr != nil {
			f.t.Error(jerr)
		}
		return
	}
	stage := in.VersionStage
	if stage == "" && in.VersionID == "" {
		stage = stageCurrent
	}
	for _, v := range s.versions {
		if (in.VersionID == "" || v.id == in.VersionID) && (stage == "" || contains(v.stages, stage)) {
			if jerr := json.NewEncoder(w).Encode(map[string]any{
				"ARN": s.arn, "Name": s.name, "VersionId": v.id, "SecretString": v.value,
				"VersionStages": v.stages, "CreatedDate": float64(time.Now().Unix()),
			}); jerr != nil {
				f.t.Error(jerr)
			}
			return
		}
	}
	fail(400, "ResourceNotFoundException", "no such version")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// accessKeyFromAuth reads the access key ID from a SigV4 Authorization
// header. The fake does not check the signature.
func accessKeyFromAuth(h string) string {
	_, rest, ok := strings.Cut(h, "Credential=")
	if !ok {
		return ""
	}
	key, _, _ := strings.Cut(rest, "/")
	return key
}

var errNotAuthenticated = errors.New("token review: not authenticated")
