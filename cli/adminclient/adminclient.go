package adminclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/pqtls"
)

const maxBody = 64 << 20

var PQCurves = pqtls.Curves

type HTTPError struct {
	URL    string
	Status int
	Body   string
}

func (e *HTTPError) Error() string {
	msg := strings.TrimSpace(e.Body)
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("%s: HTTP %d: %s", e.URL, e.Status, msg)
}

type Client struct {
	Name string
	base string
	hc   *http.Client
}

func New(name, base string, hc *http.Client) *Client {
	return &Client{Name: name, base: strings.TrimRight(base, "/"), hc: hc}
}

func NewUnix(socket string, timeout time.Duration) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	return New(socket, "http://localhost", &http.Client{Transport: tr, Timeout: timeout})
}

func NewHTTPS(baseURL string, cfg *tls.Config, timeout time.Duration) *Client {
	return New(baseURL, baseURL, HTTPClient(cfg, timeout))
}

func HTTPClient(cfg *tls.Config, timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = cfg
	return &http.Client{Transport: tr, Timeout: timeout}
}

func TLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("tls: cert and key must be set together")
	}
	return pqtls.ClientConfig(pqtls.Files{Cert: certFile, Key: keyFile, CA: caFile}, "")
}

func do(ctx context.Context, hc *http.Client, method, url string, in, out any) (err error) {
	var body io.Reader
	if in != nil {
		b, merr := json.Marshal(in)
		if merr != nil {
			return merr
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, resp.Body.Close())
	}()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &HTTPError{URL: url, Status: resp.StatusCode, Body: string(data)}
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	return nil
}

func (c *Client) Status(ctx context.Context) (api.Status, error) {
	var st api.Status
	err := do(ctx, c.hc, http.MethodGet, c.base+api.AdminPathStatus, nil, &st)
	return st, err
}

func (c *Client) Unlock(ctx context.Context, req api.UnlockRequest) (api.UnlockResponse, error) {
	var resp api.UnlockResponse
	err := do(ctx, c.hc, http.MethodPost, c.base+api.AdminPathUnlock, req, &resp)
	return resp, err
}

func (c *Client) Chain(ctx context.Context) ([]api.SignedRecord, error) {
	var resp api.ChainResponse
	err := do(ctx, c.hc, http.MethodGet, c.base+api.AdminPathChain, nil, &resp)
	return resp.Chain, err
}

func (c *Client) Push(ctx context.Context, records []api.SignedRecord) error {
	return do(ctx, c.hc, http.MethodPost, c.base+api.AdminPathChain, api.ChainPush{Records: records}, nil)
}

func (c *Client) Propose(ctx context.Context, req api.ProposeRequest) (api.ProposeResponse, error) {
	var resp api.ProposeResponse
	err := do(ctx, c.hc, http.MethodPost, c.base+api.AdminPathPropose, req, &resp)
	return resp, err
}

func (c *Client) NodeInfo(ctx context.Context) (api.NodeInfo, error) {
	var ni api.NodeInfo
	err := do(ctx, c.hc, http.MethodGet, c.base+api.AdminPathNodeInfo, nil, &ni)
	return ni, err
}

type Webhook struct {
	base string
	hc   *http.Client
}

func NewWebhook(base string, hc *http.Client) *Webhook {
	return &Webhook{base: strings.TrimRight(base, "/"), hc: hc}
}

func (w *Webhook) Pending(ctx context.Context) ([]api.PendingUnlock, error) {
	var raw json.RawMessage
	if err := do(ctx, w.hc, http.MethodGet, w.base+api.WebhookPathPending, nil, &raw); err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	var list []api.PendingUnlock
	if raw[0] == '[' {
		err := json.Unmarshal(raw, &list)
		return list, err
	}
	var wrapped struct {
		Pending []api.PendingUnlock `json:"pending"`
	}
	err := json.Unmarshal(raw, &wrapped)
	return wrapped.Pending, err
}

func (w *Webhook) Approve(ctx context.Context, sa api.SignedApproval) error {
	return do(ctx, w.hc, http.MethodPost, w.base+api.WebhookPathApprove, sa, nil)
}
