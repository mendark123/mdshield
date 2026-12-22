package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	sec "github.com/mendark123/mdshield/internal/audit"
	"github.com/mendark123/mdshield/internal/engine"
	"github.com/mendark123/mdshield/internal/history"
	"github.com/mendark123/mdshield/internal/update"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Client talks to the daemon over its Unix socket.
type Client struct {
	hc   *http.Client
	User string // web user, sent for the audit log

	unreachable string // error prefix when the transport fails
}

// Unreachable sets the message used when the daemon cannot be reached.
func (c *Client) Unreachable(msg string) *Client { c.unreachable = msg; return c }

func NewClient(socket string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 4,
	}
	return &Client{hc: &http.Client{Transport: tr, Timeout: 60 * time.Second}}
}

// NewClientTransport creates a client that sends requests through rt (the
// central panel uses it to reach a daemon through its agent connection).
func NewClientTransport(rt http.RoundTripper, timeout time.Duration) *Client {
	return &Client{hc: &http.Client{Transport: rt, Timeout: timeout}}
}

// WithUser returns a copy of the client that tags requests with user.
func (c *Client) WithUser(user string) *Client {
	cp := *c
	cp.User = user
	return &cp
}

// ErrDaemon wraps errors returned by the daemon (validation failures etc.).
type ErrDaemon struct{ Msg string }

func (e *ErrDaemon) Error() string { return e.Msg }

func (c *Client) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://mdshield"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.User != "" {
		req.Header.Set(UserHeader, c.User)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if c.unreachable != "" {
			return fmt.Errorf("%s: %w", c.unreachable, err)
		}
		return fmt.Errorf("cannot reach the MDShield daemon (is mdshield-daemon running?): %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var e ErrorResponse
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return &ErrDaemon{e.Error}
		}
		return fmt.Errorf("daemon returned %s", resp.Status)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// IsDaemonError reports whether err is a message from the daemon (as
// opposed to a connection problem).
func IsDaemonError(err error) bool {
	var d *ErrDaemon
	return errors.As(err, &d)
}

// Connections lists who is connected to the server right now.
func (c *Client) Connections() (engine.Connections, error) {
	var r engine.Connections
	return r, c.do("GET", "/v1/connections", nil, &r)
}

func (c *Client) Audit() ([]sec.Check, error) {
	var r []sec.Check
	return r, c.do("GET", "/v1/audit", nil, &r)
}

func (c *Client) Status() (StatusResponse, error) {
	var r StatusResponse
	return r, c.do("GET", "/v1/status", nil, &r)
}

func (c *Client) List(name string) ([]ListEntry, error) {
	var r []ListEntry
	return r, c.do("GET", "/v1/lists/"+url.PathEscape(name), nil, &r)
}

func (c *Client) Add(list string, req AddRequest) (CountResponse, error) {
	var r CountResponse
	return r, c.do("POST", "/v1/lists/"+url.PathEscape(list), req, &r)
}

func (c *Client) Remove(list, ip string) (CountResponse, error) {
	var r CountResponse
	return r, c.do("POST", "/v1/lists/"+url.PathEscape(list)+"/remove", RemoveRequest{IP: ip}, &r)
}

// EditEntry changes an entry of the allow, deny or ignore list in place.
func (c *Client) EditEntry(list, old, ip, comment string) error {
	return c.do("POST", "/v1/lists/"+url.PathEscape(list)+"/edit", EditRequest{Old: old, IP: ip, Comment: comment}, nil)
}

func (c *Client) DynDNS() ([]engine.DynHost, error) {
	var r []engine.DynHost
	return r, c.do("GET", "/v1/dyndns", nil, &r)
}

func (c *Client) DynDNSAdd(name, comment string) (DynDNSResponse, error) {
	var r DynDNSResponse
	return r, c.do("POST", "/v1/dyndns", DynDNSRequest{Name: name, Comment: comment}, &r)
}

func (c *Client) DynDNSRemove(name string) (CountResponse, error) {
	var r CountResponse
	return r, c.do("POST", "/v1/dyndns/remove", DynDNSRequest{Name: name}, &r)
}

func (c *Client) Grep(ip string) ([]Finding, error) {
	var r []Finding
	return r, c.do("GET", "/v1/grep?ip="+url.QueryEscape(ip), nil, &r)
}

func (c *Client) Config() (string, error) {
	var r TextResponse
	return r.Text, c.do("GET", "/v1/config", nil, &r)
}

func (c *Client) CheckConfig(text string) error {
	return c.do("POST", "/v1/config/check", TextRequest{Text: text}, nil)
}

func (c *Client) SaveConfig(text string, apply bool) (StartResponse, error) {
	var r StartResponse
	return r, c.do("POST", "/v1/config", TextRequest{Text: text, Apply: apply}, &r)
}

func (c *Client) Firewall(action string) (StartResponse, error) {
	var r StartResponse
	return r, c.do("POST", "/v1/firewall/"+url.PathEscape(action), nil, &r)
}

func (c *Client) Rules() ([]RuleInfo, error) {
	var r []RuleInfo
	return r, c.do("GET", "/v1/rules", nil, &r)
}

func (c *Client) RuleFiles() ([]string, error) {
	var r []string
	return r, c.do("GET", "/v1/rules/files", nil, &r)
}

func (c *Client) RuleFile(name string) (string, error) {
	var r RuleFile
	return r.Text, c.do("GET", "/v1/rules/file?name="+url.QueryEscape(name), nil, &r)
}

func (c *Client) SaveRuleFile(name, text string) error {
	return c.do("POST", "/v1/rules/file", RuleFile{Name: name, Text: text}, nil)
}

func (c *Client) TestRule(req RuleTestRequest) (RuleTestResponse, error) {
	var r RuleTestResponse
	return r, c.do("POST", "/v1/rules/test", req, &r)
}

func (c *Client) Events() ([]Event, error) {
	var r []Event
	return r, c.do("GET", "/v1/events", nil, &r)
}

func (c *Client) Feeds() (FeedsResponse, error) {
	var r FeedsResponse
	return r, c.do("GET", "/v1/feeds", nil, &r)
}

func (c *Client) UpdateFeeds() error {
	return c.do("POST", "/v1/feeds/update", nil, nil)
}

func (c *Client) Blocklists() (string, error) {
	var r TextResponse
	return r.Text, c.do("GET", "/v1/blocklists", nil, &r)
}

func (c *Client) SaveBlocklists(text string) error {
	return c.do("POST", "/v1/blocklists", TextRequest{Text: text}, nil)
}

// Reload asks the daemon to re-read configuration, rules and lists.
// History lists the saved versions of a file ("config", "blocklists",
// "rules/<name>.toml").
func (c *Client) History(key string) ([]history.Version, error) {
	var out []history.Version
	return out, c.do("GET", "/v1/history?key="+url.QueryEscape(key), nil, &out)
}

// HistoryVersion returns one version and its differences to the current file.
func (c *Client) HistoryVersion(key, id string) (HistoryVersion, error) {
	var out HistoryVersion
	return out, c.do("GET", "/v1/history/version?key="+url.QueryEscape(key)+"&id="+url.QueryEscape(id), nil, &out)
}

// Update returns the update state of the server.
func (c *Client) Update() (update.Info, error) {
	var out update.Info
	return out, c.do("GET", "/v1/update", nil, &out)
}

// UpdateAction is "check" (look for a new version) or "install".
func (c *Client) UpdateAction(action string) (update.Info, error) {
	var out update.Info
	return out, c.do("POST", "/v1/update/"+action, nil, &out)
}

// SetUpdateChannel chooses "stable" or "testing" (betas too).
func (c *Client) SetUpdateChannel(channel string) (update.Info, error) {
	var out update.Info
	return out, c.do("POST", "/v1/update/channel", map[string]string{"channel": channel}, &out)
}

func (c *Client) Reload() error { return c.do("POST", "/v1/reload", nil, nil) }
