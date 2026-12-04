package central

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/config"
)

// Files written by 'mdshield join' in [central] dir.
const (
	NodeKeyFile  = "node.key"
	NodeCertFile = "node.crt"
	CAFile       = "ca.crt"
)

// Agent is the part of the daemon that talks to the panel.
type Agent struct {
	Version string
	Boot    int64
	Handler http.Handler                                    // the local API
	Events  func(seq uint64, max int) ([]api.Event, uint64) // events newer than seq
	Config  func() config.Central                           // current [central] (changes on reload)
	Wake    <-chan struct{}                                 // new events: push them now (optional)
	Kick    <-chan struct{}                                 // configuration reloaded: stop waiting (optional)
	// Shared lists from the panel: the version this server has, and how to
	// install a new one (write the files, reload the firewall).
	SharedVersion func() string
	ApplyShared   func(SharedLists) error
	// The bundle (blocklists from the panel), the same way.
	BundleVersion func() string
	ApplyBundle   func(Bundle) error
	// FeedsChanged is called when the panel has new copies of lists.
	FeedsChanged func()

	mu     sync.Mutex
	client *http.Client
	url    string
	sent   uint64 // events up to here are stored by the panel
}

func (a *Agent) acked(seq uint64) {
	a.mu.Lock()
	if seq > a.sent {
		a.sent = seq
	}
	a.mu.Unlock()
}

func (a *Agent) lastAcked() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sent
}

// pusher sends new events right away (bans should reach the panel, and the
// other servers of a sharing group, within seconds), while Run's long poll
// waits for commands.
func (a *Agent) pusher(ctx context.Context, host string) {
	if a.Wake == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.Wake:
		}
		sleep(ctx, 500*time.Millisecond) // batch bursts
		a.mu.Lock()
		client, url := a.client, a.url
		a.mu.Unlock()
		if client == nil {
			continue
		}
		evs, _ := a.Events(a.lastAcked(), 500)
		if len(evs) == 0 {
			continue
		}
		cfg := a.Config()
		req := SyncRequest{Hostname: host, Version: a.Version, Boot: a.Boot, Push: true, Events: evs,
			Policy: Policy{ReadOnly: cfg.ReadOnly, AllowConfig: cfg.AllowConfig && !cfg.ReadOnly}, Status: a.status()}
		if resp, err := a.post(ctx, client, url, req); err == nil {
			a.acked(resp.AckSeq)
		}
	}
}

// Run syncs with the panel until ctx ends. It does nothing while
// [central] is disabled, and picks up configuration changes on reload.
func (a *Agent) Run(ctx context.Context) {
	var (
		results       []Result
		backoff       = 5 * time.Second
		failing       bool
		online        bool // last sync succeeded
		refusedShared bool
		bundleErr     string // why the last bundle was not installed
		feeds         string // the panel's feeds version last seen
		key           string // url + dir: rebuild the client when they change
		client        *http.Client
	)
	host, _ := os.Hostname()
	go a.pusher(ctx, host)
	for ctx.Err() == nil {
		cfg := a.Config()
		if !cfg.Enabled {
			key, client, failing, online = "", nil, false, false
			a.mu.Lock()
			a.client = nil
			a.mu.Unlock()
			a.wait(ctx, 10*time.Second)
			continue
		}
		if k := cfg.URL + "|" + cfg.Dir; k != key || client == nil {
			c, err := NodeClient(cfg.Dir)
			if err != nil {
				if !failing {
					slog.Warn("central panel: not joined", "err", err)
					failing = true
				}
				a.wait(ctx, time.Minute)
				continue
			}
			key, client = k, c
			a.mu.Lock()
			a.client, a.url = c, cfg.URL
			a.mu.Unlock()
		}
		evs, _ := a.Events(a.lastAcked(), 500)
		sharedHave := ""
		if a.SharedVersion != nil {
			sharedHave = a.SharedVersion()
		}
		bundleHave := ""
		if a.BundleVersion != nil {
			bundleHave = a.BundleVersion()
		}
		req := SyncRequest{Hostname: host, Version: a.Version, Boot: a.Boot, Shared: sharedHave, SharedOK: a.ApplyShared != nil,
			Bundle: bundleHave, BundleOK: a.ApplyBundle != nil, BundleError: bundleErr,
			Policy: Policy{ReadOnly: cfg.ReadOnly, AllowConfig: cfg.AllowConfig && !cfg.ReadOnly},
			Status: a.status(), Events: evs, Results: results}
		resp, err := a.post(ctx, client, cfg.URL, req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !failing {
				slog.Warn("central panel unreachable", "url", cfg.URL, "err", err)
				failing = true
			}
			online = false
			wait := backoff
			var unauth errUnauthorized
			if errors.As(err, &unauth) {
				wait = 5 * time.Minute
			}
			a.wait(ctx, wait)
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		if !online {
			slog.Info("central panel connected", "url", cfg.URL)
			online, failing = true, false
		}
		backoff = 5 * time.Second
		a.acked(resp.AckSeq)
		if resp.Shared != nil && a.ApplyShared != nil {
			switch {
			case cfg.ReadOnly:
				if !refusedShared {
					slog.Warn("shared lists from the panel not applied: this server is view only for the panel ([central] read_only = true)")
					refusedShared = true
				}
			default:
				refusedShared = false
				if err := a.ApplyShared(*resp.Shared); err != nil {
					slog.Error("applying the panel's shared lists failed", "err", err)
				} else {
					slog.Info("shared lists from the panel applied", "version", resp.Shared.Version)
				}
			}
		}
		if resp.Feeds != "" && resp.Feeds != feeds {
			if feeds != "" && a.FeedsChanged != nil {
				a.FeedsChanged()
			}
			feeds = resp.Feeds
		}
		if resp.Bundle != nil && a.ApplyBundle != nil {
			switch {
			case cfg.ReadOnly:
				bundleErr = "this server is view only for the panel ([central] read_only = true)"
			default:
				if err := a.ApplyBundle(*resp.Bundle); err != nil {
					bundleErr = err.Error()
					slog.Error("applying the panel's blocklists failed", "err", err)
				} else {
					bundleErr = ""
					slog.Info("blocklists from the panel applied", "version", resp.Bundle.Version)
				}
			}
		}
		results = results[:0]
		for _, c := range resp.Commands {
			// The policy is read again now: a reload during the long poll
			// (read_only switched on) must apply to what arrives with it.
			now := a.Config()
			results = append(results, a.run(c, Policy{ReadOnly: now.ReadOnly || !now.Enabled, AllowConfig: now.AllowConfig && !now.ReadOnly}))
		}
	}
}

type errUnauthorized struct{ msg string }

func (e errUnauthorized) Error() string { return e.msg }

func (a *Agent) post(ctx context.Context, client *http.Client, base string, req SyncRequest) (SyncResponse, error) {
	var out SyncResponse
	body, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	hr, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(base, "/")+"/agent/v1/sync", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(hr)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return out, err
	}
	if resp.StatusCode != http.StatusOK {
		var e api.ErrorResponse
		json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return out, errUnauthorized{e.Error}
		}
		return out, errors.New(e.Error)
	}
	return out, json.Unmarshal(data, &out)
}

func (a *Agent) status() *api.StatusResponse {
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/status", nil))
	var st api.StatusResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &st) != nil {
		return nil
	}
	return &st
}

// Allowed applies this server's policy to a panel request.
func Allowed(c Command, p Policy) error {
	if !strings.HasPrefix(c.Path, "/v1/") || strings.Contains(c.Path, "..") {
		return errors.New("not an MDShield API request")
	}
	if c.Method == "GET" {
		return nil
	}
	if c.Method != "POST" {
		return errors.New("method not allowed")
	}
	path, _, _ := strings.Cut(c.Path, "?")
	if path == "/v1/config/check" || path == "/v1/rules/test" {
		return nil // read-only checks
	}
	if p.ReadOnly {
		return errors.New("this server lets the panel view only ([central] read_only = true)")
	}
	switch path {
	case "/v1/config", "/v1/rules/file", "/v1/blocklists":
		if !p.AllowConfig {
			return errors.New("this server does not let the panel change its configuration ([central] allow_config = false)")
		}
	}
	return nil
}

// run executes one panel request against the local API.
func (a *Agent) run(c Command, p Policy) Result {
	res := Result{ID: c.ID}
	if err := Allowed(c, p); err != nil {
		res.Status = http.StatusForbidden
		res.Body, _ = json.Marshal(api.ErrorResponse{Error: err.Error()})
		return res
	}
	req := httptest.NewRequest(c.Method, c.Path, bytes.NewReader(c.Body))
	req.Header.Set("Content-Type", "application/json")
	user := c.User
	if user == "" {
		user = "central"
	}
	if !strings.HasPrefix(user, "central") {
		user = "central:" + user
	}
	req.Header.Set(api.UserHeader, user)
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, req)
	res.Status = rec.Code
	res.Body = rec.Body.Bytes()
	if !json.Valid(res.Body) {
		res.Body, _ = json.Marshal(api.ErrorResponse{Error: strings.TrimSpace(rec.Body.String())})
	}
	return res
}

// NodeClient builds the mTLS client from the files written by join.
func NodeClient(dir string) (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, NodeCertFile), filepath.Join(dir, NodeKeyFile))
	if err != nil {
		return nil, fmt.Errorf("%w (run 'mdshield join <panel> <token>')", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, CAFile))
	if err != nil {
		return nil, err
	}
	tc, err := PinnedTLS(caPEM, "", &cert)
	if err != nil {
		return nil, err
	}
	return &http.Client{Timeout: PollWait + 35*time.Second, Transport: &http.Transport{
		TLSClientConfig: tc, ForceAttemptHTTP2: false, MaxIdleConns: 2, IdleConnTimeout: 90 * time.Second,
		Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 15 * time.Second}}, nil
}

// wait sleeps for d, or until the configuration is reloaded.
func (a *Agent) wait(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	case <-a.Kick: // nil channel when unset: never ready
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Join enrolls this server with a panel and writes the certificates to dir.
// panel is the agent address (https://host:8445); token comes from the panel.
func Join(panel, token, dir string) (id string, err error) {
	secret, fp, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok || secret == "" || fp == "" {
		return "", errors.New("this does not look like a panel token (it has two parts separated by a dot)")
	}
	base := strings.TrimRight(panel, "/")
	// 1. Fetch the CA and check it against the fingerprint in the token.
	insecure := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, // checked by fingerprint next
		Proxy:           http.ProxyFromEnvironment}}
	resp, err := insecure.Get(base + "/agent/v1/ca")
	if err != nil {
		return "", fmt.Errorf("cannot reach the panel at %s: %w", base, err)
	}
	caPEM, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if err != nil {
		return "", err
	}
	tc, err := PinnedTLS(caPEM, fp, nil)
	if err != nil {
		return "", err
	}
	// 2. Enroll over the verified connection.
	host, _ := os.Hostname()
	keyPEM, csrPEM, err := NewKeyAndCSR(host)
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(EnrollRequest{Token: token, CSR: string(csrPEM), Hostname: host})
	verified := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment}}
	resp, err = verified.Post(base+"/agent/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e api.ErrorResponse
		json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return "", fmt.Errorf("the panel refused: %s", e.Error)
	}
	var er EnrollResponse
	if err := json.Unmarshal(data, &er); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{NodeKeyFile, keyPEM, 0o600}, {NodeCertFile, []byte(er.Cert), 0o644}, {CAFile, caPEM, 0o644}} {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return "", err
		}
	}
	return er.ID, nil
}
