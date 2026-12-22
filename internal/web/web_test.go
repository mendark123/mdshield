package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/auth"
	"github.com/mendark123/mdshield/internal/engine"
)

const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

type host struct{ e *engine.Engine }

func (h host) Engine() *engine.Engine { return h.e }
func (h host) Reload() error          { return nil }
func (h host) Events() []api.Event    { return nil }
func (h host) Started() time.Time     { return time.Now() }
func (h host) UpdateFeeds()           {}

// setup runs a real API server (backed by an engine on temp files) and the
// web handler. The firewall table is never loaded, so nothing touches nft.
func setup(t *testing.T, extra string) (*httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mdshield.toml")
	cfg := fmt.Sprintf(`
[general]
testing = false
[paths]
rules_dir = "%[1]s/rules.d"
allow_list = "%[1]s/allow.list"
deny_list = "%[1]s/deny.list"
ignore_list = "%[1]s/ignore.list"
dyndns_list = "%[1]s/dyndns.list"
state_dir = "%[1]s/state"
web_users = "%[1]s/users.toml"
socket = "%[1]s/run/api.sock"
[web]
enabled = true
%[2]s
`, dir, extra)
	os.MkdirAll(filepath.Join(dir, "rules.d"), 0o755)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := engine.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := api.Listen(eng.Cfg.Paths.Socket, host{eng}, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	hash, _ := auth.HashPassword("correct horse battery")
	auth.SaveUsers(eng.Cfg.Paths.WebUsers, []auth.User{{Name: "admin", Password: hash, TOTP: secret}, {Name: "ops", Password: hash}})
	s, err := New(eng.Cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, dir
}

func client() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}

func post(c *http.Client, ts *httptest.Server, path string, form url.Values) (*http.Response, string) {
	req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", ts.URL)
	resp, err := c.Do(req)
	if err != nil {
		panic(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func get(c *http.Client, ts *httptest.Server, path string) (*http.Response, string) {
	resp, err := c.Get(ts.URL + path)
	if err != nil {
		panic(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func login(c *http.Client, ts *httptest.Server, code string) (*http.Response, string) {
	return post(c, ts, "/login", url.Values{"user": {"admin"}, "password": {"correct horse battery"}, "code": {code}})
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func TestLoginActionsAndProtections(t *testing.T) {
	ts, dir := setup(t, "")
	c := client()

	if r, _ := get(c, ts, "/"); r.Request.URL.Path != "/login" {
		t.Fatalf("unauthenticated request not redirected to login: %s", r.Request.URL)
	}
	code, _ := auth.TOTPCode(secret, time.Now())
	r, body := login(c, ts, code)
	if r.StatusCode != 200 || !strings.Contains(body, "Signed in as") {
		t.Fatalf("login failed: %d %s", r.StatusCode, body[:min(300, len(body))])
	}
	if h := r.Header.Get("Content-Security-Policy"); !strings.Contains(h, "default-src 'none'") {
		t.Fatalf("missing CSP: %q", h)
	}
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no csrf token in page")
	}
	csrf := m[1]

	// block an address through the UI
	_, body = post(c, ts, "/lists/deny/add", url.Values{"csrf": {csrf}, "ip": {"198.51.100.5"}, "comment": {"test"}})
	if !strings.Contains(body, "Blocked 198.51.100.5") {
		t.Fatalf("block not confirmed: %s", body[:min(500, len(body))])
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "deny.list")); !strings.Contains(string(b), "198.51.100.5 # test - web:admin") {
		t.Fatalf("deny list not written with audit comment: %s", b)
	}
	// edit it in place: several ports, the note kept
	if _, body = get(c, ts, "/lists/deny"); !strings.Contains(body, `/lists/deny/edit?ip=198.51.100.5"`) {
		t.Fatal("no Edit link")
	}
	if _, body = get(c, ts, "/lists/deny/edit?ip=198.51.100.5"); !strings.Contains(body, `value="test - web:admin`) || !strings.Contains(body, "d=22,443,8000_8010|s=198.51.100.5") {
		t.Fatalf("edit page: %s", body)
	}
	if _, body = post(c, ts, "/lists/deny/edit", url.Values{"csrf": {csrf}, "old": {"198.51.100.5"}, "ip": {"tcp|in|d=99999|s=198.51.100.5"}, "comment": {"mine"}}); !strings.Contains(body, "Not saved") || !strings.Contains(body, `value="mine"`) {
		t.Fatal("bad filter accepted, or the typed text lost")
	}
	post(c, ts, "/lists/deny/edit", url.Values{"csrf": {csrf}, "old": {"198.51.100.5"}, "ip": {"tcp|in|d=443,22|s=198.51.100.5"}, "comment": {"mail only"}})
	if b, _ := os.ReadFile(filepath.Join(dir, "deny.list")); !strings.Contains(string(b), "tcp|in|d=22,443|s=198.51.100.5 # mail only\n") || strings.Contains(string(b), "\n198.51.100.5") {
		t.Fatalf("entry not edited: %s", b)
	}
	// a filter's own Edit link and page work too (| and = in the address)
	_, body = get(c, ts, "/lists/deny")
	m = regexp.MustCompile(`href="(/lists/deny/edit\?ip=tcp[^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no Edit link for the filter")
	}
	if _, body = get(c, ts, strings.ReplaceAll(m[1], "&amp;", "&")); !strings.Contains(body, "Edit entry") {
		t.Fatal("filter edit page not shown")
	}
	// invalid input surfaces the daemon's message
	if _, body = post(c, ts, "/lists/deny/add", url.Values{"csrf": {csrf}, "ip": {"999.1.1.1"}}); !strings.Contains(body, "invalid address") {
		t.Fatal("invalid address not reported")
	}
	// missing CSRF token / foreign origin
	if r, _ = post(c, ts, "/lists/deny/add", url.Values{"ip": {"1.2.3.4"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without csrf: %d", r.StatusCode)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/lists/deny/add", strings.NewReader(url.Values{"csrf": {csrf}, "ip": {"1.2.3.4"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if r, _ = c.Do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST: %d", r.StatusCode)
	}
	// config page shows the file; a bad config is refused and not written
	if _, body = get(c, ts, "/config"); !strings.Contains(body, "[web]") {
		t.Fatal("config not shown")
	}
	if _, body = post(c, ts, "/config", url.Values{"csrf": {csrf}, "action": {"save"}, "text": {"[ports]\ntcp_in = [\"99999\"]"}}); !strings.Contains(body, "Not saved") {
		t.Fatal("bad config accepted")
	}
	// the same TOTP code cannot be used twice (replay)
	c2 := client()
	if r, _ = login(c2, ts, code); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused TOTP code accepted: %d", r.StatusCode)
	}
	// sign out ends the session
	post(c, ts, "/logout", url.Values{"csrf": {csrf}})
	if r, _ = get(c, ts, "/"); r.Request.URL.Path != "/login" {
		t.Fatal("session still valid after sign out")
	}
}

func TestLockout(t *testing.T) {
	ts, _ := setup(t, "")
	c := client()
	for i := 0; i < 5; /* webauth.maxFailures */ i++ {
		if r, _ := login(c, ts, "000000"); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, r.StatusCode)
		}
	}
	code, _ := auth.TOTPCode(secret, time.Now())
	if r, _ := login(c, ts, code); r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("not locked out after %d failures: %d", 5 /* webauth.maxFailures */, r.StatusCode)
	}
}

func TestAllowFrom(t *testing.T) {
	ts, _ := setup(t, `allow_from = ["10.0.0.0/8"]`)
	if r, _ := get(client(), ts, "/login"); r.StatusCode != http.StatusForbidden {
		t.Fatalf("request from outside allow_from: %d", r.StatusCode)
	}
}

func TestPasswordOnlyUser(t *testing.T) {
	ts, _ := setup(t, "")
	c := client()
	r, body := post(c, ts, "/login", url.Values{"user": {"ops"}, "password": {"correct horse battery"}})
	if r.StatusCode != 200 || !strings.Contains(body, "Signed in as") {
		t.Fatalf("password-only login failed: %d", r.StatusCode)
	}
	// a 2FA user still needs the code
	if r, _ := post(client(), ts, "/login", url.Values{"user": {"admin"}, "password": {"correct horse battery"}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("2FA user signed in without code: %d", r.StatusCode)
	}
	// wrong password for the password-only user
	if r, _ := post(client(), ts, "/login", url.Values{"user": {"ops"}, "password": {"wrong password!"}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password accepted: %d", r.StatusCode)
	}
}

func TestHTTPRedirectAndTLSOnSamePort(t *testing.T) {
	ts, dir := setup(t, "")
	ts.Close()
	cfgEng, err := engine.Load(filepath.Join(dir, "mdshield.toml"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfgEng.Cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Serve(ctx, ln, t.TempDir())
	addr := ln.Addr().String()
	time.Sleep(200 * time.Millisecond)

	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := plain.Get("http://" + addr + "/lists/deny?x=1")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != http.StatusMovedPermanently || r.Header.Get("Location") != "https://"+addr+"/lists/deny?x=1" {
		t.Fatalf("plain HTTP: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	r, err = client().Get("https://" + addr + "/login")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("https on the same port: %d", r.StatusCode)
	}
}

func TestConfigForm(t *testing.T) {
	ts, dir := setup(t, "")
	c := client()
	code, _ := auth.TOTPCode(secret, time.Now())
	_, body := login(c, ts, code)
	csrf := csrfRe.FindStringSubmatch(body)[1]

	_, body = get(c, ts, "/config")
	if !strings.Contains(body, `name="f.ports.tcp_in"`) || !strings.Contains(body, `name="f.general.testing"`) {
		t.Fatalf("form fields missing: %s", body[:min(800, len(body))])
	}
	cfgPath := filepath.Join(dir, "mdshield.toml")
	orig, _ := os.ReadFile(cfgPath)
	base := string(orig)

	// a value that cannot be read stays in the form, marked
	_, body = post(c, ts, "/config/form", url.Values{"csrf": {csrf}, "base": {base}, "f.ban.perm_after": {"four"}})
	if !strings.Contains(body, "1 setting to fix") || !strings.Contains(body, "must be a whole number") || !strings.Contains(body, `value="four"`) {
		t.Fatalf("bad value not reported: %s", body[:min(1500, len(body))])
	}
	// a value the check refuses
	_, body = post(c, ts, "/config/form", url.Values{"csrf": {csrf}, "base": {base}, "f.ports.tcp_in": {"22, 99999"}})
	if !strings.Contains(body, "1 setting to fix") {
		t.Fatalf("invalid port not reported: %s", body[:min(1500, len(body))])
	}
	// a good change: the preview shows the difference, nothing is saved yet
	_, body = post(c, ts, "/config/form", url.Values{"csrf": {csrf}, "base": {base}, "f.ports.tcp_in": {"22, 80, 443, 8080"}, "f.general.testing": {"false"}})
	if !strings.Contains(body, "Review 1 change") || !strings.Contains(body, "8080") {
		t.Fatalf("no preview: %s", body[:min(1500, len(body))])
	}
	if now, _ := os.ReadFile(cfgPath); string(now) != base {
		t.Fatal("saved before confirmation")
	}
	m := regexp.MustCompile(`name="text" value="([^"]*)"`).FindStringSubmatch(body)
	text := strings.NewReplacer("&#34;", `"`, "&#10;", "\n", "&lt;", "<", "&gt;", ">", "&#39;", "'", "&amp;", "&").Replace(m[1])
	// the file changed meanwhile: refused
	os.WriteFile(cfgPath, append(orig, '\n'), 0o600)
	_, body = post(c, ts, "/config", url.Values{"csrf": {csrf}, "base": {base}, "text": {text}, "action": {"save"}})
	if !strings.Contains(body, "changed on the server") {
		t.Fatalf("stale save not refused: %s", body[:min(800, len(body))])
	}
	os.WriteFile(cfgPath, orig, 0o600)
	_, body = post(c, ts, "/config", url.Values{"csrf": {csrf}, "base": {base}, "text": {text}, "action": {"save"}})
	if !strings.Contains(body, "Saved.") {
		t.Fatalf("not saved: %s", body[:min(800, len(body))])
	}
	if now, _ := os.ReadFile(cfgPath); !strings.Contains(string(now), `tcp_in = ["22", "80", "443", "8080"]`) {
		t.Fatalf("file: %s", now)
	}
}

// TestServeForLook runs the web interface with the shipped configuration so
// it can be looked at in a browser: MDSHIELD_LOOK=1 go test -run ServeForLook
func TestServeForLook(t *testing.T) {
	if os.Getenv("MDSHIELD_LOOK") == "" {
		t.Skip("manual")
	}
	shipped, _ := os.ReadFile("../../etc/mdshield.toml")
	s := string(shipped)
	s = strings.Replace(s, "[paths]", "[ignore_paths_placeholder]", 1)
	s = s[:strings.Index(s, "[ignore_paths_placeholder]")]
	ts, dir := setup(t, "")
	cfgPath := filepath.Join(dir, "mdshield.toml")
	cur, _ := os.ReadFile(cfgPath)
	paths := string(cur)[strings.Index(string(cur), "[paths]"):]
	paths = strings.Replace(paths, "testing = false", "", 1)
	os.WriteFile(cfgPath, []byte(strings.Replace(s, "testing         = true", "testing         = false", 1)+paths), 0o600)
	os.WriteFile(filepath.Join(dir, "look-url"), []byte(ts.URL), 0o644)
	fmt.Println("LOOK", ts.URL, secret)
	time.Sleep(10 * time.Minute)
}

func TestPanelName(t *testing.T) {
	f := Funcs()["panelName"].(func(string) string)
	for in, want := range map[string]string{"webuzo": "Webuzo", "cpanel": "cPanel", "": "No control panel", "newpanel": "newpanel"} {
		if got := f(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
