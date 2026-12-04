package central

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/auth"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/feeds"
	"github.com/mendark123/mdshield/internal/update"
)

// fakeAPI stands in for a server's local API: it records requests and
// answers a few endpoints.
type fakeAPI struct {
	name   string
	mu     sync.Mutex
	got    []string // "METHOD path body"
	bundle func() Bundle
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.got = append(f.got, r.Method+" "+r.URL.RequestURI()+" "+string(b)+" user="+r.Header.Get(api.UserHeader))
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/v1/status":
		st := api.StatusResponse{Hostname: f.name, Version: "test"}
		if f.bundle != nil {
			// every list from the panel downloaded, 100 addresses each
			bl, _ := config.ParseBlocklists([]byte(f.bundle().Blocklists))
			for _, b := range bl {
				fs := feeds.Status{Name: b.Name, Kind: "blocklist", Enabled: b.IsEnabled(), Panel: true}
				if b.IsEnabled() {
					fs.Entries, fs.LastSuccess = 100, time.Now()
				}
				st.Blocklists = append(st.Blocklists, fs)
			}
		}
		json.NewEncoder(w).Encode(st)
	case r.URL.Path == "/v1/blocklists" && r.Method == "GET":
		json.NewEncoder(w).Encode(api.TextResponse{Text: "[[blocklist]]\nname = \"spamhaus-drop\"\nurl = \"https://www.spamhaus.org/drop/drop_v4.json\"\ninterval = \"24h\"\n\n[[blocklist]]\nname = \"cins-army\"\nurl = \"https://cinsscore.com/list/ci-badguys.txt\"\nenabled = false\n"})
	case r.URL.Path == "/v1/lists/deny" && r.Method == "GET":
		json.NewEncoder(w).Encode([]api.ListEntry{{IP: "198.51.100.9", Comment: "on " + f.name}})
	case r.Method == "POST":
		json.NewEncoder(w).Encode(api.CountResponse{Count: 1, Added: true})
	default:
		json.NewEncoder(w).Encode([]any{})
	}
}

func (f *fakeAPI) requests(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, g := range f.got {
		if strings.HasPrefix(g, prefix) {
			out = append(out, g)
		}
	}
	return out
}

type testAgent struct {
	bundle Bundle // what the panel installed
	api    *fakeAPI
	cfg    config.Central
	events []api.Event
	mu     sync.Mutex
	cancel context.CancelFunc
	wake   chan struct{}
}

func (a *testAgent) addEvent(e api.Event) {
	a.mu.Lock()
	e.Seq = uint64(len(a.events) + 1)
	e.Time = time.Now()
	a.events = append(a.events, e)
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *testAgent) since(seq uint64, max int) ([]api.Event, uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []api.Event
	for _, e := range a.events {
		if e.Seq > seq {
			out = append(out, e)
		}
	}
	return out, uint64(len(a.events))
}

func startAgent(t *testing.T, name, panel, token string, readOnly bool) *testAgent {
	t.Helper()
	dir := t.TempDir()
	if _, err := Join(panel, token, dir); err != nil {
		t.Fatalf("join %s: %v", name, err)
	}
	a := &testAgent{api: &fakeAPI{name: name}, cfg: config.Central{Enabled: true, URL: panel, Dir: dir, ReadOnly: readOnly, AllowConfig: true},
		wake: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.api.bundle = func() Bundle { a.mu.Lock(); defer a.mu.Unlock(); return a.bundle }
	ag := &Agent{Version: "test", Boot: 1, Handler: a.api, Events: a.since, Wake: a.wake, Config: func() config.Central { return a.cfg },
		BundleVersion: func() string { a.mu.Lock(); defer a.mu.Unlock(); return a.bundle.Version },
		ApplyBundle: func(b Bundle) error {
			if _, err := config.ParseBlocklists([]byte(b.Blocklists)); err != nil {
				return err
			}
			a.mu.Lock()
			a.bundle = b
			a.mu.Unlock()
			return nil
		}}
	go ag.Run(ctx)
	t.Cleanup(cancel)
	return a
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func setupPanel(t *testing.T) (*Server, string, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.Users = filepath.Join(dir, "users.toml")
	hash, _ := auth.HashPassword("correct horse battery")
	if err := auth.SaveUsers(cfg.Users, []auth.User{{Name: "admin", Password: hash}, {Name: "watch", Password: hash, Role: auth.RoleViewer}}); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	s.hub.Feeds.store.Fetch = func(ctx context.Context, url string) ([]byte, error) {
		return nil, errors.New("no downloads in tests")
	}
	webLn, _ := net.Listen("tcp", "127.0.0.1:0")
	agentLn, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Serve(ctx, webLn, agentLn); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return s, "https://" + webLn.Addr().String(), "https://" + agentLn.Addr().String()
}

func TestJoinSyncCallsAndSharing(t *testing.T) {
	s, _, panel := setupPanel(t)
	st := s.Hub().Store
	ca := s.Hub().CA

	// A token with a wrong fingerprint is refused before anything is sent.
	tok, _ := st.NewToken(ca.Fingerprint(), "", DefaultGroup, "test", time.Hour)
	secret, _, _ := strings.Cut(tok, ".")
	if _, err := Join(panel, secret+".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", t.TempDir()); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("wrong fingerprint: %v", err)
	}

	if err := st.PutGroup(Group{Name: "web", ShareBans: true}); err != nil {
		t.Fatal(err)
	}
	tokA, _ := st.NewToken(ca.Fingerprint(), "alpha", "web", "test", time.Hour)
	tokB, _ := st.NewToken(ca.Fingerprint(), "beta", "web", "test", time.Hour)
	tokC, _ := st.NewToken(ca.Fingerprint(), "gamma", DefaultGroup, "test", time.Hour)
	a := startAgent(t, "alpha", panel, tokA, false)
	b := startAgent(t, "beta", panel, tokB, false)
	c := startAgent(t, "gamma", panel, tokC, true)

	// Tokens are single use.
	if _, err := Join(panel, tokA, t.TempDir()); err == nil {
		t.Fatal("token reused")
	}

	ids := map[string]string{}
	waitFor(t, "three servers online", func() bool {
		n := 0
		for _, x := range st.Nodes() {
			if x.Online() && x.Status != nil {
				ids[x.Name] = x.ID
				n++
			}
		}
		return n == 3
	})
	if _, ok := ids["alpha"]; !ok {
		t.Fatalf("names: %v", ids)
	}
	nb, _ := st.Node(ids["beta"])
	if nb.Group != "web" {
		t.Errorf("beta group = %q", nb.Group)
	}

	// A call through the hub reaches the server's local API.
	deny, err := s.Hub().Client(ids["alpha"], "admin").List("deny")
	if err != nil || len(deny) != 1 || deny[0].Comment != "on alpha" {
		t.Fatalf("list via hub: %v %v", deny, err)
	}
	if got := a.api.requests("GET /v1/lists/deny"); len(got) != 1 || !strings.Contains(got[0], "user=central:admin") {
		t.Errorf("audit user: %v", got)
	}

	// A read-only server refuses changes but answers questions.
	if _, err := s.Hub().Client(ids["gamma"], "admin").Add("deny", api.AddRequest{IP: "192.0.2.1"}); err == nil || !strings.Contains(err.Error(), "view only") {
		t.Errorf("read-only server accepted a change: %v", err)
	}
	if len(c.api.requests("POST")) != 0 {
		t.Errorf("read-only server ran: %v", c.api.requests("POST"))
	}

	// A ban on alpha is stored centrally and repeated on beta (same group,
	// sharing on), not on gamma (other group).
	a.addEvent(api.Event{Level: "WARN", Msg: "temporary ban", Attrs: map[string]string{"ip": "203.0.113.50", "rule": "sshd", "duration": "1h"}})
	waitFor(t, "shared ban on beta", func() bool { return len(b.api.requests("POST /v1/lists/temp")) == 1 })
	got := b.api.requests("POST /v1/lists/temp")[0]
	if !strings.Contains(got, `"ip":"203.0.113.50"`) || !strings.Contains(got, `"duration":"1h"`) || !strings.Contains(got, "banned on alpha") {
		t.Errorf("shared ban: %s", got)
	}
	if len(a.api.requests("POST /v1/lists/temp")) != 0 {
		t.Error("ban sent back to the server it came from")
	}
	time.Sleep(200 * time.Millisecond)
	if len(c.api.requests("POST")) != 0 {
		t.Error("ban shared outside the group")
	}
	if evs := st.Events(ids["alpha"], 10, func(e FleetEvent) bool { return IsBan(e.Event) }); len(evs) != 1 {
		t.Errorf("central ban history: %v", evs)
	}

	// Events are not stored twice when the agent resends.
	a.addEvent(api.Event{Level: "INFO", Msg: "something"})
	waitFor(t, "second event", func() bool { return len(st.Events(ids["alpha"], 10, nil)) == 2 })

	// Removing a server cuts it off.
	if err := st.Remove(ids["beta"]); err != nil {
		t.Fatal(err)
	}
	s.Hub().Drop(ids["beta"])
	if _, err := s.Hub().Client(ids["beta"], "admin").List("deny"); err == nil {
		t.Error("removed server still reachable")
	}

	// State survives a restart of the panel.
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	st2, err := OpenStore(st.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(st2.Nodes()) != 2 || len(st2.Events("", 100, nil)) == 0 {
		t.Errorf("reloaded store: %d nodes", len(st2.Nodes()))
	}
	_ = os.Getpid
}

func TestPolicy(t *testing.T) {
	full := Policy{AllowConfig: true}
	noCfg := Policy{}
	ro := Policy{ReadOnly: true, AllowConfig: true}
	cases := []struct {
		m, p string
		pol  Policy
		ok   bool
	}{
		{"GET", "/v1/status", ro, true},
		{"POST", "/v1/lists/deny", ro, false},
		{"POST", "/v1/config/check", ro, true},
		{"POST", "/v1/lists/deny", noCfg, true},
		{"POST", "/v1/config", noCfg, false},
		{"POST", "/v1/blocklists", noCfg, false},
		{"POST", "/v1/config", full, true},
		{"GET", "/etc/passwd", full, false},
		{"GET", "/v1/../x", full, false},
		{"DELETE", "/v1/lists/deny", full, false},
	}
	for _, c := range cases {
		err := Allowed(Command{Method: c.m, Path: c.p}, c.pol)
		if (err == nil) != c.ok {
			t.Errorf("%s %s %+v: %v", c.m, c.p, c.pol, err)
		}
	}
}

func TestWebRolesAndPages(t *testing.T) {
	s, webURL, panel := setupPanel(t)
	tok, _ := s.Hub().Store.NewToken(s.Hub().CA.Fingerprint(), "alpha", DefaultGroup, "test", time.Hour)
	fa := startAgent(t, "alpha", panel, tok, false).api
	waitFor(t, "server online", func() bool {
		n := s.Hub().Store.Nodes()
		return len(n) == 1 && n[0].Online() && n[0].Status != nil
	})

	client := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	get := func(c *http.Client, path string) (int, string) {
		resp, err := c.Get(webURL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	post := func(c *http.Client, path string, form url.Values) (int, string) {
		_, page := get(c, "/")
		m := csrfRe.FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("no csrf token on page")
		}
		form.Set("csrf", m[1])
		req, _ := http.NewRequest("POST", webURL+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Location") + string(b)
	}
	login := func(c *http.Client, user string) {
		resp, err := c.PostForm(webURL+"/login", url.Values{"user": {user}, "password": {"correct horse battery"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("login %s: %d", user, resp.StatusCode)
		}
	}

	if code, _ := get(client(), "/"); code != http.StatusSeeOther {
		t.Errorf("anonymous overview: %d", code)
	}

	admin := client()
	login(admin, "admin")
	for _, p := range []string{"/", "/bans", "/search?ip=198.51.100.9", "/activity", "/servers/add", "/groups", "/shared", "/backup"} {
		code, body := get(admin, p)
		if code != 200 {
			t.Errorf("%s: %d", p, code)
		}
		if p == "/" && !strings.Contains(body, `class="tile st-ok"`) && !strings.Contains(body, "alpha") {
			t.Errorf("overview lacks the server tile")
		}
	}
	id := s.Hub().Store.Nodes()[0].ID
	if code, body := get(admin, "/server/"+id); code != 200 || !strings.Contains(body, "Panel settings") {
		t.Errorf("panel settings page: %d", code)
	}
	// The full server view: the standalone pages, through the hub.
	ui := "/server/" + id + "/ui"
	for _, p := range []string{"/", "/lists/deny", "/lists/temp", "/search?q=198.51.100.9", "/rules", "/config", "/feeds", "/activity"} {
		code, body := get(admin, ui+p)
		if code != 200 {
			t.Errorf("%s%s: %d", ui, p, code)
		}
		if !strings.Contains(body, `href="`+ui+`/lists/allow"`) {
			t.Errorf("%s%s: links lack the server prefix", ui, p)
		}
	}
	if _, body := get(admin, ui+"/lists/deny"); !strings.Contains(body, "198.51.100.9") {
		t.Error("deny list of the server missing")
	}
	if code, loc := post(admin, ui+"/lists/deny/add", url.Values{"ip": {"203.0.113.77"}, "comment": {"from panel"}}); code != http.StatusSeeOther || !strings.HasPrefix(loc, ui+"/lists/deny") {
		t.Errorf("add through the server view: %d %s", code, loc)
	}
	if got := fa.requests("POST /v1/lists/deny "); len(got) != 1 || !strings.Contains(got[0], "203.0.113.77") || !strings.Contains(got[0], "user=central:admin") {
		t.Errorf("server got: %v", got)
	}
	code, body := post(admin, "/servers/add", url.Values{"group": {"default"}, "ttl": {"1h"}})
	if code != 200 || !strings.Contains(body, "mdshield join https://") {
		t.Errorf("token page: %d", code)
	}
	if code, body := post(admin, "/backup/download", url.Values{}); code != 200 || !strings.HasPrefix(body, "\x1f\x8b") {
		t.Errorf("admin backup download: %d", code)
	}
	if code, loc := post(admin, "/act", url.Values{"ip": {"203.0.113.9"}, "action": {"block"}, "duration": {"1h"}, "target": {"all"}}); code != http.StatusSeeOther || !strings.HasPrefix(loc, "/") {
		t.Errorf("act: %d %s", code, loc)
	}

	viewer := client()
	login(viewer, "watch")
	if _, body := get(viewer, "/"); !strings.Contains(body, "(view only)") {
		t.Error("viewer not marked")
	}
	before := len(s.Hub().Store.Groups())
	post(viewer, "/groups", url.Values{"op": {"create"}, "name": {"sneaky"}})
	if len(s.Hub().Store.Groups()) != before {
		t.Error("viewer created a group")
	}
	if _, body := get(viewer, "/"); !strings.Contains(body, "can view only") {
		t.Error("viewer got no explanation")
	}
	if code, _ := get(viewer, ui+"/lists/deny"); code != 200 {
		t.Errorf("viewer cannot see the server view: %d", code)
	}
	if code, body := post(viewer, "/backup/download", url.Values{}); code == 200 || strings.Contains(body, "ca.key") {
		t.Error("viewer downloaded a backup")
	}
	post(viewer, ui+"/lists/deny/add", url.Values{"ip": {"203.0.113.78"}})
	if got := fa.requests("POST /v1/lists/deny "); len(got) != 1 {
		t.Errorf("viewer changed the server: %v", got)
	}
}

func TestSharedLists(t *testing.T) {
	s, _, panel := setupPanel(t)
	st := s.Hub().Store
	st.PutGroup(Group{Name: "web"})
	type got struct {
		mu      sync.Mutex
		version string
		lists   SharedLists
		applied int
	}
	start := func(name, group string, readOnly bool) *got {
		tok, _ := st.NewToken(s.Hub().CA.Fingerprint(), name, group, "test", time.Hour)
		dir := t.TempDir()
		if _, err := Join(panel, tok, dir); err != nil {
			t.Fatal(err)
		}
		g := &got{}
		cfg := config.Central{Enabled: true, URL: panel, Dir: dir, ReadOnly: readOnly, AllowConfig: true}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		ag := &Agent{Version: "test", Boot: 1, Handler: &fakeAPI{name: name},
			Events:        func(uint64, int) ([]api.Event, uint64) { return nil, 0 },
			Config:        func() config.Central { return cfg },
			SharedVersion: func() string { g.mu.Lock(); defer g.mu.Unlock(); return g.version },
			ApplyShared: func(sl SharedLists) error {
				g.mu.Lock()
				g.version, g.lists = sl.Version, sl
				g.applied++
				g.mu.Unlock()
				return nil
			}}
		go ag.Run(ctx)
		return g
	}
	web := start("web1", "web", false)
	other := start("db1", DefaultGroup, false)
	ro := start("ro1", DefaultGroup, true)
	waitFor(t, "three servers", func() bool {
		n := 0
		for _, x := range st.Nodes() {
			if x.Online() {
				n++
			}
		}
		return n == 3
	})
	if err := st.AddShared(SharedEntry{List: "allow", IP: "10.8.0.0/24", Comment: "vpn # x", By: "boss"}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddShared(SharedEntry{List: "deny", IP: "203.0.113.0/24", Scope: "web", By: "boss"}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddShared(SharedEntry{List: "allow", IP: "10.8.0.0/24", By: "boss"}); err == nil {
		t.Error("duplicate accepted")
	}
	s.Hub().WakeAll()
	text := func(g *got) (string, string) { g.mu.Lock(); defer g.mu.Unlock(); return g.lists.Allow, g.lists.Deny }
	waitFor(t, "lists on web1", func() bool { _, d := text(web); return strings.Contains(d, "203.0.113.0/24") })
	if a, _ := text(web); !strings.Contains(a, "10.8.0.0/24 # vpn x - boss") {
		t.Errorf("web1 allow: %q", a)
	}
	waitFor(t, "lists on db1", func() bool { a, _ := text(other); return strings.Contains(a, "10.8.0.0/24") })
	if _, d := text(other); strings.Contains(d, "203.0.113.0/24") {
		t.Error("group entry sent outside the group")
	}
	time.Sleep(300 * time.Millisecond)
	ro.mu.Lock()
	if ro.applied != 0 {
		t.Error("view-only server applied shared lists")
	}
	ro.mu.Unlock()
	// Once in sync, nothing more is sent.
	web.mu.Lock()
	before := web.applied
	web.mu.Unlock()
	s.Hub().WakeAll()
	time.Sleep(300 * time.Millisecond)
	web.mu.Lock()
	if web.applied != before {
		t.Errorf("lists resent while in sync (%d -> %d)", before, web.applied)
	}
	web.mu.Unlock()
	// The panel knows each server's version.
	for _, n := range st.Nodes() {
		want := st.SharedFor(n.Group).Version
		if (n.Name != "ro1") != (n.Shared == want) {
			t.Errorf("%s: version %q, want %q", n.Name, n.Shared, want)
		}
	}
}

type updAPI struct{ fakeAPI }

func (u *updAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/status" {
		json.NewEncoder(w).Encode(api.StatusResponse{Hostname: u.name, Version: "old",
			Update: &update.Info{Supported: true, Installed: "0.1.0-0.1.beta12", Available: "0.1.0-0.1.beta13"}})
		return
	}
	u.fakeAPI.ServeHTTP(w, r)
}

func TestUpdateAll(t *testing.T) {
	s, webURL, panel := setupPanel(t)
	st := s.Hub().Store
	tok, _ := st.NewToken(s.Hub().CA.Fingerprint(), "old1", DefaultGroup, "test", time.Hour)
	dir := t.TempDir()
	if _, err := Join(panel, tok, dir); err != nil {
		t.Fatal(err)
	}
	h := &updAPI{fakeAPI{name: "old1"}}
	cfg := config.Central{Enabled: true, URL: panel, Dir: dir, AllowConfig: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&Agent{Version: "old", Boot: 1, Handler: h, Events: func(uint64, int) ([]api.Event, uint64) { return nil, 0 },
		Config: func() config.Central { return cfg }}).Run(ctx)
	waitFor(t, "server online", func() bool { n := st.Nodes(); return len(n) == 1 && n[0].Status != nil })

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ := c.PostForm(webURL+"/login", url.Values{"user": {"admin"}, "password": {"correct horse battery"}})
	resp.Body.Close()
	resp, _ = c.Get(webURL + "/")
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	page := string(b)
	if !strings.Contains(page, "→ 0.1.0-0.1.beta13") || !strings.Contains(page, "Update all") {
		t.Fatal("overview does not offer the update")
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)[1]
	resp, _ = c.PostForm(webURL+"/updates", url.Values{"csrf": {csrf}})
	resp.Body.Close()
	waitFor(t, "update requested", func() bool { return len(h.requests("POST /v1/update/install")) == 1 })
	resp, _ = c.PostForm(webURL+"/updates/check", url.Values{"csrf": {csrf}})
	resp.Body.Close()
	waitFor(t, "check requested", func() bool { return len(h.requests("POST /v1/update/check")) == 1 })
}
