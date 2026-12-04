package central

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
)

func TestAssignFor(t *testing.T) {
	web := Node{ID: "w1", Group: "web"}
	mail := Node{ID: "m1", Group: "mail"}
	a := Assign{Targets: []Target{{Group: "web"}, {Node: "m1"}}, Exclude: []string{"w1"}}
	if a.For(web) != "excluded" || a.For(mail) != "on" || a.For(Node{ID: "x", Group: "mail"}) != "" {
		t.Fatal("for")
	}
	all := Assign{Targets: []Target{{}}}
	if all.For(mail) != "on" {
		t.Fatal("all")
	}
	if (Assign{}).For(mail) != "" {
		t.Fatal("none")
	}
	n := Assign{Targets: []Target{{Group: "web", Node: "m1"}, {Node: "m1"}, {}}, Exclude: []string{"b", "a", "b"}}
	n.normalize()
	if len(n.Targets) != 2 || n.Targets[0] != (Target{Node: "m1"}) || strings.Join(n.Exclude, ",") != "a,b" {
		t.Fatalf("%+v", n)
	}
}

func TestBundleFor(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.PutGroup(Group{Name: "web"})
	st.mu.Lock()
	st.nodes["w1"] = &Node{ID: "w1", Name: "w1", Group: "web"}
	st.nodes["d1"] = &Node{ID: "d1", Name: "d1", Group: DefaultGroup}
	st.mu.Unlock()
	w1, _ := st.Node("w1")
	d1, _ := st.Node("d1")
	if b := st.BundleFor(w1); b.Version != "" {
		t.Fatal("empty bundle must have no version")
	}
	if _, err := st.SaveBlocklist(SharedBlocklist{Name: "Bad Name", URL: "https://x.example/l", Assign: Assign{Targets: []Target{{}}}}); err == nil {
		t.Fatal("invalid name accepted")
	}
	if _, err := st.SaveBlocklist(SharedBlocklist{Name: "x", URL: "https://x.example/l", Interval: "10m"}); err == nil {
		t.Fatal("interval under 1h accepted")
	}
	drop, err := st.SaveBlocklist(SharedBlocklist{Name: "spamhaus-drop", URL: "https://www.spamhaus.org/drop/drop_v4.json", Enabled: true,
		Assign: Assign{Targets: []Target{{}}, Exclude: []string{"d1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveBlocklist(SharedBlocklist{Name: "other", URL: drop.URL}); err == nil {
		t.Fatal("same URL twice accepted")
	}
	st.SaveBlocklist(SharedBlocklist{Name: "web-only", URL: "https://example.com/web.txt", Enabled: true, Interval: "12h",
		Assign: Assign{Targets: []Target{{Group: "web"}}}})

	bw, bd := st.BundleFor(w1), st.BundleFor(d1)
	lw, err := config.ParseBlocklists([]byte(bw.Blocklists))
	if err != nil || len(lw) != 2 || !lw[0].IsEnabled() || !lw[1].IsEnabled() {
		t.Fatalf("web: %v %s", err, bw.Blocklists)
	}
	ld, _ := config.ParseBlocklists([]byte(bd.Blocklists))
	if len(ld) != 1 || ld[0].Name != "spamhaus-drop" || ld[0].IsEnabled() {
		t.Fatalf("default (excluded): %s", bd.Blocklists)
	}
	if bw.Version == bd.Version || bw.Version == "" {
		t.Fatal("versions")
	}
	// a change changes the version; deleting the group forgets its targets
	again := st.BundleFor(w1)
	if again.Version != bw.Version {
		t.Fatal("version not stable")
	}
	st.mu.Lock()
	delete(st.nodes, "w1")
	st.mu.Unlock()
	st.DeleteGroup("web")
	for _, b := range st.SharedBlocklists() {
		if b.Name == "web-only" && len(b.Assign.Targets) != 0 {
			t.Fatal("deleted group still targeted")
		}
	}
	st.Remove("d1")
	for _, b := range st.SharedBlocklists() {
		if len(b.Assign.Exclude) != 0 {
			t.Fatal("removed server still excluded")
		}
	}
}

func TestBlocklistsThroughPanel(t *testing.T) {
	s, webURL, panel := setupPanel(t)
	st := s.Hub().Store
	st.PutGroup(Group{Name: "web"})
	tok1, _ := st.NewToken(s.Hub().CA.Fingerprint(), "web1", "web", "test", time.Hour)
	tok2, _ := st.NewToken(s.Hub().CA.Fingerprint(), "int1", DefaultGroup, "test", time.Hour)
	a1 := startAgent(t, "web1", panel, tok1, false)
	a2 := startAgent(t, "int1", panel, tok2, false)
	waitFor(t, "two servers online", func() bool {
		n := st.Nodes()
		return len(n) == 2 && n[0].Online() && n[1].Online() && n[0].BundleOK
	})
	id := func(name string) string {
		for _, n := range st.Nodes() {
			if n.Name == name {
				return n.ID
			}
		}
		return ""
	}

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) string {
		resp, err := c.Get(webURL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	post := func(path string, form url.Values) string {
		form.Set("csrf", csrfRe.FindStringSubmatch(get("/blocklists"))[1])
		resp, err := c.PostForm(webURL+path, form)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.Header.Get("Location") + string(b)
	}
	resp, _ := c.PostForm(webURL+"/login", url.Values{"user": {"admin"}, "password": {"correct horse battery"}})
	resp.Body.Close()

	if p := get("/blocklists"); !strings.Contains(p, "No blocklists in the panel yet") {
		t.Fatal("empty page")
	}
	// import from web1: the list in use is chosen, for all servers
	p := get("/blocklists/import?node=" + id("web1"))
	if !strings.Contains(p, `value="spamhaus-drop" id="imp-spamhaus-drop" aria-label="Import spamhaus-drop" checked`) || !strings.Contains(p, "cins-army") {
		t.Fatalf("import page: %s", p[:min(len(p), 2000)])
	}
	out := post("/blocklists/import", url.Values{"node": {id("web1")}, "name": {"spamhaus-drop"}, "pick_scope": {"all"}, "pick_node": {""}})
	if !strings.HasPrefix(out, "/blocklists") || len(st.SharedBlocklists()) != 1 {
		t.Fatalf("import: %s", out)
	}
	waitFor(t, "both servers got the list", func() bool {
		return strings.Contains(a1.api.bundle().Blocklists, "spamhaus-drop") && strings.Contains(a2.api.bundle().Blocklists, "enabled  = true")
	})
	waitFor(t, "the panel sees it active", func() bool {
		p := get("/blocklists")
		return strings.Count(p, `class="blm-c c-on"`) == 2
	})
	// turn it off on int1 with the cell
	bl := st.SharedBlocklists()[0]
	post("/blocklists/toggle", url.Values{"id": {bl.ID}, "node": {id("int1")}})
	waitFor(t, "off on int1", func() bool {
		return strings.Contains(a2.api.bundle().Blocklists, "enabled  = false") && strings.Contains(a1.api.bundle().Blocklists, "enabled  = true")
	})
	waitFor(t, "the panel shows it off", func() bool {
		p := get("/blocklists")
		return strings.Count(p, `class="blm-c c-on"`) == 1 && strings.Count(p, `class="blm-c c-off"`) == 1
	})
	// a new list only for the web group, with the two drop-downs
	out = post("/blocklists/save", url.Values{"op": {"add_target"}, "name": {"web-list"}, "url": {"https://example.com/web.txt"},
		"interval": {"12h"}, "enabled": {"on"}, "pick_scope": {"g:web"}, "pick_node": {""}})
	if !strings.Contains(out, `name="t" value="g:web"`) || !strings.Contains(out, "group web") {
		t.Fatalf("add target: %s", out[:min(len(out), 1500)])
	}
	out = post("/blocklists/save", url.Values{"op": {"save"}, "name": {"web-list"}, "url": {"https://example.com/web.txt"},
		"interval": {"12h"}, "enabled": {"on"}, "t": {"g:web"}})
	if !strings.HasPrefix(out, "/blocklists") {
		t.Fatalf("save: %s", out[:min(len(out), 1500)])
	}
	waitFor(t, "web-list only on web1", func() bool {
		return strings.Contains(a1.api.bundle().Blocklists, "web-list") && !strings.Contains(a2.api.bundle().Blocklists, "web-list")
	})
	// invalid values: not saved, the form keeps them
	out = post("/blocklists/save", url.Values{"op": {"save"}, "name": {"x"}, "url": {"ftp://nope"}, "interval": {"5m"}, "t": {"all"}})
	if !strings.Contains(out, "Not saved") || !strings.Contains(out, `value="ftp://nope"`) {
		t.Fatalf("invalid: %s", out[:min(len(out), 1500)])
	}
	// deleting removes it from the servers
	var webList SharedBlocklist
	for _, b := range st.SharedBlocklists() {
		if b.Name == "web-list" {
			webList = b
		}
	}
	post("/blocklists/save", url.Values{"op": {"delete"}, "id": {webList.ID}, "name": {webList.Name}, "url": {webList.URL}})
	waitFor(t, "web-list removed", func() bool { return !strings.Contains(a1.api.bundle().Blocklists, "web-list") })

	// a read-only server refuses, and the panel says so
	tok3, _ := st.NewToken(s.Hub().CA.Fingerprint(), "ro1", DefaultGroup, "test", time.Hour)
	startAgent(t, "ro1", panel, tok3, true)
	waitFor(t, "ro1 refuses", func() bool {
		p := get("/blocklists")
		return strings.Contains(p, "c-readonly")
	})
}
