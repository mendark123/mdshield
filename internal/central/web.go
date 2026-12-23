package central

import (
	"bytes"
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/auth"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/web"
	"github.com/mendark123/mdshield/internal/webauth"
)

//go:embed templates/*.html
var templates embed.FS

// Server is the panel: web interface plus the agent port.
type Server struct {
	cfg     *Config
	cfgMu   sync.RWMutex // guards cfg.Alerts and cfg.Backup (Settings page)
	hub     *Hub
	auth    *webauth.Manager
	allowed func(netip.Addr) bool
	pages   map[string]*template.Template
	version string
	local   http.Handler // the standalone pages, for one server at a time
}

// NewServer opens the data directory and prepares both listeners.
func NewServer(cfg *Config, version string) (*Server, error) {
	allowed, err := webauth.AllowList(cfg.AllowFrom)
	if err != nil {
		return nil, err
	}
	store, err := OpenStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	ca, err := LoadOrCreateCA(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, hub: NewHub(store, ca), allowed: allowed, version: version,
		auth: webauth.NewManager(cfg.Users, "mdshield_central", "central", cfg.SessionTimeout.Duration)}
	s.hub.Feeds = NewPanelFeeds(s.hub, filepath.Join(cfg.DataDir, "feeds"), version)
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	lw, err := web.NewEmbedded(web.EmbedOptions{Auth: s.auth, Layout: templates,
		LayoutFiles: []string{"templates/local.html", "templates/rail.html"},
		Funcs:       s.funcs(), Chrome: s.chrome, UserPrefix: "central:"})
	if err != nil {
		return nil, err
	}
	s.local = lw.EmbeddedHandler()
	return s, nil
}

// Hub exposes the hub (tests, CLI).
func (s *Server) Hub() *Hub { return s.hub }

// Run serves until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	webLn, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	agentLn, err := net.Listen("tcp", s.cfg.AgentListen)
	if err != nil {
		webLn.Close()
		return err
	}
	return s.Serve(ctx, webLn, agentLn)
}

// Serve serves the web interface on webLn and the agent API on agentLn.
func (s *Server) Serve(ctx context.Context, webLn, agentLn net.Listener) error {
	cert, fp, err := webauth.Certificate(s.cfg.CertFile, s.cfg.KeyFile, s.cfg.DataDir)
	if err != nil {
		return err
	}
	agentTLS, err := s.hub.AgentTLS(s.cfg.DataDir)
	if err != nil {
		return err
	}
	if users, _ := auth.LoadUsers(s.cfg.Users); len(users) == 0 {
		slog.Warn("no panel users yet: create one with 'mdshield central-user add admin'")
	}
	webSrv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 90 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10,
		ErrorLog: log.New(webauth.ServerLog{}, "", 0)}
	agentSrv := &http.Server{Handler: s.hub.AgentHandler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 60 * time.Second, WriteTimeout: PollWait + 30*time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 64 << 10, TLSConfig: agentTLS, ErrorLog: log.New(webauth.ServerLog{}, "", 0)}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		webSrv.Shutdown(c)
		agentSrv.Shutdown(c)
	}()
	go s.auth.Janitor(ctx)
	go s.saver(ctx)
	mon := NewMonitorFunc(s.hub, func() Alerts { return s.conf().Alerts })
	mon.QueueIn(s.cfg.DataDir)
	go mon.Run(ctx)
	go s.backupLoop(ctx)
	go s.hub.Feeds.Run(ctx)
	slog.Info("central panel listening", "web", "https://"+webLn.Addr().String(), "cert_sha256", fp,
		"agents", "https://"+agentLn.Addr().String(), "ca", s.hub.CA.Fingerprint())
	errc := make(chan error, 2)
	go func() {
		errc <- webSrv.Serve(webauth.NewAutoTLS(webLn, &tls.Config{MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}, s.allowed))
	}()
	go func() { errc <- agentSrv.ServeTLS(agentLn, "", "") }()
	err = <-errc
	s.hub.Store.Save()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// saver writes changed state every 30 seconds.
func (s *Server) saver(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.hub.Store.SaveIfDirty(); err != nil {
				slog.Error("saving panel state", "err", err)
			}
		}
	}
}

// Handler returns the web interface handler.
func (s *Server) Handler() http.Handler {
	a := s.auth.Authed
	m := http.NewServeMux()
	m.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(web.Static()))))
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.loginPost)
	m.HandleFunc("POST /logout", a(s.logout))
	m.HandleFunc("GET /{$}", a(s.overview))
	m.HandleFunc("POST /act", a(s.act))
	m.HandleFunc("GET /bans", a(s.bansPage))
	m.HandleFunc("GET /search", a(s.searchPage))
	m.HandleFunc("GET /activity", a(s.activityPage))
	m.HandleFunc("GET /servers/add", a(s.addPage))
	m.HandleFunc("POST /servers/add", a(s.addPost))
	m.HandleFunc("POST /servers/tokens/revoke", a(s.revokeToken))
	m.HandleFunc("POST /updates", a(s.updateAll))
	m.HandleFunc("POST /updates/check", a(s.checkAll))
	m.HandleFunc("GET /settings", a(s.settingsPage))
	m.HandleFunc("POST /settings", a(s.settingsPost))
	m.HandleFunc("GET /backup", a(s.backupPage))
	m.HandleFunc("POST /backup/download", a(s.backupDownload))
	m.HandleFunc("GET /shared", a(s.sharedPage))
	m.HandleFunc("POST /shared", a(s.sharedPost))
	m.HandleFunc("GET /shared/edit/{id}", a(s.sharedEdit))
	m.HandleFunc("POST /shared/edit/{id}", a(s.sharedEditPost))
	m.HandleFunc("GET /blocklists", a(s.blocklistsPage))
	m.HandleFunc("POST /blocklists/toggle", a(s.blocklistToggle))
	m.HandleFunc("GET /blocklists/new", a(s.blocklistNew))
	m.HandleFunc("GET /blocklists/import", a(s.blocklistImport))
	m.HandleFunc("POST /blocklists/import", a(s.blocklistImport))
	m.HandleFunc("GET /blocklists/edit/{id}", a(s.blocklistEdit))
	m.HandleFunc("POST /blocklists/save", a(s.blocklistPost))
	m.HandleFunc("GET /groups", a(s.groupsPage))
	m.HandleFunc("POST /groups", a(s.groupsPost))
	m.HandleFunc("GET /server/{id}", a(s.nodePage))
	m.HandleFunc("POST /server/{id}/settings", a(s.nodeSettings))
	m.HandleFunc("POST /server/{id}/remove", a(s.nodeRemove))
	m.HandleFunc("POST /server/{id}/unlist", a(s.nodeUnlist))
	m.HandleFunc("POST /server/{id}/firewall/{action}", a(s.nodeFirewall))
	m.HandleFunc("/server/{id}/ui/", s.localUI) // the full server view
	return webauth.Secure(s.allowed, m)
}

// ---- rendering ----

type page struct {
	Title   string
	Nav     string
	User    string
	Viewer  bool
	CSRF    string
	Flash   string
	FlashOK bool
	Error   string
	State   string // rail color: worst state in the fleet
	Version string
	Rail    []nodeRow
	Data    any
}

func (s *Server) loadTemplates() error {
	funcs := s.funcs()
	s.pages = map[string]*template.Template{}
	for _, n := range []string{"login", "overview", "node", "bans", "search", "activity", "add", "groups", "shared", "sharededit", "backup", "settings", "blocklists", "blocklist", "blimport"} {
		files := []string{"templates/layout.html", "templates/rail.html", "templates/" + n + ".html"}
		if n == "login" {
			files = []string{"templates/bare.html", "templates/login.html"}
		}
		t, err := template.New("").Funcs(funcs).ParseFS(templates, files...)
		if err != nil {
			return fmt.Errorf("template %s: %w", n, err)
		}
		s.pages[n] = t
	}
	return nil
}

// funcs are the template helpers of the panel's pages and frame.
func (s *Server) funcs() template.FuncMap {
	funcs := web.Funcs()
	funcs["kb"] = func(n int64) float64 { return float64(n) / 1024 }
	funcs["serverURL"] = func(n Node) string {
		if n.Online() {
			return "/server/" + n.ID + "/ui/"
		}
		return "/server/" + n.ID
	}
	funcs["stateLabel"] = stateLabel
	funcs["bygroup"] = byGroup
	funcs["add"] = func(a, b int) int { return a + b }
	funcs["nodegroups"] = func(v any) []nodeGroup {
		switch ns := v.(type) {
		case []Node:
			return nodeGroups(ns)
		case []nodeRow:
			out := make([]Node, len(ns))
			for i, n := range ns {
				out[i] = n.Node
			}
			return nodeGroups(out)
		}
		return nil
	}
	// stateNotes is the state, or the reasons for a look, as one line
	funcs["stateNotes"] = func(n nodeRow) string {
		if notes := n.Notes(); len(notes) > 0 {
			return strings.Join(notes, "; ")
		}
		return stateLabel(n.StateName)
	}
	// wbr lets a host name break after its dots, not inside a word
	funcs["wbr"] = func(s string) template.HTML {
		return template.HTML(strings.ReplaceAll(template.HTMLEscapeString(s), ".", ".<wbr>"))
	}
	funcs["plural"] = func(n int, one, many string) string {
		if n == 1 {
			return fmt.Sprintf("%d %s", n, one)
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	funcs["dict"] = func(kv ...any) (map[string]any, error) {
		if len(kv)%2 != 0 {
			return nil, errors.New("dict needs key/value pairs")
		}
		m := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			k, ok := kv[i].(string)
			if !ok {
				return nil, errors.New("dict keys must be strings")
			}
			m[k] = kv[i+1]
		}
		return m, nil
	}
	return funcs
}

func (s *Server) render(w http.ResponseWriter, name string, p page) {
	var buf bytes.Buffer
	if err := s.pages[name].ExecuteTemplate(&buf, "page", p); err != nil {
		slog.Error("template", "page", name, "err", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

func (s *Server) view(w http.ResponseWriter, sess *webauth.Session, name, nav, title string, data any, errMsg string) {
	rail, _ := s.rows()
	p := page{Title: title, Nav: nav, User: sess.User, Viewer: sess.Viewer, CSRF: sess.CSRF, Data: data,
		Error: errMsg, Version: s.version, State: fleetState(s.hub.Store.Nodes()), Rail: rail}
	p.Flash, p.FlashOK = s.auth.TakeFlash(sess)
	s.render(w, name, p)
}

func (s *Server) flash(sess *webauth.Session, ok bool, format string, a ...any) {
	s.auth.SetFlash(sess, ok, format, a...)
}

func back(w http.ResponseWriter, r *http.Request, fallback string) {
	to := r.PostFormValue("back")
	if to == "" || !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") {
		to = fallback
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// State is a server's state for display: ok, testing, off or offline.
func (n Node) State() string {
	switch {
	case !n.Online():
		return "offline"
	case n.Status == nil:
		return "unknown"
	case n.Status.PendingDeadline != nil:
		return "testing"
	case n.Status.Active:
		return "ok"
	}
	return "off"
}

func stateLabel(st string) string {
	return map[string]string{"ok": "Protected", "testing": "Testing new rules", "off": "Firewall off",
		"offline": "Offline", "unknown": "Waiting for data"}[st]
}

// fleetState is the rail color: the worst state of any server.
func fleetState(nodes []Node) string {
	rank := map[string]int{"ok": 0, "testing": 1, "unknown": 2, "offline": 2, "off": 3}
	worst := "ok"
	if len(nodes) == 0 {
		return "unknown"
	}
	for _, n := range nodes {
		st := n.State()
		if rank[st] > rank[worst] {
			worst = st
		}
	}
	if worst == "offline" {
		return "unknown"
	}
	return worst
}

// ---- sign in ----

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.auth.Get(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, "login", page{Title: "Sign in"})
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	if code, msg := s.auth.Login(w, r); code != 0 {
		w.WriteHeader(code)
		s.render(w, "login", page{Title: "Sign in", Error: msg})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	s.auth.Logout(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- overview ----

type nodeRow struct {
	Node
	StateName string
	Pending   int
}

type overviewData struct {
	Nodes       []nodeRow
	ByGroup     []rowGroup
	Attention   []nodeRow // servers needing a look, worst first
	Groups      []Group
	Counts      map[string]int
	TempBans    int
	Bans24h     int
	Conflicts   int
	Updates     int
	UpdateNames []string
	RecentBans  []FleetEvent
	Names       map[string]string
}

func (s *Server) rows() ([]nodeRow, map[string]string) {
	nodes := s.hub.Store.Nodes()
	rows := make([]nodeRow, 0, len(nodes))
	names := map[string]string{}
	for _, n := range nodes {
		rows = append(rows, nodeRow{Node: n, StateName: n.State(), Pending: s.hub.Pending(n.ID)})
		names[n.ID] = n.Name
	}
	sort.SliceStable(rows, func(a, b int) bool { return natLess(rows[a].Name, rows[b].Name) })
	return rows, names
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	rows, names := s.rows()
	d := overviewData{Nodes: rows, Groups: s.hub.Store.Groups(), Counts: map[string]int{}, Names: names}
	for _, n := range rows {
		d.Counts[n.StateName]++
		if n.Status != nil {
			d.TempBans += len(n.Status.TempDeny)
			d.Bans24h += n.Status.BansLast24h
			if len(n.Status.Conflicts) > 0 {
				d.Conflicts++
			}
			if u := n.Status.Update; u != nil && u.Available != "" && !u.Running && n.Online() && !n.Policy.ReadOnly {
				d.Updates++
				d.UpdateNames = append(d.UpdateNames, n.Name)
			}
		}
	}
	d.ByGroup = byGroup(rows)
	for _, g := range d.ByGroup {
		for _, n := range g.Rows {
			if n.Attention() {
				d.Attention = append(d.Attention, n)
			}
		}
	}
	sort.SliceStable(d.Attention, func(a, b int) bool { return d.Attention[a].rank() < d.Attention[b].rank() })
	d.RecentBans = s.hub.Store.Events("", 12, func(e FleetEvent) bool { return IsBan(e.Event) })
	s.view(w, sess, "overview", "overview", "Overview", d, "")
}

// ---- actions on many servers ----

// targets resolves "all", "group:NAME" or "server:ID".
func (s *Server) targets(t string) ([]Node, string, error) {
	nodes := s.hub.Store.Nodes()
	switch {
	case t == "all":
		return nodes, "all servers", nil
	case strings.HasPrefix(t, "group:"):
		g := strings.TrimPrefix(t, "group:")
		var out []Node
		for _, n := range nodes {
			if n.Group == g {
				out = append(out, n)
			}
		}
		return out, "group " + g, nil
	case strings.HasPrefix(t, "server:"):
		if n, ok := s.hub.Store.Node(strings.TrimPrefix(t, "server:")); ok {
			return []Node{n}, n.Name, nil
		}
	}
	return nil, "", errors.New("choose where to apply this")
}

func (s *Server) act(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	ip := strings.TrimSpace(r.PostFormValue("ip"))
	action := r.PostFormValue("action")
	nodes, where, err := s.targets(r.PostFormValue("target"))
	if err == nil && len(nodes) == 0 {
		err = fmt.Errorf("%s has no servers", where)
	}
	if err == nil && !lists.IsFilter(ip) {
		if _, perr := lists.ParseIP(ip); perr != nil {
			err = perr
		}
	}
	if err != nil {
		s.flash(sess, false, "%s", err.Error())
		back(w, r, "/")
		return
	}
	comment := strings.TrimSpace(r.PostFormValue("comment"))
	dur := r.PostFormValue("duration")
	type call struct {
		path string
		body any
	}
	var calls []call
	var verb string
	switch action {
	case "block":
		if dur == "perm" || dur == "" {
			calls, verb = []call{{"/v1/lists/deny", api.AddRequest{IP: ip, Comment: comment}}}, "Blocking "+ip+" permanently"
		} else {
			calls, verb = []call{{"/v1/lists/temp", api.AddRequest{IP: ip, Comment: comment, Duration: dur, Kind: "deny"}}}, "Blocking "+ip+" for "+dur
		}
	case "allow":
		calls, verb = []call{{"/v1/lists/allow", api.AddRequest{IP: ip, Comment: comment}}}, "Allowing "+ip
	case "unblock":
		calls, verb = []call{{"/v1/lists/temp/remove", api.RemoveRequest{IP: ip}}, {"/v1/lists/deny/remove", api.RemoveRequest{IP: ip}}}, "Unblocking "+ip
	case "unallow":
		calls, verb = []call{{"/v1/lists/allow/remove", api.RemoveRequest{IP: ip}}}, "Removing "+ip+" from the allow list"
	default:
		s.flash(sess, false, "Unknown action.")
		back(w, r, "/")
		return
	}
	offline := 0
	for _, n := range nodes {
		if !n.Online() {
			offline++
		}
		for _, c := range calls {
			if err := s.hub.Send(n.ID, "POST", c.path, c.body, sess.User, strings.ToLower(verb[:1])+verb[1:]); err != nil {
				s.flash(sess, false, "%s: %s", n.Name, err.Error())
				back(w, r, "/")
				return
			}
		}
	}
	s.hub.Log("INFO", "panel action", map[string]string{"user": sess.User, "action": action, "ip": ip, "where": where})
	msg := fmt.Sprintf("%s on %s.", verb, where)
	if offline > 0 {
		msg += fmt.Sprintf(" %d offline %s will apply it when they reconnect.", offline, map[bool]string{true: "server", false: "servers"}[offline == 1])
	}
	msg += " Failures show up in Activity."
	s.flash(sess, true, "%s", msg)
	back(w, r, "/")
}

// ---- bans across the fleet ----

type banRow struct {
	Node, NodeID, IP, Rule, Reason string
	On                             string // "ports 143, 993" for a port-only ban
	Until                          time.Time
}

type bansData struct {
	GroupOf map[string]string // server id: group, for the search
	Active  []banRow
	History []FleetEvent
	Names   map[string]string
	Groups  []Group
	Nodes   []nodeRow
}

func (s *Server) bansPage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	rows, names := s.rows()
	d := bansData{Names: names, Groups: s.hub.Store.Groups(), Nodes: rows, GroupOf: map[string]string{}}
	for _, n := range rows {
		d.GroupOf[n.ID] = n.Group
	}
	for _, n := range rows {
		if n.Status == nil {
			continue
		}
		for _, t := range n.Status.TempDeny {
			if time.Now().Before(t.Until) {
				row := banRow{Node: n.Name, NodeID: n.ID, IP: t.IP, Rule: t.Rule, Reason: t.Reason, Until: t.Until}
				if len(t.Ports) > 0 {
					row.On = t.PortsText()
				}
				d.Active = append(d.Active, row)
			}
		}
	}
	sort.Slice(d.Active, func(i, j int) bool { return d.Active[i].Until.After(d.Active[j].Until) })
	d.History = s.hub.Store.Events("", 300, func(e FleetEvent) bool { return IsBan(e.Event) })
	s.view(w, sess, "bans", "bans", "Bans", d, "")
}

// ---- look up an address on every server ----

type searchHit struct {
	Node     nodeRow
	Findings []api.Finding
	Err      string
}

type searchData struct {
	IP     string
	Hits   []searchHit
	Groups []Group
	Nodes  []nodeRow
}

func (s *Server) searchPage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	rows, _ := s.rows()
	d := searchData{IP: ip, Groups: s.hub.Store.Groups(), Nodes: rows}
	var errMsg string
	if ip != "" {
		if _, err := lists.ParseIP(ip); err != nil {
			errMsg = err.Error()
		} else {
			d.Hits = make([]searchHit, len(rows))
			var wg sync.WaitGroup
			for i, n := range rows {
				d.Hits[i].Node = n
				if !n.Online() {
					d.Hits[i].Err = "offline"
					continue
				}
				wg.Add(1)
				go func(i int, id string) {
					defer wg.Done()
					f, err := s.hub.Client(id, sess.User).Grep(ip)
					d.Hits[i].Findings = f
					if err != nil {
						d.Hits[i].Err = err.Error()
					}
				}(i, n.ID)
			}
			wg.Wait()
			// where it was found first, then the servers not checked
			rank := func(h searchHit) int {
				switch {
				case len(h.Findings) > 0:
					return 0
				case h.Err != "":
					return 1
				}
				return 2
			}
			sort.SliceStable(d.Hits, func(a, b int) bool {
				if ra, rb := rank(d.Hits[a]), rank(d.Hits[b]); ra != rb {
					return ra < rb
				}
				return natLess(d.Hits[a].Node.Name, d.Hits[b].Node.Name)
			})
		}
	}
	s.view(w, sess, "search", "search", "Look up", d, errMsg)
}

// ---- activity ----

type activityData struct {
	Groups []Group
	Events []FleetEvent
	Names  map[string]string
	Nodes  []nodeRow
	Filter string
	Only   string
}

func (s *Server) activityPage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	rows, names := s.rows()
	node := r.URL.Query().Get("server")
	only := r.URL.Query().Get("only")
	keep := func(e FleetEvent) bool {
		switch only {
		case "bans":
			return IsBan(e.Event)
		case "warnings":
			return e.Level == "WARN" || e.Level == "ERROR"
		case "panel":
			return e.Node == ""
		}
		return !noise[e.Msg]
	}
	from := node
	if g, ok := strings.CutPrefix(node, "group:"); ok {
		in := map[string]bool{}
		for _, n := range rows {
			if n.Group == g {
				in[n.ID] = true
			}
		}
		from = ""
		base := keep
		keep = func(e FleetEvent) bool { return in[e.Node] && base(e) }
	}
	d := activityData{Events: s.hub.Store.Events(from, 500, keep), Names: names, Nodes: rows, Filter: node, Only: only, Groups: s.hub.Store.Groups()}
	s.view(w, sess, "activity", "activity", "Activity", d, "")
}

// noise are routine daemon messages kept out of the default activity view.
var noise = map[string]bool{"watching": true, "environment": true, "api listening": true,
	"mdshield daemon running": true, "reloading configuration, rules and lists": true}

// ---- add a server ----

type addData struct {
	Groups   []Group
	Tokens   []Token
	Command  string
	Expires  time.Time
	AgentURL string
	CAFP     string
}

func (s *Server) addPage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	ts, err := s.hub.Store.Tokens()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.view(w, sess, "add", "add", "Add a server", addData{Groups: s.hub.Store.Groups(), Tokens: ts,
		AgentURL: s.cfg.AgentURL(r.Host), CAFP: s.hub.CA.Fingerprint()}, msg)
}

func (s *Server) addPost(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	ttl := 24 * time.Hour
	switch r.PostFormValue("ttl") {
	case "1h":
		ttl = time.Hour
	case "7d":
		ttl = 7 * 24 * time.Hour
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	tok, err := s.hub.Store.NewToken(s.hub.CA.Fingerprint(), name, r.PostFormValue("group"), sess.User, ttl)
	ts, _ := s.hub.Store.Tokens()
	d := addData{Groups: s.hub.Store.Groups(), Tokens: ts, AgentURL: s.cfg.AgentURL(r.Host), CAFP: s.hub.CA.Fingerprint()}
	if err != nil {
		s.view(w, sess, "add", "add", "Add a server", d, err.Error())
		return
	}
	s.hub.Log("INFO", "join token created", map[string]string{"user": sess.User, "group": r.PostFormValue("group"), "name": name})
	d.Command = "mdshield join " + d.AgentURL + " " + tok
	d.Expires = time.Now().Add(ttl)
	s.view(w, sess, "add", "add", "Add a server", d, "")
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	if err := s.hub.Store.RevokeToken(r.PostFormValue("hash")); err != nil {
		s.flash(sess, false, "%s", err.Error())
	} else {
		s.flash(sess, true, "Token revoked. It can no longer be used to join.")
	}
	http.Redirect(w, r, "/servers/add", http.StatusSeeOther)
}

// ---- groups ----

type groupsData struct {
	Groups    []Group
	Count     map[string]int
	Attention map[string]int // servers needing a look, by group
}

func (s *Server) groupsPage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	d := groupsData{Groups: s.hub.Store.Groups(), Count: map[string]int{}, Attention: map[string]int{}}
	rows, _ := s.rows()
	for _, n := range rows {
		d.Count[n.Group]++
		if n.Attention() {
			d.Attention[n.Group]++
		}
	}
	s.view(w, sess, "groups", "groups", "Groups", d, "")
}

func (s *Server) groupsPost(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	var err error
	switch r.PostFormValue("op") {
	case "create":
		if _, exists := s.hub.Store.Group(name); exists {
			err = fmt.Errorf("group %s already exists", name)
		} else if err = s.hub.Store.PutGroup(Group{Name: name, ShareBans: r.PostFormValue("share") == "on"}); err == nil {
			s.flash(sess, true, "Created group %s.", name)
		}
	case "share", "unshare":
		g, ok := s.hub.Store.Group(name)
		if !ok {
			err = fmt.Errorf("no group %q", name)
			break
		}
		g.ShareBans = r.PostFormValue("op") == "share"
		if err = s.hub.Store.PutGroup(g); err == nil {
			if g.ShareBans {
				s.flash(sess, true, "Servers in %s now share their bans: an address banned on one is blocked on the others too.", name)
			} else {
				s.flash(sess, true, "Servers in %s keep their bans to themselves.", name)
			}
		}
	case "delete":
		if err = s.hub.Store.DeleteGroup(name); err == nil {
			s.flash(sess, true, "Deleted group %s.", name)
		}
	default:
		err = errors.New("unknown operation")
	}
	if err != nil {
		s.flash(sess, false, "%s", err.Error())
	} else {
		s.hub.Log("INFO", "group changed", map[string]string{"user": sess.User, "group": name, "op": r.PostFormValue("op")})
	}
	http.Redirect(w, r, "/groups", http.StatusSeeOther)
}

// ---- one server ----

type nodeData struct {
	Node   nodeRow
	Groups []Group
	Events []FleetEvent
}

func (s *Server) node(w http.ResponseWriter, r *http.Request) (Node, bool) {
	n, ok := s.hub.Store.Node(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
	}
	return n, ok
}

func (s *Server) nodePage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	n, ok := s.node(w, r)
	if !ok {
		return
	}
	d := nodeData{Node: nodeRow{Node: n, StateName: n.State(), Pending: s.hub.Pending(n.ID)}, Groups: s.hub.Store.Groups(),
		Events: s.hub.Store.Events(n.ID, 15, func(e FleetEvent) bool { return !noise[e.Msg] })}
	s.view(w, sess, "node", "server:"+n.ID, n.Name, d, "")
}

func (s *Server) nodeSettings(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	n, ok := s.node(w, r)
	if !ok {
		return
	}
	name, group := strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("group")
	var err error
	if name != n.Name {
		err = s.hub.Store.Rename(n.ID, name)
	}
	if err == nil && group != n.Group {
		if err = s.hub.Store.SetGroup(n.ID, group); err == nil {
			s.hub.WakeAll() // the group's shared lists apply now
		}
	}
	if err != nil {
		s.flash(sess, false, "%s", err.Error())
	} else {
		s.flash(sess, true, "Saved.")
	}
	http.Redirect(w, r, "/server/"+n.ID, http.StatusSeeOther)
}

func (s *Server) nodeRemove(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	n, ok := s.node(w, r)
	if !ok {
		return
	}
	if err := s.hub.Store.Remove(n.ID); err != nil {
		s.flash(sess, false, "%s", err.Error())
		http.Redirect(w, r, "/server/"+n.ID, http.StatusSeeOther)
		return
	}
	s.hub.Drop(n.ID)
	s.hub.Log("WARN", "server removed", map[string]string{"user": sess.User, "server": n.Name})
	s.flash(sess, true, "Removed %s. Its certificate no longer works; on the server run 'mdshield leave' to stop it trying.", n.Name)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) nodeUnlist(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	n, ok := s.node(w, r)
	if !ok {
		return
	}
	list, ip := r.PostFormValue("list"), r.PostFormValue("ip")
	if list != "deny" && list != "allow" && list != "temp" {
		http.Error(w, "unknown list", http.StatusBadRequest)
		return
	}
	res, err := s.hub.Client(n.ID, sess.User).Remove(list, ip)
	switch {
	case err != nil:
		s.flash(sess, false, "%s", err.Error())
	case res.Count == 0:
		s.flash(sess, false, "%s was not on that list.", ip)
	default:
		s.flash(sess, true, "Removed %s on %s.", ip, n.Name)
	}
	back(w, r, "/server/"+n.ID)
}

func (s *Server) nodeFirewall(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	n, ok := s.node(w, r)
	if !ok {
		return
	}
	action := r.PathValue("action")
	if action != "restart" && action != "confirm" && action != "start" && action != "stop" {
		http.NotFound(w, r)
		return
	}
	res, err := s.hub.Client(n.ID, sess.User).Firewall(action)
	switch {
	case err != nil:
		s.flash(sess, false, "%s", err.Error())
	case res.Testing:
		s.flash(sess, true, "%s: new rules loaded in testing mode. Confirm on the server page within the countdown, or they roll back.", n.Name)
	case action == "stop":
		s.flash(sess, false, "%s: firewall stopped.", n.Name)
	default:
		s.flash(sess, true, "%s: done.", n.Name)
	}
	http.Redirect(w, r, "/server/"+n.ID, http.StatusSeeOther)
}

// ---- the full server view: the standalone pages, through the hub ----

type nodeKey struct{}

// Chrome is what the frame around the server pages shows.
type Chrome struct {
	Rail       []nodeRow
	Node       nodeRow
	FleetState string
	Version    string
}

func (s *Server) chrome(r *http.Request, sess *webauth.Session) any {
	rail, _ := s.rows()
	n, _ := r.Context().Value(nodeKey{}).(Node)
	return Chrome{Rail: rail, Node: nodeRow{Node: n, StateName: n.State(), Pending: s.hub.Pending(n.ID)},
		FleetState: fleetState(s.hub.Store.Nodes()), Version: s.version}
}

func (s *Server) localUI(w http.ResponseWriter, r *http.Request) {
	n, ok := s.hub.Store.Node(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if sess := s.auth.Get(r); sess != nil && !n.Online() {
		s.flash(sess, false, "%s is offline, so its pages cannot be shown. This is what the panel knows from its last report.", n.Name)
		http.Redirect(w, r, "/server/"+n.ID, http.StatusSeeOther)
		return
	}
	prefix := "/server/" + n.ID + "/ui"
	r2 := r.Clone(context.WithValue(r.Context(), nodeKey{}, n))
	r2.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
	r2.URL.RawPath = ""
	if r2.URL.Path == "" {
		r2.URL.Path = "/"
	}
	r2 = web.WithBackend(r2, s.hub.RawClient(n.ID), prefix)
	s.local.ServeHTTP(w, r2)
}

// ---- shared lists ----

type sharedList struct {
	Title, Empty string
	Entries      []SharedEntry
}

type sharedNode struct {
	Node    nodeRow
	State   string // ok, updating, offline, readonly
	Entries int    // shared entries that apply to the server (all servers + its group)
}

type sharedData struct {
	Names  map[string]string // server id: name, for the exceptions
	Lists  []sharedList
	Groups []Group
	Nodes  []sharedNode
	// groups whose servers get no shared entry: none is for all servers
	// or for the group
	Bare []rowGroupCount
}

type rowGroupCount struct {
	Name    string
	Servers int
}

func (s *Server) sharedPage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	d := sharedData{Groups: s.hub.Store.Groups()}
	allow := sharedList{Title: "Allowed on the servers", Empty: "Nothing shared yet. Your own networks (office, VPN) are a good start: add them once here instead of on every server."}
	deny := sharedList{Title: "Blocked on the servers", Empty: "No shared blocks."}
	for _, e := range s.hub.Store.Shared() {
		if e.List == "allow" {
			allow.Entries = append(allow.Entries, e)
		} else {
			deny.Entries = append(deny.Entries, e)
		}
	}
	d.Lists = []sharedList{allow, deny}
	shared := s.hub.Store.Shared()
	rows, names := s.rows()
	d.Names = names
	for _, n := range rows {
		count := 0
		for _, x := range shared {
			if x.AppliesTo(n.Node) {
				count++
			}
		}
		st := "updating"
		switch {
		case n.Shared == s.hub.Store.SharedFor(n.Node).Version:
			st = "ok"
		case !n.Online():
			st = "offline"
		case n.Policy.ReadOnly:
			st = "readonly"
		}
		d.Nodes = append(d.Nodes, sharedNode{Node: n, State: st, Entries: count})
	}
	sort.SliceStable(d.Nodes, func(a, b int) bool { return natLess(d.Nodes[a].Node.Name, d.Nodes[b].Node.Name) })
	for _, g := range byGroup(rows) {
		if len(g.Rows) > 0 {
			for _, n := range d.Nodes {
				if n.Node.ID == g.Rows[0].ID && n.Entries == 0 {
					d.Bare = append(d.Bare, rowGroupCount{Name: g.Name, Servers: len(g.Rows)})
				}
			}
		}
	}
	s.view(w, sess, "shared", "shared", "Shared lists", d, "")
}

type sharedEditData struct {
	Entry  SharedEntry
	Groups []Group
	Nodes  []nodeRow // servers the scope covers, to exclude
	Others []nodeRow // the rest, shown only to explain
	Excl   map[string]bool
}

func (s *Server) sharedEdit(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	var e SharedEntry
	ok := false
	for _, x := range s.hub.Store.Shared() {
		if x.ID == r.PathValue("id") {
			e, ok = x, true
		}
	}
	if !ok {
		s.flash(sess, false, "That entry no longer exists.")
		http.Redirect(w, r, "/shared", http.StatusSeeOther)
		return
	}
	d := sharedEditData{Entry: e, Groups: s.hub.Store.Groups(), Excl: map[string]bool{}}
	for _, id := range e.Exclude {
		d.Excl[id] = true
	}
	rows, _ := s.rows()
	d.Nodes = rows
	s.view(w, sess, "sharededit", "shared", e.IP, d, "")
}

func (s *Server) sharedEditPost(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	id := r.PathValue("id")
	r.ParseForm()
	scope := r.PostFormValue("scope")
	// only servers the new scope covers can be excluded
	var ex []string
	rows, _ := s.rows()
	in := map[string]bool{}
	for _, n := range rows {
		if scope == "" || n.Group == scope {
			in[n.ID] = true
		}
	}
	for _, x := range r.PostForm["exclude"] {
		if in[x] {
			ex = append(ex, x)
		}
	}
	e, err := s.hub.Store.UpdateShared(id, scope, r.PostFormValue("comment"), ex)
	if err != nil {
		s.flash(sess, false, "%s", err.Error())
		http.Redirect(w, r, "/shared/edit/"+url.PathEscape(id), http.StatusSeeOther)
		return
	}
	where := "all servers"
	if e.Scope != "" {
		where = "group " + e.Scope
	}
	if len(e.Exclude) > 0 {
		where += fmt.Sprintf(", except %d", len(e.Exclude))
	}
	s.hub.Log("INFO", "shared list changed", map[string]string{"user": sess.User, "changed": e.IP, "list": e.List, "servers": where})
	s.flash(sess, true, "Saved %s (%s). Online servers apply it within seconds.", e.IP, where)
	s.hub.WakeAll()
	http.Redirect(w, r, "/shared", http.StatusSeeOther)
}

func (s *Server) sharedPost(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	switch r.PostFormValue("op") {
	case "add":
		ip := strings.TrimSpace(r.PostFormValue("ip"))
		var err error
		if lists.IsFilter(ip) {
			_, err = lists.ParseFilter(ip)
		} else {
			var p netip.Prefix
			if p, err = lists.ParseIP(ip); err == nil {
				ip = lists.FormatPrefix(p)
			}
		}
		if err == nil {
			err = s.hub.Store.AddShared(SharedEntry{List: r.PostFormValue("list"), IP: ip, Scope: r.PostFormValue("scope"),
				Comment: r.PostFormValue("comment"), By: sess.User})
		}
		if err != nil {
			s.flash(sess, false, "%s", err.Error())
			break
		}
		s.hub.Log("INFO", "shared list changed", map[string]string{"user": sess.User, "added": ip, "list": r.PostFormValue("list")})
		s.flash(sess, true, "Added %s. Online servers apply it within seconds.", ip)
		s.hub.WakeAll()
	case "remove":
		e, err := s.hub.Store.RemoveShared(r.PostFormValue("id"))
		if err != nil {
			s.flash(sess, false, "%s", err.Error())
			break
		}
		s.hub.Log("INFO", "shared list changed", map[string]string{"user": sess.User, "removed": e.IP, "list": e.List})
		s.flash(sess, true, "Removed %s from the shared list.", e.IP)
		s.hub.WakeAll()
	}
	http.Redirect(w, r, "/shared", http.StatusSeeOther)
}

// updateAll asks every online server with a new version to update itself.
func (s *Server) updateAll(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	var names []string
	for _, n := range s.hub.Store.Nodes() {
		if n.Status == nil || n.Status.Update == nil || n.Status.Update.Available == "" || n.Status.Update.Running || !n.Online() || n.Policy.ReadOnly {
			continue
		}
		if err := s.hub.Send(n.ID, "POST", "/v1/update/install", nil, sess.User, "update to "+n.Status.Update.Available); err == nil {
			names = append(names, n.Name)
		}
	}
	if len(names) == 0 {
		s.flash(sess, false, "No server needs an update right now.")
	} else {
		s.hub.Log("INFO", "update started", map[string]string{"user": sess.User, "servers": strings.Join(names, ", ")})
		s.flash(sess, true, "Updating %s. Each server restarts its daemon when done; reload in a minute or two to see the new versions.", strings.Join(names, ", "))
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---- backup ----

type backupData struct {
	Backups []BackupInfo
	Daily   bool
	Keep    int
	Dir     string
}

func (s *Server) backupPage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	b := s.conf().Backup
	s.view(w, sess, "backup", "backup", "Backup", backupData{Backups: ListBackups(b.Dir),
		Daily: b.Daily, Keep: b.Keep, Dir: b.Dir}, "")
}

// backupDownload sends a backup (POST: view-only users cannot download the
// certificate authority's key).
func (s *Server) backupDownload(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	pass, again := r.PostFormValue("passphrase"), r.PostFormValue("passphrase2")
	if pass != again {
		s.flash(sess, false, "The two passphrases differ.")
		http.Redirect(w, r, "/backup", http.StatusSeeOther)
		return
	}
	if pass != "" && len(pass) < 10 {
		s.flash(sess, false, "Use a passphrase of at least 10 characters, or none.")
		http.Redirect(w, r, "/backup", http.StatusSeeOther)
		return
	}
	var data []byte
	name := r.PostFormValue("name")
	if name == "" {
		s.hub.Store.Save()
		var buf bytes.Buffer
		if err := WriteBackup(s.conf(), s.cfg.path, s.version, &buf, ""); err != nil {
			s.flash(sess, false, "Backup failed: %s", err.Error())
			http.Redirect(w, r, "/backup", http.StatusSeeOther)
			return
		}
		data = buf.Bytes()
		name = "central-" + time.Now().Format("20060102-150405") + ".tar.gz"
	} else {
		ok := false
		for _, b := range ListBackups(s.conf().Backup.Dir) {
			ok = ok || b.Name == name
		}
		var err error
		if ok {
			data, err = os.ReadFile(filepath.Join(s.conf().Backup.Dir, name))
		}
		if !ok || err != nil {
			http.NotFound(w, r)
			return
		}
	}
	if pass != "" {
		data = Encrypt(data, pass)
		name = strings.TrimSuffix(name, ".tar.gz") + ".enc"
	}
	s.hub.Log("WARN", "backup downloaded", map[string]string{"user": sess.User, "file": name, "encrypted": fmt.Sprint(pass != "")})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Write(data)
}

// checkAll asks every online server to look for a new version now.
func (s *Server) checkAll(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	n := 0
	for _, x := range s.hub.Store.Nodes() {
		if !x.Online() || x.Policy.ReadOnly {
			continue
		}
		if err := s.hub.Send(x.ID, "POST", "/v1/update/check", nil, sess.User, "update check"); err == nil {
			n++
		}
	}
	if n == 0 {
		s.flash(sess, false, "No online server to check.")
	} else {
		s.flash(sess, true, "Checking %s for a new MDShield version. Reload this page in half a minute.", map[bool]string{true: "1 server", false: fmt.Sprintf("%d servers", n)}[n == 1])
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
