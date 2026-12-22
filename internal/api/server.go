package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mendark123/mdshield/internal/update"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	sec "github.com/mendark123/mdshield/internal/audit"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/engine"
	"github.com/mendark123/mdshield/internal/feeds"
	"github.com/mendark123/mdshield/internal/hostenv"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/panel"
	"github.com/mendark123/mdshield/internal/rbl"
	"github.com/mendark123/mdshield/internal/rules"
	"github.com/mendark123/mdshield/internal/state"
	"github.com/mendark123/mdshield/internal/systrack"
)

// WebGroup is the system group of the web interface service.
const WebGroup = "mdshield-web"

// Host is what the daemon provides to the API.
type Host interface {
	Engine() *engine.Engine
	Reload() error
	Events() []Event
	Started() time.Time
	UpdateFeeds()
}

type Server struct {
	host    Host
	version string
}

// Updater is implemented by hosts that can update MDShield (the daemon).
type Updater interface {
	Updates() *update.Manager
}

func (s *Server) updates() *update.Manager {
	if u, ok := s.host.(Updater); ok {
		return u.Updates()
	}
	return nil
}

// Listen creates the socket (0660 root:mdshield-web) and serves until the
// listener is closed. Only root and members of mdshield-web can connect;
// the peer is additionally checked with SO_PEERCRED.
func Listen(socket string, host Host, version string) (net.Listener, error) {
	dir := filepath.Dir(socket)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	gid := -1
	if g, err := user.LookupGroup(WebGroup); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
		os.Chown(dir, 0, gid)
	}
	os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	os.Chmod(socket, 0o660)
	if gid >= 0 {
		os.Chown(socket, 0, gid)
	}
	allowed := map[uint32]bool{0: true, uint32(os.Geteuid()): true}
	if u, err := user.Lookup(WebGroup); err == nil {
		if uid, err := strconv.Atoi(u.Uid); err == nil {
			allowed[uint32(uid)] = true
		}
	}
	s := NewServer(host, version)
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(&credListener{Listener: ln, allowed: allowed, gid: gid})
	return ln, nil
}

// credListener drops connections from unexpected users.
type credListener struct {
	net.Listener
	allowed map[uint32]bool
	gid     int
}

func (l *credListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := c.(*net.UnixConn)
		if !ok {
			c.Close()
			continue
		}
		raw, err := uc.SyscallConn()
		if err != nil {
			c.Close()
			continue
		}
		var cred *syscall.Ucred
		raw.Control(func(fd uintptr) {
			cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		})
		if cred == nil || !(l.allowed[cred.Uid] || (l.gid >= 0 && cred.Gid == uint32(l.gid))) {
			slog.Warn("api: rejected connection", "uid", credUID(cred))
			c.Close()
			continue
		}
		return c, nil
	}
}

func credUID(c *syscall.Ucred) any {
	if c == nil {
		return "unknown"
	}
	return c.Uid
}

// NewServer creates the API without a listener (the central panel agent
// calls Handler in-process).
func NewServer(host Host, version string) *Server { return &Server{host: host, version: version} }

// Handler returns the API's HTTP handler.
func (s *Server) Handler() http.Handler { return s.routes() }

func (s *Server) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /v1/status", s.status)
	m.HandleFunc("GET /v1/connections", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.host.Engine().Connections())
	})
	m.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		reply(w, sec.Run(s.host.Engine().Cfg))
	})
	m.HandleFunc("GET /v1/lists/{name}", s.list)
	m.HandleFunc("POST /v1/lists/{name}", s.add)
	m.HandleFunc("POST /v1/lists/{name}/remove", s.remove)
	m.HandleFunc("POST /v1/lists/{name}/edit", s.edit)
	m.HandleFunc("GET /v1/grep", s.grep)
	m.HandleFunc("GET /v1/dyndns", s.dyndnsList)
	m.HandleFunc("POST /v1/dyndns", s.dyndnsAdd)
	m.HandleFunc("POST /v1/dyndns/remove", s.dyndnsRemove)
	m.HandleFunc("GET /v1/config", s.getConfig)
	m.HandleFunc("POST /v1/config/check", s.checkConfig)
	m.HandleFunc("POST /v1/config", s.saveConfig)
	m.HandleFunc("POST /v1/firewall/{action}", s.firewall)
	m.HandleFunc("GET /v1/rules", s.rules)
	m.HandleFunc("GET /v1/rules/files", s.ruleFiles)
	m.HandleFunc("GET /v1/rules/file", s.ruleFile)
	m.HandleFunc("POST /v1/rules/file", s.saveRuleFile)
	m.HandleFunc("POST /v1/rules/test", s.testRule)
	m.HandleFunc("GET /v1/events", s.events)
	m.HandleFunc("GET /v1/feeds", s.feeds)
	m.HandleFunc("POST /v1/feeds/update", s.updateFeeds)
	m.HandleFunc("POST /v1/reload", s.reload)
	m.HandleFunc("GET /v1/blocklists", s.getBlocklists)
	m.HandleFunc("POST /v1/blocklists", s.saveBlocklists)
	m.HandleFunc("GET /v1/update", s.getUpdate)
	m.HandleFunc("POST /v1/update/{action}", s.updateAction)
	m.HandleFunc("GET /v1/history", s.history)
	m.HandleFunc("GET /v1/history/version", s.historyVersion)
	return m
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(ErrorResponse{Error: err.Error()})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, fmt.Errorf("invalid request: %v", err))
		return false
	}
	return true
}

func audit(r *http.Request, action string, args ...any) {
	u := r.Header.Get(UserHeader)
	if u == "" {
		u = "local"
	}
	slog.Info(action, append([]any{"user", u}, args...)...)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	e := s.host.Engine()
	st, err := e.GetStatus()
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	host, _ := os.Hostname()
	d, why := hostenv.Docker(e.Cfg)
	load, _ := systrack.LoadAvg()
	level := 0.0
	if e.Cfg.Load.Enabled {
		level = systrack.LoadLevel(e.Cfg.Load.Level)
	}
	reply(w, StatusResponse{Status: st, Version: s.version, Hostname: host,
		Panel: panel.Detect(e.Cfg.General.Panel), Docker: d, DockerReason: why,
		SELinux: hostenv.SELinuxSummary(), ConfigPath: e.CfgPath, DaemonSince: s.host.Started(),
		ProcTracking: e.Cfg.Process.Enabled, ProcKill: e.Cfg.Process.Kill,
		DirWatch: e.Cfg.DirWatch.Enabled, Quarantine: e.Cfg.DirWatch.Quarantine, Conflicts: hostenv.Conflicts(),
		Update: s.updateInfo(), Load: load, CPUs: systrack.CPUs(), LoadLevel: level, RBL: rblStatus(e.Cfg)})
}

// rblStatus summarizes the last blacklist check (nil when off or never run).
func rblStatus(c *config.Config) *RBLStatus {
	if !c.RBL.Enabled {
		return nil
	}
	r := rbl.Load(filepath.Join(c.Paths.StateDir, "rbl.json"))
	if r.Checked.IsZero() {
		return nil
	}
	st := &RBLStatus{Checked: r.Checked, Addrs: r.Addrs, Listed: r.Listed(), Lists: len(c.RBL.Lists)}
	seen := map[string]bool{}
	for _, x := range r.Results {
		if x.Refused && !seen[x.List] {
			seen[x.List] = true
			st.Refused = append(st.Refused, x.List)
		}
	}
	return st
}

func (s *Server) updateInfo() *update.Info {
	u := s.updates()
	if u == nil {
		return nil
	}
	i := u.Info()
	i.LastLog = "" // only on the update endpoint: keeps the status small
	return &i
}

func (s *Server) getUpdate(w http.ResponseWriter, r *http.Request) {
	u := s.updates()
	if u == nil {
		fail(w, http.StatusNotImplemented, errors.New("updates are handled by mdshield-daemon"))
		return
	}
	reply(w, u.Info())
}

func (s *Server) updateAction(w http.ResponseWriter, r *http.Request) {
	u := s.updates()
	if u == nil {
		fail(w, http.StatusNotImplemented, errors.New("updates are handled by mdshield-daemon"))
		return
	}
	switch r.PathValue("action") {
	case "check":
		u.CheckAsync()
		audit(r, "update check requested")
	case "install":
		if err := u.Install(); err != nil {
			fail(w, http.StatusConflict, err)
			return
		}
		audit(r, "update started")
	case "channel":
		var req struct {
			Channel string `json:"channel"`
		}
		if !decode(w, r, &req) {
			return
		}
		if err := u.SetChannel(req.Channel); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		audit(r, "update channel set", "channel", req.Channel)
		u.CheckAsync()
	default:
		fail(w, http.StatusNotFound, errors.New("unknown action"))
		return
	}
	reply(w, u.Info())
}

func listPath(c *config.Config, name string) (string, bool) {
	switch name {
	case "allow":
		return c.Paths.AllowList, true
	case "deny":
		return c.Paths.DenyList, true
	case "ignore":
		return c.Paths.IgnoreList, true
	}
	return "", false
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	e := s.host.Engine()
	p, ok := listPath(e.Cfg, r.PathValue("name"))
	if !ok {
		fail(w, http.StatusNotFound, errors.New("unknown list"))
		return
	}
	es, fs, err := lists.LoadAll(p)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	out := make([]ListEntry, 0, len(es)+len(fs))
	for _, x := range es {
		out = append(out, ListEntry{IP: lists.FormatPrefix(x.Prefix), Comment: x.Comment, Line: x.Line})
	}
	for _, x := range fs {
		out = append(out, ListEntry{IP: x.Raw, Comment: x.Comment, Line: x.Line})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	if sp := e.SharedPath(r.PathValue("name")); sp != "" {
		ses, sfs, _ := lists.LoadAll(sp)
		for _, x := range ses {
			out = append(out, ListEntry{IP: lists.FormatPrefix(x.Prefix), Comment: x.Comment, Line: x.Line, Shared: true})
		}
		for _, x := range sfs {
			out = append(out, ListEntry{IP: x.Raw, Comment: x.Comment, Line: x.Line, Shared: true})
		}
	}
	reply(w, out)
}

// source names who made a change: "web", "web:<user>" or, for requests
// from the central panel (user "central:<name>"), "central:<name>".
func source(user string) string {
	switch {
	case user == "":
		return "web"
	case strings.HasPrefix(user, "central"):
		return user
	}
	return "web:" + user
}

// tempReason is the reason shown for a temporary ban made by hand.
func tempReason(comment, user string) string {
	c := strings.TrimSpace(comment)
	if len(c) > 200 {
		c = c[:200]
	}
	if user == "" {
		return c
	}
	if c == "" {
		return "by " + source(user)
	}
	return c + " (by " + source(user) + ")"
}

func stamp(comment, user string) string {
	c := strings.TrimSpace(comment)
	if len(c) > 200 {
		c = c[:200]
	}
	by := source(user)
	if c == "" {
		return by + " - " + time.Now().Format("2006-01-02 15:04:05")
	}
	return c + " - " + by + " - " + time.Now().Format("2006-01-02 15:04:05")
}

func (s *Server) add(w http.ResponseWriter, r *http.Request) {
	var req AddRequest
	if !decode(w, r, &req) {
		return
	}
	if lists.IsFilter(req.IP) {
		s.addFilter(w, r, req)
		return
	}
	p, err := lists.ParseIP(req.IP)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	e := s.host.Engine()
	user := r.Header.Get(UserHeader)
	comment := stamp(req.Comment, user)
	var added bool
	switch name := r.PathValue("name"); name {
	case "allow":
		added, err = e.Allow(p, comment)
	case "deny":
		added, err = e.Deny(p, comment, req.Force)
		if errors.Is(err, engine.ErrAllowed) {
			fail(w, http.StatusConflict, errors.New("this address is in the allow or ignore list; remove it there first"))
			return
		}
	case "ignore":
		added, err = e.Ignore(p, comment)
	case "temp":
		d, derr := config.ParseDuration(req.Duration)
		if derr != nil || d <= 0 {
			fail(w, http.StatusBadRequest, errors.New("duration must be positive, e.g. 30m, 2h, 7d"))
			return
		}
		if req.Kind == "allow" {
			err = e.TempAllow(p, d, tempReason(req.Comment, user))
		} else {
			if prot, perr := e.Protected(); perr == nil && prot.Contains(p.Addr()) && !req.Force {
				fail(w, http.StatusConflict, errors.New("this address is in the allow or ignore list"))
				return
			}
			rule := "web"
			if strings.HasPrefix(user, "central") {
				rule = "central"
			}
			err = e.TempDeny(p, d, rule, tempReason(req.Comment, user))
		}
		added = err == nil
	default:
		fail(w, http.StatusNotFound, errors.New("unknown list"))
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	msg := map[string]string{"allow": "address allowed", "deny": "address blocked", "ignore": "address ignored"}[r.PathValue("name")]
	if r.PathValue("name") == "temp" {
		msg = "address blocked for " + req.Duration
		if req.Kind == "allow" {
			msg = "address allowed for " + req.Duration
		}
	}
	audit(r, msg, "ip", lists.FormatPrefix(p))
	if r.PathValue("name") == "ignore" || r.PathValue("name") == "allow" {
		s.host.Reload() // refresh the daemon's protected set immediately
	}
	reply(w, CountResponse{Added: added})
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request) {
	var req RemoveRequest
	if !decode(w, r, &req) {
		return
	}
	if lists.IsFilter(req.IP) {
		f, err := lists.ParseFilter(req.IP)
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		n, err := s.host.Engine().RemoveFilter(r.PathValue("name"), f)
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		audit(r, "filter removed from "+r.PathValue("name")+" list", "filter", f.Raw)
		reply(w, CountResponse{Count: n})
		return
	}
	p, err := lists.ParseIP(req.IP)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	n, err := s.host.Engine().RemoveFrom(r.PathValue("name"), p)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	audit(r, "address removed from "+r.PathValue("name")+" list", "ip", lists.FormatPrefix(p), "removed", n)
	reply(w, CountResponse{Count: n})
}

// edit changes an entry in place. The note is kept as sent (it already
// says who added the entry and when); the change itself is in the log.
func (s *Server) edit(w http.ResponseWriter, r *http.Request) {
	var req EditRequest
	if !decode(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	if _, ok := listPath(s.host.Engine().Cfg, name); !ok {
		fail(w, http.StatusNotFound, errors.New("unknown list"))
		return
	}
	comment := strings.TrimSpace(req.Comment)
	if comment == "" {
		comment = stamp("", r.Header.Get(UserHeader))
	}
	if rs := []rune(comment); len(rs) > 300 {
		comment = string(rs[:300])
	}
	err := s.host.Engine().EditEntry(name, req.Old, req.IP, comment)
	switch {
	case errors.Is(err, engine.ErrAllowed):
		fail(w, http.StatusConflict, errors.New("this address is in the allow or ignore list; remove it there first"))
		return
	case err != nil:
		fail(w, http.StatusBadRequest, err)
		return
	}
	audit(r, "entry changed in "+name+" list", "old", req.Old, "new", req.IP)
	if name != "deny" {
		s.host.Reload() // refresh the daemon's protected set immediately
	}
	reply(w, struct{}{})
}

func (s *Server) dyndnsList(w http.ResponseWriter, r *http.Request) {
	hs, err := s.host.Engine().DynHosts()
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	reply(w, hs)
}

func (s *Server) dyndnsAdd(w http.ResponseWriter, r *http.Request) {
	var req DynDNSRequest
	if !decode(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	h, added, err := s.host.Engine().DynAdd(ctx, req.Name, req.Comment)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if added {
		audit(r, "host name added to dyndns list", "host", h.Name, "addrs", strings.Join(h.Addrs, ","))
	}
	reply(w, DynDNSResponse{Host: h, Added: added})
}

func (s *Server) dyndnsRemove(w http.ResponseWriter, r *http.Request) {
	var req DynDNSRequest
	if !decode(w, r, &req) {
		return
	}
	n, err := s.host.Engine().DynRemove(req.Name)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if n > 0 {
		audit(r, "host name removed from dyndns list", "host", req.Name)
	}
	reply(w, CountResponse{Count: n})
}

func (s *Server) grep(w http.ResponseWriter, r *http.Request) {
	p, err := lists.ParseIP(r.URL.Query().Get("ip"))
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	fs, err := s.host.Engine().Grep(p.Addr())
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		out = append(out, Finding{Where: f.Where, Detail: f.Detail})
	}
	reply(w, out)
}

func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) {
	t, err := s.host.Engine().ConfigText()
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	reply(w, TextResponse{Text: t})
}

func (s *Server) checkConfig(w http.ResponseWriter, r *http.Request) {
	var req TextRequest
	if !decode(w, r, &req) {
		return
	}
	if err := s.host.Engine().CheckConfig(req.Text); err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	reply(w, struct{}{})
}

func (s *Server) saveConfig(w http.ResponseWriter, r *http.Request) {
	var req TextRequest
	if !decode(w, r, &req) {
		return
	}
	cur := s.host.Engine()
	e := &engine.Engine{Cfg: cur.Cfg, CfgPath: cur.CfgPath, Now: time.Now}
	before, _ := cur.ConfigText()
	if err := e.SaveConfig(req.Text); err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	recordSave(r, cur, "config", before, req.Text)
	if req.Apply {
		audit(r, "configuration saved and loaded")
	} else {
		audit(r, "configuration saved")
	}
	var res StartResponse
	if req.Apply {
		sr, err := e.Start(false)
		if err != nil {
			fail(w, http.StatusUnprocessableEntity, fmt.Errorf("saved, but reloading the firewall failed: %w", err))
			return
		}
		res = toStart(sr)
	}
	if err := s.host.Reload(); err != nil {
		slog.Error("daemon reload after config change failed", "err", err)
	}
	reply(w, res)
}

func toStart(sr engine.StartResult) StartResponse {
	r := StartResponse{Testing: sr.Testing}
	if sr.Testing {
		d := sr.Deadline
		r.Deadline = &d
	}
	return r
}

func (s *Server) firewall(w http.ResponseWriter, r *http.Request) {
	e := s.host.Engine()
	var res StartResponse
	var err error
	switch a := r.PathValue("action"); a {
	case "start", "restart":
		var sr engine.StartResult
		sr, err = e.Start(false)
		res = toStart(sr)
	case "stop":
		err = e.Stop()
	case "confirm":
		err = e.Confirm()
	default:
		fail(w, http.StatusNotFound, errors.New("unknown action"))
		return
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	audit(r, map[string]string{"start": "firewall started", "restart": "firewall reloaded", "stop": "firewall stopped",
		"confirm": "new rules confirmed"}[r.PathValue("action")])
	if a := r.PathValue("action"); a == "confirm" || (a != "stop" && !res.Testing) {
		for _, d := range e.TakeOver() {
			slog.Warn("other firewall turned off", "detail", d)
		}
	}
	reply(w, res)
}

func (s *Server) rules(w http.ResponseWriter, r *http.Request) {
	e := s.host.Engine()
	rs, err := rules.LoadDir(e.Cfg.Paths.RulesDir)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	srcs, skipped := rules.Plan(rs, panel.Detect(e.Cfg.General.Panel), e.WebLogs().Files)
	active := map[string][]string{}
	for _, src := range srcs {
		for _, x := range src.Rules {
			active[x.Name] = append(active[x.Name], src.Key)
		}
	}
	out := make([]RuleInfo, 0, len(rs))
	for _, x := range rs {
		ri := RuleInfo{Name: x.Name, Description: x.Description, File: filepath.Base(x.Source),
			Threshold: x.Threshold, Window: x.Window.String(), Ban: x.Ban.String(),
			Patterns: x.Patterns, Panels: x.Panels}
		if ps := x.BanPorts(); e.Cfg.Ban.PortOnly && len(ps) > 0 && x.Ban.Duration != config.Permanent && !x.IsAlert() {
			ri.On = state.Temp{Ports: ps}.PortsText()
		}
		switch {
		case x.HasAccounts() && x.HasLogins():
			ri.Accounts = "failures and logins"
		case x.HasAccounts():
			ri.Accounts = "failures"
		case x.HasLogins():
			ri.Accounts = "logins"
		}
		if src, ok := active[x.Name]; ok {
			ri.Active, ri.Sources = true, src
			ri.Warning = x.UnmetText(e.Cfg)
		} else {
			ri.Reason = skipped[x.Name]
		}
		out = append(out, ri)
	}
	reply(w, out)
}

var ruleFileRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}\.toml$`)

func (s *Server) ruleFiles(w http.ResponseWriter, r *http.Request) {
	m, _ := filepath.Glob(filepath.Join(s.host.Engine().Cfg.Paths.RulesDir, "*.toml"))
	out := []string{}
	for _, p := range m {
		out = append(out, filepath.Base(p))
	}
	sort.Strings(out)
	reply(w, out)
}

func (s *Server) ruleFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !ruleFileRe.MatchString(name) {
		fail(w, http.StatusBadRequest, errors.New("invalid rule file name"))
		return
	}
	b, err := os.ReadFile(filepath.Join(s.host.Engine().Cfg.Paths.RulesDir, name))
	if err != nil {
		fail(w, http.StatusNotFound, errors.New("rule file not found"))
		return
	}
	reply(w, RuleFile{Name: name, Text: string(b)})
}

// saveRuleFile writes a rule file only if the whole rules directory still
// loads afterwards; otherwise the previous content is restored.
func (s *Server) saveRuleFile(w http.ResponseWriter, r *http.Request) {
	var req RuleFile
	if !decode(w, r, &req) {
		return
	}
	if !ruleFileRe.MatchString(req.Name) {
		fail(w, http.StatusBadRequest, errors.New("file name must look like custom.toml (lowercase, digits, - and _)"))
		return
	}
	dir := s.host.Engine().Cfg.Paths.RulesDir
	path := filepath.Join(dir, req.Name)
	old, oldErr := os.ReadFile(path)
	if err := lists.WriteAtomic(path, []byte(req.Text), 0o644); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if _, err := rules.LoadDir(dir); err != nil {
		if oldErr == nil {
			lists.WriteAtomic(path, old, 0o644)
		} else {
			os.Remove(path)
		}
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	recordSave(r, s.host.Engine(), "rules/"+req.Name, string(old), req.Text)
	audit(r, "rule file saved", "file", req.Name)
	if err := s.host.Reload(); err != nil {
		slog.Error("daemon reload after rule change failed", "err", err)
	}
	reply(w, struct{}{})
}

func (s *Server) testRule(w http.ResponseWriter, r *http.Request) {
	var req RuleTestRequest
	if !decode(w, r, &req) {
		return
	}
	var rule *rules.Rule
	if req.Pattern != "" {
		rule = &rules.Rule{Name: "adhoc", Files: []string{"/dev/null"}, Patterns: []string{req.Pattern},
			Threshold: 1, Window: config.Duration{Duration: time.Minute}, Ban: config.Duration{Duration: time.Hour}}
		if err := rule.Compile(); err != nil {
			fail(w, http.StatusUnprocessableEntity, err)
			return
		}
	} else {
		rs, err := rules.LoadDir(s.host.Engine().Cfg.Paths.RulesDir)
		if err != nil {
			fail(w, http.StatusUnprocessableEntity, err)
			return
		}
		for _, x := range rs {
			if x.Name == req.Rule {
				rule = x
			}
		}
		if rule == nil {
			fail(w, http.StatusNotFound, fmt.Errorf("no rule named %q", req.Rule))
			return
		}
	}
	res := RuleTestResponse{Threshold: rule.Threshold}
	counts := map[string]int{}
	sc := bufio.NewScanner(strings.NewReader(req.Text))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		res.Lines++
		if a, ok := rule.Match(sc.Text()); ok {
			res.Matched++
			counts[a.String()]++
			if len(res.Samples) < 5 {
				res.Samples = append(res.Samples, sc.Text())
			}
		}
	}
	for ip, n := range counts {
		res.Addresses = append(res.Addresses, RuleTestMatch{IP: ip, Count: n})
	}
	sort.Slice(res.Addresses, func(i, j int) bool {
		a, b := res.Addresses[i], res.Addresses[j]
		return a.Count > b.Count || a.Count == b.Count && a.IP < b.IP
	})
	reply(w, res)
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	reply(w, s.host.Events())
}

func (s *Server) feeds(w http.ResponseWriter, r *http.Request) {
	e := s.host.Engine()
	c := e.Cfg.Countries
	reply(w, FeedsResponse{Lists: e.Feeds().Statuses(e.Cfg), Deny: c.Deny, AllowOnly: c.AllowOnly,
		AllowOnlyPorts: c.AllowOnlyPorts, Warnings: e.Warnings(), Attribution: feeds.Attribution, Replaced: e.Cfg.PanelReplaced})
}

func (s *Server) updateFeeds(w http.ResponseWriter, r *http.Request) {
	s.host.UpdateFeeds()
	audit(r, "external list update requested")
	w.WriteHeader(http.StatusAccepted)
	reply(w, struct{}{})
}

func (s *Server) getBlocklists(w http.ResponseWriter, r *http.Request) {
	t, err := s.host.Engine().BlocklistsText()
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	reply(w, TextResponse{Text: t})
}

// saveBlocklists writes the file, reloads the ruleset (so disabled lists
// stop blocking at once) and lets the daemon download newly enabled lists.
func (s *Server) saveBlocklists(w http.ResponseWriter, r *http.Request) {
	var req TextRequest
	if !decode(w, r, &req) {
		return
	}
	cur := s.host.Engine()
	before, _ := cur.BlocklistsText()
	if err := cur.SaveBlocklists(req.Text); err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	recordSave(r, cur, "blocklists", before, req.Text)
	audit(r, "blocklists saved")
	if e, err := engine.Load(cur.CfgPath); err == nil {
		e.Version = cur.Version
		if err := e.Reapply(); err != nil {
			slog.Error("reloading the firewall after a blocklist change failed", "err", err)
		}
	}
	if err := s.host.Reload(); err != nil {
		slog.Error("daemon reload after blocklist change failed", "err", err)
	}
	reply(w, struct{}{})
}

func (s *Server) reload(w http.ResponseWriter, r *http.Request) {
	audit(r, "daemon reload requested")
	if err := s.host.Reload(); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	reply(w, struct{}{})
}

func (s *Server) addFilter(w http.ResponseWriter, r *http.Request, req AddRequest) {
	list := r.PathValue("name")
	if list != "allow" && list != "deny" {
		fail(w, http.StatusBadRequest, errors.New("filters can be added to the allow or deny list only"))
		return
	}
	f, err := lists.ParseFilter(req.IP)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	added, err := s.host.Engine().AddFilter(list, f, stamp(req.Comment, r.Header.Get(UserHeader)))
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	audit(r, "filter added to "+list+" list", "filter", f.Raw)
	reply(w, CountResponse{Added: added})
}
