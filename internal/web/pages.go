package web

import (
	"net/url"

	"bytes"
	"fmt"
	"github.com/mendark123/mdshield/internal/history"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/audit"
	"github.com/mendark123/mdshield/internal/cfgform"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/engine"
	"github.com/mendark123/mdshield/internal/lists"
)

// page is the data every template receives.
type page struct {
	Base    string // URL prefix: "" standalone, "/server/<id>/ui" in the central panel
	Chrome  any    // extra data for the embedding layout (central panel)
	Title   string
	Nav     string
	User    string
	Viewer  bool
	CSRF    string
	Flash   string
	FlashOK bool
	Error   string
	Status  *api.StatusResponse
	Data    any
}

var funcs = template.FuncMap{
	"who": func(u string) string {
		switch {
		case u == "server":
			return "on the server"
		case u == "cli":
			return "command line"
		case strings.HasPrefix(u, "central:"):
			return strings.TrimPrefix(u, "central:") + " (central panel)"
		case strings.HasPrefix(u, "web:"):
			return strings.TrimPrefix(u, "web:") + " (web interface)"
		case u == "web":
			return "web interface"
		}
		return u
	},
	"until": func(t time.Time) string { return human(time.Until(t)) },
	"ago":   func(t time.Time) string { return human(time.Since(t)) + " ago" },
	"since": func(t time.Time) string { return human(time.Since(t)) },
	"clock": func(t time.Time) string { return t.Local().Format("Jan 2, 15:04:05") },
	"unix":  func(t time.Time) int64 { return t.Unix() },
	"join":  strings.Join,
	"list":  func(v ...string) []string { return v },
	// pct is n as a share of max in tenths (0-10), for the connection bars
	// (max 0: of 100); classes, as the CSP allows no inline styles
	"pct": func(n, max int) int {
		if max <= 0 {
			max = 100
		}
		return min(10, (n*10+max-1)/max)
	},
	"rows": func(v string) int {
		return min(max(strings.Count(v, "\n")+2, 3), 14)
	},
	"panelName": func(p string) string {
		names := map[string]string{"cpanel": "cPanel", "directadmin": "DirectAdmin", "plesk": "Plesk",
			"cyberpanel": "CyberPanel", "cwp": "CWP", "interworx": "InterWorx", "hestia": "Hestia", "webuzo": "Webuzo",
			"aapanel": "aaPanel", "ispconfig": "ISPConfig", "cloudpanel": "CloudPanel"}
		if n, ok := names[p]; ok {
			return n
		}
		if p != "" {
			return p // a panel added to detection but not named here yet
		}
		return "No control panel"
	},
}

// Funcs returns the template helpers (shared with the central panel).
func Funcs() template.FuncMap {
	out := template.FuncMap{}
	for k, v := range funcs {
		out[k] = v
	}
	return out
}

// Human formats a duration compactly.
func Human(d time.Duration) string { return human(d) }

// human formats a duration compactly: "45s", "12m", "3h 5m", "2d 4h".
func human(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		h, m := int(d.Hours()), int(d.Minutes())%60
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh %dm", h, m)
	}
	days, h := int(d.Hours())/24, int(d.Hours())%24
	if h == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd %dh", days, h)
}

func (s *Server) loadTemplates() error {
	s.pages = map[string]*template.Template{}
	fm := Funcs()
	for k, v := range s.extraFuncs {
		fm[k] = v
	}
	names := []string{"login", "dashboard", "lists", "listedit", "search", "rules", "rulefile", "config", "configform", "activity", "connections", "audit", "feeds", "blocklists", "history"}
	for _, n := range names {
		t := template.New("").Funcs(fm)
		var err error
		switch {
		case n == "login" && s.layout != nil:
			continue // the panel signs users in itself
		case n == "login":
			t, err = t.ParseFS(assets, "templates/bare.html")
		case s.layout != nil:
			t, err = t.ParseFS(s.layout, s.layoutFiles...)
		default:
			t, err = t.ParseFS(assets, "templates/layout.html")
		}
		if err == nil {
			t, err = t.ParseFS(assets, "templates/"+n+".html")
		}
		if err != nil {
			return fmt.Errorf("template %s: %w", n, err)
		}
		s.pages[n] = t
	}
	return nil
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

// view renders an authenticated page with status, flash and CSRF filled in.
func (s *Server) view(w http.ResponseWriter, r *http.Request, sess *session, name, nav, title string, data any, errMsg string) {
	p := page{Title: title, Nav: nav, User: sess.User, Viewer: sess.Viewer, CSRF: sess.CSRF, Data: data, Error: errMsg, Base: baseOf(r)}
	if s.chrome != nil {
		p.Chrome = s.chrome(r, sess)
	}
	p.Flash, p.FlashOK = s.takeFlash(sess)
	if st, err := s.cl(r).Status(); err == nil {
		p.Status = &st
	} else if p.Error == "" {
		p.Error = err.Error()
	}
	s.render(w, name, p)
}

// api is the client for changes, tagged with the user for the audit log.
func (s *Server) api(r *http.Request, sess *session) *api.Client {
	return s.cl(r).WithUser(s.userPrefix + sess.User)
}

// back returns to the page named in the form's "back" field (already
// carrying the URL prefix), or to fallback (without it).
func (s *Server) back(w http.ResponseWriter, r *http.Request, fallback string) {
	to := r.PostFormValue("back")
	if to == "" || !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") {
		to = baseOf(r) + fallback
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// ---- connections ----

type connData struct {
	engine.Connections
	Flagged int // addresses with a status worth a look
	Peers   int
}

type auditData struct {
	Checks         []audit.Check
	OK, Warn, Info int
	Status         *api.StatusResponse
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, sess *session) {
	cs, err := s.cl(r).Audit()
	if err != nil {
		s.view(w, r, sess, "audit", "audit", "Security check", auditData{}, err.Error())
		return
	}
	d := auditData{Checks: cs}
	d.OK, d.Warn, d.Info = audit.Counts(cs)
	if st, err := s.cl(r).Status(); err == nil {
		d.Status = &st
	}
	s.view(w, r, sess, "audit", "audit", "Security check", d, "")
}

func (s *Server) connectionsPage(w http.ResponseWriter, r *http.Request, sess *session) {
	c, err := s.cl(r).Connections()
	if err != nil {
		s.view(w, r, sess, "connections", "connections", "Connections", connData{}, err.Error())
		return
	}
	d := connData{Connections: c, Peers: len(c.Incoming)}
	for _, p := range c.Incoming {
		if p.Status == "banned" || p.Status == "denied" || p.Status == "near-limit" {
			d.Flagged++
		}
	}
	s.view(w, r, sess, "connections", "connections", "Connections", d, "")
}

// ---- dashboard ----

type dashData struct {
	Events []api.Event
	Feeds  api.FeedsResponse
}

// ListNetworks totals the networks loaded from enabled blocklists.
func (d dashData) ListNetworks() (n int) {
	for _, l := range d.Feeds.Lists {
		if l.Kind == "blocklist" && l.Enabled {
			n += l.Entries
		}
	}
	return n
}

// ListCount is the number of enabled blocklists.
func (d dashData) ListCount() (n int) {
	for _, l := range d.Feeds.Lists {
		if l.Kind == "blocklist" && l.Enabled {
			n++
		}
	}
	return n
}

// noise are routine daemon messages kept off the dashboard (still on Activity).
var noise = map[string]bool{"watching": true, "environment": true, "api listening": true,
	"mdshield daemon running": true, "reloading configuration, rules and lists": true}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request, sess *session) {
	feedInfo, _ := s.cl(r).Feeds()
	all, _ := s.cl(r).Events()
	var events []api.Event
	for _, e := range all {
		if noise[e.Msg] {
			continue
		}
		events = append(events, e)
		if len(events) == 10 {
			break
		}
	}
	s.view(w, r, sess, "dashboard", "dashboard", "Overview", dashData{Events: events, Feeds: feedInfo}, "")
}

// ---- lists ----

type listView struct {
	Name    string
	Label   string
	Help    string
	Entries []api.ListEntry
	Temp    []tempRow
	// Host names of dyndns.list, shown on the allow page (or on the
	// ignore page with dyndns.ignore).
	DynShow   bool
	DynIgnore bool
	DynEvery  string
	Dyn       []engine.DynHost
}

type tempRow struct {
	IP, Kind, Rule, Reason string
	On                     string // "ports 143, 993" for a port-only ban
	Until                  time.Time
}

var listInfo = map[string][2]string{
	"deny":   {"Blocked", "Blocked in both directions, permanently. Repeat offenders are added here automatically."},
	"allow":  {"Allowed", "A plain address here reaches every port, published container ports included, and is never banned: use it only for addresses you fully trust. For one port only, use a filter such as tcp|in|d=22|s=198.51.100.7 (that address can still be banned elsewhere)."},
	"ignore": {"Ignored", "Never banned (detection rules and the connection limit), but filtered by the firewall like everyone else: no port is opened. For reverse proxies, load balancers and monitoring."},
	"temp":   {"Temporary", "Blocks and allows that expire on their own."},
}

func (s *Server) listPage(w http.ResponseWriter, r *http.Request, sess *session) {
	name := r.PathValue("name")
	info, ok := listInfo[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	v := listView{Name: name, Label: info[0], Help: info[1]}
	var errMsg string
	if name == "temp" {
		st, err := s.cl(r).Status()
		if err != nil {
			errMsg = err.Error()
		}
		for _, t := range st.TempDeny {
			row := tempRow{IP: t.IP, Kind: "Blocked", Rule: t.Rule, Reason: t.Reason, Until: t.Until}
			if len(t.Ports) > 0 {
				row.On = t.PortsText()
			}
			v.Temp = append(v.Temp, row)
		}
		for _, t := range st.TempAllow {
			v.Temp = append(v.Temp, tempRow{IP: t.IP, Kind: "Allowed", Rule: t.Rule, Reason: t.Reason, Until: t.Until})
		}
	} else {
		es, err := s.cl(r).List(name)
		if err != nil {
			errMsg = err.Error()
		}
		v.Entries = es
		if name == "allow" || name == "ignore" {
			cfg := s.dynConfig(r)
			if (name == "ignore") == cfg.Ignore {
				v.DynShow, v.DynIgnore = true, cfg.Ignore
				if cfg.Interval.Duration > 0 {
					v.DynEvery = cfg.Interval.String()
				}
				v.Dyn, _ = s.cl(r).DynDNS()
			}
		}
	}
	s.view(w, r, sess, "lists", name, v.Label+" addresses", v, errMsg)
}

func (s *Server) listAdd(w http.ResponseWriter, r *http.Request, sess *session) {
	name := r.PathValue("name")
	req := api.AddRequest{IP: strings.TrimSpace(r.PostFormValue("ip")), Comment: r.PostFormValue("comment"),
		Duration: r.PostFormValue("duration"), Kind: r.PostFormValue("kind")}
	if name == "temp" && req.Duration == "perm" && req.Kind != "allow" {
		name, req.Duration, req.Kind = "deny", "", "" // "Permanently" in the quick-block form
	}
	res, err := s.api(r, sess).Add(name, req)
	verb := map[string]string{"deny": "Blocked", "allow": "Allowed", "ignore": "Ignoring", "temp": "Blocked"}[name]
	if name == "temp" {
		if req.Kind == "allow" {
			verb = "Allowed"
		}
		verb += " for " + req.Duration
	}
	switch {
	case err != nil:
		s.setFlash(sess, false, "%s", err.Error())
	case !res.Added && name != "temp":
		s.setFlash(sess, true, "%s is already on this list.", req.IP)
	default:
		s.setFlash(sess, true, "%s %s.", verb, req.IP)
	}
	s.back(w, r, "/lists/"+name)
}

func (s *Server) listRemove(w http.ResponseWriter, r *http.Request, sess *session) {
	name := r.PathValue("name")
	ip := r.PostFormValue("ip")
	res, err := s.api(r, sess).Remove(name, ip)
	switch {
	case err != nil:
		s.setFlash(sess, false, "%s", err.Error())
	case res.Count == 0:
		s.setFlash(sess, false, "%s was not on this list.", ip)
	default:
		s.setFlash(sess, true, "Removed %s.", ip)
	}
	s.back(w, r, "/lists/"+name)
}

type listEditView struct {
	Name, Label string
	Old         string // the entry as listed
	IP, Comment string // the form's values
	Filters     bool   // the list takes filters
	Example     string // a filter with several ports for this address
}

func (s *Server) listEdit(w http.ResponseWriter, r *http.Request, sess *session) {
	name, old := r.PathValue("name"), r.URL.Query().Get("ip")
	if _, ok := listInfo[name]; !ok || name == "temp" {
		http.NotFound(w, r)
		return
	}
	es, err := s.cl(r).List(name)
	if err != nil {
		s.setFlash(sess, false, "%s", err.Error())
		s.back(w, r, "/lists/"+name)
		return
	}
	for _, e := range es {
		if e.IP == old && !e.Shared {
			s.listEditView(w, r, sess, name, old, old, e.Comment, "")
			return
		}
	}
	s.setFlash(sess, false, "%s is no longer on this list.", old)
	s.back(w, r, "/lists/"+name)
}

func (s *Server) listEditView(w http.ResponseWriter, r *http.Request, sess *session, name, old, ip, comment, errMsg string) {
	v := listEditView{Name: name, Label: listInfo[name][0], Old: old, IP: ip, Comment: comment, Filters: name != "ignore"}
	addr := "203.0.113.7"
	if !lists.IsFilter(old) {
		addr = old
	} else if f, err := lists.ParseFilter(old); err == nil && f.Src.IsValid() {
		addr = lists.FormatPrefix(f.Src)
	}
	v.Example = "tcp|in|d=22,443,8000_8010|s=" + addr
	s.view(w, r, sess, "listedit", name, "Edit "+old, v, errMsg)
}

func (s *Server) listEditPost(w http.ResponseWriter, r *http.Request, sess *session) {
	name, old := r.PathValue("name"), r.PostFormValue("old")
	ip, comment := strings.TrimSpace(r.PostFormValue("ip")), r.PostFormValue("comment")
	if _, ok := listInfo[name]; !ok || name == "temp" {
		http.NotFound(w, r)
		return
	}
	if err := s.api(r, sess).EditEntry(name, old, ip, comment); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "404 Not Found") { // from the panel, a server not updated yet
			msg = "this server runs an older MDShield without editing; update it first."
		}
		s.listEditView(w, r, sess, name, old, ip, comment, "Not saved: "+msg) // keep what was typed
		return
	}
	s.setFlash(sess, true, "Saved %s.", ip)
	s.back(w, r, "/lists/"+name)
}

// dynConfig reads [dyndns] from the configuration the daemon uses.
func (s *Server) dynConfig(r *http.Request) config.DynDNS {
	def := config.Default().DynDNS
	text, err := s.cl(r).Config()
	if err != nil {
		return def
	}
	c, err := config.Parse([]byte(text))
	if err != nil {
		return def
	}
	return c.DynDNS
}

func (s *Server) dynAdd(w http.ResponseWriter, r *http.Request, sess *session) {
	res, err := s.api(r, sess).DynDNSAdd(strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("comment"))
	back := "/lists/allow"
	if s.dynConfig(r).Ignore {
		back = "/lists/ignore"
	}
	switch {
	case err != nil:
		s.setFlash(sess, false, "%s", err.Error())
	case !res.Added:
		s.setFlash(sess, true, "%s is already on the list.", res.Host.Name)
	case len(res.Host.Addrs) > 0:
		s.setFlash(sess, true, "Added %s (now %s).", res.Host.Name, strings.Join(res.Host.Addrs, ", "))
	default:
		s.setFlash(sess, true, "Added %s; it has no public address right now (%s), it will be looked up again.", res.Host.Name, res.Host.Error)
	}
	s.back(w, r, back)
}

func (s *Server) dynRemove(w http.ResponseWriter, r *http.Request, sess *session) {
	name := r.PostFormValue("name")
	res, err := s.api(r, sess).DynDNSRemove(name)
	back := "/lists/allow"
	if s.dynConfig(r).Ignore {
		back = "/lists/ignore"
	}
	switch {
	case err != nil:
		s.setFlash(sess, false, "%s", err.Error())
	case res.Count == 0:
		s.setFlash(sess, false, "%s was not on the list.", name)
	default:
		s.setFlash(sess, true, "Removed %s.", name)
	}
	s.back(w, r, back)
}

// ---- search ----

type searchView struct {
	Query    string
	Searched bool
	Findings []api.Finding
}

func (s *Server) searchPage(w http.ResponseWriter, r *http.Request, sess *session) {
	q := strings.TrimSpace(r.URL.Query().Get("ip"))
	v := searchView{Query: q}
	var errMsg string
	if q != "" {
		v.Searched = true
		f, err := s.cl(r).Grep(q)
		if err != nil {
			errMsg = err.Error()
			v.Searched = false
		}
		v.Findings = f
	}
	s.view(w, r, sess, "search", "search", "Look up an address", v, errMsg)
}

// ---- rules ----

type rulesView struct {
	Rules   []api.RuleInfo
	Files   []string
	Test    api.RuleTestRequest
	Result  *api.RuleTestResponse
	TestErr string
}

func (s *Server) rulesPage(w http.ResponseWriter, r *http.Request, sess *session) {
	s.showRules(w, r, sess, rulesView{})
}

func (s *Server) showRules(w http.ResponseWriter, r *http.Request, sess *session, v rulesView) {
	var errMsg string
	rs, err := s.cl(r).Rules()
	if err != nil {
		errMsg = err.Error()
	}
	v.Rules = rs
	v.Files, _ = s.cl(r).RuleFiles()
	s.view(w, r, sess, "rules", "rules", "Detection rules", v, errMsg)
}

func (s *Server) rulesTest(w http.ResponseWriter, r *http.Request, sess *session) {
	req := api.RuleTestRequest{Text: r.PostFormValue("text")}
	if p := strings.TrimSpace(r.PostFormValue("pattern")); p != "" {
		req.Pattern = p
	} else {
		req.Rule = r.PostFormValue("rule")
	}
	v := rulesView{Test: req}
	res, err := s.cl(r).TestRule(req)
	if err != nil {
		v.TestErr = err.Error()
	} else {
		v.Result = &res
	}
	s.showRules(w, r, sess, v)
}

type ruleFileView struct {
	Name  string
	Text  string
	IsNew bool
}

const newRuleTemplate = `# Custom detection rules. Every rule needs: name, files and/or journal,
# patterns (with %IP%), threshold, window and ban. See sshd.toml for details.

[[rule]]
name        = "myapp"
description = "MyApp login failures"
files       = ["/var/log/myapp/auth.log"]
patterns    = [
  'login failed for user .* from %IP%$',
]
threshold   = 5
window      = "10m"
ban         = "1h"
enabled     = false
`

func (s *Server) ruleEdit(w http.ResponseWriter, r *http.Request, sess *session) {
	name := r.URL.Query().Get("name")
	if name == "" {
		s.view(w, r, sess, "rulefile", "rules", "New rule file", ruleFileView{Name: "custom.toml", Text: newRuleTemplate, IsNew: true}, "")
		return
	}
	text, err := s.cl(r).RuleFile(name)
	if err != nil {
		s.setFlash(sess, false, "%s", err.Error())
		s.redirect(w, r, "/rules")
		return
	}
	s.view(w, r, sess, "rulefile", "rules", name, ruleFileView{Name: name, Text: text}, "")
}

func (s *Server) ruleSave(w http.ResponseWriter, r *http.Request, sess *session) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	text := strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n")
	if err := s.api(r, sess).SaveRuleFile(name, text); err != nil {
		s.view(w, r, sess, "rulefile", "rules", name, ruleFileView{Name: name, Text: text, IsNew: r.PostFormValue("new") == "1"},
			"Not saved: "+err.Error())
		return
	}
	s.setFlash(sess, true, "Saved %s. The daemon reloaded its rules.", name)
	s.redirect(w, r, "/rules")
}

// ---- configuration ----

type configView struct {
	Text    string
	Checked bool
	// the form editor
	Form    *cfgform.Form
	Base    string // the file the form was built from
	Diff    []history.Line
	Changed []string
	Preview bool
}

// formValues collects the "f.<section>.<key>" fields. A checkbox comes
// after a hidden "false" with the same name, so the last value wins.
func formValues(r *http.Request) map[string]string {
	out := map[string]string{}
	for k, v := range r.PostForm {
		if name, ok := strings.CutPrefix(k, "f."); ok && len(v) > 0 {
			out[name] = v[len(v)-1]
		}
	}
	return out
}

func (s *Server) configPage(w http.ResponseWriter, r *http.Request, sess *session) {
	text, err := s.cl(r).Config()
	if err != nil {
		s.view(w, r, sess, "config", "config", "Configuration", configView{}, err.Error())
		return
	}
	if r.URL.Query().Get("mode") == "text" {
		s.view(w, r, sess, "config", "config", "Configuration", configView{Text: text}, "")
		return
	}
	form, err := cfgform.Build(text)
	if err != nil {
		// a file the form cannot read opens in the text editor
		s.view(w, r, sess, "config", "config", "Configuration", configView{Text: text},
			"The file cannot be shown as a form ("+err.Error()+"). Fix it in the text editor.")
		return
	}
	s.view(w, r, sess, "configform", "config", "Configuration", configView{Form: form, Base: text}, "")
}

// configForm checks the form and shows what would change; saving goes
// through configSave with the resulting text.
func (s *Server) configForm(w http.ResponseWriter, r *http.Request, sess *session) {
	base := strings.ReplaceAll(r.PostFormValue("base"), "\r\n", "\n")
	current, err := s.cl(r).Config()
	if err != nil {
		s.setFlash(sess, false, "%s", err.Error())
		s.redirect(w, r, "/config")
		return
	}
	if base != current {
		s.setFlash(sess, false, "The file changed on the server after this page was opened (by someone else, or from the command line). Your changes were not saved: the form now shows the current file.")
		s.redirect(w, r, "/config")
		return
	}
	submitted := formValues(r)
	if r.PostFormValue("action") == "edit" {
		// back from the preview: the form with the values typed before
		form, _ := cfgform.Build(current)
		form.SetValues(submitted)
		s.view(w, r, sess, "configform", "config", "Configuration", configView{Form: form, Base: current}, "")
		return
	}
	again := func(problems []string, msg string) {
		form, err := cfgform.Build(current)
		if err != nil {
			s.view(w, r, sess, "config", "config", "Configuration", configView{Text: current}, err.Error())
			return
		}
		form.SetValues(submitted)
		form.AttachErrors(problems)
		if n := form.ErrorCount(); n > 0 && msg == "" {
			msg = fmt.Sprintf("%d %s to fix, marked below.", n, plural(n, "setting", "settings"))
		}
		s.view(w, r, sess, "configform", "config", "Configuration", configView{Form: form, Base: current}, msg)
	}
	text, changed, ferrs := cfgform.Apply(current, submitted)
	if len(ferrs) > 0 {
		var p []string
		for _, e := range ferrs {
			p = append(p, e.Name+": "+e.Msg)
		}
		again(p, "")
		return
	}
	if len(changed) == 0 {
		s.setFlash(sess, true, "Nothing changed.")
		s.redirect(w, r, "/config")
		return
	}
	if err := s.cl(r).CheckConfig(text); err != nil {
		again(strings.Split(err.Error(), "\n"), "")
		return
	}
	form, _ := cfgform.Build(current)
	form.SetValues(submitted)
	s.view(w, r, sess, "configform", "config", "Configuration", configView{
		Form: form, Base: current, Text: text, Preview: true, Changed: changed,
		Diff: history.Diff(current, text, 2),
	}, "")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func (s *Server) configSave(w http.ResponseWriter, r *http.Request, sess *session) {
	text := strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n")
	if base, ok := r.PostForm["base"]; ok {
		cur, err := s.cl(r).Config()
		if err == nil && strings.ReplaceAll(base[0], "\r\n", "\n") != cur {
			s.setFlash(sess, false, "The file changed on the server after this page was opened. Nothing was saved: the form now shows the current file.")
			s.redirect(w, r, "/config")
			return
		}
	}
	switch r.PostFormValue("action") {
	case "check":
		if err := s.cl(r).CheckConfig(text); err != nil {
			s.view(w, r, sess, "config", "config", "Configuration", configView{Text: text}, "Problems found:\n"+err.Error())
			return
		}
		p := configView{Text: text, Checked: true}
		s.setFlash(sess, true, "No problems found. The configuration is not saved yet.")
		s.view(w, r, sess, "config", "config", "Configuration", p, "")
	default:
		apply := r.PostFormValue("action") == "apply"
		res, err := s.api(r, sess).SaveConfig(text, apply)
		if err != nil {
			s.view(w, r, sess, "config", "config", "Configuration", configView{Text: text}, "Not saved:\n"+err.Error())
			return
		}
		back := "/config"
		if r.PostFormValue("from") == "text" {
			back = "/config?mode=text"
		}
		switch {
		case apply && res.Testing:
			s.setFlash(sess, true, "Saved and loaded in testing mode. Confirm within the countdown or the previous rules come back.")
			s.redirect(w, r, "/")
			return
		case apply:
			s.setFlash(sess, true, "Saved and loaded.")
		default:
			s.setFlash(sess, true, "Saved. The firewall still runs the previous rules until you reload it.")
		}
		s.redirect(w, r, back)
	}
}

// ---- blocklists and countries ----

func (s *Server) feedsPage(w http.ResponseWriter, r *http.Request, sess *session) {
	f, err := s.cl(r).Feeds()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.view(w, r, sess, "feeds", "feeds", "Blocklists and countries", f, msg)
}

func (s *Server) feedsUpdate(w http.ResponseWriter, r *http.Request, sess *session) {
	if err := s.api(r, sess).UpdateFeeds(); err != nil {
		s.setFlash(sess, false, "%s", err.Error())
	} else {
		s.setFlash(sess, true, "Download started in the background. Reload this page in a minute to see the result.")
	}
	s.redirect(w, r, "/feeds")
}

func (s *Server) blocklistsPage(w http.ResponseWriter, r *http.Request, sess *session) {
	text, err := s.cl(r).Blocklists()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.view(w, r, sess, "blocklists", "feeds", "Edit blocklists", configView{Text: text}, msg)
}

func (s *Server) blocklistsSave(w http.ResponseWriter, r *http.Request, sess *session) {
	text := strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n")
	if err := s.api(r, sess).SaveBlocklists(text); err != nil {
		s.view(w, r, sess, "blocklists", "feeds", "Edit blocklists", configView{Text: text}, "Not saved:\n"+err.Error())
		return
	}
	s.setFlash(sess, true, "Blocklists saved. Disabled lists stopped blocking; newly enabled lists are downloading now.")
	s.redirect(w, r, "/feeds")
}

// ---- activity ----

func (s *Server) activityPage(w http.ResponseWriter, r *http.Request, sess *session) {
	events, err := s.cl(r).Events()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.view(w, r, sess, "activity", "activity", "Activity", events, msg)
}

// ---- firewall actions ----

func (s *Server) firewallAction(w http.ResponseWriter, r *http.Request, sess *session) {
	action := r.PathValue("action")
	res, err := s.api(r, sess).Firewall(action)
	switch {
	case err != nil:
		s.setFlash(sess, false, "%s", err.Error())
	case action == "confirm":
		s.setFlash(sess, true, "Confirmed. The new rules stay in place.")
	case action == "stop":
		s.setFlash(sess, false, "Firewall stopped. The server is not filtered until you start it again.")
	case res.Testing:
		s.setFlash(sess, true, "Reloaded in testing mode. Confirm within the countdown or the previous rules come back.")
	default:
		s.setFlash(sess, true, "Firewall reloaded.")
	}
	s.back(w, r, "/")
}

// ---- history ----

type historyView struct {
	Key      string
	Label    string
	Back     string
	Versions []history.Version
	Selected *api.HistoryVersion
}

func historyLabel(key string) (label, back string) {
	switch {
	case key == "config":
		return "mdshield.toml", "/config"
	case key == "blocklists":
		return "blocklists.toml", "/feeds/edit"
	}
	name := strings.TrimPrefix(key, "rules/")
	return "rules.d/" + name, "/rules/edit?file=" + url.QueryEscape(name)
}

func (s *Server) historyPage(w http.ResponseWriter, r *http.Request, sess *session) {
	key := r.URL.Query().Get("key")
	if !history.ValidKey(key) {
		http.NotFound(w, r)
		return
	}
	label, back := historyLabel(key)
	v := historyView{Key: key, Label: label, Back: back}
	vs, err := s.cl(r).History(key)
	if err != nil {
		s.view(w, r, sess, "history", "config", "History", v, err.Error())
		return
	}
	v.Versions = vs
	if id := r.URL.Query().Get("id"); id != "" {
		hv, err := s.cl(r).HistoryVersion(key, id)
		if err != nil {
			s.view(w, r, sess, "history", "config", "History", v, err.Error())
			return
		}
		v.Selected = &hv
	}
	s.view(w, r, sess, "history", "config", "History: "+label, v, "")
}

func (s *Server) historyRestore(w http.ResponseWriter, r *http.Request, sess *session) {
	key, id := r.PostFormValue("key"), r.PostFormValue("id")
	hv, err := s.cl(r).HistoryVersion(key, id)
	if err != nil {
		s.setFlash(sess, false, "%s", err.Error())
		s.redirect(w, r, "/history?key="+url.QueryEscape(key))
		return
	}
	c := s.api(r, sess)
	label, back := historyLabel(key)
	when := hv.Version.Time.Local().Format("2006-01-02 15:04")
	switch {
	case key == "config":
		res, err := c.SaveConfig(hv.Text, true)
		if err != nil {
			s.setFlash(sess, false, "Not restored: %s", err.Error())
			break
		}
		if res.Testing {
			s.setFlash(sess, true, "Restored the version from %s and loaded it in testing mode. Confirm within the countdown or the previous rules come back.", when)
			s.redirect(w, r, "/")
			return
		}
		s.setFlash(sess, true, "Restored the version from %s and loaded it.", when)
	case key == "blocklists":
		if err := c.SaveBlocklists(hv.Text); err != nil {
			s.setFlash(sess, false, "Not restored: %s", err.Error())
		} else {
			s.setFlash(sess, true, "Restored %s from %s.", label, when)
		}
	default:
		if err := c.SaveRuleFile(strings.TrimPrefix(key, "rules/"), hv.Text); err != nil {
			s.setFlash(sess, false, "Not restored: %s", err.Error())
		} else {
			s.setFlash(sess, true, "Restored %s from %s.", label, when)
		}
	}
	s.redirect(w, r, back)
}

func (s *Server) updateAction(w http.ResponseWriter, r *http.Request, sess *session) {
	action := r.PathValue("action")
	if action == "channel" {
		ch := r.PostFormValue("channel")
		if _, err := s.api(r, sess).SetUpdateChannel(ch); err != nil {
			s.setFlash(sess, false, "%s", err.Error())
		} else if ch == "testing" {
			s.setFlash(sess, true, "This server now takes test versions too. Looking for one; reload this page in a few seconds.")
		} else {
			s.setFlash(sess, true, "This server takes final versions only from now on.")
		}
		s.redirect(w, r, "/")
		return
	}
	if action != "check" && action != "install" {
		http.NotFound(w, r)
		return
	}
	if _, err := s.api(r, sess).UpdateAction(action); err != nil {
		s.setFlash(sess, false, "%s", err.Error())
	} else if action == "check" {
		s.setFlash(sess, true, "Looking for a new version. Reload this page in a few seconds.")
	} else {
		s.setFlash(sess, true, "Update started. The daemon restarts in a minute or two; reload this page to see the new version.")
	}
	s.redirect(w, r, "/")
}
