package central

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/feeds"
	"github.com/mendark123/mdshield/internal/webauth"
)

// ---- the overview: blocklists x servers ----

// blCell is one blocklist on one server.
type blCell struct {
	Node  string // server id
	State string // on, waiting, failed, off, none, offline, refused, old, readonly
	Short string // what the cell shows
	Title string // the detail, on hover and for screen readers
	Can   bool   // the list is assigned here: the cell toggles the exclusion
	Excl  bool
}

// blList is one blocklist: a column of the table.
type blList struct {
	List  SharedBlocklist
	Where string // "all servers", "group web, server mail1"
	Panel blCell // the panel's own download
}

// blSrv is one server: a row, with a cell per blocklist.
type blSrv struct {
	nodeRow
	Cells   []blCell
	Problem bool // a list failed, was refused or needs an update here
}

// blSum is one blocklist over a group of servers.
type blSum struct {
	On, Total int
	State     string // the worst state in the group ("on" when all are)
	Label     string // that state in words, when not all are on
}

// blSrvGroup is a group of servers: a header row with the sums, then
// the servers (folded by default when nothing needs a look).
type blSrvGroup struct {
	Name     string
	Servers  []blSrv
	Sums     []blSum
	Problems int
	Folded   bool
}

type blocklistsData struct {
	Lists    []blList
	Groups   []blSrvGroup
	Many     bool // more than one group: show the group rows
	Problems int  // servers with a problem
	Servers  int
	Online   []Node // for the import
}

// problem states: something on the server is not as the panel wants it
var blProblem = map[string]bool{"failed": true, "refused": true, "readonly": true, "old": true}

// blRank orders cell states for a group's sum, worst first.
var blRank = map[string]int{"failed": 0, "refused": 1, "readonly": 1, "old": 2, "offline": 3, "waiting": 4, "off": 5, "on": 6}

var blLabel = map[string]string{"failed": "failed", "refused": "refused", "readonly": "refused", "old": "update", "offline": "waiting", "waiting": "waiting", "off": "off"}

// nodesByGroup orders servers by group, then name.
func nodesByGroup(ns []Node) []Node {
	sort.SliceStable(ns, func(i, j int) bool {
		if ns[i].Group != ns[j].Group {
			return ns[i].Group < ns[j].Group
		}
		return strings.ToLower(ns[i].Name) < strings.ToLower(ns[j].Name)
	})
	return ns
}

// where describes the targets for people.
func (s *Server) where(a Assign) string {
	if len(a.Targets) == 0 {
		return "not assigned"
	}
	var parts []string
	for _, t := range a.Targets {
		switch {
		case t.Node != "":
			name := t.Node
			if n, ok := s.hub.Store.Node(t.Node); ok {
				name = n.Name
			}
			parts = append(parts, "server "+name)
		case t.Group != "":
			parts = append(parts, "group "+t.Group)
		default:
			parts = append(parts, "all servers")
		}
	}
	out := strings.Join(parts, ", ")
	if n := len(a.Exclude); n > 0 {
		out += fmt.Sprintf(" (except %d)", n)
	}
	return out
}

func short(n int) string {
	switch {
	case n >= 1000000:
		return strconv.FormatFloat(float64(n)/1e6, 'f', 1, 64) + "M"
	case n >= 10000:
		return strconv.Itoa(n/1000) + "k"
	}
	return strconv.Itoa(n)
}

// cell works out the state of one blocklist on one server.
func (s *Server) cell(b SharedBlocklist, n Node) blCell {
	c := blCell{Node: n.ID}
	how := b.Assign.For(n)
	c.Can, c.Excl = how != "", how == "excluded"
	switch {
	case how == "":
		c.State, c.Short, c.Title = "none", "", "Not assigned to "+n.Name
		return c
	case how == "excluded":
		c.State, c.Short, c.Title = "off", "off", "Turned off on "+n.Name+" (also a local list of the same name)"
	case !b.Enabled:
		c.State, c.Short, c.Title = "off", "off", "The list is turned off in the panel"
	}
	if !n.BundleOK {
		c.State, c.Short, c.Title = "old", "update", n.Name+" runs an MDShield version without blocklists from the panel: update it"
		return c
	}
	want := s.hub.Store.BundleFor(n).Version
	if n.Bundle != want {
		switch {
		case n.Policy.ReadOnly:
			c.State, c.Short, c.Title = "readonly", "refused", n.Name+" is view only for the panel ([central] read_only = true)"
		case n.BundleError != "":
			c.State, c.Short, c.Title = "refused", "refused", n.Name+" refused the change: "+n.BundleError
		case !n.Online():
			c.State, c.Short, c.Title = "offline", "waiting", n.Name+" is offline; it gets the change when it reconnects"
		default:
			c.State, c.Short, c.Title = "waiting", "…", "Sending to "+n.Name
		}
		return c
	}
	if c.State == "off" {
		return c
	}
	var st *feeds.Status
	if n.Status != nil {
		for i := range n.Status.Blocklists {
			if n.Status.Blocklists[i].Name == b.Name {
				st = &n.Status.Blocklists[i]
			}
		}
	}
	switch {
	case st == nil:
		c.State, c.Short, c.Title = "waiting", "…", "Waiting for the state from "+n.Name
	case st.Error != "" && st.LastSuccess.IsZero():
		c.State, c.Short, c.Title = "failed", "failed", "Download failed on "+n.Name+": "+st.Error
	case st.Error != "":
		c.State, c.Short = "failed", short(st.Entries)
		c.Title = fmt.Sprintf("%s: %d addresses from %s; the last download failed: %s", n.Name, st.Entries, st.LastSuccess.Local().Format("2006-01-02 15:04"), st.Error)
	case st.LastSuccess.IsZero():
		c.State, c.Short, c.Title = "waiting", "…", "Downloading on "+n.Name
	default:
		c.State, c.Short = "on", short(st.Entries)
		c.Title = fmt.Sprintf("%s: %d addresses, updated %s", n.Name, st.Entries, st.LastSuccess.Local().Format("2006-01-02 15:04"))
		switch {
		case st.Via == "panel":
			c.Title += ", from the panel's copy"
		case st.Via == "direct" && b.panelSource() && st.Error != "":
			c.State = "failed"
			c.Title += ", downloaded by the server itself because the panel's copy was not available: " + st.Error
		case st.Via == "direct" && b.panelSource():
			c.Title += ", downloaded by the server itself (it takes the panel's copy at the next check)"
		}
	}
	if !n.Online() && c.State == "on" {
		c.Title += " (server offline: last known state)"
	}
	return c
}

func (s *Server) blocklistsPage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	var d blocklistsData
	shared := s.hub.Store.SharedBlocklists()
	for _, b := range shared {
		d.Lists = append(d.Lists, blList{List: b, Where: s.where(b.Assign), Panel: s.panelCell(b)})
	}
	rows, _ := s.rows()
	for _, g := range byGroup(rows) {
		sg := blSrvGroup{Name: g.Name, Sums: make([]blSum, len(shared))}
		for i := range sg.Sums {
			sg.Sums[i].State = "none"
		}
		for _, n := range g.Rows {
			if n.Online() {
				d.Online = append(d.Online, n.Node)
			}
			srv := blSrv{nodeRow: n}
			for i, b := range shared {
				c := s.cell(b, n.Node)
				srv.Cells = append(srv.Cells, c)
				srv.Problem = srv.Problem || blProblem[c.State]
				sum := &sg.Sums[i]
				if c.State == "none" {
					continue
				}
				sum.Total++
				if c.State == "on" {
					sum.On++
				}
				if r, ok := blRank[c.State]; ok && (sum.State == "none" || r < blRank[sum.State]) {
					sum.State = c.State
				}
			}
			if srv.Problem {
				sg.Problems++
			}
			sg.Servers = append(sg.Servers, srv)
		}
		for i := range sg.Sums {
			sg.Sums[i].Label = blLabel[sg.Sums[i].State]
		}
		d.Problems += sg.Problems
		d.Servers += len(sg.Servers)
		d.Groups = append(d.Groups, sg)
	}
	d.Many = len(d.Groups) > 1
	for i := range d.Groups {
		d.Groups[i].Folded = d.Many && d.Groups[i].Problems == 0
	}
	s.view(w, sess, "blocklists", "blocklists", "Blocklists", d, "")
}

// blocklistToggle turns a list off or on again on one server (the cell).
func (s *Server) blocklistToggle(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	back := "/blocklists"
	b, ok := s.hub.Store.SharedBlocklist(r.PostFormValue("id"))
	n, ok2 := s.hub.Store.Node(r.PostFormValue("node"))
	if !ok || !ok2 {
		s.flash(sess, false, "That blocklist or server no longer exists.")
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	verb := ""
	switch b.Assign.For(n) {
	case "on":
		b.Assign.Exclude = append(b.Assign.Exclude, n.ID)
		verb = "turned off"
	case "excluded":
		b.Assign.Exclude = slices.DeleteFunc(b.Assign.Exclude, func(id string) bool { return id == n.ID })
		verb = "turned on again"
	default:
		s.flash(sess, false, "%s is not assigned to %s.", b.Name, n.Name)
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	b.By = sess.User
	if _, err := s.hub.Store.SaveBlocklist(b); err != nil {
		s.flash(sess, false, "%s", err.Error())
	} else {
		s.hub.Log("INFO", "blocklist changed", map[string]string{"user": sess.User, "blocklist": b.Name, "server": n.Name, "change": verb})
		s.flash(sess, true, "%s %s on %s.", b.Name, verb, n.Name)
		s.hub.Wake(n.ID)
		s.hub.Feeds.Trigger()
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// panelCell is the panel's own download of a list.
func (s *Server) panelCell(b SharedBlocklist) blCell {
	if !b.panelSource() {
		return blCell{State: "none", Short: "direct", Title: "Every server downloads this list itself"}
	}
	st, ok := s.hub.Feeds.StatusOf(b.Name)
	switch {
	case !b.Enabled || len(b.Assign.Targets) == 0:
		return blCell{State: "none", Short: "", Title: "Not downloaded: the list is off or not assigned"}
	case !ok || (st.LastSuccess.IsZero() && st.Error == ""):
		return blCell{State: "waiting", Short: "…", Title: "The panel is downloading it"}
	case st.Error != "" && st.LastSuccess.IsZero():
		return blCell{State: "failed", Short: "failed", Title: "The panel's download failed: " + st.Error}
	case st.Error != "":
		return blCell{State: "failed", Short: short(st.Entries), Title: fmt.Sprintf("%d addresses from %s; the last download failed: %s",
			st.Entries, st.LastSuccess.Local().Format("2006-01-02 15:04"), st.Error)}
	}
	return blCell{State: "on", Short: short(st.Entries), Title: fmt.Sprintf("Downloaded by the panel %s: %d addresses (%d private ones left out)",
		st.LastSuccess.Local().Format("2006-01-02 15:04"), st.Entries, st.Skipped)}
}

// ---- adding and editing one blocklist ----

type targetRow struct {
	Value string // "g:<group>" or "n:<id>" or "all"
	Label string
}

type blEditData struct {
	List     SharedBlocklist
	New      bool
	Targets  []targetRow
	Excluded []targetRow
	Groups   []Group
	Nodes    []Node   // all servers, by group
	Assigned []Node   // servers the targets cover: they can be excluded
	Problems []string // why it was not saved
}

func targetValue(t Target) string {
	switch {
	case t.Node != "":
		return "n:" + t.Node
	case t.Group != "":
		return "g:" + t.Group
	}
	return "all"
}

func parseTarget(v string) (Target, bool) {
	switch {
	case v == "all":
		return Target{}, true
	case strings.HasPrefix(v, "g:") && len(v) > 2:
		return Target{Group: v[2:]}, true
	case strings.HasPrefix(v, "n:") && len(v) > 2:
		return Target{Node: v[2:]}, true
	}
	return Target{}, false
}

func (s *Server) editData(b SharedBlocklist, isNew bool) blEditData {
	d := blEditData{List: b, New: isNew, Groups: s.hub.Store.Groups(), Nodes: nodesByGroup(s.hub.Store.Nodes())}
	for _, t := range b.Assign.Targets {
		label := s.where(Assign{Targets: []Target{t}})
		if t.Node != "" {
			if n, ok := s.hub.Store.Node(t.Node); ok {
				label = "server " + n.Name + " (group " + n.Group + ")"
			}
		}
		d.Targets = append(d.Targets, targetRow{targetValue(t), label})
	}
	for _, id := range b.Assign.Exclude {
		label := id
		if n, ok := s.hub.Store.Node(id); ok {
			label = n.Name
		}
		d.Excluded = append(d.Excluded, targetRow{id, label})
	}
	for _, n := range d.Nodes {
		if b.Assign.For(n) == "on" {
			d.Assigned = append(d.Assigned, n)
		}
	}
	return d
}

func (s *Server) blocklistNew(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	b := SharedBlocklist{Enabled: true, Interval: "24h", Format: "auto", Source: "panel", Assign: Assign{Targets: []Target{{}}}}
	s.view(w, sess, "blocklist", "blocklists", "New blocklist", s.editData(b, true), "")
}

func (s *Server) blocklistEdit(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	b, ok := s.hub.Store.SharedBlocklist(r.PathValue("id"))
	if !ok {
		s.flash(sess, false, "That blocklist no longer exists.")
		http.Redirect(w, r, "/blocklists", http.StatusSeeOther)
		return
	}
	s.view(w, sess, "blocklist", "blocklists", b.Name, s.editData(b, false), "")
}

// blocklistPost handles the edit form: adding and removing targets and
// exclusions re-shows the form; nothing is stored until Save.
func (s *Server) blocklistPost(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	r.ParseForm()
	b := SharedBlocklist{ID: r.PostFormValue("id"), Name: r.PostFormValue("name"), URL: r.PostFormValue("url"),
		Format: r.PostFormValue("format"), Interval: strings.TrimSpace(r.PostFormValue("interval")),
		Comment: r.PostFormValue("comment"), Enabled: r.PostFormValue("enabled") == "on", By: sess.User,
		Source: r.PostFormValue("source")}
	isNew := b.ID == ""
	var problems []string
	if v := strings.TrimSpace(r.PostFormValue("max_entries")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			problems = append(problems, "Max entries: a whole number.")
		}
		b.MaxEntries = n
	}
	for _, v := range r.PostForm["t"] {
		if t, ok := parseTarget(v); ok {
			b.Assign.Targets = append(b.Assign.Targets, t)
		}
	}
	b.Assign.Exclude = r.PostForm["x"]
	op := r.PostFormValue("op")
	switch {
	case op == "add_target":
		if t, ok := s.pickedTarget(r); ok {
			b.Assign.Targets = append(b.Assign.Targets, t)
		}
	case strings.HasPrefix(op, "del_target:"):
		i, _ := strconv.Atoi(strings.TrimPrefix(op, "del_target:"))
		if i >= 0 && i < len(b.Assign.Targets) {
			b.Assign.Targets = slices.Delete(b.Assign.Targets, i, i+1)
		}
	case op == "exclude":
		if id := r.PostFormValue("exclude_node"); id != "" {
			b.Assign.Exclude = append(b.Assign.Exclude, id)
		}
	case strings.HasPrefix(op, "include:"):
		id := strings.TrimPrefix(op, "include:")
		b.Assign.Exclude = slices.DeleteFunc(b.Assign.Exclude, func(x string) bool { return x == id })
	case op == "delete" && !isNew:
		if old, err := s.hub.Store.DeleteBlocklist(b.ID); err != nil {
			s.flash(sess, false, "%s", err.Error())
		} else {
			s.hub.Log("INFO", "blocklist deleted", map[string]string{"user": sess.User, "blocklist": old.Name})
			s.flash(sess, true, "%s deleted. The servers stop using it within seconds (a local list of the same name applies again there).", old.Name)
			s.hub.WakeAll()
		}
		http.Redirect(w, r, "/blocklists", http.StatusSeeOther)
		return
	case op == "save":
		if len(problems) == 0 {
			saved, err := s.hub.Store.SaveBlocklist(b)
			if err == nil {
				s.hub.Log("INFO", "blocklist saved", map[string]string{"user": sess.User, "blocklist": saved.Name, "applies_to": s.where(saved.Assign)})
				if saved.panelSource() {
					s.flash(sess, true, "%s saved. The panel downloads it now and hands it to the servers.", saved.Name)
				} else {
					s.flash(sess, true, "%s saved. Online servers get it within seconds and download it themselves.", saved.Name)
				}
				s.hub.WakeAll()
				s.hub.Feeds.Trigger()
				http.Redirect(w, r, "/blocklists", http.StatusSeeOther)
				return
			}
			problems = append(problems, strings.Split(err.Error(), "\n")...)
		}
	}
	b.Assign.normalize()
	d := s.editData(b, isNew)
	d.Problems = problems
	msg := ""
	if len(problems) > 0 {
		msg = "Not saved:\n" + strings.Join(problems, "\n")
	}
	s.view(w, sess, "blocklist", "blocklists", "Blocklist", d, msg)
}

// pickedTarget reads the two drop-downs: a group (or all servers), then a
// server of it (or every server of it).
func (s *Server) pickedTarget(r *http.Request) (Target, bool) {
	if node := r.PostFormValue("pick_node"); node != "" {
		if _, ok := s.hub.Store.Node(node); ok {
			return Target{Node: node}, true
		}
		return Target{}, false
	}
	return parseTarget(r.PostFormValue("pick_scope"))
}

// ---- importing a server's own blocklists ----

type importRow struct {
	config.Blocklist
	Exists bool // a panel list has this name or URL already
}

type importData struct {
	Node   Node
	Rows   []importRow
	Groups []Group
	Nodes  []Node
}

func (s *Server) blocklistImport(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	id := r.URL.Query().Get("node")
	if r.Method == http.MethodPost {
		id = r.PostFormValue("node")
	}
	n, ok := s.hub.Store.Node(id)
	if !ok {
		s.flash(sess, false, "Choose a server.")
		http.Redirect(w, r, "/blocklists", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	status, body, err := s.hub.Call(ctx, n.ID, "GET", "/v1/blocklists", nil, sess.User)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("%s answered %d", n.Name, status)
	}
	var text api.TextResponse
	if err == nil {
		err = json.Unmarshal(body, &text)
	}
	var local []config.Blocklist
	if err == nil {
		local, err = config.ParseBlocklists([]byte(text.Text))
	}
	if err != nil {
		s.flash(sess, false, "Reading the blocklists of %s failed: %s", n.Name, err.Error())
		http.Redirect(w, r, "/blocklists", http.StatusSeeOther)
		return
	}
	have := s.hub.Store.SharedBlocklists()
	exists := func(b config.Blocklist) bool {
		return slices.ContainsFunc(have, func(x SharedBlocklist) bool { return x.Name == b.Name || x.URL == b.URL })
	}
	if r.Method != http.MethodPost {
		d := importData{Node: n, Groups: s.hub.Store.Groups(), Nodes: nodesByGroup(s.hub.Store.Nodes())}
		for _, b := range local {
			d.Rows = append(d.Rows, importRow{b, exists(b)})
		}
		s.view(w, sess, "blimport", "blocklists", "Import blocklists", d, "")
		return
	}
	target, ok := s.pickedTarget(r)
	if !ok {
		target = Target{}
	}
	chosen := r.PostForm["name"]
	var added, skipped []string
	for _, b := range local {
		if !slices.Contains(chosen, b.Name) {
			continue
		}
		if exists(b) {
			skipped = append(skipped, b.Name)
			continue
		}
		sb := SharedBlocklist{Name: b.Name, URL: b.URL, Format: b.Format, Interval: b.Interval.String(),
			Enabled: b.IsEnabled(), Assign: Assign{Targets: []Target{target}}, By: sess.User, Source: "panel",
			Comment: "imported from " + n.Name}
		if b.MaxEntries != 200000 {
			sb.MaxEntries = b.MaxEntries
		}
		if _, err := s.hub.Store.SaveBlocklist(sb); err != nil {
			skipped = append(skipped, b.Name+" ("+err.Error()+")")
			continue
		}
		added = append(added, b.Name)
	}
	if len(added) > 0 {
		s.hub.Log("INFO", "blocklists imported", map[string]string{"user": sess.User, "from": n.Name, "lists": strings.Join(added, ", "), "applies_to": s.where(Assign{Targets: []Target{target}})})
		s.hub.WakeAll()
		s.hub.Feeds.Trigger()
	}
	msg := fmt.Sprintf("Imported %d from %s.", len(added), n.Name)
	if len(skipped) > 0 {
		msg += " Skipped (already in the panel): " + strings.Join(skipped, ", ") + "."
	}
	s.flash(sess, len(added) > 0 || len(skipped) == 0, "%s", msg)
	http.Redirect(w, r, "/blocklists", http.StatusSeeOther)
}
