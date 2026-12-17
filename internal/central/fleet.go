package central

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Notes are the reasons a server needs attention, shortest first; none
// for a protected server that is up to date. Bans are not a reason: a
// public server always has some.
func (n nodeRow) Notes() []string {
	var out []string
	if n.StateName != "ok" {
		out = append(out, stateLabel(n.StateName))
	}
	if st := n.Status; st != nil {
		if len(st.Conflicts) > 0 {
			out = append(out, "Another firewall is active")
		}
		if u := st.Update; u != nil && u.Available != "" && !u.Running {
			out = append(out, "Update to "+u.Available)
		}
		if st.RBL != nil && len(st.RBL.Listed) > 0 {
			out = append(out, "Listed on "+st.RBL.Listed[0].List)
		}
		if st.LoadLevel > 0 && st.Load[1] >= st.LoadLevel {
			out = append(out, fmt.Sprintf("High load (%.1f)", st.Load[1]))
		}
	}
	return out
}

// Attention says whether the server needs a look.
func (n nodeRow) Attention() bool { return len(n.Notes()) > 0 }

// Tone is the color class of the server's tile and dot: its state, but
// st-off when another firewall runs, st-note for an update only.
func (n nodeRow) Tone() string {
	if st := n.Status; st != nil && (len(st.Conflicts) > 0 || (st.RBL != nil && len(st.RBL.Listed) > 0)) {
		return "st-off"
	}
	if n.StateName == "ok" && n.Attention() {
		return "st-note"
	}
	return "st-" + n.StateName
}

// rank orders servers in a group: the worst state first, then by name.
func (n nodeRow) rank() int {
	r := map[string]int{"off": 0, "offline": 1, "unknown": 2, "testing": 3, "ok": 4}[n.StateName]
	if n.Status != nil && len(n.Status.Conflicts) > 0 && r > 1 {
		return 1
	}
	if r == 4 && n.Attention() {
		r = 3
	}
	return r
}

// rowGroup is one group of servers, for the rail and the server table.
type rowGroup struct {
	Name      string
	Rows      []nodeRow
	Attention int    // servers needing a look
	Tone      string // dot color of the worst of them
}

// byGroup sorts servers into their groups (by name; the default group
// last) and, within a group, the ones needing attention first.
func byGroup(rows []nodeRow) []rowGroup {
	idx := map[string]int{}
	var out []rowGroup
	for _, r := range rows {
		g := r.Group
		if g == "" {
			g = DefaultGroup
		}
		i, ok := idx[g]
		if !ok {
			i = len(out)
			idx[g] = i
			out = append(out, rowGroup{Name: g})
		}
		out[i].Rows = append(out[i].Rows, r)
		if r.Attention() {
			out[i].Attention++
			if t := r.Tone(); out[i].Tone == "" || t == "st-off" || (t != "st-note" && out[i].Tone == "st-note") {
				out[i].Tone = t
			}
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if (out[a].Name == DefaultGroup) != (out[b].Name == DefaultGroup) {
			return out[b].Name == DefaultGroup
		}
		return natLess(out[a].Name, out[b].Name)
	})
	for _, g := range out {
		sort.SliceStable(g.Rows, func(a, b int) bool {
			if ra, rb := g.Rows[a].rank(), g.Rows[b].rank(); ra != rb {
				return ra < rb
			}
			return natLess(g.Rows[a].Name, g.Rows[b].Name)
		})
	}
	return out
}

// RankNum is the state order for sorting the server table.
func (n nodeRow) RankNum() int { return n.rank() }

// SeenAgo is the seconds since the server was last seen, for sorting.
func (n nodeRow) SeenAgo() int64 { return int64(time.Since(n.LastSeen).Seconds()) }

// natLess compares names with their numbers by value, case ignored:
// srv2 before srv10.
func natLess(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	for a != "" && b != "" {
		da, db := digits(a), digits(b)
		if da > 0 && db > 0 {
			na, nb := strings.TrimLeft(a[:da], "0"), strings.TrimLeft(b[:db], "0")
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			a, b = a[da:], b[db:]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func digits(s string) int {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}

// nodeGroup is servers of one group, for the choices of a select.
type nodeGroup struct {
	Name string
	Rows []Node
}

// nodeGroups sorts servers into their groups like byGroup, by name only.
func nodeGroups(ns []Node) []nodeGroup {
	rows := make([]nodeRow, len(ns))
	for i, n := range ns {
		rows[i] = nodeRow{Node: n, StateName: "ok"}
	}
	var out []nodeGroup
	for _, g := range byGroup(rows) {
		ng := nodeGroup{Name: g.Name}
		for _, r := range g.Rows {
			ng.Rows = append(ng.Rows, r.Node)
		}
		sort.SliceStable(ng.Rows, func(a, b int) bool { return natLess(ng.Rows[a].Name, ng.Rows[b].Name) })
		out = append(out, ng)
	}
	return out
}
