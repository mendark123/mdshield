package central

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/feeds"
	"github.com/mendark123/mdshield/internal/update"
)

func fleetNode(id, name, group string, active bool, seen time.Time) *Node {
	st := &api.StatusResponse{}
	st.Active = active
	return &Node{ID: id, Name: name, Hostname: name, Group: group, LastSeen: seen, Version: "0.5.7", Status: st}
}

func TestByGroup(t *testing.T) {
	now := time.Now()
	upd := fleetNode("c", "c.example", "web", true, now)
	upd.Status.Update = &update.Info{Available: "0.5.8"}
	rows := []nodeRow{
		{Node: *fleetNode("a", "b.example", "web", true, now), StateName: "ok"},
		{Node: *fleetNode("b", "a.example", "web", true, now), StateName: "ok"},
		{Node: *upd, StateName: "ok"},
		{Node: *fleetNode("d", "z.example", "", false, now), StateName: "off"},
		{Node: *fleetNode("e", "m.example", "db", true, now), StateName: "ok"},
	}
	g := byGroup(rows)
	var names []string
	for _, x := range g {
		var rs []string
		for _, r := range x.Rows {
			rs = append(rs, r.Name)
		}
		names = append(names, fmt.Sprintf("%s(%d):%s", x.Name, x.Attention, strings.Join(rs, ",")))
	}
	want := "db(0):m.example web(1):c.example,a.example,b.example default(1):z.example"
	if got := strings.Join(names, " "); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if n := rows[2].Notes(); len(n) != 1 || n[0] != "Update to 0.5.8" {
		t.Fatalf("notes: %v", n)
	}
}

// TestServeForLook serves a panel with many servers for a look in a browser:
// MDSHIELD_LOOK=1 go test ./internal/central -run ServeForLook -v
func TestServeForLook(t *testing.T) {
	if os.Getenv("MDSHIELD_LOOK") == "" {
		t.Skip("set MDSHIELD_LOOK=1")
	}
	s, web, _ := setupPanel(t)
	st := s.hub.Store
	now := time.Now()
	for _, g := range []string{"HostAR", "Mendark", "Clients-Webuzo"} {
		st.PutGroup(Group{Name: g})
	}
	st.AddShared(SharedEntry{List: "allow", IP: "192.168.90.0/24", Scope: "HostAR", Comment: "Wireguard-VPN", By: "admin"})
	var lists []SharedBlocklist
	for _, l := range []string{"abuseipdb", "blocklist-de", "spamhaus-drop", "ucpl1"} {
		b, err := st.SaveBlocklist(SharedBlocklist{Name: l, URL: "https://example.com/" + l, Interval: "6h", Enabled: true, Source: "direct", Assign: Assign{Targets: []Target{{}}}})
		if err != nil {
			t.Fatal(err)
		}
		lists = append(lists, b)
	}
	lists[3].Assign.Exclude = []string{"n12"}
	st.SaveBlocklist(lists[3])
	st.mu.Lock()
	for i := 0; i < 34; i++ {
		group := []string{"HostAR", "Mendark", "Clients-Webuzo", "default"}[i%4]
		n := fleetNode(fmt.Sprintf("n%02d", i), fmt.Sprintf("srv%d.hostar.ro", i+1), group, true, now)
		n.Status.BansLast24h = (i * 7) % 23
		switch i {
		case 3:
			n.Name, n.Hostname = "fw-central.hostar.lan", "fw-central.hostar.lan"
		case 5:
			n.Status.Active = false
		case 9:
			n.LastSeen = now.Add(-3 * time.Hour)
		case 14:
			n.Status.Conflicts = []string{"firewalld"}
		case 20:
			n.Status.Update = &update.Info{Available: "0.5.8"}
		}
		st.nodes[n.ID] = n
	}
	st.mu.Unlock()
	for _, n := range st.Nodes() {
		b := st.BundleFor(n)
		shv := st.SharedFor(n.Group).Version
		st.mu.Lock()
		p := st.nodes[n.ID]
		p.Bundle, p.BundleOK = b.Version, true
		p.Shared = shv
		for j, l := range lists {
			fs := feeds.Status{Name: l.Name, Kind: "blocklist", Enabled: true, LastSuccess: now, Entries: []int{10234, 26011, 1757, 108400}[j]}
			if n.ID == "n02" && j == 1 {
				fs.LastSuccess, fs.Error = time.Time{}, "HTTP 503"
			}
			p.Status.Blocklists = append(p.Status.Blocklists, fs)
		}
		if n.ID == "n06" {
			p.Bundle, p.BundleError = "old", "blocklist ucpl1: bad format"
		}
		st.mu.Unlock()
	}
	fmt.Println("LOOK", web)
	time.Sleep(10 * time.Minute)
}

func TestNatLess(t *testing.T) {
	for _, c := range [][2]string{{"srv2", "srv10"}, {"a", "b"}, {"srv3.x", "srv03.y"}, {"web", "web1"}, {"Srv1", "srv2"}} {
		if !natLess(c[0], c[1]) || natLess(c[1], c[0]) {
			t.Errorf("%s < %s", c[0], c[1])
		}
	}
}
