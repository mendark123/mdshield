package nft

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/lists"
)

func fullInput() Input {
	c := config.Default()
	c.Ports.TCPIn = []string{"22", "80", "30000:35000"}
	c.Ports.UDPIn = []string{"53"}
	c.Ports.EgressFiltering = true
	c.General.LogDropped = true
	c.Protection.SYNFlood = true
	c.Protection.ConnLimit = []config.ConnLimit{{Port: 22, Limit: 5}}
	c.Protection.PortFlood = []config.PortFlood{{Port: 22, Proto: "tcp", Rate: "5/minute", Burst: 5}}
	c.Protection.SMTPBlock = true
	c.Docker.RestrictPublished = true
	c.Countries.AllowOnly = []string{"RO"}
	c.Countries.AllowOnlyPorts = []string{"22"}
	c.Knock = []config.Knock{{Port: 2222, Sequence: []int{7001, 7002, 7003}}}
	c.Docker.PublishedTCP = []string{"8080", "3000-3010"}
	return Input{
		Docker:    true,
		Cfg:       c,
		Allow:     []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("2001:db8::/32")},
		Deny:      []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("198.51.100.7/32")},
		TempDeny:  []Timed{{netip.MustParsePrefix("203.0.113.5/32"), time.Hour}, {netip.MustParsePrefix("203.0.113.6/32"), 0}},
		TempAllow: []Timed{{netip.MustParsePrefix("2001:db8::1/128"), time.Minute}},
		TempPortDeny: []TimedPorts{{netip.MustParsePrefix("203.0.113.9/32"), []int{143, 993}, time.Hour},
			{netip.MustParsePrefix("2001:db8::9/128"), []int{22}, time.Minute}},
		SMTPUIDs:     []uint32{0, 89},
		Blocklist:    []netip.Prefix{netip.MustParsePrefix("45.12.0.0/16"), netip.MustParsePrefix("45.12.4.0/24"), netip.MustParsePrefix("2a06:e480::/29")},
		CCDeny:       []netip.Prefix{netip.MustParsePrefix("5.2.0.0/24")},
		CCAllow:      []netip.Prefix{netip.MustParsePrefix("2.16.0.0/16"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("2a02:2f00::/28")},
		AllowOnly:    true,
		AllowFilters: mustFilters("tcp|in|d=8080|s=192.0.2.50", "tcp|out|d=80|u=48", "udp|in|d=161|s=2001:db8::/48"),
		DenyFilters:  mustFilters("tcp|in|d=25|s=198.51.100.0/24", "tcp|out|d=6667|d=192.0.2.66"),
	}
}

func mustFilters(ss ...string) []lists.Filter {
	var out []lists.Filter
	for _, s := range ss {
		f, err := lists.ParseFilter(s)
		if err != nil {
			panic(err)
		}
		out = append(out, f)
	}
	return out
}

func TestRender(t *testing.T) {
	out, err := Render(fullInput())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table inet mdshield {",
		"elements = { 192.0.2.10 }",
		"elements = { 2001:db8::/32 }",
		"203.0.113.5 timeout 3600s",
		"tcp dport { 22, 80, 30000-35000 } ct state new accept",
		"udp dport { 53 } accept",
		"ct count over 5",
		"limit rate over 5/minute burst 5 packets",
		"meta skuid != { 0, 89 }",
		"policy drop;",
		`ip saddr 192.0.2.50 ct status dnat meta l4proto tcp ct original proto-dst { 8080 } accept comment "allow filter tcp|in|d=8080|s=192.0.2.50"`,
		`ip saddr 198.51.100.0/24 ct status dnat meta l4proto tcp ct original proto-dst { 25 } counter drop comment "deny filter tcp|in|d=25|s=198.51.100.0/24"`,
		`ip6 saddr 2001:db8::/48 ct status dnat meta l4proto udp ct original proto-dst { 161 } accept`,
		`ip saddr 192.0.2.50 tcp dport { 8080 } accept comment "allow filter tcp|in|d=8080|s=192.0.2.50"`,
		`tcp dport { 80 } meta skuid 48 accept`,
		`ip saddr 198.51.100.0/24 tcp dport { 25 } counter drop comment "deny filter`,
		`ip daddr 192.0.2.66 tcp dport { 6667 } counter reject`,
		`tcp dport 7001 add @knock_tcp2222_s1_4 { ip saddr } counter drop`,
		`tcp dport 7002 ip saddr @knock_tcp2222_s1_4 add @knock_tcp2222_s2_4 { ip saddr } counter drop`,
		`tcp dport 2222 ct state new ip saddr @knock_tcp2222_s3_4 counter accept`,
		"chain forward {",
		`ip saddr @blocklist4 counter drop comment "blocklists"`,
		"meta l4proto { tcp, udp } th dport { 22 } ct state new ip saddr != @ccallow4 counter drop",
		"ip daddr @deny4 counter drop",
		`iifname "br-*" accept`,
		"ct status dnat meta l4proto tcp ct original proto-dst { 3000-3010, 8080 } accept",
		"ct status dnat counter drop",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	in2 := fullInput()
	in2.AllowOnly = false
	if o2, _ := Render(in2); strings.Contains(o2, "!= @ccallow4") {
		t.Error("allow_only rule rendered although AllowOnly is false")
	}
	if strings.Contains(out, "203.0.113.6") {
		t.Error("expired temp entry must not be rendered")
	}
}

// TestRenderLoadsInKernel applies the ruleset for real inside a throwaway
// network namespace. Requires root and unshare; skipped otherwise.
func TestRenderNoDocker(t *testing.T) {
	in := fullInput()
	in.Docker = false
	out, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "chain forward") {
		t.Fatal("forward chain must not be rendered without Docker")
	}
}

func TestRenderLoadsInKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if err := exec.Command("unshare", "-n", "nft", "list", "ruleset").Run(); err != nil {
		t.Skip("cannot create a network namespace with nft here")
	}
	out, err := Render(fullInput())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unshare", "-n", "sh", "-c", "nft -f - && nft list table inet mdshield")
	cmd.Stdin = strings.NewReader(Atomic(out))
	res, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nft rejected ruleset: %v\n%s\n---\n%s", err, res, out)
	}
	if !strings.Contains(string(res), "203.0.113.5") {
		t.Fatalf("temp element missing from live set:\n%s", res)
	}
	if !strings.Contains(string(res), "203.0.113.9 . 993") {
		t.Fatalf("port-only ban missing from live set:\n%s", res)
	}
}

func TestPortOnlyBans(t *testing.T) {
	out, err := Render(fullInput())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"type ipv4_addr . inet_service",
		"203.0.113.9 . 143 timeout 3600s, 203.0.113.9 . 993 timeout 3600s",
		"2001:db8::9 . 22 timeout 60s",
		`meta l4proto { tcp, udp } ip saddr . th dport @tempport4 counter drop comment "port-only bans"`,
		"meta l4proto { tcp, udp } ip6 saddr . ct original proto-dst @tempport6 counter drop",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if got := PortElements(netip.MustParsePrefix("192.0.2.1/32"), []int{0, 25, 70000}, 500*time.Millisecond); len(got) != 1 || got[0] != "192.0.2.1 . 25 timeout 1s" {
		t.Fatalf("PortElements: %v", got)
	}
}

func TestSetContains(t *testing.T) {
	out := `table inet mdshield {
	set tempdeny4 {
		type ipv4_addr
		flags interval,timeout
		elements = { 192.0.2.7 timeout 1h expires 59m58s, 198.51.100.0/24 timeout 2h expires 1h,
			     203.0.113.10-203.0.113.20 }
	}
}`
	for ip, want := range map[string]bool{"192.0.2.7": true, "192.0.2.8": false, "198.51.100.200": true,
		"203.0.113.15": true, "203.0.113.21": false} {
		if got := SetContains(out, netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	if SetContains("set x {\n type ipv4_addr\n}", netip.MustParseAddr("192.0.2.7")) {
		t.Error("empty set")
	}
}

func TestListsNewOnly(t *testing.T) {
	c := config.Default()
	in := Input{Cfg: c, Docker: true, Blocklist: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.128/25")}}
	out, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "ct state { new, invalid, untracked } ip saddr @blocklist4") || !strings.Contains(out, "elements = { 192.0.2.0/24 }") {
		t.Fatalf("default: %s", out)
	}
	c.Protection.ListsNewOnly = true
	out, _ = Render(in)
	if strings.Count(out, "ct state { new, invalid, untracked } ip saddr @blocklist4") != 2 ||
		strings.Count(out, "ct state { new, invalid, untracked } ip6 saddr @ccdeny6") != 2 {
		t.Fatalf("new only: %s", out)
	}
}

func TestPanelOut(t *testing.T) {
	c := config.Default()
	c.Ports.EgressFiltering = true
	c.Central.Enabled = true
	c.Central.URL = "https://192.0.2.10:8445"
	out, err := Render(Input{Cfg: c})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `ip daddr 192.0.2.10 tcp dport 8445 accept comment "central panel"`) {
		t.Fatal("panel by address")
	}
	c.Central.URL = "https://panel.example.com:8445"
	out, _ = Render(Input{Cfg: c})
	if !strings.Contains(out, `tcp dport 8445 accept comment "central panel"`) || strings.Contains(out, "daddr panel") {
		t.Fatal("panel by name")
	}
	c.Central.URL = "https://[2001:db8::5]:9000"
	out, _ = Render(Input{Cfg: c})
	if !strings.Contains(out, `ip6 daddr 2001:db8::5 tcp dport 9000 accept`) {
		t.Fatal("panel v6")
	}
	c.Ports.EgressFiltering = false
	out, _ = Render(Input{Cfg: c})
	if strings.Contains(out, "central panel") {
		t.Fatal("rule without egress filtering")
	}
	c.Ports.EgressFiltering, c.Central.Enabled = true, false
	out, _ = Render(Input{Cfg: c})
	if strings.Contains(out, "central panel") {
		t.Fatal("rule without the panel")
	}
}

func TestHandleOf(t *testing.T) {
	out := "insert rule inet mdshield output ip daddr 203.0.113.9 tcp dport 8445 accept # handle 3\n# new generation 3 by process 625 (nft)\n"
	if h := handleOf(out); h != "3" {
		t.Fatalf("handle %q", h)
	}
	if h := handleOf("nothing"); h != "" {
		t.Fatalf("handle %q", h)
	}
}
