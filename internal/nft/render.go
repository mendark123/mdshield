// Package nft renders mdshield's configuration into an nftables ruleset and
// applies it atomically.
//
// Every value that reaches the ruleset text is validated beforehand
// (ports parsed to integers, addresses parsed with net/netip, rates matched
// against a strict pattern), so data coming from logs or the web UI can
// never inject nft syntax.
package nft

import (
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/lists"
)

const (
	Family = "inet"
	Table  = "mdshield"
)

// Set names used by the ruleset; the CLI and daemon add elements to them.
const (
	SetAllow4     = "allow4"
	SetAllow6     = "allow6"
	SetDeny4      = "deny4"
	SetDeny6      = "deny6"
	SetTempAllow4 = "tempallow4"
	SetTempAllow6 = "tempallow6"
	SetTempDeny4  = "tempdeny4"
	SetTempDeny6  = "tempdeny6"
	// Port-only bans (ban.port_only): address . port pairs.
	SetTempPort4 = "tempport4"
	SetTempPort6 = "tempport6"
)

// Timed is a temporary entry with its remaining lifetime.
type Timed struct {
	Prefix    netip.Prefix
	Remaining time.Duration
}

// TimedPorts is a temporary ban limited to some ports.
type TimedPorts struct {
	Prefix    netip.Prefix
	Ports     []int
	Remaining time.Duration
}

// PortElements returns the "address . port timeout Ns" elements of a
// port-only ban.
func PortElements(p netip.Prefix, ports []int, timeout time.Duration) []string {
	secs := int64(timeout / time.Second)
	if secs < 1 {
		secs = 1
	}
	out := make([]string, 0, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			continue
		}
		out = append(out, fmt.Sprintf("%s . %d timeout %ds", p.Addr().Unmap(), port, secs))
	}
	return out
}

func splitPorts(ts []TimedPorts) (v4, v6 []string) {
	for _, t := range ts {
		if t.Remaining < time.Second || !t.Prefix.IsSingleIP() {
			continue
		}
		if t.Prefix.Addr().Unmap().Is4() {
			v4 = append(v4, PortElements(t.Prefix, t.Ports, t.Remaining)...)
		} else {
			v6 = append(v6, PortElements(t.Prefix, t.Ports, t.Remaining)...)
		}
	}
	return
}

// Input is everything needed to render the ruleset.
type Input struct {
	Cfg       *config.Config
	Allow     []netip.Prefix
	Deny      []netip.Prefix
	TempAllow []Timed
	TempDeny  []Timed
	// TempPortDeny are port-only bans (ban.port_only).
	TempPortDeny []TimedPorts
	SMTPUIDs     []uint32
	// Docker is true when container forwarding rules should be rendered
	// (docker.mode = "on", or "auto" with Docker/Podman detected).
	Docker bool
	// External lists (already filtered of reserved ranges).
	Blocklist []netip.Prefix
	CCDeny    []netip.Prefix
	// CCAllow is enforced only when AllowOnly is true; it must already
	// include reserved ranges (LAN, loopback) so they are never cut off.
	CCAllow   []netip.Prefix
	AllowOnly bool
	// Advanced allow/deny filters (CSF tcp|in|d=22|s=1.2.3.4 syntax).
	AllowFilters []lists.Filter
	DenyFilters  []lists.Filter
}

func (b *builder) filters(fs []lists.Filter, dir, verdict, comment string) {
	for _, f := range fs {
		if f.Dir == dir {
			b.line(2, "%s %s comment %q", f.NFT(), verdict, comment+" "+f.Raw)
		}
	}
}

// SetFor returns the v4 or v6 variant of a set for an address.
func SetFor(base string, p netip.Prefix) string {
	if p.Addr().Is4() {
		return base + "4"
	}
	return base + "6"
}

type builder struct{ strings.Builder }

func (b *builder) line(indent int, format string, a ...any) {
	b.WriteString(strings.Repeat("\t", indent))
	fmt.Fprintf(b, format, a...)
	b.WriteByte('\n')
}

func split(ps []netip.Prefix) (v4, v6 []string) {
	seen := map[netip.Prefix]bool{}
	for _, p := range ps {
		if seen[p] {
			continue
		}
		seen[p] = true
		if p.Addr().Is4() {
			v4 = append(v4, lists.FormatPrefix(p))
		} else {
			v6 = append(v6, lists.FormatPrefix(p))
		}
	}
	return
}

func splitTimed(ts []Timed) (v4, v6 []string) {
	for _, t := range ts {
		secs := int64(t.Remaining / time.Second)
		if secs < 1 {
			continue
		}
		e := fmt.Sprintf("%s timeout %ds", lists.FormatPrefix(t.Prefix), secs)
		if t.Prefix.Addr().Is4() {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}
	return
}

func (b *builder) set(name, typ, flags string, elems []string, extra ...string) {
	b.line(1, "set %s {", name)
	b.line(2, "type %s", typ)
	b.line(2, "flags %s", flags)
	for _, e := range extra {
		b.line(2, "%s", e)
	}
	if len(elems) > 0 {
		b.line(2, "elements = { %s }", strings.Join(elems, ", "))
	}
	b.line(1, "}")
}

func portList(specs []string) string {
	ps, _ := config.ParsePorts(specs) // validated by config.Validate
	sort.Slice(ps, func(i, j int) bool { return ps[i].From < ps[j].From })
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}

func rateBurst(rate string, burst int) string {
	return fmt.Sprintf("%s burst %d packets", rate, burst)
}

// Render produces the full `table inet mdshield { ... }` definition.
func Render(in Input) (string, error) {
	c := in.Cfg
	if err := c.Validate(); err != nil {
		return "", err
	}
	// lists_new_only: blocklists and countries checked once per connection
	nw := ""
	if c.Protection.ListsNewOnly {
		nw = "ct state { new, invalid, untracked } "
	}
	var b builder
	b.line(0, "# Generated by mdshield - do not edit; change /etc/mdshield/mdshield.toml instead.")
	b.line(0, "table %s %s {", Family, Table)

	a4, a6 := split(in.Allow)
	d4, d6 := split(in.Deny)
	ta4, ta6 := splitTimed(in.TempAllow)
	td4, td6 := splitTimed(in.TempDeny)
	b.set(SetAllow4, "ipv4_addr", "interval", a4, "auto-merge")
	b.set(SetAllow6, "ipv6_addr", "interval", a6, "auto-merge")
	b.set(SetDeny4, "ipv4_addr", "interval", d4, "auto-merge")
	b.set(SetDeny6, "ipv6_addr", "interval", d6, "auto-merge")
	b.set(SetTempAllow4, "ipv4_addr", "interval, timeout", ta4)
	b.set(SetTempAllow6, "ipv6_addr", "interval, timeout", ta6)
	b.set(SetTempDeny4, "ipv4_addr", "interval, timeout", td4)
	b.set(SetTempDeny6, "ipv6_addr", "interval, timeout", td6)
	tp4, tp6 := splitPorts(in.TempPortDeny)
	b.set(SetTempPort4, "ipv4_addr . inet_service", "timeout", tp4)
	b.set(SetTempPort6, "ipv6_addr . inet_service", "timeout", tp6)
	// The large lists are joined here (Aggregate), so nft gets no overlaps
	// and needs no auto-merge, which is slow with hundreds of thousands of
	// entries. They change only through a full reload.
	bl4, bl6 := split(Aggregate(in.Blocklist))
	cd4, cd6 := split(Aggregate(in.CCDeny))
	ca4, ca6 := split(Aggregate(in.CCAllow))
	b.set("blocklist4", "ipv4_addr", "interval", bl4)
	b.set("blocklist6", "ipv6_addr", "interval", bl6)
	b.set("ccdeny4", "ipv4_addr", "interval", cd4)
	b.set("ccdeny6", "ipv6_addr", "interval", cd6)
	b.set("ccallow4", "ipv4_addr", "interval", ca4)
	b.set("ccallow6", "ipv6_addr", "interval", ca6)

	p := c.Protection
	for _, k := range c.Knock {
		to := fmt.Sprintf("timeout %ds", int(k.Timeout.Duration/time.Second))
		for stage := 1; stage <= len(k.Sequence); stage++ {
			for _, v := range []string{"4", "6"} {
				typ := "ipv4_addr"
				if v == "6" {
					typ = "ipv6_addr"
				}
				b.set(knockSet(k, stage, v), typ, "dynamic, timeout", nil, "size 65535", to)
			}
		}
	}
	for _, cl := range p.ConnLimit {
		b.set(fmt.Sprintf("connlimit4_%d", cl.Port), "ipv4_addr", "dynamic", nil, "size 65535")
		b.set(fmt.Sprintf("connlimit6_%d", cl.Port), "ipv6_addr", "dynamic", nil, "size 65535")
	}
	for _, pf := range p.PortFlood {
		b.set(fmt.Sprintf("portflood4_%s_%d", pf.Proto, pf.Port), "ipv4_addr", "dynamic, timeout", nil, "size 65535", "timeout 10m")
		b.set(fmt.Sprintf("portflood6_%s_%d", pf.Proto, pf.Port), "ipv6_addr", "dynamic, timeout", nil, "size 65535", "timeout 10m")
	}

	// ---- input ----
	b.line(0, "")
	b.line(1, "chain input {")
	b.line(2, "type filter hook input priority filter - 10; policy drop;")
	b.line(2, `iif "lo" accept`)
	if !c.General.IPv6 {
		b.line(2, "meta nfproto ipv6 accept comment \"ipv6 = false: IPv6 not managed\"")
	}
	b.line(2, "ip saddr @%s accept", SetAllow4)
	b.line(2, "ip6 saddr @%s accept", SetAllow6)
	b.line(2, "ip saddr @%s accept", SetTempAllow4)
	b.line(2, "ip6 saddr @%s accept", SetTempAllow6)
	b.filters(in.AllowFilters, "in", "accept", "allow filter")
	b.line(2, "ip saddr @%s counter drop", SetDeny4)
	b.line(2, "ip6 saddr @%s counter drop", SetDeny6)
	b.line(2, "ip saddr @%s counter drop", SetTempDeny4)
	b.line(2, "ip6 saddr @%s counter drop", SetTempDeny6)
	b.line(2, `meta l4proto { tcp, udp } ip saddr . th dport @%s counter drop comment "port-only bans"`, SetTempPort4)
	b.line(2, `meta l4proto { tcp, udp } ip6 saddr . th dport @%s counter drop comment "port-only bans"`, SetTempPort6)
	b.filters(in.DenyFilters, "in", "counter drop", "deny filter")
	b.line(2, `%sip saddr @blocklist4 counter drop comment "blocklists"`, nw)
	b.line(2, `%sip6 saddr @blocklist6 counter drop comment "blocklists"`, nw)
	b.line(2, `%sip saddr @ccdeny4 counter drop comment "countries.deny"`, nw)
	b.line(2, `%sip6 saddr @ccdeny6 counter drop comment "countries.deny"`, nw)
	b.line(2, "ct state established,related accept")
	b.line(2, "ct state invalid counter drop")
	b.line(2, "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query } accept")
	b.line(2, "icmp type { destination-unreachable, time-exceeded, parameter-problem } accept")
	if c.Ports.ICMPIn {
		b.line(2, "icmp type echo-request limit rate %s accept", rateBurst(c.Ports.ICMPInRate, 20))
		b.line(2, "icmpv6 type echo-request limit rate %s accept", rateBurst(c.Ports.ICMPInRate, 20))
	}
	b.line(2, "udp sport 67 udp dport 68 accept comment \"DHCP client\"")
	b.line(2, "udp sport 547 udp dport 546 accept comment \"DHCPv6 client\"")
	if in.AllowOnly {
		match := "ct state new"
		if len(c.Countries.AllowOnlyPorts) > 0 {
			match = fmt.Sprintf("meta l4proto { tcp, udp } th dport { %s } ct state new", portList(c.Countries.AllowOnlyPorts))
		}
		b.line(2, `%s ip saddr != @ccallow4 counter drop comment "countries.allow_only"`, match)
		b.line(2, `%s ip6 saddr != @ccallow6 counter drop comment "countries.allow_only"`, match)
	}
	renderKnock(&b, c.Knock)
	if p.SYNFlood {
		b.line(2, "tcp flags & (fin|syn|rst|ack) == syn limit rate over %s counter drop comment \"syn_flood\"",
			rateBurst(p.SYNFloodRate, p.SYNFloodBurst))
	}
	for _, cl := range p.ConnLimit {
		b.line(2, "tcp dport %d ct state new add @connlimit4_%d { ip saddr ct count over %d } counter reject with tcp reset", cl.Port, cl.Port, cl.Limit)
		b.line(2, "tcp dport %d ct state new add @connlimit6_%d { ip6 saddr ct count over %d } counter reject with tcp reset", cl.Port, cl.Port, cl.Limit)
	}
	for _, pf := range p.PortFlood {
		b.line(2, "%s dport %d ct state new add @portflood4_%s_%d { ip saddr limit rate over %s } counter drop", pf.Proto, pf.Port, pf.Proto, pf.Port, rateBurst(pf.Rate, pf.Burst))
		b.line(2, "%s dport %d ct state new add @portflood6_%s_%d { ip6 saddr limit rate over %s } counter drop", pf.Proto, pf.Port, pf.Proto, pf.Port, rateBurst(pf.Rate, pf.Burst))
	}
	if len(c.Ports.TCPIn) > 0 {
		b.line(2, "tcp dport { %s } ct state new accept", portList(c.Ports.TCPIn))
	}
	if len(c.Ports.UDPIn) > 0 {
		b.line(2, "udp dport { %s } accept", portList(c.Ports.UDPIn))
	}
	if c.General.LogDropped {
		b.line(2, `limit rate 10/minute burst 20 packets log prefix "mdshield-in-drop: " level info`)
	}
	b.line(2, "counter comment \"dropped by policy\"")
	b.line(1, "}")

	// ---- output ----
	policy := "accept"
	if c.Ports.EgressFiltering {
		policy = "drop"
	}
	b.line(0, "")
	b.line(1, "chain output {")
	b.line(2, "type filter hook output priority filter - 10; policy %s;", policy)
	b.line(2, `oif "lo" accept`)
	if !c.General.IPv6 {
		b.line(2, "meta nfproto ipv6 accept")
	}
	b.line(2, "ip daddr @%s accept", SetAllow4)
	b.line(2, "ip6 daddr @%s accept", SetAllow6)
	b.filters(in.AllowFilters, "out", "accept", "allow filter")
	b.line(2, "ip daddr @%s counter drop", SetDeny4)
	b.line(2, "ip6 daddr @%s counter drop", SetDeny6)
	b.filters(in.DenyFilters, "out", "counter reject", "deny filter")
	b.line(2, "ct state established,related accept")
	if p.SMTPBlock && len(p.SMTPPorts) > 0 {
		uids := make([]string, 0, len(in.SMTPUIDs))
		for _, u := range in.SMTPUIDs {
			uids = append(uids, fmt.Sprint(u))
		}
		if len(uids) == 0 {
			uids = []string{"0"}
		}
		b.line(2, "tcp dport { %s } meta skuid != { %s } counter reject with tcp reset comment \"smtp_block\"",
			portList(p.SMTPPorts), strings.Join(uids, ", "))
	}
	if c.Ports.EgressFiltering {
		b.line(2, "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report } accept")
		if c.Ports.ICMPOut {
			b.line(2, "meta l4proto { icmp, ipv6-icmp } accept")
		}
		b.line(2, "udp dport { 67, 547 } accept comment \"DHCP client\"")
		if len(c.Ports.TCPOut) > 0 {
			b.line(2, "tcp dport { %s } accept", portList(c.Ports.TCPOut))
		}
		// a server joined to the central panel always reaches it
		if rule := panelOut(c.Central); rule != "" {
			b.line(2, "%s", rule)
		}
		if len(c.Ports.UDPOut) > 0 {
			b.line(2, "udp dport { %s } accept", portList(c.Ports.UDPOut))
		}
		if c.General.LogDropped {
			b.line(2, `limit rate 10/minute burst 20 packets log prefix "mdshield-out-drop: " level info`)
		}
		b.line(2, "counter comment \"dropped by policy\"")
	}
	b.line(1, "}")

	if in.Docker {
		renderForward(&b, c, in)
	}
	b.line(0, "}")
	return b.String(), nil
}

// knockSet names the set holding addresses that completed stage n of a
// knock sequence (the last stage opens the port).
func knockSet(k config.Knock, stage int, v string) string {
	return fmt.Sprintf("knock_%s%d_s%d_%s", k.Proto, k.Port, stage, v)
}

// renderKnock implements port knocking: each knock port records the source
// address in the next stage's set, but only if it completed the previous
// stage within the timeout. After the last knock the protected port
// accepts new connections from that address until the timeout expires.
func renderKnock(b *builder, knocks []config.Knock) {
	for _, k := range knocks {
		n := len(k.Sequence)
		for i, kp := range k.Sequence {
			stage := i + 1
			for _, f := range []struct{ fam, v string }{{"ip", "4"}, {"ip6", "6"}} {
				prev := ""
				if stage > 1 {
					prev = fmt.Sprintf(" %s saddr @%s", f.fam, knockSet(k, stage-1, f.v))
				}
				b.line(2, "tcp dport %d%s add @%s { %s saddr } counter drop comment %q", kp, prev, knockSet(k, stage, f.v), f.fam,
					fmt.Sprintf("port knock %d/%d for %s/%d", stage, n, k.Proto, k.Port))
			}
		}
		b.line(2, "%s dport %d ct state new ip saddr @%s counter accept comment %q", k.Proto, k.Port, knockSet(k, n, "4"), "port knock: open")
		b.line(2, "%s dport %d ct state new ip6 saddr @%s counter accept comment %q", k.Proto, k.Port, knockSet(k, n, "6"), "port knock: open")
	}
}

// renderForward filters forwarded traffic (containers, VMs). It only drops:
// an accept here does not override Docker's own chains, and Docker's tables
// are never touched, so restarting either side is safe.
func renderForward(b *builder, c *config.Config, in Input) {
	d := c.Docker
	nw := ""
	if c.Protection.ListsNewOnly {
		nw = "ct state { new, invalid, untracked } "
	}
	b.line(0, "")
	b.line(1, "chain forward {")
	b.line(2, "type filter hook forward priority filter - 10; policy accept;")
	if !c.General.IPv6 {
		b.line(2, "meta nfproto ipv6 accept")
	}
	b.line(2, "ip saddr @%s accept", SetAllow4)
	b.line(2, "ip6 saddr @%s accept", SetAllow6)
	b.line(2, "ip saddr @%s accept", SetTempAllow4)
	b.line(2, "ip6 saddr @%s accept", SetTempAllow6)
	if d.ApplyLists {
		b.line(2, "ip saddr @%s counter drop", SetDeny4)
		b.line(2, "ip6 saddr @%s counter drop", SetDeny6)
		b.line(2, "ip saddr @%s counter drop", SetTempDeny4)
		b.line(2, "ip6 saddr @%s counter drop", SetTempDeny6)
		b.line(2, "meta l4proto { tcp, udp } ip saddr . ct original proto-dst @%s counter drop", SetTempPort4)
		b.line(2, "meta l4proto { tcp, udp } ip6 saddr . ct original proto-dst @%s counter drop", SetTempPort6)
		b.line(2, "ip daddr @%s counter drop", SetDeny4)
		b.line(2, "ip6 daddr @%s counter drop", SetDeny6)
		b.line(2, "%sip saddr @blocklist4 counter drop", nw)
		b.line(2, "%sip6 saddr @blocklist6 counter drop", nw)
		b.line(2, "%sip saddr @ccdeny4 counter drop", nw)
		b.line(2, "%sip6 saddr @ccdeny6 counter drop", nw)
		for _, f := range in.DenyFilters {
			if m, ok := f.ForwardNFT(); ok {
				b.line(2, "%s counter drop comment %q", m, "deny filter "+f.Raw)
			}
		}
	}
	if d.RestrictPublished {
		b.line(2, "ct state established,related accept")
		for _, i := range d.Interfaces {
			b.line(2, "iifname %q accept comment \"from containers\"", i)
		}
		if len(d.PublishedTCP) > 0 {
			b.line(2, "ct status dnat meta l4proto tcp ct original proto-dst { %s } accept", portList(d.PublishedTCP))
		}
		if len(d.PublishedUDP) > 0 {
			b.line(2, "ct status dnat meta l4proto udp ct original proto-dst { %s } accept", portList(d.PublishedUDP))
		}
		for _, f := range in.AllowFilters { // tcp|in|d=8080|s=IP also opens a published port for IP
			if m, ok := f.ForwardNFT(); ok {
				b.line(2, "%s accept comment %q", m, "allow filter "+f.Raw)
			}
		}
		b.line(2, "ct status dnat counter drop comment \"published container port not in docker.published_tcp/udp\"")
	}
	b.line(1, "}")
}

// Atomic wraps a table definition so that loading it with `nft -f` replaces
// the existing table in a single transaction (no window without rules).
func Atomic(table string) string {
	return fmt.Sprintf("table %s %s\ndelete table %s %s\n%s", Family, Table, Family, Table, table)
}

// panelOut lets a server joined to the central panel reach it when
// outgoing traffic is filtered: to the panel's address if the URL holds
// one, otherwise to its port.
func panelOut(c config.Central) string {
	if !c.Enabled || c.URL == "" {
		return ""
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if _, err := strconv.Atoi(port); err != nil {
		return ""
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		fam := "ip"
		if a.Is6() && !a.Is4In6() {
			fam = "ip6"
		}
		return fmt.Sprintf(`%s daddr %s tcp dport %s accept comment "central panel"`, fam, a.Unmap(), port)
	}
	return fmt.Sprintf(`tcp dport %s accept comment "central panel"`, port)
}
