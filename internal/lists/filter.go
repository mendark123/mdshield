package lists

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Filter is a CSF-style advanced allow/deny entry:
//
//	tcp|in|d=22|s=1.2.3.4        protocol | direction | ports | address
//	udp|in|d=53|s=10.0.0.0/8
//	tcp|out|d=3306|d=10.0.0.5
//	tcp|out|d=80|u=48            outgoing, only for this uid
//	d=22|s=1.2.3.4               protocol defaults to tcp, direction to in
//
// s=/d= take ports (22, 22,80 or ranges 30000_35000) or one address/CIDR.
// For "in", s= is the remote side; for "out", d= is the remote side.
type Filter struct {
	Proto  string // tcp or udp
	Dir    string // in or out
	SPorts []PortRange
	DPorts []PortRange
	Src    netip.Prefix // zero when absent
	Dst    netip.Prefix
	UID    int // -1 when absent
	// Raw is the canonical text; two filters are equal when Raw is equal.
	Raw     string
	Comment string
	Line    int
}

// PortRange is a validated port or inclusive range.
type PortRange struct{ From, To int }

func (p PortRange) String() string {
	if p.From == p.To {
		return strconv.Itoa(p.From)
	}
	return fmt.Sprintf("%d-%d", p.From, p.To)
}

// IsFilter reports whether s uses the advanced syntax.
func IsFilter(s string) bool { return strings.Contains(s, "|") || strings.Contains(s, "=") }

func parsePorts(v string) ([]PortRange, bool) {
	var out []PortRange
	for _, part := range strings.Split(v, ",") {
		a, b, isRange := strings.Cut(part, "_")
		if !isRange {
			a, b, isRange = strings.Cut(part, ":")
		}
		from, err := strconv.Atoi(a)
		if err != nil || from < 1 || from > 65535 {
			return nil, false
		}
		to := from
		if isRange {
			if to, err = strconv.Atoi(b); err != nil || to < from || to > 65535 {
				return nil, false
			}
		}
		out = append(out, PortRange{from, to})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].From < out[j].From })
	return out, len(out) > 0
}

func joinPorts(ps []PortRange) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p.From)
		if p.To != p.From {
			s[i] += "_" + strconv.Itoa(p.To)
		}
	}
	return strings.Join(s, ",")
}

// ParseFilter parses and validates the advanced syntax.
func ParseFilter(s string) (Filter, error) {
	f := Filter{Proto: "tcp", Dir: "in", UID: -1}
	s = strings.TrimSpace(s)
	bad := func(format string, a ...any) (Filter, error) {
		return Filter{}, fmt.Errorf("filter %q: %s", s, fmt.Sprintf(format, a...))
	}
	fields := strings.Split(s, "|")
	i := 0
	if i < len(fields) && (fields[i] == "tcp" || fields[i] == "udp") {
		f.Proto = fields[i]
		i++
	}
	if i < len(fields) && (fields[i] == "in" || fields[i] == "out") {
		f.Dir = fields[i]
		i++
	}
	for ; i < len(fields); i++ {
		k, v, ok := strings.Cut(strings.TrimSpace(fields[i]), "=")
		if !ok || v == "" {
			return bad("unknown part %q (expected tcp, udp, in, out, s=, d= or u=)", fields[i])
		}
		switch k {
		case "s", "d":
			if ps, ok := parsePorts(v); ok {
				if k == "s" {
					if f.SPorts != nil {
						return bad("s= ports given twice")
					}
					f.SPorts = ps
				} else {
					if f.DPorts != nil {
						return bad("d= ports given twice")
					}
					f.DPorts = ps
				}
				continue
			}
			p, err := ParseIP(v)
			if err != nil {
				return bad("%q is neither a port list nor an address", v)
			}
			if k == "s" {
				if f.Src.IsValid() {
					return bad("s= address given twice")
				}
				f.Src = p
			} else {
				if f.Dst.IsValid() {
					return bad("d= address given twice")
				}
				f.Dst = p
			}
		case "u":
			uid, err := strconv.Atoi(v)
			if err != nil || uid < 0 || uid > 4294967294 {
				return bad("u= must be a numeric user id")
			}
			f.UID = uid
		default:
			return bad("unknown key %q (expected s=, d= or u=)", k)
		}
	}
	if f.UID >= 0 && f.Dir != "out" {
		return bad("u= works only for outgoing (out) filters")
	}
	if !f.Src.IsValid() && !f.Dst.IsValid() && f.UID < 0 {
		return bad("needs an address (s=ip or d=ip), or u= for outgoing filters")
	}
	if f.Src.IsValid() && f.Dst.IsValid() && f.Src.Addr().Is4() != f.Dst.Addr().Is4() {
		return bad("source and destination must both be IPv4 or both IPv6")
	}
	parts := []string{f.Proto, f.Dir}
	if f.SPorts != nil {
		parts = append(parts, "s="+joinPorts(f.SPorts))
	}
	if f.DPorts != nil {
		parts = append(parts, "d="+joinPorts(f.DPorts))
	}
	if f.Src.IsValid() {
		parts = append(parts, "s="+FormatPrefix(f.Src))
	}
	if f.Dst.IsValid() {
		parts = append(parts, "d="+FormatPrefix(f.Dst))
	}
	if f.UID >= 0 {
		parts = append(parts, "u="+strconv.Itoa(f.UID))
	}
	f.Raw = strings.Join(parts, "|")
	return f, nil
}

// Contains reports whether the filter mentions address a.
func (f Filter) Contains(a netip.Addr) bool {
	return (f.Src.IsValid() && f.Src.Contains(a)) || (f.Dst.IsValid() && f.Dst.Contains(a))
}

// Family returns "ip", "ip6" or "" (no address: both families).
func (f Filter) Family() string {
	for _, p := range []netip.Prefix{f.Src, f.Dst} {
		if p.IsValid() {
			if p.Addr().Is4() {
				return "ip"
			}
			return "ip6"
		}
	}
	return ""
}

func nftPorts(ps []PortRange) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// NFT renders the match part of an nftables rule (without the verdict).
// Every value comes from validated fields.
func (f Filter) NFT() string {
	var b []string
	fam := f.Family()
	if f.Src.IsValid() {
		b = append(b, fam+" saddr "+FormatPrefix(f.Src))
	}
	if f.Dst.IsValid() {
		b = append(b, fam+" daddr "+FormatPrefix(f.Dst))
	}
	if f.SPorts == nil && f.DPorts == nil {
		b = append(b, "meta l4proto "+f.Proto)
	}
	if f.SPorts != nil {
		b = append(b, f.Proto+" sport "+nftPorts(f.SPorts))
	}
	if f.DPorts != nil {
		b = append(b, f.Proto+" dport "+nftPorts(f.DPorts))
	}
	if f.UID >= 0 {
		b = append(b, "meta skuid "+strconv.Itoa(f.UID))
	}
	return strings.Join(b, " ")
}

// ForwardNFT renders an incoming filter for traffic to published container
// ports (DNAT-ed, so it goes through the forward chain): the port is the
// host-side port the client connected to. Only "in" filters with
// destination ports, and without source ports, local addresses or uid,
// apply there.
func (f Filter) ForwardNFT() (string, bool) {
	if f.Dir != "in" || f.DPorts == nil || f.SPorts != nil || f.Dst.IsValid() || f.UID >= 0 {
		return "", false
	}
	var b []string
	if f.Src.IsValid() {
		b = append(b, f.Family()+" saddr "+FormatPrefix(f.Src))
	}
	b = append(b, "ct status dnat meta l4proto "+f.Proto+" ct original proto-dst "+nftPorts(f.DPorts))
	return strings.Join(b, " "), true
}
