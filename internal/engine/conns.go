package engine

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/state"
	"github.com/mendark123/mdshield/internal/systrack"
)

// ConnService is a program listening on a port.
type ConnService struct {
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	Program string `json:"program,omitempty"`
	User    string `json:"user,omitempty"`
	// Reach: "open" (in tcp_in/udp_in), "local" (bound to loopback only) or
	// "filtered" (only allow-listed addresses get in).
	Reach   string `json:"reach"`
	Conns   int    `json:"conns"`
	Remotes int    `json:"remotes"`
}

// ConnPeer is a remote address connected to this server's services.
type ConnPeer struct {
	IP       string   `json:"ip"`
	Conns    int      `json:"conns"`
	Services []string `json:"services"` // "993 imap-login"
	Status   string   `json:"status,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

// ConnOut is a program of this server connected to a remote address.
type ConnOut struct {
	Program string `json:"program,omitempty"`
	User    string `json:"user,omitempty"`
	Proto   string `json:"proto"`
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Conns   int    `json:"conns"`
	Status  string `json:"status,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Connections is who is connected to this server right now.
type Connections struct {
	Time     time.Time     `json:"time"`
	Services []ConnService `json:"services"`
	Incoming []ConnPeer    `json:"incoming"`
	Outgoing []ConnOut     `json:"outgoing"`
	In       int           `json:"in"`
	Out      int           `json:"out"`
	// Limit is [connection_tracking] limit when it is on (0 = off): an
	// address holding more incoming connections is banned.
	Limit int `json:"limit"`
}

// statusOf tells how MDShield treats an address.
type statusOf struct {
	allow, ignore, deny *lists.Set
	tempDeny            map[netip.Addr]state.Temp
	tempAllow           *lists.Set
	now                 time.Time
}

func (e *Engine) statuses() statusOf {
	s := statusOf{now: e.Now(), tempDeny: map[netip.Addr]state.Temp{}, tempAllow: lists.NewSet()}
	allow, _, _ := e.loadWithShared(e.Cfg.Paths.AllowList, "allow")
	deny, _, _ := e.loadWithShared(e.Cfg.Paths.DenyList, "deny")
	ignore, _ := lists.Load(e.Cfg.Paths.IgnoreList)
	s.allow, s.deny, s.ignore = lists.NewSet(allow), lists.NewSet(deny), lists.NewSet(ignore)
	for _, p := range e.dynPrefixes() {
		if e.Cfg.DynDNS.Ignore {
			s.ignore.Add(p)
		} else {
			s.allow.Add(p)
		}
	}
	if st, err := state.Open(e.Cfg.Paths.StateDir); err == nil {
		for _, t := range st.TempDeny {
			if p, err := t.Prefix(); err == nil && t.Until.After(s.now) && p.IsSingleIP() {
				if old, ok := s.tempDeny[p.Addr()]; !ok || (len(old.Ports) > 0 && len(t.Ports) == 0) {
					s.tempDeny[p.Addr()] = t
				}
			}
		}
		for _, t := range st.TempAllow {
			if p, err := t.Prefix(); err == nil && t.Until.After(s.now) {
				s.tempAllow.Add(p)
			}
		}
		st.Close()
	}
	return s
}

func (s statusOf) of(a netip.Addr) (string, string) {
	switch {
	case a.IsLoopback():
		return "local", "this server"
	case !s.tempDeny[a].Until.IsZero():
		t := s.tempDeny[a]
		where := ""
		if len(t.Ports) > 0 {
			where = " on " + t.PortsText()
		}
		return "banned", "temporarily blocked" + where + " for " + t.Until.Sub(s.now).Round(time.Minute).String()
	case s.deny.Contains(a):
		return "denied", "in the deny list"
	case s.allow.Contains(a):
		return "allowed", "in the allow list"
	case s.tempAllow.Contains(a):
		return "allowed", "temporarily allowed"
	case s.ignore.Contains(a):
		return "ignored", "in the ignore list"
	}
	return "", ""
}

// Connections reads the sockets of the host and groups them: listening
// services, remote addresses connected to them, and outgoing connections
// by program. Closed and TIME-WAIT connections are left out.
func (e *Engine) Connections() Connections {
	socks := systrack.Sockets()
	c := Connections{Time: e.Now()}
	if e.Cfg.ConnTrack.Enabled {
		c.Limit = e.Cfg.ConnTrack.Limit
	}
	tcpIn, _ := config.ParsePorts(e.Cfg.Ports.TCPIn)
	udpIn, _ := config.ParsePorts(e.Cfg.Ports.UDPIn)
	in := func(specs []config.PortSpec, port int) bool {
		for _, p := range specs {
			if port >= p.From && port <= p.To {
				return true
			}
		}
		return false
	}
	st := e.statuses()

	// listening services, one per protocol and port
	type key struct {
		proto string
		port  int
	}
	svc := map[key]*ConnService{}
	for _, s := range socks {
		if s.State != "listen" {
			continue
		}
		k := key{s.Proto, int(s.Local.Port())}
		x := svc[k]
		if x == nil {
			x = &ConnService{Proto: s.Proto, Port: k.port, Reach: "local"}
			svc[k] = x
		}
		if x.Program == "" {
			x.Program, x.User = s.Program, s.User
		}
		if !s.Local.Addr().IsLoopback() {
			specs := tcpIn
			if s.Proto == "udp" {
				specs = udpIn
			}
			if in(specs, k.port) {
				x.Reach = "open"
			} else if x.Reach != "open" {
				x.Reach = "filtered"
			}
		}
	}

	peers := map[netip.Addr]*ConnPeer{}
	peerSvc := map[netip.Addr]map[string]bool{}
	svcRemotes := map[key]map[netip.Addr]bool{}
	type okey struct {
		prog, proto string
		ip          netip.Addr
		port        int
	}
	outs := map[okey]*ConnOut{}
	for _, s := range socks {
		if s.State == "listen" || s.State == "time-wait" {
			continue
		}
		ra := s.Remote.Addr()
		if ra.IsUnspecified() || ra.IsLoopback() || ra == s.Local.Addr() {
			continue
		}
		k := key{s.Proto, int(s.Local.Port())}
		if x, ok := svc[k]; ok && s.Proto == "tcp" {
			// a connection to one of our listening ports: incoming
			c.In++
			x.Conns++
			if svcRemotes[k] == nil {
				svcRemotes[k] = map[netip.Addr]bool{}
			}
			svcRemotes[k][ra] = true
			p := peers[ra]
			if p == nil {
				p = &ConnPeer{IP: ra.String()}
				p.Status, p.Detail = st.of(ra)
				peers[ra] = p
				peerSvc[ra] = map[string]bool{}
			}
			p.Conns++
			name := itoa(k.port)
			if x.Program != "" {
				name += " " + x.Program
			}
			peerSvc[ra][name] = true
			continue
		}
		c.Out++
		ok := okey{s.Program, s.Proto, ra, int(s.Remote.Port())}
		o := outs[ok]
		if o == nil {
			o = &ConnOut{Program: s.Program, User: s.User, Proto: s.Proto, IP: ra.String(), Port: ok.port}
			o.Status, o.Detail = st.of(ra)
			outs[ok] = o
		}
		o.Conns++
	}
	for k, x := range svc {
		x.Remotes = len(svcRemotes[k])
		c.Services = append(c.Services, *x)
	}
	for a, p := range peers {
		for name := range peerSvc[a] {
			p.Services = append(p.Services, name)
		}
		sort.Strings(p.Services)
		if p.Status == "" && c.Limit > 0 && p.Conns*5 >= c.Limit*4 {
			p.Status, p.Detail = "near-limit", "close to the connection limit ("+itoa(c.Limit)+")"
		}
		c.Incoming = append(c.Incoming, *p)
	}
	for _, o := range outs {
		c.Outgoing = append(c.Outgoing, *o)
	}
	sort.Slice(c.Services, func(i, j int) bool {
		a, b := c.Services[i], c.Services[j]
		if a.Conns != b.Conns {
			return a.Conns > b.Conns
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		return a.Port < b.Port
	})
	sort.Slice(c.Incoming, func(i, j int) bool {
		a, b := c.Incoming[i], c.Incoming[j]
		if a.Conns != b.Conns {
			return a.Conns > b.Conns
		}
		return a.IP < b.IP
	})
	sort.Slice(c.Outgoing, func(i, j int) bool {
		a, b := c.Outgoing[i], c.Outgoing[j]
		if a.Conns != b.Conns {
			return a.Conns > b.Conns
		}
		return strings.Compare(a.Program+a.IP, b.Program+b.IP) < 0
	})
	return c
}

func itoa(n int) string { return strconv.Itoa(n) }
