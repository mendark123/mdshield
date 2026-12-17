package engine

import (
	"context"
	"net/netip"
	"sort"
	"time"

	"github.com/mendark123/mdshield/internal/dyndns"
)

// DynHost is a host name of dyndns.list with its current addresses.
type DynHost struct {
	Name    string    `json:"name"`
	Comment string    `json:"comment,omitempty"`
	Addrs   []string  `json:"addrs"`
	Changed time.Time `json:"changed,omitempty"`
	Checked time.Time `json:"checked,omitempty"`
	Error   string    `json:"error,omitempty"`
}

func (e *Engine) dynStatePath() string { return e.stateFile("dyndns.json") }

// dynPrefixes returns the current addresses of the names in dyndns.list.
func (e *Engine) dynPrefixes() []netip.Prefix {
	if e.Cfg.DynDNS.Interval.Duration == 0 {
		return nil
	}
	hosts, err := dyndns.Load(e.Cfg.Paths.DynDNSList)
	if err != nil {
		return nil
	}
	return dyndns.LoadState(e.dynStatePath()).Prefixes(hosts)
}

// DynHosts lists the names with their addresses.
func (e *Engine) DynHosts() ([]DynHost, error) {
	hosts, err := dyndns.Load(e.Cfg.Paths.DynDNSList)
	if err != nil {
		return nil, err
	}
	st := dyndns.LoadState(e.dynStatePath())
	out := make([]DynHost, 0, len(hosts))
	for _, h := range hosts {
		r := st.Hosts[h.Name]
		out = append(out, DynHost{Name: h.Name, Comment: h.Comment, Addrs: r.Addrs,
			Changed: r.Changed, Checked: r.Checked, Error: r.Error})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// DynAdd adds a host name and looks it up right away.
func (e *Engine) DynAdd(ctx context.Context, name, comment string) (DynHost, bool, error) {
	n, added, err := dyndns.Add(e.Cfg.Paths.DynDNSList, name, comment)
	if err != nil {
		return DynHost{Name: n}, false, err
	}
	if _, err := e.DynRefresh(ctx); err != nil {
		return DynHost{Name: n}, added, err
	}
	hs, _ := e.DynHosts()
	for _, h := range hs {
		if h.Name == n {
			return h, added, nil
		}
	}
	return DynHost{Name: n}, added, nil
}

// DynRemove removes a host name; its addresses are no longer allowed.
func (e *Engine) DynRemove(name string) (int, error) {
	n, err := dyndns.Remove(e.Cfg.Paths.DynDNSList, name)
	if err != nil || n == 0 {
		return n, err
	}
	_, err = e.DynRefresh(context.Background())
	return n, err
}

// DynRefresh looks every name up again and reloads the firewall when an
// address changed.
func (e *Engine) DynRefresh(ctx context.Context) ([]dyndns.Change, error) {
	hosts, err := dyndns.Load(e.Cfg.Paths.DynDNSList)
	if err != nil {
		return nil, err
	}
	prev := dyndns.LoadState(e.dynStatePath())
	next, changes := dyndns.Refresh(ctx, hosts, prev, e.Now())
	if err := next.Save(e.dynStatePath()); err != nil {
		return changes, err
	}
	if len(changes) > 0 && e.Cfg.DynDNS.Interval.Duration != 0 && live() {
		return changes, e.reapply()
	}
	return changes, nil
}
