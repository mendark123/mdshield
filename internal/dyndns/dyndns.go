// Package dyndns keeps the addresses of host names in sync (CSF DYNDNS):
// a home connection with a changing IP is allowed by its dynamic DNS name
// (home.ddns.net), and the daemon looks the name up again periodically.
//
// The names live in dyndns.list, one per line with an optional comment:
//
//	home.ddns.net        # my home connection
//	office.example.com
//
// The last addresses found are kept in the state directory, so a failed
// lookup (DNS down for a minute) keeps the previous addresses instead of
// locking the owner out.
package dyndns

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/lists"
)

// Host is one name of the list.
type Host struct {
	Name    string
	Comment string
}

// MaxHosts caps the list, so a mistake cannot turn into thousands of
// lookups every interval.
const MaxHosts = 200

var labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Normalize lowercases a host name and checks it: letters, digits and
// hyphens in dot-separated labels, at least two labels, not an address.
func Normalize(s string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if _, err := netip.ParseAddr(n); err == nil {
		return "", fmt.Errorf("%q is an address: add it to the allow list instead", s)
	}
	labels := strings.Split(n, ".")
	if len(n) == 0 || len(n) > 253 || len(labels) < 2 {
		return "", fmt.Errorf("%q is not a host name like home.ddns.net", s)
	}
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return "", fmt.Errorf("%q is not a host name like home.ddns.net", s)
		}
	}
	return n, nil
}

// Load reads the list; a missing file is an empty list.
func Load(path string) ([]Host, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Host
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		text, comment, _ := strings.Cut(sc.Text(), "#")
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		name, err := Normalize(text)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %v", path, line, err)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, Host{Name: name, Comment: strings.TrimSpace(comment)})
	}
	if len(out) > MaxHosts {
		return nil, fmt.Errorf("%s: more than %d host names", path, MaxHosts)
	}
	return out, sc.Err()
}

func clean(c string) string {
	c = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, c)
	return strings.TrimSpace(c)
}

// Add appends a name; false when it is already listed.
func Add(path, name, comment string) (string, bool, error) {
	n, err := Normalize(name)
	if err != nil {
		return "", false, err
	}
	hosts, err := Load(path)
	if err != nil {
		return n, false, err
	}
	for _, h := range hosts {
		if h.Name == n {
			return n, false, nil
		}
	}
	if len(hosts) >= MaxHosts {
		return n, false, fmt.Errorf("at most %d host names", MaxHosts)
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return n, false, err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	line := n
	if c := clean(comment); c != "" {
		line += " # " + c
	}
	data = append(data, line+"\n"...)
	return n, true, lists.WriteAtomic(path, data, 0o600)
}

// Remove deletes a name and returns how many lines it removed.
func Remove(path, name string) (int, error) {
	n, err := Normalize(name)
	if err != nil {
		return 0, err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var keep []string
	removed := 0
	for _, l := range strings.SplitAfter(string(data), "\n") {
		text, _, _ := strings.Cut(l, "#")
		if x, err := Normalize(text); err == nil && x == n {
			removed++
			continue
		}
		keep = append(keep, l)
	}
	if removed == 0 {
		return 0, nil
	}
	return removed, lists.WriteAtomic(path, []byte(strings.Join(keep, "")), 0o600)
}

// Resolved is what the last lookups of a name found.
type Resolved struct {
	Addrs   []string  `json:"addrs"`
	Changed time.Time `json:"changed"` // when the addresses last changed
	Checked time.Time `json:"checked"`
	Error   string    `json:"error,omitempty"` // the last lookup failed
}

// State holds the addresses of every name.
type State struct {
	Hosts map[string]Resolved `json:"hosts"`
}

// LoadState reads the saved addresses; a missing or broken file is empty.
func LoadState(path string) State {
	s := State{Hosts: map[string]Resolved{}}
	if data, err := os.ReadFile(path); err == nil {
		json.Unmarshal(data, &s)
	}
	if s.Hosts == nil {
		s.Hosts = map[string]Resolved{}
	}
	return s
}

// Save writes the state.
func (s State) Save(path string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return lists.WriteAtomic(path, data, 0o600)
}

// Lookup finds the addresses of a name (A and AAAA records).
var Lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
}

// usable drops addresses that must never be allowed by a name: a DNS
// answer of 0.0.0.0 or 127.0.0.1 (sinkholes, parked names) or a private
// range would otherwise open the firewall to the wrong place.
func usable(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

// Change describes a name whose addresses changed.
type Change struct {
	Name     string
	Old, New []string
}

// Refresh looks every name up (a few at a time) and returns the new state
// and the names whose addresses changed. Names no longer listed are
// dropped; a failed lookup keeps the previous addresses.
func Refresh(ctx context.Context, hosts []Host, prev State, now time.Time) (State, []Change) {
	next := State{Hosts: map[string]Resolved{}}
	type result struct {
		name  string
		addrs []string
		err   error
	}
	results := make(chan result, len(hosts))
	sem := make(chan struct{}, 8)
	for _, h := range hosts {
		go func(name string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			as, err := Lookup(lctx, name)
			var out []string
			seen := map[string]bool{}
			for _, a := range as {
				if usable(a) && !seen[a.Unmap().String()] {
					seen[a.Unmap().String()] = true
					out = append(out, a.Unmap().String())
				}
			}
			if err == nil && len(out) == 0 {
				err = errors.New("no public address")
			}
			sort.Strings(out)
			results <- result{name, out, err}
		}(h.Name)
	}
	var changes []Change
	for range hosts {
		r := <-results
		old := prev.Hosts[r.name]
		cur := Resolved{Addrs: old.Addrs, Changed: old.Changed, Checked: now}
		if r.err != nil {
			cur.Error = shortErr(r.err)
		} else if !equal(old.Addrs, r.addrs) {
			changes = append(changes, Change{Name: r.name, Old: old.Addrs, New: r.addrs})
			cur.Addrs, cur.Changed = r.addrs, now
		}
		next.Hosts[r.name] = cur
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Name < changes[j].Name })
	var gone []Change
	for name, r := range prev.Hosts {
		if _, ok := next.Hosts[name]; !ok && len(r.Addrs) > 0 {
			gone = append(gone, Change{Name: name, Old: r.Addrs})
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].Name < gone[j].Name })
	return next, append(changes, gone...)
}

func shortErr(err error) string {
	var de *net.DNSError
	if errors.As(err, &de) {
		if de.IsNotFound {
			return "name not found"
		}
		if de.IsTimeout {
			return "lookup timed out"
		}
		return de.Err
	}
	return err.Error()
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Prefixes returns the addresses of the listed names.
func (s State) Prefixes(hosts []Host) []netip.Prefix {
	var out []netip.Prefix
	for _, h := range hosts {
		for _, a := range s.Hosts[h.Name].Addrs {
			if p, err := lists.ParseIP(a); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}
