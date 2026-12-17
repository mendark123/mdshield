// Package rbl checks the server's public addresses against DNS blacklists
// (CSF RBLCheck).
package rbl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Result is one address on one list.
type Result struct {
	Addr    string `json:"addr"`
	List    string `json:"list"`
	Listed  bool   `json:"listed,omitempty"`
	Answer  string `json:"answer,omitempty"` // 127.0.0.x code
	Reason  string `json:"reason,omitempty"` // the list's TXT record
	Refused bool   `json:"refused,omitempty"`
	Err     string `json:"error,omitempty"`
}

// Report is one complete check.
type Report struct {
	Checked time.Time `json:"checked"`
	Addrs   []string  `json:"addrs"`
	Results []Result  `json:"results"`
}

// Listed returns the listings ("203.0.113.5 on zen.spamhaus.org").
func (r Report) Listed() []Result {
	var out []Result
	for _, x := range r.Results {
		if x.Listed {
			out = append(out, x)
		}
	}
	return out
}

// Resolver does the DNS lookups (tests replace it).
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// DefaultResolver is the system resolver.
var DefaultResolver Resolver = net.DefaultResolver

// Interfaces lists the addresses of this server's interfaces (tests
// replace it).
var Interfaces = func() []netip.Addr {
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Public returns the public IPv4 addresses to check: those of the
// interfaces that are not private, loopback, link-local or CGNAT, and the
// extra ones configured (a public address behind NAT).
func Public(extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(a netip.Addr) {
		a = a.Unmap()
		if !a.Is4() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() ||
			a.IsMulticast() || cgnat.Contains(a) || seen[a.String()] {
			return
		}
		seen[a.String()] = true
		out = append(out, a.String())
	}
	for _, a := range Interfaces() {
		add(a)
	}
	for _, s := range extra {
		if a, err := netip.ParseAddr(s); err == nil {
			add(a)
		}
	}
	sort.Strings(out)
	return out
}

// query is the DNS name that asks list about addr: 5.120.0.203.list.
func query(addr netip.Addr, list string) string {
	b := addr.As4()
	return fmt.Sprintf("%d.%d.%d.%d.%s", b[3], b[2], b[1], b[0], strings.TrimSuffix(list, "."))
}

// Check asks every list about every address.
func Check(ctx context.Context, r Resolver, addrs, lists []string) Report {
	rep := Report{Checked: time.Now(), Addrs: addrs}
	type job struct{ addr, list string }
	jobs := make(chan job)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				res := one(ctx, r, j.addr, j.list)
				mu.Lock()
				rep.Results = append(rep.Results, res)
				mu.Unlock()
			}
		}()
	}
	for _, a := range addrs {
		for _, l := range lists {
			jobs <- job{a, l}
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(rep.Results, func(i, j int) bool {
		if rep.Results[i].Addr != rep.Results[j].Addr {
			return rep.Results[i].Addr < rep.Results[j].Addr
		}
		return rep.Results[i].List < rep.Results[j].List
	})
	return rep
}

func one(ctx context.Context, r Resolver, addr, list string) Result {
	res := Result{Addr: addr, List: list}
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() {
		res.Err = "not an IPv4 address"
		return res
	}
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	name := query(a, list)
	ips, err := r.LookupHost(c, name)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return res // not listed
		}
		res.Err = "lookup failed"
		if errors.As(err, &de) && de.IsTimeout {
			res.Err = "no answer"
		}
		return res
	}
	for _, ip := range ips {
		x, err := netip.ParseAddr(ip)
		if err != nil || !x.Is4() {
			continue
		}
		b := x.As4()
		switch {
		case b[0] == 127 && b[1] == 255 && b[2] == 255:
			// Spamhaus: 127.255.255.254 query via a public resolver,
			// .255 too many queries, .252 typo in the name
			res.Refused, res.Answer = true, ip
			res.Err = "the list refused the query (public DNS resolver or too many queries)"
			return res
		case b[0] == 127:
			res.Listed, res.Answer = true, ip
		}
	}
	if res.Listed {
		if txt, err := r.LookupTXT(c, name); err == nil && len(txt) > 0 {
			res.Reason = strings.Join(txt, " ")
			if len(res.Reason) > 300 {
				res.Reason = res.Reason[:300]
			}
		}
	}
	return res
}

// Load reads the last report (empty if none).
func Load(path string) Report {
	var r Report
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &r)
	}
	return r
}

// Save writes the report.
func Save(path string, r Report) error {
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Changes compares two reports: the listings that are new in cur and
// those that are gone.
func Changes(prev, cur Report) (added, removed []Result) {
	key := func(x Result) string { return x.Addr + " " + x.List }
	was := map[string]bool{}
	for _, x := range prev.Listed() {
		was[key(x)] = true
	}
	now := map[string]bool{}
	for _, x := range cur.Listed() {
		now[key(x)] = true
		if !was[key(x)] {
			added = append(added, x)
		}
	}
	for _, x := range prev.Listed() {
		// a list that could not answer now says nothing about delisting
		if !now[key(x)] && answered(cur, x) {
			removed = append(removed, x)
		}
	}
	return added, removed
}

func answered(r Report, x Result) bool {
	for _, y := range r.Results {
		if y.Addr == x.Addr && y.List == x.List {
			return y.Err == ""
		}
	}
	return false
}

// Text describes a report for e-mail or the terminal.
func Text(r Report) string {
	var b strings.Builder
	if len(r.Addrs) == 0 {
		b.WriteString("No public IPv4 address found on this server. Behind NAT, put the public address in [rbl] addresses.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Checked %s on %d blacklists.\n\n", strings.Join(r.Addrs, ", "), len(r.Results)/max(1, len(r.Addrs)))
	listed := r.Listed()
	if len(listed) == 0 {
		b.WriteString("Not listed anywhere.\n")
	}
	for _, x := range listed {
		fmt.Fprintf(&b, "LISTED   %-15s on %s (%s)\n", x.Addr, x.List, x.Answer)
		if x.Reason != "" {
			fmt.Fprintf(&b, "         %s\n", x.Reason)
		}
	}
	var refused, failed []string
	for _, x := range r.Results {
		switch {
		case x.Refused:
			refused = append(refused, x.List)
		case x.Err != "":
			failed = append(failed, x.List+" ("+x.Err+")")
		}
	}
	if len(refused) > 0 {
		fmt.Fprintf(&b, "\nRefused the query: %s. Spamhaus does not answer through public DNS resolvers (8.8.8.8, 1.1.1.1...): use a local resolver (unbound) or your provider's.\n", strings.Join(uniq(refused), ", "))
	}
	if len(failed) > 0 {
		fmt.Fprintf(&b, "\nNo answer: %s.\n", strings.Join(uniq(failed), ", "))
	}
	return b.String()
}

func uniq(s []string) []string {
	sort.Strings(s)
	out := s[:0]
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}
