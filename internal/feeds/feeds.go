// Package feeds downloads external address lists: blocklists (Spamhaus
// DROP, DShield, ...) and country data (DB-IP IP to Country Lite). Results
// are cached on disk, so the firewall loads them at boot without network
// access, and a failed download keeps the previous data.
package feeds

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/lists"
)

// DBIPURL is the DB-IP IP to Country Lite download (CC BY 4.0, attribution
// to DB-IP.com required). %s is the month, YYYY-MM.
var DBIPURL = "https://download.db-ip.com/free/dbip-country-lite-%s.csv.gz"

// Attribution is shown wherever country data is used.
const Attribution = "IP Geolocation by DB-IP (https://db-ip.com)"

const (
	maxDownload   = 64 << 20  // bytes, compressed or plain
	maxUnzipped   = 512 << 20 // bytes after gunzip
	retryAfter    = time.Hour // after a failed download
	countriesKey  = "countries"
	statusFile    = "status.json"
	maxLineLength = 64 << 10
)

// reserved ranges are never taken from external lists: blocking them could
// cut off the LAN, loopback or the server itself (some lists include bogons).
var reserved = []netip.Prefix{}

func init() {
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/127", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32",
		"fc00::/7", "fe80::/10", "ff00::/8",
	} {
		reserved = append(reserved, netip.MustParsePrefix(s))
	}
}

// Reserved returns private, loopback, link-local and documentation ranges.
func Reserved() []netip.Prefix { return append([]netip.Prefix(nil), reserved...) }

// FilterReserved drops prefixes that overlap reserved ranges.
func FilterReserved(in []netip.Prefix) (kept []netip.Prefix, skipped int) {
	for _, p := range in {
		bad := false
		for _, r := range reserved {
			if p.Overlaps(r) {
				bad = true
				break
			}
		}
		if bad {
			skipped++
			continue
		}
		kept = append(kept, p)
	}
	return kept, skipped
}

var tokenRe = regexp.MustCompile(`[0-9A-Fa-f:.]{2,45}(/[0-9]{1,3})?`)

// Parse reads a list. Format "auto" takes the first address or CIDR on each
// line (plain lists, CSV, Spamhaus JSON lines); "dshield" reads the DShield
// block.txt columns (start, end, prefix length). Comments start with # or ;.
func Parse(r io.Reader, format string, max int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxLineLength)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		var p netip.Prefix
		var ok bool
		if format == "dshield" {
			f := strings.Fields(line)
			if len(f) >= 3 {
				if a, err := netip.ParseAddr(f[0]); err == nil {
					var bits int
					if _, err := fmt.Sscanf(f[2], "%d", &bits); err == nil && bits >= 8 && bits <= a.BitLen() {
						p, ok = netip.PrefixFrom(a, bits).Masked(), true
					}
				}
			}
		} else {
			for _, tok := range tokenRe.FindAllString(line, 4) {
				if q, err := lists.ParseIP(tok); err == nil {
					p, ok = q, true
					break
				}
			}
		}
		if !ok {
			continue
		}
		if len(out) >= max {
			return nil, fmt.Errorf("more than %d entries (raise max_entries if this is expected)", max)
		}
		out = append(out, p)
	}
	return out, sc.Err()
}

// Fetcher downloads a URL; replaceable in tests.
type Fetcher func(ctx context.Context, url string) ([]byte, error)

// HTTPFetcher returns a fetcher with timeouts, size limits and a
// descriptive User-Agent. Proxy settings come from the environment.
func HTTPFetcher(version string) Fetcher {
	client := &http.Client{Timeout: 3 * time.Minute}
	return func(ctx context.Context, url string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "MDShield/"+version+" (+https://github.com/mendark123/mdshield)")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, &HTTPError{Code: resp.StatusCode, Status: resp.Status}
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxDownload {
			return nil, fmt.Errorf("download larger than %d MB", maxDownload>>20)
		}
		return data, nil
	}
}

// HTTPError is a non-200 response.
type HTTPError struct {
	Code   int
	Status string
}

func (e *HTTPError) Error() string { return "server answered " + e.Status }

// Status describes one list for status output and the web interface.
type Status struct {
	Name        string    `json:"name"`
	Kind        string    `json:"kind"` // blocklist | countries
	Source      string    `json:"source"`
	Enabled     bool      `json:"enabled"`
	LastAttempt time.Time `json:"last_attempt"`
	LastSuccess time.Time `json:"last_success"`
	Entries     int       `json:"entries"`
	Skipped     int       `json:"skipped"`
	Error       string    `json:"error,omitempty"`
	Panel       bool      `json:"panel,omitempty"` // assigned by the central panel
	// Via is where the data came from last: "panel" (the central panel's
	// copy) or "direct" (downloaded by this server).
	Via       string            `json:"via,omitempty"`
	Version   string            `json:"version,omitempty"`  // of the panel's copy
	Versions  map[string]string `json:"versions,omitempty"` // countries: per code
	Counts    map[string]int    `json:"counts,omitempty"`   // countries: per code
	WaitSince time.Time         `json:"wait_since,omitempty"`
	// LastDirect is the last direct download tried while the panel was
	// unavailable; a failed one is not retried for an hour.
	LastDirect time.Time `json:"last_direct,omitempty"`
}

// Store keeps caches and status under dir (state_dir/feeds).
type Store struct {
	Dir   string
	Fetch Fetcher
	Now   func() time.Time
	// Panel, when set, hands out the central panel's copies: lists with
	// source = "panel" and country data come from there first.
	Panel Panel
}

// NewStore returns a store for the configuration's state directory.
func NewStore(cfg *config.Config, version string) *Store {
	return &Store{Dir: filepath.Join(cfg.Paths.StateDir, "feeds"), Fetch: HTTPFetcher(version), Now: time.Now}
}

func (s *Store) loadStatus() map[string]Status {
	m := map[string]Status{}
	if b, err := os.ReadFile(filepath.Join(s.Dir, statusFile)); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

func (s *Store) saveStatus(m map[string]Status) error {
	b, _ := json.MarshalIndent(m, "", "  ")
	return lists.WriteAtomic(filepath.Join(s.Dir, statusFile), b, 0o600)
}

func (s *Store) blPath(name string) string { return filepath.Join(s.Dir, "bl-"+name+".txt") }

// BlocklistFile is the cache file of a blocklist (one network per line).
func (s *Store) BlocklistFile(name string) string { return s.blPath(name) }

// CountryFile is the cache file of a country's networks.
func (s *Store) CountryFile(cc string) string { return s.ccPath(cc) }

// StatusOf returns the saved state of a list ("countries" for the
// country data).
func (s *Store) StatusOf(name string) (Status, bool) {
	st, ok := s.loadStatus()[name]
	return st, ok
}

// CountriesKey names the country data in statuses.
const CountriesKey = countriesKey
func (s *Store) ccPath(cc string) string   { return filepath.Join(s.Dir, "cc-"+cc+".txt") }

func writePrefixes(path string, ps []netip.Prefix) error {
	var b bytes.Buffer
	for _, p := range ps {
		b.WriteString(lists.FormatPrefix(p))
		b.WriteByte('\n')
	}
	return lists.WriteAtomic(path, b.Bytes(), 0o600)
}

func readPrefixes(path string) ([]netip.Prefix, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var out []netip.Prefix
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if p, err := lists.ParseIP(sc.Text()); err == nil {
			out = append(out, p)
		}
	}
	return out, true
}

// Data is the cached content used to build the ruleset.
type Data struct {
	Blocklist []netip.Prefix
	Deny      []netip.Prefix // countries.deny
	Allow     []netip.Prefix // countries.allow_only (without reserved ranges)
	// Missing lists country codes that have no cached data yet.
	Missing []string
}

// Load reads cached data for the configured lists and countries.
func (s *Store) Load(cfg *config.Config) Data {
	var d Data
	for _, b := range cfg.Blocklist {
		if !b.IsEnabled() {
			continue
		}
		ps, _ := readPrefixes(s.blPath(b.Name))
		d.Blocklist = append(d.Blocklist, ps...)
	}
	for _, cc := range cfg.Countries.Deny {
		ps, ok := readPrefixes(s.ccPath(cc))
		if !ok {
			d.Missing = append(d.Missing, cc)
		}
		d.Deny = append(d.Deny, ps...)
	}
	for _, cc := range cfg.Countries.AllowOnly {
		ps, ok := readPrefixes(s.ccPath(cc))
		if !ok {
			d.Missing = append(d.Missing, cc)
		}
		d.Allow = append(d.Allow, ps...)
	}
	return d
}

// NotDownloaded lists enabled blocklists that have no cached data yet.
func (s *Store) NotDownloaded(cfg *config.Config) []string {
	var out []string
	for _, b := range cfg.Blocklist {
		if b.IsEnabled() {
			if _, err := os.Stat(s.blPath(b.Name)); err != nil {
				out = append(out, b.Name)
			}
		}
	}
	return out
}

// Lookup reports which configured lists and countries contain a.
func (s *Store) Lookup(cfg *config.Config, a netip.Addr) []string {
	var out []string
	has := func(path string) bool {
		ps, _ := readPrefixes(path)
		for _, p := range ps {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for _, b := range cfg.Blocklist {
		if b.IsEnabled() && has(s.blPath(b.Name)) {
			out = append(out, "blocklist "+b.Name)
		}
	}
	for _, cc := range cfg.Countries.Deny {
		if has(s.ccPath(cc)) {
			out = append(out, "country "+cc+" (denied)")
		}
	}
	for _, cc := range cfg.Countries.AllowOnly {
		if has(s.ccPath(cc)) {
			out = append(out, "country "+cc+" (allowed)")
		}
	}
	return out
}

// Statuses returns the status of every configured list (and the country
// data, when countries are configured).
func (s *Store) Statuses(cfg *config.Config) []Status {
	m := s.loadStatus()
	var out []Status
	for _, b := range cfg.Blocklist {
		st := m[b.Name]
		st.Name, st.Kind, st.Source, st.Enabled, st.Panel = b.Name, "blocklist", b.URL, b.IsEnabled(), b.Panel
		out = append(out, st)
	}
	if cfg.Countries.Active() {
		st := m[countriesKey]
		st.Name, st.Kind, st.Enabled = countriesKey, "countries", true
		if st.Source == "" {
			st.Source = "DB-IP IP to Country Lite"
		}
		out = append(out, st)
	}
	return out
}

// Result summarizes an update run.
type Result struct {
	Updated   []string
	Errors    []error
	retrySoon bool
}

// RetrySoon asks for another run in a minute: the panel is still
// downloading a list this server has no data for yet.
func (r Result) RetrySoon() bool { return r.retrySoon }

// Changed reports whether any cache changed.
func (r Result) Changed() bool { return len(r.Updated) > 0 }

// Update downloads lists that are due (or all, with force). Failed
// downloads keep the previous cache and are retried after an hour.
func (s *Store) Update(ctx context.Context, cfg *config.Config, force bool) Result {
	var res Result
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		res.Errors = append(res.Errors, err)
		return res
	}
	now := s.Now()
	m := s.loadStatus()
	due := func(st Status, interval time.Duration, source string) bool {
		switch {
		case force, st.LastSuccess.IsZero(), st.Source != source:
			return force || st.Error == "" || now.Sub(st.LastAttempt) >= retryAfter || st.Source != source
		case st.Error != "" && now.Sub(st.LastAttempt) < retryAfter:
			return false
		}
		return now.Sub(st.LastSuccess) >= interval
	}
	for _, b := range cfg.Blocklist {
		if !b.IsEnabled() {
			continue
		}
		st := m[b.Name]
		fallback := false
		if b.FromPanel() && s.Panel != nil {
			if s.blocklistFromPanel(ctx, b, &st, now, force, &res) {
				m[b.Name] = st
				continue
			}
			// the panel cannot help and the data is missing or too old
			fallback = true
			if st.Error != "" && !st.LastDirect.IsZero() && now.Sub(st.LastDirect) < retryAfter {
				m[b.Name] = st
				continue
			}
		} else if !due(st, b.Interval.Duration, b.URL) {
			continue
		}
		panelErr := st.Error
		st.Name, st.Kind, st.Source, st.LastAttempt = b.Name, "blocklist", b.URL, now
		if fallback {
			st.LastDirect = now
		}
		ps, skipped, err := s.fetchList(ctx, b)
		if err != nil {
			st.Error = err.Error()
			if fallback {
				st.Error = panelErr + "; downloading directly failed too: " + err.Error()
			}
			res.Errors = append(res.Errors, fmt.Errorf("blocklist %s: %w", b.Name, err))
		} else if err := writePrefixes(s.blPath(b.Name), ps); err != nil {
			st.Error = err.Error()
			res.Errors = append(res.Errors, err)
		} else {
			st.Error, st.LastSuccess, st.Entries, st.Skipped = "", now, len(ps), skipped
			st.Via, st.Version, st.WaitSince = "direct", "", time.Time{}
			if fallback {
				st.Error = panelErr + " (downloaded directly meanwhile)"
			}
			res.Updated = append(res.Updated, b.Name)
		}
		m[b.Name] = st
	}
	if cfg.Countries.Active() {
		st := m[countriesKey]
		fallback := false
		handled := false
		if s.Panel != nil && cfg.Countries.URL == "" { // a custom source is downloaded here
			handled = s.countriesFromPanel(ctx, cfg, &st, now, force, &res)
			fallback = !handled
			if fallback && st.Error != "" && !st.LastDirect.IsZero() && now.Sub(st.LastDirect) < retryAfter {
				handled = true
			}
		}
		missing := false
		for _, cc := range append(append([]string{}, cfg.Countries.Deny...), cfg.Countries.AllowOnly...) {
			if _, err := os.Stat(s.ccPath(cc)); err != nil {
				missing = true
			}
		}
		if !handled && (fallback || missing || due(st, cfg.Countries.Interval.Duration, st.Source)) {
			panelErr := st.Error
			st.Name, st.Kind, st.LastAttempt = countriesKey, "countries", now
			if fallback {
				st.LastDirect = now
			}
			src, n, err := s.fetchCountries(ctx, cfg)
			if err != nil {
				st.Error = err.Error()
				if fallback {
					st.Error = panelErr + "; downloading directly failed too: " + err.Error()
				}
				res.Errors = append(res.Errors, fmt.Errorf("country data: %w", err))
			} else {
				st.Error, st.LastSuccess, st.Entries, st.Source = "", now, n, src
				st.Via, st.Versions, st.Counts, st.WaitSince = "direct", nil, nil, time.Time{}
				if fallback {
					st.Error = panelErr + " (downloaded directly meanwhile)"
				}
				res.Updated = append(res.Updated, countriesKey)
			}
		}
		m[countriesKey] = st
	}
	if err := s.saveStatus(m); err != nil {
		res.Errors = append(res.Errors, err)
	}
	return res
}

func (s *Store) fetchList(ctx context.Context, b config.Blocklist) ([]netip.Prefix, int, error) {
	data, err := s.Fetch(ctx, b.URL)
	if err != nil {
		return nil, 0, err
	}
	if len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b {
		if data, err = gunzip(data); err != nil {
			return nil, 0, err
		}
	}
	ps, err := Parse(bytes.NewReader(data), b.Format, b.MaxEntries)
	if err != nil {
		return nil, 0, err
	}
	if len(ps) == 0 {
		return nil, 0, errors.New("no addresses found (wrong URL or format?)")
	}
	kept, skipped := FilterReserved(ps)
	return kept, skipped, nil
}

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(zr, maxUnzipped+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxUnzipped {
		return nil, errors.New("file too large after decompression")
	}
	return out, nil
}

// fetchCountries downloads this month's DB-IP file (or last month's, early
// in the month) and writes one cache file per configured country.
func (s *Store) fetchCountries(ctx context.Context, cfg *config.Config) (string, int, error) {
	now := s.Now().UTC()
	var data []byte
	var src string
	var err error
	pattern := DBIPURL
	if cfg.Countries.URL != "" {
		pattern = cfg.Countries.URL
	}
	for _, t := range []time.Time{now, now.AddDate(0, -1, 0)} {
		src = strings.ReplaceAll(pattern, "%s", t.Format("2006-01"))
		data, err = s.Fetch(ctx, src)
		var he *HTTPError
		if err == nil || !errors.As(err, &he) || he.Code != http.StatusNotFound {
			break
		}
	}
	if err != nil {
		return src, 0, err
	}
	if data, err = gunzip(data); err != nil {
		return src, 0, err
	}
	want := map[string]bool{}
	for _, cc := range append(append([]string{}, cfg.Countries.Deny...), cfg.Countries.AllowOnly...) {
		want[cc] = true
	}
	byCC, err := ParseDBIP(bytes.NewReader(data), want)
	if err != nil {
		return src, 0, err
	}
	total := 0
	for cc := range want {
		ps, _ := FilterReserved(byCC[cc])
		if err := writePrefixes(s.ccPath(cc), ps); err != nil {
			return src, 0, err
		}
		total += len(ps)
	}
	if total == 0 {
		return src, 0, errors.New("no ranges found for the configured countries (check the country codes)")
	}
	return src, total, nil
}

// ParseDBIP reads "start,end,CC" rows and returns CIDR prefixes for the
// wanted countries. Adjacent ranges of the same country are merged first.
func ParseDBIP(r io.Reader, want map[string]bool) (map[string][]netip.Prefix, error) {
	type rng struct{ a, b netip.Addr }
	ranges := map[string][]rng{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxLineLength)
	rows := 0
	for sc.Scan() {
		f := strings.Split(strings.TrimSpace(sc.Text()), ",")
		if len(f) < 3 {
			continue
		}
		cc := strings.Trim(strings.ToUpper(f[len(f)-1]), `" `)
		if !want[cc] {
			rows++
			continue
		}
		a, err1 := netip.ParseAddr(strings.Trim(f[0], `" `))
		b, err2 := netip.ParseAddr(strings.Trim(f[1], `" `))
		if err1 != nil || err2 != nil || a.Is4() != b.Is4() || b.Less(a) {
			continue
		}
		rows++
		rs := ranges[cc]
		if n := len(rs); n > 0 && rs[n-1].b.Next() == a {
			rs[n-1].b = b
		} else {
			rs = append(rs, rng{a, b})
		}
		ranges[cc] = rs
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if rows == 0 {
		return nil, errors.New("empty or unrecognized country database")
	}
	out := map[string][]netip.Prefix{}
	for cc, rs := range ranges {
		for _, x := range rs {
			out[cc] = append(out[cc], RangeToPrefixes(x.a, x.b)...)
		}
		sort.Slice(out[cc], func(i, j int) bool { return out[cc][i].Addr().Less(out[cc][j].Addr()) })
	}
	return out, nil
}

// lastAddr returns the last address of p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 1 << (7 - j)
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// RangeToPrefixes converts an inclusive address range to minimal CIDR blocks.
func RangeToPrefixes(a, b netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for a.IsValid() && !b.Less(a) {
		bits := a.BitLen()
		for bits > 0 {
			p := netip.PrefixFrom(a, bits-1)
			if p.Masked().Addr() != a || b.Less(lastAddr(p)) {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(a, bits)
		out = append(out, p)
		last := lastAddr(p)
		if last == b {
			break
		}
		a = last.Next()
	}
	return out
}
