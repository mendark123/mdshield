// Package rules implements log-based detection rules (the equivalent of
// CSF's custom_log / regex.custom.pm), defined in TOML files under rules.d.
//
// Example rule file:
//
//	[[rule]]
//	name        = "sshd"
//	description = "SSH authentication failures"
//	files       = ["/var/log/secure", "/var/log/auth.log"]
//	journal     = ["sshd.service"]           # used if no file exists ("kernel" = kernel log)
//	patterns    = [
//	  'Failed password for (?:invalid user )?\S+ from %IP% port',
//	  'Invalid user \S+ from %IP%',
//	]
//	ignore      = ['Accepted publickey']     # lines matching are skipped
//	threshold   = 5                           # matches ...
//	window      = "10m"                       # ... within this window
//	ban         = "1h"                        # ban duration, or "perm"
//	ports       = ["ssh"]                     # ports of the service, for ban.port_only
//
// Patterns use Go's RE2 syntax, which runs in linear time: a hostile log line
// cannot trigger catastrophic backtracking (ReDoS). Each pattern must capture
// the offending address, either with the %IP% macro or a named group (?P<ip>...).
package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mendark123/mdshield/internal/audit"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/toml"
	"github.com/mendark123/mdshield/internal/weblogs"
)

// IPMacro expands to a capture group matching IPv4 and IPv6 addresses.
// Candidates are validated with net/netip afterwards, so the pattern can stay
// permissive and fast.
const IPMacro = `(?P<ip>[0-9A-Fa-f:][0-9A-Fa-f.:]{1,44}[0-9A-Fa-f])`

type Rule struct {
	Name        string   `toml:"name"`
	Description string   `toml:"description"`
	Enabled     *bool    `toml:"enabled"`
	Panels      []string `toml:"panels"`
	Requires    []string `toml:"requires"`
	// Needs are settings of mdshield.toml the rule cannot work without,
	// e.g. "general.log_dropped"; an enabled rule whose needs are off is
	// reported by mdshield check, the daemon and the web interface.
	Needs []string `toml:"needs"`
	// Action is "ban" (default) or "alert": report every match (logins)
	// instead of counting failures and banning.
	Action    string          `toml:"action"`
	Files     []string        `toml:"files"`
	Journal   []string        `toml:"journal"`
	Patterns  []string        `toml:"patterns"`
	Ignore    []string        `toml:"ignore"`
	Threshold int             `toml:"threshold"`
	Window    config.Duration `toml:"window"`
	Ban       config.Duration `toml:"ban"`
	// Ports are the service's ports: with ban.port_only a temporary ban
	// blocks the address only there (CSF LF_SELECT). Numbers, ranges
	// ("2082-2083") or "ssh" for the ports in sshd_config.
	Ports []string `toml:"ports"`
	// Accounts extract the account name, (?P<user>...), from a line the
	// patterns matched: one account failing from many addresses is a
	// distributed attack (CSF LF_DISTATTACK). The address still comes
	// from the patterns.
	Accounts []string `toml:"accounts"`
	// Logins match successful logins with the account and the address:
	// one account logging in from many addresses is likely compromised
	// (CSF LF_DISTSMTP, LF_DISTFTP).
	Logins []string `toml:"logins"`

	Source   string `toml:"-"` // file the rule was loaded from
	compiled []*regexp.Regexp
	ignore   []*regexp.Regexp
	accounts []*regexp.Regexp
	logins   []*regexp.Regexp
}

type file struct {
	Rule []*Rule `toml:"rule"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
var unitRe = regexp.MustCompile(`^[A-Za-z0-9@_.:-]{1,128}$`)

// IsEnabled reports whether the rule is enabled (default true).
func (r *Rule) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

// AppliesTo reports whether the rule should run on the detected panel.
func (r *Rule) AppliesTo(panel string) bool {
	if len(r.Panels) == 0 {
		return true
	}
	for _, p := range r.Panels {
		if p == panel || (p == "none" && panel == "") {
			return true
		}
	}
	return false
}

// Compile validates the rule and compiles its expressions.
func (r *Rule) Compile() error {
	var errs []error
	add := func(format string, a ...any) {
		errs = append(errs, fmt.Errorf("rule %q: "+format, append([]any{r.Name}, a...)...))
	}
	if !nameRe.MatchString(r.Name) {
		add("name must be lowercase letters, digits, '-', '_' or '.'")
	}
	if len(r.Files) == 0 && len(r.Journal) == 0 {
		add("needs at least one entry in files or journal")
	}
	for _, f := range r.Files {
		if f == weblogs.Macro {
			continue
		}
		if !filepath.IsAbs(f) {
			add("file %q must be an absolute path", f)
		} else if _, err := filepath.Match(f, ""); err != nil {
			add("file %q: bad glob pattern", f)
		}
	}
	for _, f := range r.Requires {
		if !filepath.IsAbs(f) {
			add("requires %q must be an absolute path", f)
		}
	}
	for _, n := range r.Needs {
		if _, ok := settings[n]; !ok {
			add("needs %q: unknown setting (known: %s)", n, strings.Join(knownSettings(), ", "))
		}
	}
	for _, u := range r.Journal {
		if !unitRe.MatchString(u) {
			add("invalid journal unit %q", u)
		}
	}
	if len(r.Patterns) == 0 {
		add("needs at least one pattern")
	}
	if err := checkPorts(r.Ports); err != nil {
		add("%v", err)
	}
	switch r.Action {
	case "", "ban":
		r.Action = "ban"
		if r.Threshold < 1 {
			add("threshold must be >= 1")
		}
		if r.Window.Duration <= 0 {
			add("window must be a positive duration like \"10m\"")
		}
		if r.Ban.Duration == 0 {
			add("ban must be a duration like \"1h\" or \"perm\"")
		}
	case "alert":
		if r.Threshold == 0 {
			r.Threshold = 1
		}
		if r.Window.Duration == 0 {
			r.Window.Duration = time.Minute
		}
	default:
		add("action must be \"ban\" or \"alert\"")
	}
	r.compiled = nil
	for _, p := range r.Patterns {
		re, err := regexp.Compile(strings.ReplaceAll(p, "%IP%", IPMacro))
		if err != nil {
			add("pattern %q: %v", p, err)
			continue
		}
		if re.SubexpIndex("ip") < 0 && r.Action != "alert" {
			add("pattern %q must capture the address with %%IP%% or (?P<ip>...)", p)
			continue
		}
		r.compiled = append(r.compiled, re)
	}
	r.accounts, r.logins = nil, nil
	for _, p := range r.Accounts {
		re, err := regexp.Compile(strings.ReplaceAll(p, "%IP%", IPMacro))
		if err != nil {
			add("accounts pattern %q: %v", p, err)
		} else if re.SubexpIndex("user") < 0 {
			add("accounts pattern %q must capture the account with (?P<user>...)", p)
		} else {
			r.accounts = append(r.accounts, re)
		}
	}
	for _, p := range r.Logins {
		re, err := regexp.Compile(strings.ReplaceAll(p, "%IP%", IPMacro))
		if err != nil {
			add("logins pattern %q: %v", p, err)
		} else if re.SubexpIndex("user") < 0 || re.SubexpIndex("ip") < 0 {
			add("logins pattern %q must capture the account with (?P<user>...) and the address with %%IP%%", p)
		} else {
			r.logins = append(r.logins, re)
		}
	}
	if r.Action == "alert" && (len(r.Accounts) > 0 || len(r.Logins) > 0) {
		add("accounts and logins are for ban rules")
	}
	r.ignore = nil
	for _, p := range r.Ignore {
		re, err := regexp.Compile(p)
		if err != nil {
			add("ignore pattern %q: %v", p, err)
			continue
		}
		r.ignore = append(r.ignore, re)
	}
	return errors.Join(errs...)
}

// Match returns the offending address if line matches the rule.
func (r *Rule) Match(line string) (netip.Addr, bool) {
	for _, re := range r.ignore {
		if re.MatchString(line) {
			return netip.Addr{}, false
		}
	}
	for _, re := range r.compiled {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		cand := strings.Trim(m[re.SubexpIndex("ip")], "[]")
		// Tolerate "addr:port" for IPv4 (e.g. "1.2.3.4:5678").
		if strings.Count(cand, ":") == 1 && strings.Contains(cand, ".") {
			cand, _, _ = strings.Cut(cand, ":")
		}
		p, err := lists.ParseIP(cand)
		if err != nil || !p.IsSingleIP() {
			continue
		}
		return p.Addr(), true
	}
	return netip.Addr{}, false
}

// MaxBanPorts caps how many ports one rule can block an address on.
const MaxBanPorts = 64

// SSHPorts finds sshd's ports for the "ssh" entry of ports.
var SSHPorts = audit.SSHPorts

func checkPorts(list []string) error {
	n := 0
	for _, p := range list {
		if p == "ssh" {
			n++
			continue
		}
		specs, err := config.ParsePorts([]string{p})
		if err != nil {
			return fmt.Errorf("ports: %q is not a port, a range like \"2082-2083\" or \"ssh\"", p)
		}
		n += specs[0].To - specs[0].From + 1
	}
	if n > MaxBanPorts {
		return fmt.Errorf("ports: at most %d ports", MaxBanPorts)
	}
	return nil
}

// BanPorts returns the ports a port-only ban of this rule blocks, sorted,
// or nil when the rule has none.
func (r *Rule) BanPorts() []int {
	seen := map[int]bool{}
	var out []int
	addPort := func(n int) {
		if !seen[n] && len(out) < MaxBanPorts {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, p := range r.Ports {
		if p == "ssh" {
			for _, n := range SSHPorts() {
				addPort(n)
			}
			continue
		}
		if specs, err := config.ParsePorts([]string{p}); err == nil {
			for n := specs[0].From; n <= specs[0].To; n++ {
				addPort(n)
			}
		}
	}
	sort.Ints(out)
	return out
}

// MaxAccountLen caps account names kept from logs (attacker-chosen text).
const MaxAccountLen = 128

func account(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > MaxAccountLen {
		s = s[:MaxAccountLen]
	}
	return s
}

// Account returns the account of a failure line, or "" when the rule
// cannot tell (or the line is not a failure of this rule).
func (r *Rule) Account(line string) string {
	for _, re := range r.accounts {
		if m := re.FindStringSubmatch(line); m != nil {
			return account(m[re.SubexpIndex("user")])
		}
	}
	return ""
}

// Login matches a successful login of the rule's service.
func (r *Rule) Login(line string) (netip.Addr, string, bool) {
	if len(r.logins) == 0 {
		return netip.Addr{}, "", false
	}
	for _, re := range r.ignore {
		if re.MatchString(line) {
			return netip.Addr{}, "", false
		}
	}
	for _, re := range r.logins {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		p, err := lists.ParseIP(strings.Trim(m[re.SubexpIndex("ip")], "[]"))
		user := account(m[re.SubexpIndex("user")])
		if err != nil || !p.IsSingleIP() || user == "" {
			continue
		}
		return p.Addr(), user, true
	}
	return netip.Addr{}, "", false
}

// HasAccounts reports whether the rule can tell accounts of failures.
func (r *Rule) HasAccounts() bool { return len(r.accounts) > 0 }

// HasLogins reports whether the rule recognises successful logins.
func (r *Rule) HasLogins() bool { return len(r.logins) > 0 }

// IsAlert reports whether the rule reports matches instead of banning.
func (r *Rule) IsAlert() bool { return r.Action == "alert" }

// AlertMatch is a match of an alert rule.
type AlertMatch struct {
	IP   netip.Addr // invalid when the pattern has no address
	User string
}

// Alert matches an alert rule. The address and the (?P<user>...) group are
// optional; ignore patterns apply as for ban rules.
func (r *Rule) Alert(line string) (AlertMatch, bool) {
	for _, re := range r.ignore {
		if re.MatchString(line) {
			return AlertMatch{}, false
		}
	}
	for _, re := range r.compiled {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var am AlertMatch
		if i := re.SubexpIndex("ip"); i >= 0 {
			if p, err := lists.ParseIP(strings.Trim(m[i], "[]")); err == nil && p.IsSingleIP() {
				am.IP = p.Addr()
			}
		}
		if i := re.SubexpIndex("user"); i >= 0 {
			am.User = m[i]
		}
		return am, true
	}
	return AlertMatch{}, false
}

// LoadDir loads every *.toml file in dir, sorted by name. Rule names must be
// unique across files.
func LoadDir(dir string) ([]*Rule, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.toml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var out []*Rule
	var errs []error
	seen := map[string]string{}
	for _, p := range paths {
		rs, err := LoadFile(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range rs {
			if prev, dup := seen[r.Name]; dup {
				errs = append(errs, fmt.Errorf("%s: rule %q already defined in %s", p, r.Name, prev))
				continue
			}
			seen[r.Name] = p
			out = append(out, r)
		}
	}
	return out, errors.Join(errs...)
}

// LoadFile loads and compiles the rules in one file.
func LoadFile(path string) ([]*Rule, error) {
	var f file
	if err := toml.DecodeFile(path, &f); err != nil {
		return nil, err
	}
	var errs []error
	for _, r := range f.Rule {
		r.Source = path
		if err := r.Compile(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return f.Rule, nil
}

// Installed reports whether the program the rule protects is present: true
// when requires is empty or at least one listed path exists. This keeps
// rules off shared logs (/var/log/messages, /var/log/maillog) when their
// service is not installed.
func (r *Rule) Installed() bool {
	if len(r.Requires) == 0 {
		return true
	}
	for _, p := range r.Requires {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// MaxGlobFiles caps how many files one glob may expand to.
const MaxGlobFiles = 2000

// ExistingFiles returns the rule's files that exist on this system. Entries
// may be glob patterns (e.g. "/usr/local/apache/domlogs/*-ssl_log"),
// expanded when the daemon starts or reloads (and every few minutes, for
// new sites). The entry "%WEBLOGS%" stands for web, the websites' access
// logs chosen for the panel (package weblogs).
func (r *Rule) ExistingFiles(web []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range r.Files {
		matches := []string{f}
		if f == weblogs.Macro {
			matches = web
		} else if strings.ContainsAny(f, "*?[") {
			matches, _ = filepath.Glob(f)
			if len(matches) > MaxGlobFiles {
				matches = matches[:MaxGlobFiles]
			}
		}
		for _, m := range matches {
			if seen[m] {
				continue
			}
			if st, err := os.Stat(m); err == nil && st.Mode().IsRegular() {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// Tracker counts matches per (rule, address) in a sliding window.
type Tracker struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func NewTracker() *Tracker { return &Tracker{hits: map[string][]time.Time{}} }

// Hit records a match and returns the number of matches within window.
func (t *Tracker) Hit(rule string, a netip.Addr, now time.Time, window time.Duration) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := rule + "|" + a.String()
	h := t.hits[k]
	cut := 0
	for cut < len(h) && now.Sub(h[cut]) >= window {
		cut++
	}
	h = append(h[cut:], now)
	t.hits[k] = h
	return len(h)
}

// Reset forgets matches for an address (after it was banned).
func (t *Tracker) Reset(rule string, a netip.Addr) {
	t.mu.Lock()
	delete(t.hits, rule+"|"+a.String())
	t.mu.Unlock()
}

// GC drops entries with no hits inside maxWindow.
func (t *Tracker) GC(now time.Time, maxWindow time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, h := range t.hits {
		if len(h) == 0 || now.Sub(h[len(h)-1]) >= maxWindow {
			delete(t.hits, k)
		}
	}
}

// settings a rule can need, by their name in mdshield.toml.
var settings = map[string]func(*config.Config) bool{
	"general.log_dropped": func(c *config.Config) bool { return c.General.LogDropped },
}

func knownSettings() []string {
	var out []string
	for k := range settings {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Unmet lists the settings the rule needs that are off in c. Rules that
// read MDShield's own drop log need general.log_dropped even without
// saying so (rules files from before "needs" existed).
func (r *Rule) Unmet(c *config.Config) []string {
	needs := append([]string(nil), r.Needs...)
	for _, p := range r.Patterns {
		if strings.Contains(p, "mdshield-in-drop:") || strings.Contains(p, "mdshield-out-drop:") {
			needs = append(needs, "general.log_dropped")
			break
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, n := range needs {
		if f, ok := settings[n]; ok && !f(c) && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// UnmetText says in words what an enabled rule is missing, or "".
func (r *Rule) UnmetText(c *config.Config) string {
	u := r.Unmet(c)
	if len(u) == 0 {
		return ""
	}
	parts := make([]string, len(u))
	for i, n := range u {
		parts[i] = n + " = true"
	}
	return "matches nothing until " + strings.Join(parts, " and ") + " is set in mdshield.toml"
}
