// Package config defines mdshield.toml, its defaults and validation.
package config

import (
	"errors"
	"fmt"
	"github.com/mendark123/mdshield/internal/panel"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/toml"
)

// DefaultPath is the main configuration file.
const DefaultPath = "/etc/mdshield/mdshield.toml"

// Duration accepts Go durations plus a "d" (day) suffix, e.g. "90s", "1h30m",
// "7d". The special values "perm"/"permanent" yield Permanent.
type Duration struct{ time.Duration }

// Permanent marks a ban that never expires.
const Permanent = time.Duration(-1)

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func (d Duration) String() string { return FormatDuration(d.Duration) }

// FormatDuration prints durations the way they are written in the config:
// "30s", "10m", "1h30m", "7d", "permanent".
func FormatDuration(d time.Duration) string {
	if d == Permanent {
		return "permanent"
	}
	if d <= 0 {
		return "0"
	}
	var b strings.Builder
	if days := d / (24 * time.Hour); days > 0 {
		fmt.Fprintf(&b, "%dd", days)
		d -= days * 24 * time.Hour
	}
	for _, u := range []struct {
		unit time.Duration
		s    string
	}{{time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
		if n := d / u.unit; n > 0 {
			fmt.Fprintf(&b, "%d%s", n, u.s)
			d -= n * u.unit
		}
	}
	return b.String()
}

// ParseDuration parses "30s", "10m", "1h", "7d", "1d12h", "perm".
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "perm", "permanent":
		return Permanent, nil
	case "0":
		return 0, nil
	case "":
		return 0, fmt.Errorf("empty duration")
	}
	var total time.Duration
	if i := strings.Index(s, "d"); i > 0 {
		days, err := strconv.Atoi(s[:i])
		if err != nil || days < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		total = time.Duration(days) * 24 * time.Hour
		s = s[i+1:]
	}
	if s != "" {
		v, err := time.ParseDuration(s)
		if err != nil || v < 0 {
			return 0, fmt.Errorf("invalid duration %q (examples: 30s, 10m, 1h, 7d, perm)", s)
		}
		total += v
	}
	return total, nil
}

type Config struct {
	General     General     `toml:"general"`
	Ports       Ports       `toml:"ports"`
	Protection  Protection  `toml:"protection"`
	Ban         Ban         `toml:"ban"`
	Alerts      Alerts      `toml:"alerts"`
	Docker      Docker      `toml:"docker"`
	Blocklist   []Blocklist `toml:"blocklist"`
	Countries   Countries   `toml:"countries"`
	Process     Process     `toml:"process_tracking"`
	DirWatch    DirWatch    `toml:"dir_watch"`
	ConnTrack   ConnTrack   `toml:"connection_tracking"`
	Integrity   Integrity   `toml:"integrity"`
	Accounts    Accounts    `toml:"accounts"`
	Load        LoadAlert   `toml:"load"`
	RBL         RBL         `toml:"rbl"`
	DynDNS      DynDNS      `toml:"dyndns"`
	Distributed Distributed `toml:"distributed"`
	WebLogs     WebLogs     `toml:"weblogs"`
	Knock       []Knock     `toml:"port_knocking"`
	Paths       Paths       `toml:"paths"`
	Web         Web         `toml:"web"`
	Central     Central     `toml:"central"`

	// PanelReplaced lists the local blocklists that a blocklist from the
	// central panel replaces (same name or same URL): local name -> panel name.
	PanelReplaced map[string]string `toml:"-"`
}

// Central connects this server to an MDShield central panel. Set it up
// with 'mdshield join <panel> <token>'; the panel never connects here, this
// server connects out to it.
type Central struct {
	Enabled     bool   `toml:"enabled"`
	URL         string `toml:"url"`          // https://panel:8445
	ReadOnly    bool   `toml:"read_only"`    // the panel can look but not change anything
	AllowConfig bool   `toml:"allow_config"` // the panel may edit mdshield.toml, rules and blocklists
	Dir         string `toml:"dir"`          // certificates from 'mdshield join'
}

// Blocklist is an external list of addresses to block (CSF csf.blocklists).
type Blocklist struct {
	Name       string   `toml:"name"`
	URL        string   `toml:"url"`
	Format     string   `toml:"format"` // auto | dshield
	Interval   Duration `toml:"interval"`
	MaxEntries int      `toml:"max_entries"`
	Enabled    *bool    `toml:"enabled"`
	// Source: "direct" (this server downloads it) or "panel" (the central
	// panel downloads it once and hands it out; written by the panel).
	Source string `toml:"source"`
	Panel  bool   `toml:"-"` // from the central panel
}

// FromPanel reports whether the list's data comes from the central panel.
func (b Blocklist) FromPanel() bool { return b.Panel && b.Source == "panel" }

// IsEnabled reports whether the list is enabled (default true).
func (b Blocklist) IsEnabled() bool { return b.Enabled == nil || *b.Enabled }

// Countries configures country blocking (CSF CC_DENY / CC_ALLOW_FILTER).
// Data: DB-IP IP to Country Lite (CC BY 4.0), https://db-ip.com
type Countries struct {
	Deny           []string `toml:"deny"`
	AllowOnly      []string `toml:"allow_only"`
	AllowOnlyPorts []string `toml:"allow_only_ports"`
	Interval       Duration `toml:"interval"`
	// URL overrides the data source (a mirror of the DB-IP CSV, gzipped);
	// "%s" is replaced by the month (YYYY-MM). Empty = DB-IP.
	URL string `toml:"url"`
}

// Active reports whether any country rule is configured.
func (c Countries) Active() bool { return len(c.Deny) > 0 || len(c.AllowOnly) > 0 }

// Process configures process tracking (CSF PT_*).
type Process struct {
	Enabled  bool     `toml:"enabled"`
	Interval Duration `toml:"interval"`
	// Suspicious: executables in /tmp, /var/tmp or /dev/shm, executables
	// deleted from outside system directories, and listening sockets opened
	// by interpreters or by programs outside system directories (non-root).
	Suspicious bool `toml:"suspicious"`
	// Limits for non-system users (uid >= UID_MIN); 0 disables each.
	MaxProcesses int      `toml:"max_processes"`
	MaxMemoryMB  int      `toml:"max_memory_mb"`
	MaxRuntime   Duration `toml:"max_runtime"`
	// Kill processes that are suspicious or over a limit (default: alert only).
	Kill        bool     `toml:"kill"`
	IgnoreUsers []string `toml:"ignore_users"`
	IgnoreExe   []string `toml:"ignore_exe"` // regular expressions
	IgnoreCmd   []string `toml:"ignore_cmd"` // regular expressions
}

// DirWatch configures directory watching (CSF LF_DIRWATCH).
type DirWatch struct {
	Enabled    bool     `toml:"enabled"`
	Interval   Duration `toml:"interval"`
	Paths      []string `toml:"paths"`
	Depth      int      `toml:"depth"`
	Quarantine bool     `toml:"quarantine"`
	Ignore     []string `toml:"ignore"` // regular expressions on the path
}

// ConnTrack bans addresses holding too many connections (CSF CT_LIMIT).
type ConnTrack struct {
	Enabled      bool     `toml:"enabled"`
	Limit        int      `toml:"limit"`
	Interval     Duration `toml:"interval"`
	Ban          Duration `toml:"ban"`
	Ports        []string `toml:"ports"` // local ports to count; empty = all
	SkipTimeWait bool     `toml:"skip_time_wait"`
}

// Integrity reports changed system files (CSF LF_INTEGRITY).
type Integrity struct {
	Enabled  bool     `toml:"enabled"`
	Interval Duration `toml:"interval"`
	Paths    []string `toml:"paths"`
	Ignore   []string `toml:"ignore"` // regular expressions on the path
	// VerifyRPM: changes that match the RPM database (package updates) are
	// accepted silently.
	VerifyRPM bool `toml:"verify_rpm"`
	// ReportUpdates: after a package transaction, one informational
	// report: the packages installed or updated, and whether a restart
	// is needed (new kernel, or needs-restarting -r).
	ReportUpdates bool `toml:"report_updates"`
}

// Accounts reports user account changes (CSF AT_ALERT).
type Accounts struct {
	Enabled  bool     `toml:"enabled"`
	Interval Duration `toml:"interval"`
}

// LoadAlert alerts on a high load average (CSF PT_LOAD).
type LoadAlert struct {
	Enabled  bool     `toml:"enabled"`
	Average  int      `toml:"average"`  // 1, 5 or 15 minutes
	Level    int      `toml:"level"`    // 0 = twice the number of CPUs
	Interval Duration `toml:"interval"` // how often to look
	Skip     Duration `toml:"skip"`     // no new alert for this long
}

// WebLogs chooses the websites' access logs that the web rules read
// (files = ["%WEBLOGS%"] in a rule).
type WebLogs struct {
	// Files replaces the automatic choice (per panel) with these paths or
	// glob patterns.
	Files []string `toml:"files"`
}

// Distributed watches accounts rather than addresses: one account tried
// from many addresses (CSF LF_DISTATTACK) or logged into from many
// addresses (CSF LF_DISTSMTP, LF_DISTFTP). The rules tell the accounts
// with their accounts and logins patterns.
type Distributed struct {
	// Failures bans the addresses of a distributed attack on an account.
	Failures bool `toml:"failures"`
	// Logins bans the addresses that logged into one account from too
	// many places: a stolen password.
	Logins bool `toml:"logins"`
	// Addresses is how many distinct addresses trigger it, within Window.
	Addresses int      `toml:"addresses"`
	Window    Duration `toml:"window"`
	Ban       Duration `toml:"ban"`
	// IgnoreUsers are accounts never counted (shared or automated ones).
	IgnoreUsers []string `toml:"ignore_users"`
	// Alert e-mails each attack or compromised account once.
	Alert bool `toml:"alert"`
}

// IgnoresUser reports whether an account is in ignore_users.
func (d Distributed) IgnoresUser(u string) bool {
	for _, x := range d.IgnoreUsers {
		if strings.EqualFold(strings.TrimSpace(x), u) {
			return true
		}
	}
	return false
}

// DynDNS allows addresses by host name (CSF DYNDNS): the names in
// paths.dyndns_list are looked up every interval.
type DynDNS struct {
	// Interval between lookups; "0" turns the feature off.
	Interval Duration `toml:"interval"`
	// Ignore only keeps the addresses from being banned instead of
	// allowing them on every port (CSF DYNDNS_IGNORE).
	Ignore bool `toml:"ignore"`
}

// RBL checks the server's public addresses against DNS blacklists
// (CSF RBLCheck).
type RBL struct {
	Enabled   bool     `toml:"enabled"`
	Interval  Duration `toml:"interval"`
	Addresses []string `toml:"addresses"` // extra (public address behind NAT)
	Lists     []string `toml:"lists"`
}

// DefaultRBLs are DNS blacklists that answer queries from any resolver
// without registration (Spamhaus refuses queries from public resolvers
// such as 8.8.8.8; the check reports that instead of a listing).
var DefaultRBLs = []string{"zen.spamhaus.org", "b.barracudacentral.org", "bl.spamcop.net",
	"psbl.surriel.com", "bl.mailspike.net", "dnsbl-1.uceprotect.net", "ix.dnsbl.manitu.net",
	"dnsbl.dronebl.org", "all.s5h.net"}

// Knock protects a port with a knock sequence (CSF PORTKNOCKING).
type Knock struct {
	Port     int      `toml:"port"`
	Proto    string   `toml:"proto"`
	Sequence []int    `toml:"sequence"`
	Timeout  Duration `toml:"timeout"`
}

// Docker controls forwarded (container) traffic. Docker publishes ports with
// DNAT, so that traffic never reaches the input chain: without these rules
// deny lists would not protect containers.
type Docker struct {
	Mode              string   `toml:"mode"` // auto | on | off
	ApplyLists        bool     `toml:"apply_lists"`
	RestrictPublished bool     `toml:"restrict_published"`
	PublishedTCP      []string `toml:"published_tcp"`
	PublishedUDP      []string `toml:"published_udp"`
	Interfaces        []string `toml:"interfaces"`
}

type General struct {
	Testing        bool     `toml:"testing"`
	TestingTimeout Duration `toml:"testing_timeout"`
	IPv6           bool     `toml:"ipv6"`
	LogDropped     bool     `toml:"log_dropped"`
	LogLevel       string   `toml:"log_level"`
	Panel          string   `toml:"panel"`
}

type Ports struct {
	TCPIn           []string `toml:"tcp_in"`
	TCPOut          []string `toml:"tcp_out"`
	UDPIn           []string `toml:"udp_in"`
	UDPOut          []string `toml:"udp_out"`
	EgressFiltering bool     `toml:"egress_filtering"`
	ICMPIn          bool     `toml:"icmp_in"`
	ICMPInRate      string   `toml:"icmp_in_rate"`
	ICMPOut         bool     `toml:"icmp_out"`
}

type Protection struct {
	SYNFlood       bool        `toml:"syn_flood"`
	SYNFloodRate   string      `toml:"syn_flood_rate"`
	SYNFloodBurst  int         `toml:"syn_flood_burst"`
	ConnLimit      []ConnLimit `toml:"conn_limit"`
	PortFlood      []PortFlood `toml:"port_flood"`
	SMTPBlock      bool        `toml:"smtp_block"`
	SMTPAllowUsers []string    `toml:"smtp_allow_users"`
	SMTPPorts      []string    `toml:"smtp_ports"`
	ListsNewOnly   bool        `toml:"lists_new_only"`
}

// ConnLimit caps concurrent connections per source IP to a port (CSF CONNLIMIT).
type ConnLimit struct {
	Port  int `toml:"port"`
	Limit int `toml:"limit"`
}

// PortFlood rate-limits new connections per source IP to a port (CSF PORTFLOOD).
type PortFlood struct {
	Port  int    `toml:"port"`
	Proto string `toml:"proto"`
	Rate  string `toml:"rate"`
	Burst int    `toml:"burst"`
}

type Ban struct {
	PermAfter  int      `toml:"perm_after"`
	PermWindow Duration `toml:"perm_window"`
	// PermExpire lifts automatic permanent bans (perm_after) after this
	// long; 0 keeps them forever. Entries added by hand never expire.
	PermExpire      Duration `toml:"perm_expire"`
	IgnoreServerIPs bool     `toml:"ignore_server_ips"`
	// PortOnly blocks a temporarily banned address only on the ports of
	// the service it attacked (the rule's ports), CSF LF_SELECT. Rules
	// without ports and permanent bans still block every port.
	PortOnly bool `toml:"port_only"`
	// Escalation lengthens repeated temporary bans (BFD BAN_ESCALATION):
	// "none", or "double" (each ban after escalate_after lasts twice as
	// long as the previous one, up to escalation_cap).
	Escalation    string   `toml:"escalation"`
	EscalateAfter int      `toml:"escalate_after"`
	EscalationCap Duration `toml:"escalation_cap"`
}

// BanDuration is how long the count-th ban (within perm_window) of a rule
// with base duration d lasts.
func (b Ban) BanDuration(d time.Duration, count int) time.Duration {
	if b.Escalation != "double" || count <= b.EscalateAfter || d <= 0 {
		return d
	}
	limit := b.EscalationCap.Duration
	if limit < d {
		limit = d
	}
	for i := b.EscalateAfter; i < count && d < limit; i++ {
		d *= 2
	}
	if d > limit {
		d = limit
	}
	return d
}

type Alerts struct {
	Email    string `toml:"email"`
	From     string `toml:"from"`
	Sendmail string `toml:"sendmail"`
	// SMTP sends through a mail server instead of sendmail:
	// smtps://host:465 or smtp://host:587 (STARTTLS).
	SMTP             string `toml:"smtp"`
	SMTPUser         string `toml:"smtp_user"`
	SMTPPasswordFile string `toml:"smtp_password_file"`
	OnBan            bool   `toml:"on_ban"`
	OnPermBan        bool   `toml:"on_perm_ban"`
	// OnLogin e-mails matches of alert rules (SSH login, su to root, web login).
	OnLogin bool `toml:"on_login"`
	// OnSystem e-mails process tracking and directory watch findings.
	OnSystem bool `toml:"on_system"`
	// MaxPerHour caps alert e-mails per kind, so an attack cannot flood the mailbox.
	MaxPerHour int `toml:"max_per_hour"`
}

type Paths struct {
	RulesDir   string `toml:"rules_dir"`
	AllowList  string `toml:"allow_list"`
	DenyList   string `toml:"deny_list"`
	IgnoreList string `toml:"ignore_list"`
	StateDir   string `toml:"state_dir"`
	WebUsers   string `toml:"web_users"`
	Socket     string `toml:"socket"`
	Blocklists string `toml:"blocklists"`
	DynDNSList string `toml:"dyndns_list"`
}

// Web configures the web interface (mdshield-web.service).
type Web struct {
	Enabled        bool     `toml:"enabled"`
	Listen         string   `toml:"listen"`
	AllowFrom      []string `toml:"allow_from"`
	CertFile       string   `toml:"cert_file"`
	KeyFile        string   `toml:"key_file"`
	SessionTimeout Duration `toml:"session_timeout"`
}

// Default returns a safe configuration: SSH and common services open,
// testing mode on, egress unfiltered.
func Default() *Config {
	return &Config{
		General: General{
			Testing:        true,
			TestingTimeout: Duration{5 * time.Minute},
			IPv6:           true,
			LogLevel:       "info",
			Panel:          "auto",
		},
		Ports: Ports{
			TCPIn:      []string{"22", "80", "443"},
			TCPOut:     []string{"20", "21", "22", "25", "53", "80", "443", "587", "853"},
			UDPIn:      []string{},
			UDPOut:     []string{"53", "123"},
			ICMPIn:     true,
			ICMPInRate: "10/second",
			ICMPOut:    true,
		},
		Protection: Protection{
			SYNFloodRate:   "100/second",
			SYNFloodBurst:  150,
			SMTPAllowUsers: []string{"root", "postfix", "exim", "mailnull", "mail"},
			SMTPPorts:      []string{"25", "465", "587"},
		},
		Ban: Ban{
			PermAfter:       4,
			PermWindow:      Duration{24 * time.Hour},
			Escalation:      "none",
			EscalateAfter:   1,
			EscalationCap:   Duration{24 * time.Hour},
			IgnoreServerIPs: true,
		},
		Alerts: Alerts{
			Sendmail:         "/usr/sbin/sendmail",
			SMTPPasswordFile: "/etc/mdshield/smtp.secret",
			OnPermBan:        true,
			OnLogin:          true,
			OnSystem:         true,
			MaxPerHour:       30,
		},
		Docker: Docker{
			Mode:         "auto",
			ApplyLists:   true,
			PublishedTCP: []string{},
			PublishedUDP: []string{},
			Interfaces:   []string{"docker0", "br-*", "podman*", "cni-*"},
		},
		Countries: Countries{Deny: []string{}, AllowOnly: []string{}, AllowOnlyPorts: []string{},
			Interval: Duration{7 * 24 * time.Hour}},
		Process: Process{Enabled: true, Interval: Duration{time.Minute}, Suspicious: true,
			IgnoreUsers: []string{}, IgnoreExe: []string{}, IgnoreCmd: []string{}},
		DirWatch: DirWatch{Enabled: true, Interval: Duration{5 * time.Minute},
			Paths: []string{"/tmp", "/var/tmp", "/dev/shm"}, Depth: 3, Ignore: []string{}},
		ConnTrack: ConnTrack{Enabled: true, Limit: 300, Interval: Duration{30 * time.Second},
			Ban: Duration{30 * time.Minute}, Ports: []string{}, SkipTimeWait: true},
		Integrity: Integrity{Enabled: true, Interval: Duration{time.Hour}, VerifyRPM: true, Ignore: []string{},
			Paths: []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
				"/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/cron.d",
				"/etc/crontab", "/etc/ssh/sshd_config", "/etc/pam.d", "/etc/profile.d"}},
		Accounts: Accounts{Enabled: true, Interval: Duration{time.Minute}},
		Load:     LoadAlert{Enabled: true, Average: 5, Interval: Duration{30 * time.Second}, Skip: Duration{time.Hour}},
		RBL: RBL{Enabled: false, Interval: Duration{12 * time.Hour}, Addresses: []string{},
			Lists: append([]string(nil), DefaultRBLs...)},
		DynDNS:  DynDNS{Interval: Duration{10 * time.Minute}},
		WebLogs: WebLogs{Files: []string{}},
		Distributed: Distributed{Failures: true, Logins: true, Addresses: 10, Window: Duration{time.Hour},
			Ban: Duration{time.Hour}, IgnoreUsers: []string{}, Alert: true},
		Paths: Paths{
			RulesDir:   "/etc/mdshield/rules.d",
			AllowList:  "/etc/mdshield/allow.list",
			DenyList:   "/etc/mdshield/deny.list",
			IgnoreList: "/etc/mdshield/ignore.list",
			StateDir:   "/var/lib/mdshield",
			WebUsers:   "/etc/mdshield/web-users.toml",
			Blocklists: "/etc/mdshield/blocklists.toml",
			DynDNSList: "/etc/mdshield/dyndns.list",
			Socket:     "/run/mdshield/api.sock",
		},
		Web: Web{
			Listen:         "127.0.0.1:8443",
			AllowFrom:      []string{},
			SessionTimeout: Duration{30 * time.Minute},
		},
		Central: Central{AllowConfig: true, Dir: "/etc/mdshield/central"},
	}
}

// Parse decodes configuration text over the defaults and validates it.
func Parse(data []byte) (*Config, error) {
	c := Default()
	if err := toml.Unmarshal(data, c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Load reads path over the defaults, adds the lists from the blocklists
// file (paths.blocklists) and validates the result.
func Load(path string) (*Config, error) {
	c := Default()
	if err := toml.DecodeFile(path, c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if data, err := os.ReadFile(c.Paths.Blocklists); err == nil {
		bl, err := ParseBlocklists(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Paths.Blocklists, err)
		}
		c.Blocklist = append(c.Blocklist, bl...)
		if err := c.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", c.Paths.Blocklists, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if c.Central.Enabled && c.Central.Dir != "" {
		p := filepath.Join(c.Central.Dir, PanelBlocklistsFile)
		if data, err := os.ReadFile(p); err == nil {
			panel, err := ParseBlocklists(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			c.Blocklist, c.PanelReplaced = MergePanelBlocklists(c.Blocklist, panel)
		} else if !os.IsNotExist(err) && !os.IsPermission(err) {
			// The panel directory is readable by root only: the web
			// interface (its own user) does not need these lists, it asks
			// the daemon. Only a file that exists and cannot be read by
			// root is an error.
			return nil, err
		}
	}
	return c, nil
}

// PanelBlocklistsFile holds the blocklists the central panel assigns to
// this server, in the [central] directory. The agent writes it.
const PanelBlocklistsFile = "blocklists.toml"

// MergePanelBlocklists adds the panel's blocklists to the local ones. A
// panel list replaces a local list with the same name or the same URL, so
// nothing is downloaded twice and the panel decides (it may also turn a
// list off on this server).
func MergePanelBlocklists(local, panel []Blocklist) ([]Blocklist, map[string]string) {
	byName, byURL := map[string]string{}, map[string]string{}
	for _, p := range panel {
		byName[p.Name] = p.Name
		byURL[p.URL] = p.Name
	}
	replaced := map[string]string{}
	var out []Blocklist
	for _, l := range local {
		if n, ok := byName[l.Name]; ok {
			replaced[l.Name] = n
			continue
		}
		if n, ok := byURL[l.URL]; ok {
			replaced[l.Name] = n
			continue
		}
		out = append(out, l)
	}
	for _, p := range panel {
		p.Panel = true
		out = append(out, p)
	}
	return out, replaced
}

// ParseBlocklists decodes and validates a blocklists file.
func ParseBlocklists(data []byte) ([]Blocklist, error) {
	var f struct {
		Blocklist []Blocklist `toml:"blocklist"`
	}
	if err := toml.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	c := Default()
	c.Blocklist = f.Blocklist
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c.Blocklist, nil
}

var feedNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)
var ccRe = regexp.MustCompile(`^[A-Z]{2}$`)

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}\*?$`)

var rateRe = regexp.MustCompile(`^[1-9][0-9]{0,8}/(second|minute|hour|day)$`)

// ValidRate reports whether s is an nftables rate like "10/second".
func ValidRate(s string) bool { return rateRe.MatchString(s) }

// PortSpec is a validated port or port range.
type PortSpec struct{ From, To int }

// PortsContain says whether port is in one of the specs.
func PortsContain(specs []PortSpec, port int) bool {
	for _, s := range specs {
		if port >= s.From && port <= s.To {
			return true
		}
	}
	return false
}

func (p PortSpec) String() string {
	if p.From == p.To {
		return strconv.Itoa(p.From)
	}
	return fmt.Sprintf("%d-%d", p.From, p.To)
}

// ParsePort accepts "22", "1000-2000" or CSF-style "1000:2000".
func ParsePort(s string) (PortSpec, error) {
	s = strings.TrimSpace(s)
	sep := strings.IndexAny(s, ":-")
	parse := func(x string) (int, error) {
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("invalid port %q", s)
		}
		return n, nil
	}
	if sep < 0 {
		n, err := parse(s)
		return PortSpec{n, n}, err
	}
	a, err := parse(s[:sep])
	if err != nil {
		return PortSpec{}, err
	}
	b, err := parse(s[sep+1:])
	if err != nil {
		return PortSpec{}, err
	}
	if b < a {
		return PortSpec{}, fmt.Errorf("invalid port range %q", s)
	}
	return PortSpec{a, b}, nil
}

// ParsePorts validates a list of port specs.
func ParsePorts(list []string) ([]PortSpec, error) {
	out := make([]PortSpec, 0, len(list))
	for _, s := range list {
		p, err := ParsePort(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// validPanels are the panels the detection knows, plus auto and none.
var validPanels = func() map[string]bool {
	m := map[string]bool{"auto": true, "none": true}
	for _, n := range panel.Names() {
		m[n] = true
	}
	return m
}()

// Validate checks every value that ends up in the firewall ruleset.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	for name, list := range map[string][]string{
		"ports.tcp_in": c.Ports.TCPIn, "ports.tcp_out": c.Ports.TCPOut,
		"ports.udp_in": c.Ports.UDPIn, "ports.udp_out": c.Ports.UDPOut,
		"protection.smtp_ports": c.Protection.SMTPPorts,
		"docker.published_tcp":  c.Docker.PublishedTCP, "docker.published_udp": c.Docker.PublishedUDP,
		"countries.allow_only_ports": c.Countries.AllowOnlyPorts,
	} {
		if _, err := ParsePorts(list); err != nil {
			add("%s: %v", name, err)
		}
	}
	if c.General.TestingTimeout.Duration < 30*time.Second || c.General.TestingTimeout.Duration > 24*time.Hour {
		add("general.testing_timeout must be between 30s and 24h")
	}
	switch c.General.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		add("general.log_level must be debug, info, warn or error")
	}
	if !validPanels[c.General.Panel] {
		add("general.panel: unknown panel %q", c.General.Panel)
	}
	if c.Ports.ICMPIn && !ValidRate(c.Ports.ICMPInRate) {
		add("ports.icmp_in_rate %q must look like 10/second", c.Ports.ICMPInRate)
	}
	if c.Protection.SYNFlood {
		if !ValidRate(c.Protection.SYNFloodRate) {
			add("protection.syn_flood_rate %q must look like 100/second", c.Protection.SYNFloodRate)
		}
		if c.Protection.SYNFloodBurst < 1 {
			add("protection.syn_flood_burst must be >= 1")
		}
	}
	for i, cl := range c.Protection.ConnLimit {
		if cl.Port < 1 || cl.Port > 65535 || cl.Limit < 1 {
			add("protection.conn_limit[%d]: port must be 1-65535 and limit >= 1", i)
		}
	}
	for i, pf := range c.Protection.PortFlood {
		if pf.Port < 1 || pf.Port > 65535 {
			add("protection.port_flood[%d]: invalid port", i)
		}
		if pf.Proto != "tcp" && pf.Proto != "udp" {
			add("protection.port_flood[%d]: proto must be tcp or udp", i)
		}
		if !ValidRate(pf.Rate) {
			add("protection.port_flood[%d]: rate %q must look like 5/minute", i, pf.Rate)
		}
		if pf.Burst < 1 {
			add("protection.port_flood[%d]: burst must be >= 1", i)
		}
	}
	userRe := regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	for _, u := range c.Protection.SMTPAllowUsers {
		if !userRe.MatchString(u) {
			add("protection.smtp_allow_users: invalid user name %q", u)
		}
	}
	switch c.Docker.Mode {
	case "auto", "on", "off":
	default:
		add("docker.mode must be auto, on or off")
	}
	for _, i := range c.Docker.Interfaces {
		if !ifaceRe.MatchString(i) {
			add("docker.interfaces: invalid interface name %q (letters, digits, - _ . and an optional trailing *)", i)
		}
	}
	seen := map[string]bool{}
	for i := range c.Blocklist {
		b := &c.Blocklist[i]
		if !feedNameRe.MatchString(b.Name) {
			add("blocklist[%d]: name must be lowercase letters, digits, '-' or '_'", i)
		}
		if seen[b.Name] {
			add("blocklist %q is defined twice", b.Name)
		}
		seen[b.Name] = true
		if u, err := url.Parse(b.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			add("blocklist %q: url must be an http(s) URL", b.Name)
		}
		if b.Format == "" {
			b.Format = "auto"
		}
		if b.Format != "auto" && b.Format != "dshield" {
			add("blocklist %q: format must be auto or dshield", b.Name)
		}
		if b.Source != "" && b.Source != "direct" && b.Source != "panel" {
			add("blocklist %q: source must be direct or panel", b.Name)
		}
		if b.Interval.Duration == 0 {
			b.Interval.Duration = 24 * time.Hour
		}
		if b.Interval.Duration < time.Hour {
			add("blocklist %q: interval must be at least 1h (list providers ask for this)", b.Name)
		}
		if b.MaxEntries == 0 {
			b.MaxEntries = 200000
		}
		if b.MaxEntries < 0 || b.MaxEntries > 2000000 {
			add("blocklist %q: max_entries must be between 1 and 2000000", b.Name)
		}
	}
	for _, list := range []*[]string{&c.Countries.Deny, &c.Countries.AllowOnly} {
		for i, cc := range *list {
			cc = strings.ToUpper(strings.TrimSpace(cc))
			(*list)[i] = cc
			if !ccRe.MatchString(cc) {
				add("countries: %q is not a two-letter country code (ISO 3166, e.g. RO, DE, US)", cc)
			}
		}
	}
	for _, d := range c.Countries.Deny {
		for _, a := range c.Countries.AllowOnly {
			if d == a {
				add("countries: %s is in both deny and allow_only", d)
			}
		}
	}
	if len(c.Countries.AllowOnlyPorts) > 0 && len(c.Countries.AllowOnly) == 0 {
		add("countries.allow_only_ports needs countries.allow_only")
	}
	if c.Countries.URL != "" {
		if u, err := url.Parse(strings.ReplaceAll(c.Countries.URL, "%s", "2000-01")); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			add("countries.url must be an http(s) URL")
		}
	}
	if c.Countries.Interval.Duration < 24*time.Hour {
		add("countries.interval must be at least 24h (the data changes monthly)")
	}
	if c.Alerts.SMTP != "" {
		if u, err := url.Parse(c.Alerts.SMTP); err != nil || (u.Scheme != "smtps" && u.Scheme != "smtp") || u.Hostname() == "" || u.User != nil {
			add(`alerts.smtp must look like "smtps://mail.example.com:465" or "smtp://mail.example.com:587"`)
		}
		if c.Alerts.SMTPUser != "" && c.Alerts.SMTPPasswordFile == "" {
			add("alerts.smtp_password_file must be set when smtp_user is")
		}
	}
	if c.Ban.Escalation != "none" && c.Ban.Escalation != "double" {
		add(`ban.escalation must be "none" or "double"`)
	}
	if c.Ban.EscalateAfter < 1 {
		add("ban.escalate_after must be at least 1")
	}
	if c.Ban.PermAfter < 0 {
		add("ban.perm_after must be >= 0 (0 disables)")
	}
	if c.Ban.PermExpire.Duration == Permanent {
		add(`ban.perm_expire: use "0" to keep permanent bans forever`)
	} else if c.Ban.PermExpire.Duration < 0 || (c.Ban.PermExpire.Duration > 0 && c.Ban.PermExpire.Duration < time.Hour) {
		add("ban.perm_expire must be 0 (never) or at least 1h")
	}
	if c.Process.Interval.Duration < 10*time.Second {
		add("process_tracking.interval must be at least 10s")
	}
	if c.Process.MaxProcesses < 0 || c.Process.MaxMemoryMB < 0 || c.Process.MaxRuntime.Duration < 0 {
		add("process_tracking limits must be >= 0 (0 disables)")
	}
	for _, list := range [][]string{c.Process.IgnoreExe, c.Process.IgnoreCmd, c.DirWatch.Ignore} {
		for _, re := range list {
			if _, err := regexp.Compile(re); err != nil {
				add("invalid regular expression %q: %v", re, err)
			}
		}
	}
	if c.DirWatch.Interval.Duration < 10*time.Second {
		add("dir_watch.interval must be at least 10s")
	}
	if c.DirWatch.Depth < 1 || c.DirWatch.Depth > 10 {
		add("dir_watch.depth must be between 1 and 10")
	}
	for _, p := range c.DirWatch.Paths {
		if !strings.HasPrefix(p, "/") || p == "/" {
			add("dir_watch.paths: %q must be an absolute directory other than /", p)
		}
	}
	if c.ConnTrack.Limit < 1 {
		add("connection_tracking.limit must be >= 1")
	}
	if c.ConnTrack.Interval.Duration < 10*time.Second {
		add("connection_tracking.interval must be at least 10s")
	}
	if c.ConnTrack.Ban.Duration <= 0 && c.ConnTrack.Ban.Duration != Permanent {
		add("connection_tracking.ban must be a duration like \"30m\" or \"perm\"")
	}
	if _, err := ParsePorts(c.ConnTrack.Ports); err != nil {
		add("connection_tracking.ports: %v", err)
	}
	if c.Integrity.Interval.Duration < 5*time.Minute {
		add("integrity.interval must be at least 5m")
	}
	for _, p := range c.Integrity.Paths {
		if !strings.HasPrefix(p, "/") || p == "/" {
			add("integrity.paths: %q must be an absolute path other than /", p)
		}
	}
	for _, re := range c.Integrity.Ignore {
		if _, err := regexp.Compile(re); err != nil {
			add("integrity.ignore: invalid regular expression %q", re)
		}
	}
	if c.Accounts.Interval.Duration < 10*time.Second {
		add("accounts.interval must be at least 10s")
	}
	if c.Load.Average != 1 && c.Load.Average != 5 && c.Load.Average != 15 {
		add("load.average must be 1, 5 or 15 (minutes)")
	}
	if c.Load.Level < 0 {
		add("load.level must be >= 0 (0 = twice the number of CPUs)")
	}
	if c.Load.Interval.Duration < 5*time.Second {
		add("load.interval must be at least 5s")
	}
	if c.Distributed.Addresses < 2 || c.Distributed.Addresses > 1000 {
		add("distributed.addresses must be between 2 and 1000")
	}
	if w := c.Distributed.Window.Duration; w < time.Minute || w > 7*24*time.Hour {
		add("distributed.window must be between 1m and 7d")
	}
	if b := c.Distributed.Ban.Duration; b != Permanent && b < time.Minute {
		add(`distributed.ban must be at least 1m, or "perm"`)
	}
	if d := c.DynDNS.Interval.Duration; d != 0 && (d < time.Minute || d > 24*time.Hour) {
		add(`dyndns.interval must be between 1m and 24h, or "0" to turn it off`)
	}
	if c.RBL.Interval.Duration < time.Hour {
		add("rbl.interval must be at least 1h (blacklists limit how often you may ask)")
	}
	for _, a := range c.RBL.Addresses {
		if ip, err := netip.ParseAddr(a); err != nil || !ip.Is4() {
			add("rbl.addresses: %q is not an IPv4 address", a)
		}
	}
	for _, l := range c.RBL.Lists {
		if !strings.Contains(l, ".") || strings.ContainsAny(l, " /:") {
			add("rbl.lists: %q is not a DNS zone", l)
		}
	}
	if c.Central.Enabled {
		if u, err := url.Parse(c.Central.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			add("central.url must look like https://panel.example.com:8445")
		}
		if c.Central.Dir == "" {
			add("central.dir must not be empty")
		}
	}
	tcpIn, _ := ParsePorts(c.Ports.TCPIn)
	udpIn, _ := ParsePorts(c.Ports.UDPIn)
	inList := func(ps []PortSpec, port int) bool {
		for _, p := range ps {
			if port >= p.From && port <= p.To {
				return true
			}
		}
		return false
	}
	used := map[string]bool{}
	for i := range c.Knock {
		k := &c.Knock[i]
		if k.Proto == "" {
			k.Proto = "tcp"
		}
		if k.Timeout.Duration == 0 {
			k.Timeout.Duration = 20 * time.Second
		}
		if k.Port < 1 || k.Port > 65535 {
			add("port_knocking[%d]: invalid port", i)
		}
		if k.Proto != "tcp" && k.Proto != "udp" {
			add("port_knocking[%d]: proto must be tcp or udp", i)
		}
		open := tcpIn
		if k.Proto == "udp" {
			open = udpIn
		}
		if inList(open, k.Port) {
			add("port_knocking: port %d is in ports.%s_in, so it is open to everyone anyway; remove it from there", k.Port, k.Proto)
		}
		if len(k.Sequence) < 2 || len(k.Sequence) > 10 {
			add("port_knocking: port %d needs a sequence of 2 to 10 ports (3 or more recommended)", k.Port)
		}
		seen := map[int]bool{}
		for _, s := range k.Sequence {
			switch {
			case s < 1 || s > 65535:
				add("port_knocking: invalid knock port %d", s)
			case s == k.Port:
				add("port_knocking: the knock sequence must not contain the protected port %d", k.Port)
			case seen[s]:
				add("port_knocking: knock port %d appears twice in a sequence", s)
			case inList(tcpIn, s) || inList(udpIn, s):
				add("port_knocking: knock port %d is an open port (tcp_in/udp_in)", s)
			case used[fmt.Sprint(s)]:
				add("port_knocking: knock port %d is used by two sequences", s)
			}
			seen[s] = true
			used[fmt.Sprint(s)] = true
		}
		if k.Timeout.Duration < 3*time.Second || k.Timeout.Duration > 5*time.Minute {
			add("port_knocking: timeout must be between 3s and 5m")
		}
	}
	if c.Alerts.MaxPerHour < 1 || c.Alerts.MaxPerHour > 10000 {
		add("alerts.max_per_hour must be between 1 and 10000")
	}
	for name, p := range map[string]string{"rules_dir": c.Paths.RulesDir, "allow_list": c.Paths.AllowList,
		"deny_list": c.Paths.DenyList, "ignore_list": c.Paths.IgnoreList, "state_dir": c.Paths.StateDir,
		"web_users": c.Paths.WebUsers, "socket": c.Paths.Socket, "blocklists": c.Paths.Blocklists,
		"dyndns_list": c.Paths.DynDNSList} {
		if !strings.HasPrefix(p, "/") {
			add("paths.%s must be an absolute path", name)
		}
	}
	if _, _, err := net.SplitHostPort(c.Web.Listen); err != nil {
		add("web.listen %q must be host:port, e.g. 0.0.0.0:8443", c.Web.Listen)
	}
	for _, a := range c.Web.AllowFrom {
		if _, err := netip.ParsePrefix(a); err != nil {
			if _, err := netip.ParseAddr(a); err != nil {
				add("web.allow_from: invalid address %q", a)
			}
		}
	}
	if (c.Web.CertFile == "") != (c.Web.KeyFile == "") {
		add("web.cert_file and web.key_file must be set together")
	}
	if c.Web.SessionTimeout.Duration < time.Minute || c.Web.SessionTimeout.Duration > 24*time.Hour {
		add("web.session_timeout must be between 1m and 24h")
	}
	return errors.Join(errs...)
}
