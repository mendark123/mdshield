// Package api is the local JSON API served by the daemon on a Unix socket.
// The web interface (an unprivileged process) uses it for everything, so
// all privileged work stays in one place and goes through the engine.
package api

import (
	"github.com/mendark123/mdshield/internal/rbl"
	"github.com/mendark123/mdshield/internal/update"
	"time"

	"github.com/mendark123/mdshield/internal/engine"
	"github.com/mendark123/mdshield/internal/feeds"
)

// FeedsResponse describes blocklists and country blocking.
type FeedsResponse struct {
	Lists          []feeds.Status `json:"lists"`
	Deny           []string       `json:"deny"`
	AllowOnly      []string       `json:"allow_only"`
	AllowOnlyPorts []string       `json:"allow_only_ports"`
	Warnings       []string       `json:"warnings"`
	Attribution    string         `json:"attribution"`
	// Local blocklists replaced by a list from the central panel (same name
	// or URL): local name -> panel list.
	Replaced map[string]string `json:"replaced,omitempty"`
}

// UserHeader carries the web user name for the audit log.
const UserHeader = "X-MDShield-User"

type StatusResponse struct {
	engine.Status
	Version      string       `json:"version"`
	Hostname     string       `json:"hostname"`
	Panel        string       `json:"panel"`
	Docker       bool         `json:"docker"`
	DockerReason string       `json:"docker_reason"`
	SELinux      string       `json:"selinux"`
	ConfigPath   string       `json:"config_path"`
	ProcTracking bool         `json:"proc_tracking"`
	ProcKill     bool         `json:"proc_kill"`
	DirWatch     bool         `json:"dir_watch"`
	Quarantine   bool         `json:"quarantine"`
	DaemonSince  time.Time    `json:"daemon_since"`
	Conflicts    []string     `json:"conflicts,omitempty"` // other firewalls running or enabled
	Update       *update.Info `json:"update,omitempty"`
	Load         [3]float64   `json:"load"` // 1, 5, 15 minute load average
	CPUs         int          `json:"cpus"`
	LoadLevel    float64      `json:"load_level,omitempty"` // alert level, when [load] is on
	RBL          *RBLStatus   `json:"rbl,omitempty"`
}

// RBLStatus is the last blacklist check.
type RBLStatus struct {
	Checked time.Time    `json:"checked"`
	Addrs   []string     `json:"addrs"`
	Lists   int          `json:"lists"`
	Listed  []rbl.Result `json:"listed,omitempty"`
	Refused []string     `json:"refused,omitempty"` // lists that refused the query
}

type ListEntry struct {
	IP      string `json:"ip"`
	Comment string `json:"comment"`
	Line    int    `json:"line"`
	Shared  bool   `json:"shared,omitempty"` // from the central panel: change it there
}

type AddRequest struct {
	IP       string `json:"ip"`
	Comment  string `json:"comment"`
	Duration string `json:"duration,omitempty"` // temp entries
	Kind     string `json:"kind,omitempty"`     // temp: "deny" or "allow"
	Force    bool   `json:"force,omitempty"`
}

// DynDNSRequest adds (Comment) or removes a host name of dyndns.list.
type DynDNSRequest struct {
	Name    string `json:"name"`
	Comment string `json:"comment,omitempty"`
}

// DynDNSResponse is the result of adding a host name.
type DynDNSResponse struct {
	Host  engine.DynHost `json:"host"`
	Added bool           `json:"added"`
}

// EditRequest changes the entry Old of a list to IP (an address, range or
// filter) with Comment, in place.
type EditRequest struct {
	Old     string `json:"old"`
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

type RemoveRequest struct {
	IP string `json:"ip"`
}

type CountResponse struct {
	Count int  `json:"count"`
	Added bool `json:"added"`
}

type Finding struct {
	Where  string `json:"where"`
	Detail string `json:"detail"`
}

type TextRequest struct {
	Text  string `json:"text"`
	Apply bool   `json:"apply,omitempty"`
}

type TextResponse struct {
	Text string `json:"text"`
}

type StartResponse struct {
	Testing  bool       `json:"testing"`
	Deadline *time.Time `json:"deadline,omitempty"`
}

type RuleInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	File        string   `json:"file"`
	Active      bool     `json:"active"`
	Sources     []string `json:"sources"`
	Reason      string   `json:"reason,omitempty"`
	Warning     string   `json:"warning,omitempty"` // enabled but a needed setting is off
	Threshold   int      `json:"threshold"`
	Window      string   `json:"window"`
	Ban         string   `json:"ban"`
	// On names the ports a ban blocks with ban.port_only ("ports 80, 443");
	// empty when it blocks every port.
	On string `json:"on,omitempty"`
	// Accounts says what the rule tells per account for [distributed]:
	// "failures", "logins" or "failures and logins".
	Accounts string   `json:"accounts,omitempty"`
	Patterns []string `json:"patterns"`
	Panels   []string `json:"panels"`
}

type RuleFile struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type RuleTestRequest struct {
	Rule    string `json:"rule,omitempty"`    // existing rule name, or
	Pattern string `json:"pattern,omitempty"` // an ad-hoc pattern
	Text    string `json:"text"`
}

type RuleTestMatch struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

type RuleTestResponse struct {
	Lines     int             `json:"lines"`
	Matched   int             `json:"matched"`
	Threshold int             `json:"threshold"`
	Addresses []RuleTestMatch `json:"addresses"`
	Samples   []string        `json:"samples"`
}

type Event struct {
	Seq   uint64            `json:"seq,omitempty"`
	Time  time.Time         `json:"time"`
	Level string            `json:"level"`
	Msg   string            `json:"msg"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

type ErrorResponse struct {
	Error string `json:"error"`
}
