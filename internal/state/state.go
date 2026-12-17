// Package state persists temporary bans/allows and ban history so they
// survive restarts and reboots. Access is serialized with flock, so the CLI
// and the daemon can safely modify it concurrently.
package state

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mendark123/mdshield/internal/lists"
)

type Temp struct {
	IP      string    `json:"ip"`
	Until   time.Time `json:"until"`
	Created time.Time `json:"created"`
	Rule    string    `json:"rule,omitempty"`
	Reason  string    `json:"reason,omitempty"`
	// Ports limits a ban to these ports (ban.port_only); empty blocks all.
	Ports []int `json:"ports,omitempty"`
}

// PortsText says which ports the ban blocks: "all ports" or
// "ports 143, 993".
func (t Temp) PortsText() string {
	if len(t.Ports) == 0 {
		return "all ports"
	}
	parts := make([]string, len(t.Ports))
	for i, p := range t.Ports {
		parts[i] = strconv.Itoa(p)
	}
	if len(parts) == 1 {
		return "port " + parts[0]
	}
	return "ports " + strings.Join(parts, ", ")
}

func (t Temp) Prefix() (netip.Prefix, error) { return lists.ParseIP(t.IP) }

// Event records a ban, used to escalate repeat offenders to permanent bans.
type Event struct {
	IP   string    `json:"ip"`
	Time time.Time `json:"time"`
	Rule string    `json:"rule,omitempty"`
}

type State struct {
	TempDeny  []Temp  `json:"temp_deny"`
	TempAllow []Temp  `json:"temp_allow"`
	History   []Event `json:"history"`

	path   string
	unlock func()
}

// Open locks and loads the state file in dir. Call Close (or Save) when done.
func Open(dir string) (*State, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lf, err := os.OpenFile(filepath.Join(dir, "state.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		lf.Close()
		return nil, err
	}
	s := &State{path: filepath.Join(dir, "state.json"),
		unlock: func() { syscall.Flock(int(lf.Fd()), syscall.LOCK_UN); lf.Close() }}
	data, err := os.ReadFile(s.path)
	if err == nil {
		if err := json.Unmarshal(data, s); err != nil {
			s.unlock()
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		s.unlock()
		return nil, err
	}
	return s, nil
}

// Save writes the state atomically and releases the lock.
func (s *State) Save() error {
	defer s.Close()
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return lists.WriteAtomic(s.path, data, 0o600)
}

// Close releases the lock without saving.
func (s *State) Close() {
	if s.unlock != nil {
		s.unlock()
		s.unlock = nil
	}
}

// Prune drops expired temporary entries and history older than keep.
func (s *State) Prune(now time.Time, keep time.Duration) {
	keepT := func(in []Temp) []Temp {
		out := in[:0]
		for _, t := range in {
			if t.Until.After(now) {
				out = append(out, t)
			}
		}
		return out
	}
	s.TempDeny = keepT(s.TempDeny)
	s.TempAllow = keepT(s.TempAllow)
	h := s.History[:0]
	for _, e := range s.History {
		if now.Sub(e.Time) < keep {
			h = append(h, e)
		}
	}
	s.History = h
}

func find(list []Temp, ip string, now time.Time) int {
	for i, t := range list {
		if t.IP == ip && len(t.Ports) == 0 && t.Until.After(now) {
			return i
		}
	}
	return -1
}

// IsTempDenied reports whether ip has an active temporary ban on every port.
func (s *State) IsTempDenied(ip string, now time.Time) bool { return find(s.TempDeny, ip, now) >= 0 }

// IsTempDeniedOn reports whether ip is already blocked on ports: by a ban
// on every port, or by a port-only ban covering all of them.
func (s *State) IsTempDeniedOn(ip string, ports []int, now time.Time) bool {
	if s.IsTempDenied(ip, now) {
		return true
	}
	if len(ports) == 0 {
		return false
	}
	have := map[int]bool{}
	for _, t := range s.TempDeny {
		if t.IP == ip && t.Until.After(now) {
			for _, p := range t.Ports {
				have[p] = true
			}
		}
	}
	for _, p := range ports {
		if !have[p] {
			return false
		}
	}
	return true
}

// AddTempDeny adds or extends a temporary ban.
func (s *State) AddTempDeny(t Temp) { s.TempDeny = upsert(s.TempDeny, t) }

// AddTempAllow adds or extends a temporary allow.
func (s *State) AddTempAllow(t Temp) { s.TempAllow = upsert(s.TempAllow, t) }

func samePorts(a, b []int) bool {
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

func upsert(list []Temp, t Temp) []Temp {
	for i := range list {
		if list[i].IP == t.IP && samePorts(list[i].Ports, t.Ports) {
			if t.Until.After(list[i].Until) {
				list[i] = t
			}
			return list
		}
	}
	return append(list, t)
}

// RemoveIP removes ip from both temporary lists; returns how many were removed.
func (s *State) RemoveIP(ip string) int {
	n := 0
	filter := func(in []Temp) []Temp {
		out := in[:0]
		for _, t := range in {
			if t.IP == ip {
				n++
				continue
			}
			out = append(out, t)
		}
		return out
	}
	s.TempDeny = filter(s.TempDeny)
	s.TempAllow = filter(s.TempAllow)
	return n
}

// Record logs a ban event and returns how many bans ip had within window
// (including this one).
func (s *State) Record(ip, rule string, now time.Time, window time.Duration) int {
	s.History = append(s.History, Event{IP: ip, Time: now, Rule: rule})
	n := 0
	for _, e := range s.History {
		if e.IP == ip && now.Sub(e.Time) < window {
			n++
		}
	}
	return n
}
