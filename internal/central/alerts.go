package central

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mendark123/mdshield/internal/alert"
)

// Monitor watches the servers and reports problems and recoveries: in
// Activity always, by e-mail when [alerts] email is set. Each check sends
// at most one e-mail, listing every change since the previous check.
type Monitor struct {
	hub    *Hub
	get    func() Alerts                    // the current settings: they change in the web interface
	send   func(subject, body string) error // tests replace it
	state  map[string]map[string]bool       // server id -> problem -> active
	primed bool
	mu     sync.Mutex
	sent   []time.Time
}

// NewMonitor creates the monitor for the panel's [alerts].
func NewMonitor(hub *Hub, cfg Alerts) *Monitor {
	return NewMonitorFunc(hub, func() Alerts { return cfg })
}

// NewMonitorFunc creates a monitor that reads its settings at each check.
func NewMonitorFunc(hub *Hub, get func() Alerts) *Monitor {
	m := &Monitor{hub: hub, get: get, state: map[string]map[string]bool{}}
	m.send = func(subject, body string) error { return PanelMailer(m.get()).Send(subject, body) }
	return m
}

// QueueIn keeps alerts that cannot be sent in dir and tries them again
// later (the network being down is often what the alert is about).
func (m *Monitor) QueueIn(dir string) {
	direct := m.send
	q := &alert.Queue{Path: filepath.Join(dir, "mail-queue.json"), Send: func(subject, body string) error {
		err := direct(subject, body)
		if err != nil {
			m.hub.Log("WARN", "alert e-mail failed", map[string]string{"error": err.Error()})
		}
		return err
	}}
	q.Start()
	m.send = func(subject, body string) error { q.Add(subject, body); return nil }
}

// PanelMailer builds the mailer for the panel's alerts.
func PanelMailer(a Alerts) alert.Mailer {
	return alert.Mailer{To: a.Email, From: a.From, Sendmail: a.Sendmail, SMTP: a.SMTP, User: a.SMTPUser, PasswordFile: a.SMTPPasswordFile}
}

// Run checks every 30 seconds until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		m.Check(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type change struct {
	server, problem string
	bad             bool
	text            string
}

// problems lists what is wrong with a server now. While a server is
// offline nothing else is known about it, so only "offline" is evaluated.
func (m *Monitor) problems(n Node, now time.Time) (map[string]string, bool) {
	p := map[string]string{}
	if !n.LastSeen.IsZero() && now.Sub(n.LastSeen) > m.get().OfflineAfter.Duration {
		p["offline"] = fmt.Sprintf("%s is offline: no contact since %s (last address %s).", n.Name, n.LastSeen.Local().Format("2006-01-02 15:04:05"), n.Addr)
		return p, true
	}
	st := n.Status
	if st == nil {
		return p, false
	}
	switch {
	case st.PendingDeadline != nil:
		p["testing"] = fmt.Sprintf("%s has new firewall rules waiting for confirmation; they roll back at %s unless confirmed.", n.Name, st.PendingDeadline.Local().Format("15:04:05"))
	case !st.Active:
		p["firewall"] = fmt.Sprintf("%s: the firewall is off. The server accepts traffic on every port.", n.Name)
	}
	if len(st.Conflicts) > 0 {
		p["conflict"] = fmt.Sprintf("%s: %s", n.Name, strings.Join(st.Conflicts, " "))
	}
	if u := st.Update; u != nil && strings.HasPrefix(u.LastResult, "failed") {
		p["update"] = fmt.Sprintf("%s: the last MDShield update %s. See /var/lib/mdshield/update.log on the server.", n.Name, u.LastResult)
	}
	return p, false
}

var recovered = map[string]string{
	"offline":  "%s is back online.",
	"testing":  "%s: the new rules were confirmed or rolled back.",
	"firewall": "%s: the firewall is running again.",
	"conflict": "%s: no other firewall is running any more.",
	"update":   "%s: MDShield updated successfully.",
}

// Check compares the servers with the previous check and reports changes.
// The first check after the panel starts only records the state.
func (m *Monitor) Check(now time.Time) {
	var changes []change
	seen := map[string]bool{}
	for _, n := range m.hub.Store.Nodes() {
		seen[n.ID] = true
		cur, offline := m.problems(n, now)
		prev := m.state[n.ID]
		if prev == nil {
			prev = map[string]bool{}
		}
		next := map[string]bool{}
		for k, text := range cur {
			next[k] = true
			if !prev[k] {
				changes = append(changes, change{n.Name, k, true, text})
			}
		}
		for k := range prev {
			if next[k] {
				continue
			}
			if offline && k != "offline" { // unknown while offline: keep it
				next[k] = true
				continue
			}
			changes = append(changes, change{n.Name, k, false, fmt.Sprintf(recovered[k], n.Name)})
		}
		m.state[n.ID] = next
	}
	for id := range m.state {
		if !seen[id] {
			delete(m.state, id)
		}
	}
	if !m.primed {
		m.primed = true
		return
	}
	if len(changes) == 0 {
		return
	}
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].bad && !changes[j].bad })
	for _, c := range changes {
		level, msg := "INFO", "server recovered"
		if c.bad {
			level, msg = "WARN", "server problem"
		}
		m.hub.Log(level, msg, map[string]string{"server": c.server, "problem": c.problem, "detail": c.text})
	}
	m.mail(changes)
}

func (m *Monitor) mail(changes []change) {
	cfg := m.get()
	if cfg.Email == "" {
		return
	}
	// only the kinds chosen in the settings; Activity still has them all
	var wanted []change
	for _, c := range changes {
		if cfg.Notifies(c.problem) {
			wanted = append(wanted, c)
		}
	}
	if changes = wanted; len(changes) == 0 {
		return
	}
	m.mu.Lock()
	var keep []time.Time
	for _, t := range m.sent {
		if time.Since(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	m.sent = keep
	if cfg.MaxPerHour > 0 && len(keep) >= cfg.MaxPerHour {
		m.mu.Unlock()
		slog.Warn("central alert not sent: max_per_hour reached", "changes", len(changes))
		return
	}
	m.sent = append(m.sent, time.Now())
	m.mu.Unlock()

	var subject string
	if len(changes) == 1 {
		subject = changes[0].text
	} else {
		bad := 0
		for _, c := range changes {
			if c.bad {
				bad++
			}
		}
		subject = fmt.Sprintf("%d changes on your servers (%d problems)", len(changes), bad)
	}
	if len(subject) > 120 {
		subject = subject[:117] + "..."
	}
	var b strings.Builder
	b.WriteString("MDShield central panel\n\n")
	for _, c := range changes {
		mark := "OK     "
		if c.bad {
			mark = "PROBLEM"
		}
		fmt.Fprintf(&b, "%s  %s\n", mark, c.text)
	}
	b.WriteString("\nDetails are in the panel, under Activity.\n")
	go func() {
		if err := m.send("central: "+subject, b.String()); err != nil {
			slog.Error("central alert e-mail failed", "err", err)
			m.hub.Log("WARN", "alert e-mail failed", map[string]string{"error": err.Error()})
		}
	}()
}
