// Package daemon watches logs, applies detection rules and bans offenders
// (the equivalent of CSF's lfd).
package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mendark123/mdshield/internal/alert"
	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/engine"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/panel"
	"github.com/mendark123/mdshield/internal/rules"
	"github.com/mendark123/mdshield/internal/tail"
)

type Daemon struct {
	mu        sync.RWMutex
	eng       *engine.Engine
	tracker   *rules.Tracker
	mailer    alert.Mailer
	protected *lists.Set
	bySource  map[string][]*rules.Rule
	maxWindow time.Duration
	reloadCh  chan struct{}
	feedCh    chan bool // true = force download of every list
	events    *EventLog
	started   time.Time
	version   string
}

// New creates a daemon. events may be nil.
func New(eng *engine.Engine, events *EventLog, version string) *Daemon {
	if events == nil {
		events = NewEventLog(200, nil)
	}
	eng.Version = version
	return &Daemon{eng: eng, tracker: rules.NewTracker(), reloadCh: make(chan struct{}, 1),
		feedCh: make(chan bool, 1), events: events, started: time.Now(), version: version}
}

// UpdateFeeds asks the daemon to download every blocklist and the country
// data now, in the background.
func (d *Daemon) UpdateFeeds() {
	select {
	case d.feedCh <- true:
	default:
	}
}

// feedLoop keeps blocklists and country data current. It checks every 15
// minutes; each list is downloaded only when its interval has passed.
func (d *Daemon) feedLoop(ctx context.Context) {
	tick := time.NewTicker(15 * time.Minute)
	defer tick.Stop()
	first := time.NewTimer(20 * time.Second)
	defer first.Stop()
	for {
		force := false
		select {
		case <-ctx.Done():
			return
		case <-first.C:
		case <-tick.C:
		case force = <-d.feedCh:
		}
		eng := d.Engine()
		if len(eng.Cfg.Blocklist) == 0 && !eng.Cfg.Countries.Active() {
			continue
		}
		eng.Version = d.version
		res := eng.UpdateFeeds(ctx, force)
		if res.Changed() {
			slog.Info("external lists updated", "lists", strings.Join(res.Updated, ","))
		}
		for _, err := range res.Errors {
			slog.Warn("external list update failed", "err", err)
		}
	}
}

// Engine returns the current engine (it is replaced on reload).
func (d *Daemon) Engine() *engine.Engine {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.eng
}

// Reload asks the daemon to re-read configuration, rules and lists.
func (d *Daemon) Reload() error {
	select {
	case d.reloadCh <- struct{}{}:
	default: // a reload is already queued
	}
	return nil
}

// Events returns recent daemon log events, newest first.
func (d *Daemon) Events() []api.Event { return d.events.Snapshot() }

// Started returns when the daemon started.
func (d *Daemon) Started() time.Time { return d.started }

// Run follows logs until a termination signal and serves the local API.
// SIGHUP (or an API change) reloads configuration, rules and lists.
func (d *Daemon) Run(ctx context.Context) error {
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigs)

	sock := d.Engine().Cfg.Paths.Socket
	ln, err := api.Listen(sock, d, d.version)
	if err != nil {
		return fmt.Errorf("api socket %s: %w", sock, err)
	}
	defer func() { ln.Close(); os.Remove(sock) }()
	slog.Info("api listening", "socket", sock)
	go d.feedLoop(ctx)

	for {
		runCtx, cancel := context.WithCancel(ctx)
		lines := make(chan tail.Line, 1024)
		n, err := d.start(runCtx, lines)
		if err != nil {
			cancel()
			return err
		}
		slog.Info("mdshield daemon running", "sources", n)
		done := make(chan struct{})
		go d.process(runCtx, lines, done)

		reload := false
		for !reload {
			select {
			case <-ctx.Done():
				cancel()
				<-done
				return nil
			case <-d.reloadCh:
				reload = d.reloadEngine()
			case s := <-sigs:
				if s == syscall.SIGHUP {
					reload = d.reloadEngine()
				} else {
					slog.Info("stopping", "signal", s.String())
					cancel()
					<-done
					return nil
				}
			}
		}
		cancel()
		<-done
	}
}

func (d *Daemon) reloadEngine() bool {
	slog.Info("reloading configuration, rules and lists")
	eng, err := engine.Load(d.Engine().CfgPath)
	if err != nil {
		slog.Error("reload failed, keeping old configuration", "err", err)
		return false
	}
	if _, err := rules.LoadDir(eng.Cfg.Paths.RulesDir); err != nil {
		slog.Error("reload failed: rules do not load, keeping old configuration", "err", err)
		return false
	}
	eng.Version = d.version
	d.mu.Lock()
	d.eng = eng
	d.mu.Unlock()
	select { // new lists or countries in the config are fetched right away
	case d.feedCh <- false:
	default:
	}
	return true
}

func (d *Daemon) start(ctx context.Context, lines chan tail.Line) (int, error) {
	cfg := d.Engine().Cfg
	d.mailer = alert.Mailer{To: cfg.Alerts.Email, From: cfg.Alerts.From, Sendmail: cfg.Alerts.Sendmail}
	rs, err := rules.LoadDir(cfg.Paths.RulesDir)
	if err != nil {
		return 0, err
	}
	pn := panel.Detect(cfg.General.Panel)
	slog.Info("environment", "panel", orNone(pn), "rules", len(rs))
	srcs, skipped := rules.Plan(rs, pn)
	for name, why := range skipped {
		slog.Debug("rule inactive", "rule", name, "reason", why)
	}
	if err := d.refreshProtected(); err != nil {
		return 0, err
	}
	by := map[string][]*rules.Rule{}
	maxW := time.Minute
	for _, s := range srcs {
		by[s.Key] = s.Rules
		names := []string{}
		for _, r := range s.Rules {
			names = append(names, r.Name)
			if r.Window.Duration > maxW {
				maxW = r.Window.Duration
			}
		}
		slog.Info("watching", "source", s.Key, "rules", strings.Join(names, ","))
		if s.File != "" {
			go tail.File(ctx, s.File, lines)
		} else {
			go tail.Journal(ctx, s.Key, s.Units, lines)
		}
	}
	d.mu.Lock()
	d.bySource, d.maxWindow = by, maxW
	d.mu.Unlock()
	return len(srcs), nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func (d *Daemon) refreshProtected() error {
	p, err := d.Engine().Protected()
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.protected = p
	d.mu.Unlock()
	return nil
}

func (d *Daemon) process(ctx context.Context, lines <-chan tail.Line, done chan<- struct{}) {
	defer close(done)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d.tracker.GC(time.Now(), d.maxWindow)
			if err := d.refreshProtected(); err != nil {
				slog.Warn("refreshing allow/ignore lists failed", "err", err)
			}
		case l := <-lines:
			d.Handle(l)
		}
	}
}

// Handle evaluates one log line against the rules of its source.
func (d *Daemon) Handle(l tail.Line) {
	d.mu.RLock()
	rs := d.bySource[l.Source]
	prot := d.protected
	d.mu.RUnlock()
	for _, r := range rs {
		addr, ok := r.Match(l.Text)
		if !ok {
			continue
		}
		if prot != nil && prot.Contains(addr) {
			slog.Debug("match from protected address ignored", "rule", r.Name, "ip", addr)
			continue
		}
		now := time.Now()
		n := d.tracker.Hit(r.Name, addr, now, r.Window.Duration)
		slog.Debug("match", "rule", r.Name, "ip", addr, "count", n, "threshold", r.Threshold)
		if n < r.Threshold {
			continue
		}
		d.tracker.Reset(r.Name, addr)
		reason := fmt.Sprintf("%d failures in %s", n, r.Window)
		eng := d.Engine()
		res, err := eng.Ban(addr, r.Ban.Duration, r.Name, reason)
		if err != nil {
			slog.Error("ban failed", "ip", addr, "rule", r.Name, "err", err)
			continue
		}
		if res.Already {
			continue
		}
		cfg := eng.Cfg
		if res.Permanent {
			slog.Warn("permanent ban", "ip", addr, "rule", r.Name, "bans", res.Count, "reason", reason)
			if cfg.Alerts.OnPermBan {
				d.alert(fmt.Sprintf("%s permanently blocked (%s)", addr, r.Name),
					fmt.Sprintf("Address: %s\nRule: %s (%s)\nReason: %s\nBans in %s: %d\nLast line:\n%s\n",
						addr, r.Name, r.Description, reason, cfg.Ban.PermWindow, res.Count, l.Text))
			}
		} else {
			slog.Warn("temporary ban", "ip", addr, "rule", r.Name, "duration", r.Ban.String(), "reason", reason)
			if cfg.Alerts.OnBan {
				d.alert(fmt.Sprintf("%s blocked for %s (%s)", addr, r.Ban, r.Name),
					fmt.Sprintf("Address: %s\nRule: %s (%s)\nReason: %s\nDuration: %s\nLast line:\n%s\n",
						addr, r.Name, r.Description, reason, r.Ban, l.Text))
			}
		}
	}
}

func (d *Daemon) alert(subject, body string) {
	go func() {
		if err := d.mailer.Send(subject, body); err != nil {
			slog.Warn("alert not sent", "err", err)
		}
	}()
}

// LogLevel maps the configured level to slog.
func LogLevel(c *config.Config) slog.Level {
	switch c.General.LogLevel {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}
