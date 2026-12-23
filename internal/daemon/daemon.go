// Package daemon watches logs, applies detection rules and bans offenders
// (the equivalent of CSF's lfd).
package daemon

import (
	"context"
	"fmt"
	"github.com/mendark123/mdshield/internal/update"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mendark123/mdshield/internal/alert"
	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/central"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/engine"
	"github.com/mendark123/mdshield/internal/hostenv"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/panel"
	"github.com/mendark123/mdshield/internal/rbl"
	"github.com/mendark123/mdshield/internal/rules"
	"github.com/mendark123/mdshield/internal/state"
	"github.com/mendark123/mdshield/internal/systrack"
	"github.com/mendark123/mdshield/internal/tail"
)

type Daemon struct {
	mu        sync.RWMutex
	eng       *engine.Engine
	tracker   *rules.Tracker
	accounts  *rules.AccountTracker
	mail      *alert.Queue
	protected *lists.Set
	bySource  map[string][]*rules.Rule
	maxWindow time.Duration
	reloadCh  chan struct{}
	feedCh    chan bool // true = force download of every list
	events    *EventLog
	limiter   rateLimiter
	recent    recentLogins
	seenMu    sync.Mutex
	started   time.Time
	version   string
	agentKick chan struct{} // [central] may have changed: reconnect now
	upd       *update.Manager
}

// Updates returns the update manager (api.Updater).
func (d *Daemon) Updates() *update.Manager { return d.upd }

// New creates a daemon. events may be nil.
func New(eng *engine.Engine, events *EventLog, version string) *Daemon {
	if events == nil {
		events = NewEventLog(200, nil)
	}
	eng.Version = version
	d := &Daemon{eng: eng, tracker: rules.NewTracker(), accounts: rules.NewAccountTracker(), reloadCh: make(chan struct{}, 1),
		feedCh: make(chan bool, 1), events: events, started: time.Now(), version: version}
	d.mail = &alert.Queue{Path: filepath.Join(eng.Cfg.Paths.StateDir, "mail-queue.json"),
		Send: func(subject, body string) error { return NewMailer(d.Engine().Cfg).Send(subject, body) }}
	return d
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
	var soon <-chan time.Time // the panel is still downloading a list
	for {
		force := false
		select {
		case <-ctx.Done():
			return
		case <-first.C:
		case <-tick.C:
		case <-soon:
		case force = <-d.feedCh:
		}
		soon = nil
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
		if res.RetrySoon() {
			soon = time.After(time.Minute)
		}
	}
}

// feedsChanged is called when the central panel has new copies of lists.
func (d *Daemon) feedsChanged() {
	select {
	case d.feedCh <- false:
	default:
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
	d.mail.Start() // alerts an earlier run could not send
	go d.feedLoop(ctx)
	go d.sysLoop(ctx)
	d.upd = &update.Manager{StateDir: d.Engine().Cfg.Paths.StateDir}
	go d.upd.Loop(ctx)
	d.agentKick = make(chan struct{}, 1)
	agent := &central.Agent{Version: d.version, Boot: d.started.UnixNano(), Kick: d.agentKick,
		Handler: api.NewServer(d, d.version).Handler(), Events: d.events.Since, Wake: d.events.Wake(),
		Config:        func() config.Central { return d.Engine().Cfg.Central },
		SharedVersion: d.sharedVersion, ApplyShared: d.applyShared,
		BundleVersion: d.bundleVersion, ApplyBundle: d.applyBundle, FeedsChanged: d.feedsChanged}
	go agent.Run(ctx)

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
	select {
	case d.agentKick <- struct{}{}:
	default:
	}
	return true
}

func (d *Daemon) start(ctx context.Context, lines chan tail.Line) (int, error) {
	cfg := d.Engine().Cfg
	rs, err := rules.LoadDir(cfg.Paths.RulesDir)
	if err != nil {
		return 0, err
	}
	pn := panel.Detect(cfg.General.Panel)
	slog.Info("environment", "panel", orNone(pn), "rules", len(rs))
	api.SnapshotAll(d.Engine()) // notes edits made on the server since the last start or reload
	for _, w := range hostenv.Conflicts() {
		slog.Warn("another firewall is active", "detail", w)
	}
	srcs, skipped := rules.Plan(rs, pn, d.Engine().WebLogs().Files)
	warned := map[string]bool{}
	for name, why := range skipped {
		slog.Debug("rule inactive", "rule", name, "reason", why)
	}
	for _, src := range srcs {
		for _, r := range src.Rules {
			if why := r.UnmetText(cfg); why != "" && !warned[r.Name] {
				warned[r.Name] = true
				slog.Warn("rule cannot work", "rule", r.Name, "reason", why)
			}
		}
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
	go d.rescanLoop(ctx, rs, pn, lines)
	return len(srcs), nil
}

// RescanInterval is how often the daemon looks for new log files (a site
// added on a hosting panel gets its own access log).
var RescanInterval = 5 * time.Minute

func init() {
	// for the end-to-end test only
	if d, err := time.ParseDuration(os.Getenv("MDSHIELD_RESCAN_INTERVAL")); err == nil && d > 0 {
		RescanInterval = d
	}
}

// rescanLoop follows the log files that appeared since the start or the
// last reload; rules and settings stay those of the start.
func (d *Daemon) rescanLoop(ctx context.Context, rs []*rules.Rule, pn string, lines chan tail.Line) {
	t := time.NewTicker(RescanInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		srcs, _ := rules.Plan(rs, pn, d.Engine().WebLogs().Files)
		var added []string
		d.mu.Lock()
		for _, s := range srcs {
			if s.File == "" {
				continue
			}
			if _, ok := d.bySource[s.Key]; ok {
				continue
			}
			d.bySource[s.Key] = s.Rules
			added = append(added, s.File)
			go tail.NewFile(ctx, s.File, lines)
		}
		d.mu.Unlock()
		if len(added) > 0 {
			sort.Strings(added)
			show := added
			if len(show) > 5 {
				show = show[:5]
			}
			slog.Info("watching new log files", "count", len(added), "files", strings.Join(show, ","))
		}
	}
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
			d.accounts.GC(time.Now(), d.Engine().Cfg.Distributed.Window.Duration)
			if err := d.refreshProtected(); err != nil {
				slog.Warn("refreshing allow/ignore lists failed", "err", err)
			}
			d.expirePermanent()
		case l := <-lines:
			d.Handle(l)
		}
	}
}

// expirePermanent lifts automatic permanent bans past ban.perm_expire
// (checked every minute; reading deny.list is cheap).
func (d *Daemon) expirePermanent() {
	gone, err := d.Engine().ExpirePermanent()
	if err != nil {
		slog.Warn("expiring permanent bans failed", "err", err)
	}
	for _, en := range gone {
		slog.Info("permanent ban expired", "ip", lists.FormatPrefix(en.Prefix), "after", d.Engine().Cfg.Ban.PermExpire.String(), "was", en.Comment)
	}
}

// Handle evaluates one log line against the rules of its source.
func (d *Daemon) Handle(l tail.Line) {
	d.mu.RLock()
	rs := d.bySource[l.Source]
	prot := d.protected
	d.mu.RUnlock()
	for _, r := range rs {
		if r.IsAlert() {
			if m, ok := r.Alert(l.Text); ok {
				d.loginAlert(r, m, l.Text)
			}
			continue
		}
		dist := d.Engine().Cfg.Distributed
		if dist.Logins {
			if addr, user, ok := r.Login(l.Text); ok {
				if (prot == nil || !prot.Contains(addr)) && !dist.IgnoresUser(user) {
					d.accountHit("login", r, user, addr, l.Text)
				}
				continue
			}
		}
		addr, ok := r.Match(l.Text)
		if !ok {
			continue
		}
		if prot != nil && prot.Contains(addr) {
			slog.Debug("match from protected address ignored", "rule", r.Name, "ip", addr)
			continue
		}
		if dist.Failures {
			if user := r.Account(l.Text); user != "" && !dist.IgnoresUser(user) {
				d.accountHit("failure", r, user, addr, l.Text)
			}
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
		var ports []int
		if eng.Cfg.Ban.PortOnly {
			ports = r.BanPorts()
		}
		res, err := eng.Ban(addr, r.Ban.Duration, r.Name, reason, ports...)
		if err != nil {
			slog.Error("ban failed", "ip", addr, "rule", r.Name, "err", err)
			continue
		}
		if res.Already {
			continue
		}
		cfg := eng.Cfg
		if res.Permanent {
			slog.Warn("permanent ban", stopped(res, "ip", addr, "rule", r.Name, "bans", res.Count, "reason", reason)...)
			if cfg.Alerts.OnPermBan {
				d.banAlert(res, addr, r.Name, fmt.Sprintf("%s permanently blocked (%s)", addr, r.Name),
					fmt.Sprintf("Address: %s\nRule: %s (%s)\nReason: %s\nBans in %s: %d\nLast line:\n%s\n",
						addr, r.Name, r.Description, reason, cfg.Ban.PermWindow, res.Count, l.Text))
			}
		} else {
			dur := config.Duration{Duration: res.Duration}
			on := state.Temp{Ports: res.Ports}.PortsText()
			slog.Warn("temporary ban", stopped(res, "ip", addr, "rule", r.Name, "duration", dur.String(), "reason", reason, "bans", res.Count, "blocked_on", on)...)
			if cfg.Alerts.OnBan {
				d.banAlert(res, addr, r.Name, fmt.Sprintf("%s blocked for %s (%s)", addr, dur, r.Name),
					fmt.Sprintf("Address: %s\nRule: %s (%s)\nReason: %s\nBlocked on: %s\nDuration: %s (ban %d in %s)\nLast line:\n%s\n",
						addr, r.Name, r.Description, reason, on, dur, res.Count, cfg.Ban.PermWindow, l.Text))
			}
		}
	}
}

// accountHit counts an address for an account and bans the addresses of
// a distributed attack ("failure") or of a compromised account ("login")
// once the account reaches distributed.addresses distinct addresses.
func (d *Daemon) accountHit(kind string, r *rules.Rule, user string, addr netip.Addr, line string) {
	eng := d.Engine()
	cfg := eng.Cfg
	dist := cfg.Distributed
	act, first := d.accounts.Hit(kind+"|"+r.Name+"|"+user, addr, time.Now(), dist.Window.Duration, dist.Addresses)
	if len(act) == 0 {
		return
	}
	name, what := "distributed-attack", fmt.Sprintf("account %s failed from %d+ addresses (%s)", user, dist.Addresses, r.Name)
	if kind == "login" {
		name, what = "compromised-account", fmt.Sprintf("account %s logged in from %d+ addresses (%s)", user, dist.Addresses, r.Name)
	}
	var ports []int
	if cfg.Ban.PortOnly {
		ports = r.BanPorts()
	}
	d.mu.RLock()
	prot := d.protected
	d.mu.RUnlock()
	var banned, perm []string
	note := ""
	for _, a := range act {
		if prot != nil && prot.Contains(a) {
			continue
		}
		res, err := eng.Ban(a, dist.Ban.Duration, name, what, ports...)
		if err != nil {
			slog.Error("ban failed", "ip", a, "rule", name, "err", err)
			continue
		}
		if res.Already {
			continue
		}
		d.tracker.Reset(r.Name, a)
		if res.Stopped {
			note = stoppedNote
		}
		if res.Permanent {
			perm = append(perm, a.String())
			slog.Warn("permanent ban", stopped(res, "ip", a, "rule", name, "bans", res.Count, "reason", what)...)
		} else {
			banned = append(banned, a.String())
			slog.Warn("temporary ban", stopped(res, "ip", a, "rule", name, "duration", config.Duration{Duration: res.Duration}.String(),
				"reason", what, "bans", res.Count, "blocked_on", state.Temp{Ports: res.Ports}.PortsText())...)
		}
	}
	if !first {
		return
	}
	all := make([]string, len(act))
	for i, a := range act {
		all[i] = a.String()
	}
	msg := "distributed attack"
	if kind == "login" {
		msg = "compromised account"
	}
	slog.Warn(msg, "rule", r.Name, "user", user, "addresses", len(act), "window", dist.Window.String())
	if !dist.Alert {
		return
	}
	var subject, body string
	if kind == "login" {
		subject = fmt.Sprintf("Account %s (%s) logged in from %d addresses: password probably stolen", user, r.Name, len(act))
		body = fmt.Sprintf("The account %s logged in to %s (%s) from %d different addresses within %s.\n"+
			"Its password is probably known to someone else: change it now, and check what the account sent or changed.\n\n"+
			"Addresses: %s\nTemporarily banned: %s\nBanned permanently (repeat offenders): %s\n\n"+
			"If the account really is used from many places, add it to ignore_users in [distributed].\n\nLast line:\n%s\n",
			user, r.Name, r.Description, len(act), dist.Window, strings.Join(all, ", "), orNone(strings.Join(banned, ", ")),
			orNone(strings.Join(perm, ", ")), line)
	} else {
		subject = fmt.Sprintf("Distributed attack on account %s (%s) from %d addresses", user, r.Name, len(act))
		body = fmt.Sprintf("The account %s of %s (%s) failed to log in from %d different addresses within %s:\n"+
			"a password guessing attack spread over many addresses, each under the rule's own threshold.\n\n"+
			"Addresses: %s\nTemporarily banned: %s\nBanned permanently (repeat offenders): %s\n\n"+
			"Further addresses that try this account are banned at once while the attack lasts.\n\nLast line:\n%s\n",
			user, r.Name, r.Description, len(act), dist.Window, strings.Join(all, ", "), orNone(strings.Join(banned, ", ")),
			orNone(strings.Join(perm, ", ")), line)
	}
	d.alert(subject, note+body)
}

// stoppedNote opens a ban's e-mail when the firewall is not loaded.
const stoppedNote = "The firewall is stopped (mdshield -x), so nothing is blocked. The ban is only recorded;\n" +
	"it takes effect if you start the firewall before it ends:  mdshield -e\n\n"

// stopped adds to a ban's log line that the firewall was not loaded.
func stopped(res engine.BanResult, attrs ...any) []any {
	if res.Stopped {
		attrs = append(attrs, "firewall", "stopped, not blocked")
	}
	return attrs
}

// banAlert e-mails a ban, or that it could not block because the firewall
// is stopped.
func (d *Daemon) banAlert(res engine.BanResult, addr netip.Addr, rule, subject, body string) {
	if res.Stopped {
		subject = fmt.Sprintf("%s NOT blocked: the firewall is stopped (%s)", addr, rule)
		body = stoppedNote + body
	}
	d.alert(subject, body)
}

// sysLoop starts one loop per system check, so a slow check (the first
// integrity baseline hashes every system binary) never delays the others.
func (d *Daemon) sysLoop(ctx context.Context) {
	every := func(enabled func(*config.Config) bool, interval func(*config.Config) time.Duration, run func(*config.Config)) {
		go func() {
			tick := time.NewTicker(10 * time.Second)
			defer tick.Stop()
			var last time.Time
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
				cfg := d.Engine().Cfg
				if enabled(cfg) && time.Since(last) >= interval(cfg) {
					last = time.Now()
					run(cfg)
				}
			}
		}()
	}
	report := func(cfg *config.Config, found []systrack.Finding) {
		if len(found) == 0 {
			return
		}
		d.seenMu.Lock()
		seen := systrack.LoadSeen(filepath.Join(cfg.Paths.StateDir, "systrack-seen.json"))
		fresh := seen.New(found, time.Now())
		d.seenMu.Unlock()
		for _, f := range fresh {
			d.systemAlert(f)
		}
	}
	every(func(c *config.Config) bool { return c.Process.Enabled },
		func(c *config.Config) time.Duration { return c.Process.Interval.Duration },
		func(c *config.Config) { report(c, systrack.ScanProcesses(c.Process)) })
	every(func(c *config.Config) bool { return c.DirWatch.Enabled },
		func(c *config.Config) time.Duration { return c.DirWatch.Interval.Duration },
		func(c *config.Config) {
			report(c, systrack.ScanDirs(c.DirWatch, filepath.Join(c.Paths.StateDir, "quarantine")))
		})
	every(func(c *config.Config) bool { return c.ConnTrack.Enabled },
		func(c *config.Config) time.Duration { return c.ConnTrack.Interval.Duration },
		d.connectionLimit)
	every(func(c *config.Config) bool { return c.Integrity.Enabled },
		func(c *config.Config) time.Duration { return c.Integrity.Interval.Duration },
		func(c *config.Config) {
			fs, created := systrack.ScanIntegrity(c.Integrity, filepath.Join(c.Paths.StateDir, "integrity.json"))
			if created > 0 {
				slog.Info("integrity baseline recorded", "files", created)
			}
			for _, f := range fs {
				d.systemAlert(f) // reported once: the baseline moves on
			}
		})
	every(func(c *config.Config) bool { return c.DynDNS.Interval.Duration > 0 },
		func(c *config.Config) time.Duration { return c.DynDNS.Interval.Duration },
		d.refreshDynDNS)
	every(func(c *config.Config) bool { return c.RBL.Enabled },
		func(c *config.Config) time.Duration { return c.RBL.Interval.Duration },
		d.checkRBL)
	var lastLoad time.Time
	every(func(c *config.Config) bool { return c.Load.Enabled },
		func(c *config.Config) time.Duration { return c.Load.Interval.Duration },
		func(c *config.Config) {
			if time.Since(lastLoad) < c.Load.Skip.Duration {
				return
			}
			if f, ok := systrack.CheckLoad(c.Load.Average, c.Load.Level); ok {
				lastLoad = time.Now()
				d.systemAlert(f)
			}
		})
	every(func(c *config.Config) bool { return c.Accounts.Enabled },
		func(c *config.Config) time.Duration { return c.Accounts.Interval.Duration },
		func(c *config.Config) {
			fs, baseline := systrack.ScanAccounts(filepath.Join(c.Paths.StateDir, "accounts.json"))
			if baseline {
				slog.Info("account baseline recorded")
			}
			for _, f := range fs {
				d.systemAlert(f)
			}
		})
	<-ctx.Done()
}

// checkRBL checks the public addresses against the blacklists, unless
// done within the interval (a restart does not ask again), and reports
// new listings and delistings.
// refreshDynDNS looks the names of dyndns.list up again; the engine
// reloads the firewall when an address changed.
func (d *Daemon) refreshDynDNS(cfg *config.Config) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	changes, err := d.Engine().DynRefresh(ctx)
	if err != nil {
		slog.Warn("dyndns: updating the firewall failed", "err", err)
	}
	for _, ch := range changes {
		slog.Info("dyndns address changed", "host", ch.Name, "old", strings.Join(ch.Old, ","), "new", strings.Join(ch.New, ","))
	}
	if len(changes) > 0 {
		if err := d.refreshProtected(); err != nil {
			slog.Warn("refreshing allow/ignore lists failed", "err", err)
		}
	}
}

func (d *Daemon) checkRBL(cfg *config.Config) {
	path := filepath.Join(cfg.Paths.StateDir, "rbl.json")
	prev := rbl.Load(path)
	if time.Since(prev.Checked) < cfg.RBL.Interval.Duration {
		return
	}
	addrs := rbl.Public(cfg.RBL.Addresses)
	var cur rbl.Report
	if len(addrs) == 0 {
		cur = rbl.Report{Checked: time.Now()}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		cur = rbl.Check(ctx, rbl.DefaultResolver, addrs, cfg.RBL.Lists)
		cancel()
	}
	if err := rbl.Save(path, cur); err != nil {
		slog.Warn("saving the blacklist check failed", "err", err)
	}
	if f, ok := rblFinding(prev, cur); ok {
		d.systemAlert(f)
	}
}

// rblFinding describes what changed between two blacklist checks.
func rblFinding(prev, cur rbl.Report) (systrack.Finding, bool) {
	added, removed := rbl.Changes(prev, cur)
	if len(added)+len(removed) == 0 {
		return systrack.Finding{}, false
	}
	var parts []string
	var b strings.Builder
	for _, x := range added {
		parts = append(parts, fmt.Sprintf("%s listed on %s", x.Addr, x.List))
		fmt.Fprintf(&b, "NEW      %s is now listed on %s\n", x.Addr, x.List)
	}
	for _, x := range removed {
		parts = append(parts, fmt.Sprintf("%s removed from %s", x.Addr, x.List))
		fmt.Fprintf(&b, "REMOVED  %s is no longer listed on %s\n", x.Addr, x.List)
	}
	reason := "blacklist: " + parts[0]
	if len(parts) > 1 {
		reason += fmt.Sprintf(" (and %d more)", len(parts)-1)
	}
	b.WriteString("\n" + rbl.Text(cur))
	if len(added) > 0 {
		b.WriteString("\nA listing usually means mail from this server was reported as spam. Check what sent it (a compromised account, a script), stop it, then ask each list for removal (the link in its reason).\n")
	}
	return systrack.Finding{Kind: "rbl", User: "root", Reason: reason, Detail: b.String(), Key: "rbl"}, true
}

// connectionLimit bans addresses holding more connections than allowed
// (CSF CT_LIMIT). Protected addresses are never banned.
func (d *Daemon) connectionLimit(cfg *config.Config) {
	ports, _ := config.ParsePorts(cfg.ConnTrack.Ports)
	counts := systrack.CountConnections(ports, cfg.ConnTrack.SkipTimeWait)
	d.mu.RLock()
	prot := d.protected
	d.mu.RUnlock()
	for addr, n := range counts {
		if n <= cfg.ConnTrack.Limit || (prot != nil && prot.Contains(addr)) {
			continue
		}
		reason := fmt.Sprintf("%d connections (limit %d)", n, cfg.ConnTrack.Limit)
		res, err := d.Engine().Ban(addr, cfg.ConnTrack.Ban.Duration, "connection-limit", reason)
		if err != nil {
			slog.Error("ban failed", "ip", addr, "rule", "connection-limit", "err", err)
			continue
		}
		if res.Already {
			continue
		}
		kind := "temporary ban"
		if res.Permanent {
			kind = "permanent ban"
		}
		dur := config.Duration{Duration: res.Duration}
		slog.Warn(kind, stopped(res, "ip", addr, "rule", "connection-limit", "duration", dur.String(), "reason", reason)...)
		if (res.Permanent && cfg.Alerts.OnPermBan) || (!res.Permanent && cfg.Alerts.OnBan) {
			d.banAlert(res, addr, "connection-limit", fmt.Sprintf("%s blocked: %s", addr, reason),
				fmt.Sprintf("Address: %s\nRule: connection-limit\nReason: %s\nBan: %s\n", addr, reason, dur))
		}
	}
}

func (d *Daemon) systemAlert(f systrack.Finding) {
	attrs := []any{"kind", f.Kind, "user", f.User}
	if f.Kind == "updates" || f.Kind == "load" || f.Kind == "rbl" {
		attrs = attrs[:2]
	} else if f.Kind == "file" || f.Kind == "integrity" {
		attrs = append(attrs, "path", f.Path)
	} else if f.Kind == "account" {
		attrs = attrs[:2]
	} else {
		attrs = append(attrs, "pid", f.PID, "exe", f.Exe, "cmd", f.Cmd)
		if f.Port != "" {
			attrs = append(attrs, "port", f.Port)
		}
	}
	if f.Action != "" {
		attrs = append(attrs, "action", f.Action)
	}
	slog.Warn(f.Reason, attrs...)
	cfg := d.Engine().Cfg
	limit := "system"
	if f.Kind == "updates" || f.Kind == "rbl" {
		limit = f.Kind // one-off reports: many file findings must not use up their limit
	}
	if !cfg.Alerts.OnSystem || !d.limiter.allow(limit, cfg.Alerts.MaxPerHour) {
		return
	}
	switch f.Kind {
	case "updates":
		d.alert(f.Summary(), f.Detail+fmt.Sprintf("\nTime: %s\n\nThis report is informational: report_updates in [integrity].\n", time.Now().Format(time.RFC1123)))
		return
	case "load":
		d.alert(f.Summary(), f.Detail+fmt.Sprintf("\nTime: %s\n\nNo new load alert for %s ([load] skip).\n", time.Now().Format(time.RFC1123), cfg.Load.Skip))
		return
	case "rbl":
		d.alert(f.Summary(), f.Detail+fmt.Sprintf("\nTime: %s\n", time.Now().Format(time.RFC1123)))
		return
	}
	body := fmt.Sprintf("Finding: %s\nUser:    %s (uid %d)\n", f.Reason, f.User, f.UID)
	if f.Kind == "file" || f.Kind == "integrity" {
		body += fmt.Sprintf("File:    %s\n", f.Path)
	} else if f.Kind == "account" {
		body += "Check /etc/passwd, /etc/shadow, /etc/group, /etc/sudoers.d and /root/.ssh.\n"
	} else {
		body += fmt.Sprintf("PID:     %d\nProgram: %s\nCommand: %s\n", f.PID, f.Exe, f.Cmd)
		if f.Port != "" {
			body += fmt.Sprintf("Listens: %s\n", f.Port)
		}
	}
	if f.Action != "" {
		body += fmt.Sprintf("Action:  %s\n", f.Action)
	}
	body += fmt.Sprintf("Time:    %s\n\nIf this is expected, add it to ignore_exe / ignore_cmd / ignore_users\n(process_tracking) or ignore (dir_watch) in the configuration.\n", time.Now().Format(time.RFC1123))
	d.alert(f.Summary(), body)
}

// loginAlert reports a match of an alert rule (SSH login, su, web login).
func (d *Daemon) loginAlert(r *rules.Rule, m rules.AlertMatch, line string) {
	ip := ""
	if m.IP.IsValid() {
		ip = m.IP.String()
	}
	slog.Info(r.Description, "rule", r.Name, "user", m.User, "ip", ip)
	cfg := d.Engine().Cfg
	if !cfg.Alerts.OnLogin {
		return
	}
	// One e-mail for logins of the same user from the same address within
	// two minutes: SSH clients often open a second connection (file
	// browser, tunnel) right after the first.
	if !d.recent.first(r.Name+"|"+m.User+"|"+ip, 2*time.Minute) {
		return
	}
	if !d.limiter.allow("login", cfg.Alerts.MaxPerHour) {
		return
	}
	go func() {
		host := ""
		if m.IP.IsValid() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if names, err := net.DefaultResolver.LookupAddr(ctx, ip); err == nil && len(names) > 0 {
				host = strings.TrimSuffix(names[0], ".")
			}
			cancel()
		}
		who := m.User
		if who == "" {
			who = "someone"
		}
		subject := fmt.Sprintf("%s: %s", r.Description, who)
		if ip != "" {
			subject += " from " + ip
			if host != "" {
				subject += " (" + host + ")"
			}
		}
		body := fmt.Sprintf("Event:   %s\nUser:    %s\nAddress: %s\nHost:    %s\nTime:    %s\nRule:    %s\n\nLog line:\n%s\n",
			r.Description, m.User, ip, host, time.Now().Format(time.RFC1123), r.Name, line)
		d.alert(subject, body)
	}()
}

// recentLogins remembers login alerts already e-mailed.
type recentLogins struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// first reports whether key was not seen within d, and records it.
func (r *recentLogins) first(key string, d time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if r.seen == nil {
		r.seen = map[string]time.Time{}
	}
	for k, t := range r.seen {
		if now.Sub(t) > d {
			delete(r.seen, k)
		}
	}
	if t, ok := r.seen[key]; ok && now.Sub(t) <= d {
		return false
	}
	r.seen[key] = now
	return true
}

// rateLimiter caps alert e-mails per kind per hour.
type rateLimiter struct {
	mu     sync.Mutex
	window time.Time
	counts map[string]int
}

func (l *rateLimiter) allow(kind string, max int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.window) >= time.Hour || l.counts == nil {
		l.window, l.counts = now, map[string]int{}
	}
	l.counts[kind]++
	if l.counts[kind] == max+1 {
		slog.Warn("alert e-mail limit reached; further alerts this hour are only logged", "kind", kind, "max_per_hour", max)
	}
	return l.counts[kind] <= max
}

// alert e-mails an alert; if mail does not work now it is sent later.
func (d *Daemon) alert(subject, body string) {
	if d.Engine().Cfg.Alerts.Email == "" {
		return
	}
	d.mail.Add(subject, body)
}

func (d *Daemon) sharedVersion() string {
	b, _ := os.ReadFile(filepath.Join(d.Engine().Cfg.Central.Dir, engine.SharedVersionFile))
	return strings.TrimSpace(string(b))
}

// applyShared installs the panel's shared lists. They are checked like any
// list first, so a bad entry never replaces working lists.
func (d *Daemon) applyShared(sl central.SharedLists) error {
	e := d.Engine()
	dir := e.Cfg.Central.Dir
	tmp, err := os.MkdirTemp(dir, ".shared-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for name, text := range map[string]string{engine.SharedAllowFile: sl.Allow, engine.SharedDenyFile: sl.Deny} {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			return err
		}
		if _, _, err := lists.LoadAll(p); err != nil {
			return fmt.Errorf("the panel sent an invalid list: %w", err)
		}
	}
	for _, name := range []string{engine.SharedAllowFile, engine.SharedDenyFile} {
		text := sl.Allow
		if name == engine.SharedDenyFile {
			text = sl.Deny
		}
		if err := lists.WriteAtomic(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			return err
		}
	}
	if err := lists.WriteAtomic(filepath.Join(dir, engine.SharedVersionFile), []byte(sl.Version+"\n"), 0o644); err != nil {
		return err
	}
	return e.Reapply()
}

func (d *Daemon) bundleVersion() string {
	b, _ := os.ReadFile(filepath.Join(d.Engine().Cfg.Central.Dir, engine.BundleVersionFile))
	return strings.TrimSpace(string(b))
}

// applyBundle installs the blocklists the panel assigns to this server.
// They are checked first; a bad bundle never replaces a working one. An
// empty bundle removes them.
func (d *Daemon) applyBundle(b central.Bundle) error {
	e := d.Engine()
	dir := e.Cfg.Central.Dir
	path := filepath.Join(dir, config.PanelBlocklistsFile)
	if b.Version == "" {
		os.Remove(path)
		os.Remove(filepath.Join(dir, engine.BundleVersionFile))
	} else {
		if _, err := config.ParseBlocklists([]byte(b.Blocklists)); err != nil {
			return fmt.Errorf("the panel sent invalid blocklists: %w", err)
		}
		old, _ := os.ReadFile(path)
		if err := lists.WriteAtomic(path, []byte(b.Blocklists), 0o644); err != nil {
			return err
		}
		// the whole configuration must still load (names, limits)
		if _, err := config.Load(e.CfgPath); err != nil {
			if old != nil {
				lists.WriteAtomic(path, old, 0o644)
			} else {
				os.Remove(path)
			}
			return fmt.Errorf("the panel's blocklists do not fit this server: %w", err)
		}
		if err := lists.WriteAtomic(filepath.Join(dir, engine.BundleVersionFile), []byte(b.Version+"\n"), 0o644); err != nil {
			return err
		}
	}
	// lists turned off leave the firewall now; new ones download right away
	if ne, err := engine.Load(e.CfgPath); err == nil {
		ne.Version = d.version
		if err := ne.Reapply(); err != nil {
			slog.Error("reloading the firewall after the panel's blocklists failed", "err", err)
		}
	}
	return d.Reload()
}

// NewMailer builds the alert mailer from [alerts].
func NewMailer(cfg *config.Config) alert.Mailer {
	a := cfg.Alerts
	return alert.Mailer{To: a.Email, From: a.From, Sendmail: a.Sendmail, SMTP: a.SMTP, User: a.SMTPUser, PasswordFile: a.SMTPPasswordFile}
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
