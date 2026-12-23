// Package engine ties configuration, lists, state and nftables together. It
// is shared by the CLI, the daemon and (later) the web interface, so every
// entry point enforces the same rules.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/feeds"
	"github.com/mendark123/mdshield/internal/hostenv"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/nft"
	"github.com/mendark123/mdshield/internal/state"
)

type Engine struct {
	Cfg     *config.Config
	CfgPath string
	Now     func() time.Time
	Version string
}

// Feeds returns the store for blocklists and country data.
func (e *Engine) Feeds() *feeds.Store {
	st := feeds.NewStore(e.Cfg, e.Version)
	st.Now = e.Now
	if e.Cfg.Central.Enabled && PanelFeeds != nil {
		st.Panel = PanelFeeds(e.Cfg.Central)
	}
	return st
}

// PanelFeeds gives the central panel's copies of lists to a server
// connected to it (set by the program; nil in tests).
var PanelFeeds func(config.Central) feeds.Panel

// Warnings lists other firewalls running next to MDShield and
// configuration that is not (yet) in effect.
func (e *Engine) Warnings() []string {
	return append(hostenv.Conflicts(), e.FeedWarnings()...)
}

// TakeOver turns off other firewall managers (firewalld, ufw) once the
// MDShield rules are in place for good: after a start outside testing mode,
// or a confirm. It returns what it did; the caller shows or logs it.
func (e *Engine) TakeOver() []string { return hostenv.TakeOver() }

// FeedWarnings lists blocklists and country data not loaded yet.
func (e *Engine) FeedWarnings() []string {
	var w []string
	if nd := e.Feeds().NotDownloaded(e.Cfg); len(nd) > 0 {
		w = append(w, fmt.Sprintf("not downloaded yet: %s (the daemon downloads them now, or run 'mdshield update-lists')", strings.Join(nd, ", ")))
	}
	c := e.Cfg.Countries
	if !c.Active() {
		return w
	}
	d := e.Feeds().Load(e.Cfg)
	if len(d.Missing) > 0 {
		w = append(w, fmt.Sprintf("no country data yet for %s: run 'mdshield update-lists' (the daemon also downloads it)", strings.Join(d.Missing, ", ")))
	}
	if len(c.AllowOnly) > 0 && len(d.Allow) == 0 {
		w = append(w, "countries.allow_only is NOT enforced until country data is downloaded")
	}
	return w
}

// UpdateFeeds downloads due lists (all with force) and reloads the firewall
// when something changed.
func (e *Engine) UpdateFeeds(ctx context.Context, force bool) feeds.Result {
	res := e.Feeds().Update(ctx, e.Cfg, force)
	if res.Changed() && live() {
		if err := e.reapply(); err != nil {
			res.Errors = append(res.Errors, fmt.Errorf("reloading the firewall: %w", err))
		}
	}
	return res
}

func Load(path string) (*Engine, error) {
	c, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	return &Engine{Cfg: c, CfgPath: path, Now: time.Now, Version: "dev"}, nil
}

func (e *Engine) stateFile(name string) string { return filepath.Join(e.Cfg.Paths.StateDir, name) }

func prefixes(es []lists.Entry) []netip.Prefix {
	out := make([]netip.Prefix, len(es))
	for i, x := range es {
		out[i] = x.Prefix
	}
	return out
}

func (e *Engine) historyKeep() time.Duration {
	if w := e.Cfg.Ban.PermWindow.Duration; w > 24*time.Hour {
		return w
	}
	return 24 * time.Hour
}

// Shared lists come from the central panel (see internal/central): the
// agent writes them next to the server's panel certificate, and they apply
// only while [central] is enabled.
const (
	SharedAllowFile   = "shared-allow.list"
	SharedDenyFile    = "shared-deny.list"
	SharedVersionFile = "shared.version"
	BundleVersionFile = "bundle.version" // blocklists from the panel
)

// SharedPath returns the panel-managed list for "allow" or "deny", or ""
// when this server is not connected to a panel.
func (e *Engine) SharedPath(list string) string {
	if !e.Cfg.Central.Enabled || e.Cfg.Central.Dir == "" {
		return ""
	}
	switch list {
	case "allow":
		return filepath.Join(e.Cfg.Central.Dir, SharedAllowFile)
	case "deny":
		return filepath.Join(e.Cfg.Central.Dir, SharedDenyFile)
	}
	return ""
}

// loadWithShared reads a local list plus the panel's list of the same kind.
func (e *Engine) loadWithShared(path, list string) ([]lists.Entry, []lists.Filter, error) {
	es, fs, err := lists.LoadAll(path)
	if err != nil {
		return nil, nil, err
	}
	if sp := e.SharedPath(list); sp != "" {
		ses, sfs, err := lists.LoadAll(sp)
		if err != nil {
			return nil, nil, err
		}
		es, fs = append(es, ses...), append(fs, sfs...)
	}
	return es, fs, nil
}

// BuildInput gathers lists and active temporary entries for rendering.
func (e *Engine) BuildInput() (nft.Input, error) {
	in := nft.Input{Cfg: e.Cfg}
	allow, allowF, err := e.loadWithShared(e.Cfg.Paths.AllowList, "allow")
	if err != nil {
		return in, err
	}
	deny, denyF, err := e.loadWithShared(e.Cfg.Paths.DenyList, "deny")
	if err != nil {
		return in, err
	}
	in.Allow, in.Deny = prefixes(allow), prefixes(deny)
	if !e.Cfg.DynDNS.Ignore {
		in.Allow = append(in.Allow, e.dynPrefixes()...)
	}
	in.AllowFilters, in.DenyFilters = allowF, denyF

	st, err := state.Open(e.Cfg.Paths.StateDir)
	if err != nil {
		return in, err
	}
	now := e.Now()
	st.Prune(now, e.historyKeep())
	conv := func(ts []state.Temp) []nft.Timed {
		var out []nft.Timed
		for _, t := range ts {
			if p, err := t.Prefix(); err == nil {
				out = append(out, nft.Timed{Prefix: p, Remaining: t.Until.Sub(now)})
			}
		}
		return out
	}
	var full []state.Temp
	for _, t := range st.TempDeny {
		if len(t.Ports) == 0 {
			full = append(full, t)
		} else if p, err := t.Prefix(); err == nil {
			in.TempPortDeny = append(in.TempPortDeny, nft.TimedPorts{Prefix: p, Ports: t.Ports, Remaining: t.Until.Sub(now)})
		}
	}
	in.TempAllow, in.TempDeny = conv(st.TempAllow), conv(full)
	if err := st.Save(); err != nil {
		return in, err
	}

	in.Docker, _ = hostenv.Docker(e.Cfg)

	fd := e.Feeds().Load(e.Cfg)
	in.Blocklist, in.CCDeny = fd.Blocklist, fd.Deny
	if len(e.Cfg.Countries.AllowOnly) > 0 && len(fd.Allow) > 0 {
		in.AllowOnly = true
		in.CCAllow = append(fd.Allow, feeds.Reserved()...)
	}

	if e.Cfg.Protection.SMTPBlock {
		for _, name := range e.Cfg.Protection.SMTPAllowUsers {
			if u, err := user.Lookup(name); err == nil {
				if id, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
					in.SMTPUIDs = append(in.SMTPUIDs, uint32(id))
				}
			}
		}
	}
	return in, nil
}

// Render returns the ruleset text for the current configuration.
func (e *Engine) Render() (string, error) {
	in, err := e.BuildInput()
	if err != nil {
		return "", err
	}
	return nft.Render(in)
}

// reapply renders and loads the ruleset without testing-mode handling.
func (e *Engine) reapply() error {
	rs, err := e.Render()
	if err != nil {
		return err
	}
	if err := nft.Apply(rs); err != nil {
		return err
	}
	return lists.WriteAtomic(e.stateFile("applied.nft"), []byte(nft.Atomic(rs)), 0o600)
}

// StartResult describes what Start did.
type StartResult struct {
	Testing  bool
	Deadline time.Time
	Warnings []string
}

const emptyRollback = "table inet mdshield\ndelete table inet mdshield\n"

// Start (re)loads the firewall. In testing mode the previous ruleset is
// restored automatically unless Confirm is called before the deadline.
// boot skips testing mode (used at system startup, when nobody can confirm).
func (e *Engine) Start(boot bool) (StartResult, error) {
	res := StartResult{Warnings: e.Warnings()}
	if err := os.MkdirAll(e.Cfg.Paths.StateDir, 0o700); err != nil {
		return res, err
	}
	rs, err := e.Render()
	if err != nil {
		return res, err
	}
	if err := nft.Check(rs); err != nil {
		return res, fmt.Errorf("generated ruleset rejected, nothing changed: %w", err)
	}
	var token string
	if boot {
		os.Remove(e.stateFile("pending"))
	}
	if e.Cfg.General.Testing && !boot {
		// If a confirmation is already pending, the currently loaded rules
		// were never confirmed: keep rolling back to the last confirmed ones.
		if _, _, pending := e.Pending(); !pending {
			rollback := emptyRollback
			if prev, err := os.ReadFile(e.stateFile("applied.nft")); err == nil && nft.Exists() {
				rollback = string(prev)
			}
			if err := lists.WriteAtomic(e.stateFile("rollback.nft"), []byte(rollback), 0o600); err != nil {
				return res, err
			}
		}
		token = randomToken()
		res.Testing = true
		res.Deadline = e.Now().Add(e.Cfg.General.TestingTimeout.Duration)
		pending := token + "\n" + res.Deadline.Format(time.RFC3339) + "\n"
		if err := lists.WriteAtomic(e.stateFile("pending"), []byte(pending), 0o600); err != nil {
			return res, err
		}
	}
	if err := nft.Apply(rs); err != nil {
		return res, err
	}
	if err := lists.WriteAtomic(e.stateFile("applied.nft"), []byte(nft.Atomic(rs)), 0o600); err != nil {
		return res, err
	}
	if res.Testing {
		if err := e.scheduleRollback(token, e.Cfg.General.TestingTimeout.Duration); err != nil {
			// Without a scheduled rollback testing mode is unsafe: undo now.
			e.Rollback(token)
			return res, fmt.Errorf("could not schedule rollback, changes reverted: %w", err)
		}
	}
	return res, nil
}

func randomToken() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (e *Engine) scheduleRollback(token string, after time.Duration) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	secs := strconv.Itoa(int(after / time.Second))
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if sr, err := exec.LookPath("systemd-run"); err == nil {
			out, err := exec.Command(sr, "--quiet", "--unit=mdshield-rollback-"+token,
				"--on-active="+secs+"s", "--timer-property=AccuracySec=1s",
				exe, "-c", e.CfgPath, "rollback", token).CombinedOutput()
			if err == nil {
				return nil
			}
			return fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	// Fallback: detached child that survives the SSH session.
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer devnull.Close()
	cmd := exec.Command(exe, "-c", e.CfgPath, "rollback", "--wait", secs, token)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// Pending returns the testing-mode deadline, if a confirmation is pending.
func (e *Engine) Pending() (token string, deadline time.Time, ok bool) {
	data, err := os.ReadFile(e.stateFile("pending"))
	if err != nil {
		return "", time.Time{}, false
	}
	parts := strings.Fields(string(data))
	if len(parts) != 2 {
		return "", time.Time{}, false
	}
	d, _ := time.Parse(time.RFC3339, parts[1])
	return parts[0], d, true
}

// Confirm keeps the current ruleset and cancels the pending rollback.
func (e *Engine) Confirm() error {
	token, _, ok := e.Pending()
	if !ok {
		return errors.New("nothing to confirm")
	}
	if err := os.Remove(e.stateFile("pending")); err != nil {
		return err
	}
	if sc, err := exec.LookPath("systemctl"); err == nil {
		exec.Command(sc, "stop", "mdshield-rollback-"+token+".timer").Run()
	}
	return nil
}

// Rollback restores the previous ruleset if token is still pending.
// It returns false when there was nothing to do (already confirmed).
func (e *Engine) Rollback(token string) (bool, error) {
	cur, _, ok := e.Pending()
	if !ok || cur != token {
		return false, nil
	}
	data, err := os.ReadFile(e.stateFile("rollback.nft"))
	if err != nil {
		return false, err
	}
	if err := nft.ApplyRaw(string(data)); err != nil {
		// Last resort: remove our table so the admin is never locked out.
		nft.Flush()
		os.Remove(e.stateFile("pending"))
		return true, fmt.Errorf("restoring previous rules failed, firewall removed: %w", err)
	}
	os.Remove(e.stateFile("pending"))
	if string(data) == emptyRollback {
		os.Remove(e.stateFile("applied.nft"))
	} else {
		lists.WriteAtomic(e.stateFile("applied.nft"), data, 0o600)
	}
	return true, nil
}

// Stop removes all mdshield rules (the server is left unfiltered).
func (e *Engine) Stop() error {
	os.Remove(e.stateFile("pending"))
	os.Remove(e.stateFile("applied.nft"))
	return nft.Flush()
}

// live reports whether the firewall is loaded (so sets can be updated in place).
func live() bool { return nft.Exists() }

// ErrAllowed is returned when denying an address that is allow/ignore-listed.
var ErrAllowed = errors.New("address is in the allow or ignore list")

// Allow permanently allows p (removing it from the deny list).
func (e *Engine) Allow(p netip.Prefix, comment string) (bool, error) {
	removed, err := lists.Remove(e.Cfg.Paths.DenyList, p)
	if err != nil {
		return false, err
	}
	added, err := lists.Append(e.Cfg.Paths.AllowList, p, comment)
	if err != nil {
		return false, err
	}
	if live() {
		if removed > 0 {
			return added, e.reapply()
		}
		return added, nft.AddElement(nft.SetFor("allow", p), p, 0)
	}
	return added, nil
}

// Deny permanently blocks p. Unless force is set, allow/ignore-listed
// addresses are refused.
func (e *Engine) Deny(p netip.Prefix, comment string, force bool) (bool, error) {
	if !force {
		protected, err := e.Protected()
		if err != nil {
			return false, err
		}
		if protected.Contains(p.Addr()) {
			return false, ErrAllowed
		}
	}
	added, err := lists.Append(e.Cfg.Paths.DenyList, p, comment)
	if err != nil {
		return false, err
	}
	if added && live() {
		return true, nft.AddElement(nft.SetFor("deny", p), p, 0)
	}
	return added, nil
}

// TempDeny blocks p for d.
func (e *Engine) TempDeny(p netip.Prefix, d time.Duration, rule, reason string) error {
	st, err := state.Open(e.Cfg.Paths.StateDir)
	if err != nil {
		return err
	}
	now := e.Now()
	st.AddTempDeny(state.Temp{IP: lists.FormatPrefix(p), Until: now.Add(d), Created: now, Rule: rule, Reason: reason})
	if err := st.Save(); err != nil {
		return err
	}
	if live() {
		return nft.AddElement(nft.SetFor("tempdeny", p), p, d)
	}
	return nil
}

// TempAllow allows p for d.
func (e *Engine) TempAllow(p netip.Prefix, d time.Duration, reason string) error {
	st, err := state.Open(e.Cfg.Paths.StateDir)
	if err != nil {
		return err
	}
	now := e.Now()
	st.AddTempAllow(state.Temp{IP: lists.FormatPrefix(p), Until: now.Add(d), Created: now, Reason: reason})
	if err := st.Save(); err != nil {
		return err
	}
	if live() {
		return nft.AddElement(nft.SetFor("tempallow", p), p, d)
	}
	return nil
}

// Remove deletes p from allow, deny and temporary lists.
func (e *Engine) Remove(p netip.Prefix) (int, error) {
	n1, err := lists.Remove(e.Cfg.Paths.AllowList, p)
	if err != nil {
		return 0, err
	}
	n2, err := lists.Remove(e.Cfg.Paths.DenyList, p)
	if err != nil {
		return 0, err
	}
	st, err := state.Open(e.Cfg.Paths.StateDir)
	if err != nil {
		return 0, err
	}
	n3 := st.RemoveIP(lists.FormatPrefix(p))
	if err := st.Save(); err != nil {
		return 0, err
	}
	total := n1 + n2 + n3
	if total > 0 && live() {
		return total, e.reapply()
	}
	return total, nil
}

// BanResult reports what Ban did.
type BanResult struct {
	Already   bool
	Permanent bool
	Count     int           // bans within the escalation window, including this one
	Duration  time.Duration // length of a temporary ban, after escalation
	Ports     []int         // the ban blocks only these ports (ban.port_only)
	// Stopped: the firewall was not loaded (mdshield -x), so the address is
	// recorded but not blocked until the firewall starts.
	Stopped bool
}

// Ban is used by the daemon: temporary ban, escalated to a permanent deny
// after Ban.PermAfter bans within Ban.PermWindow (CSF LF_PERMBLOCK).
// With ports, a temporary ban blocks the address only on them
// (ban.port_only); a permanent ban always blocks every port.
func (e *Engine) Ban(a netip.Addr, d time.Duration, rule, reason string, ports ...int) (BanResult, error) {
	var res BanResult
	p := netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
	ip := lists.FormatPrefix(p)
	st, err := state.Open(e.Cfg.Paths.StateDir)
	if err != nil {
		return res, err
	}
	now := e.Now()
	if st.IsTempDeniedOn(ip, ports, now) {
		st.Close()
		res.Already = true
		return res, nil
	}
	res.Count = st.Record(ip, rule, now, e.Cfg.Ban.PermWindow.Duration)
	res.Permanent = d == config.Permanent || (e.Cfg.Ban.PermAfter > 0 && res.Count >= e.Cfg.Ban.PermAfter)
	if res.Permanent {
		st.RemoveIP(ip)
		if err := st.Save(); err != nil {
			return res, err
		}
		comment := fmt.Sprintf("mdshield: %s, %d bans - %s - %s", rule, res.Count, reason, now.Format("2006-01-02 15:04:05"))
		res.Stopped = !live()
		_, err := e.Deny(p, comment, true)
		return res, err
	}
	d = e.Cfg.Ban.BanDuration(d, res.Count)
	res.Duration = d
	res.Ports = ports
	st.AddTempDeny(state.Temp{IP: ip, Until: now.Add(d), Created: now, Rule: rule, Reason: reason, Ports: ports})
	if err := st.Save(); err != nil {
		return res, err
	}
	if live() {
		// queued: added with any other bans of the same moment
		if len(ports) > 0 {
			nft.AddPortsLater(p, ports, d)
		} else {
			nft.AddElementLater(nft.SetFor("tempdeny", p), p, d)
		}
	} else {
		res.Stopped = true
	}
	return res, nil
}

// autoBanTime returns when the daemon added a deny-list entry, from its
// comment ("mdshield: sshd, 4 bans - reason - 2026-12-11 23:30:00"), or
// false for entries added by hand.
func autoBanTime(comment string) (time.Time, bool) {
	if !strings.HasPrefix(comment, "mdshield: ") {
		return time.Time{}, false
	}
	i := strings.LastIndex(comment, " - ")
	if i < 0 {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(comment[i+3:]), time.Local)
	return t, err == nil
}

// ExpirePermanent removes automatic permanent bans older than
// Ban.PermExpire from the deny list and returns them.
func (e *Engine) ExpirePermanent() ([]lists.Entry, error) {
	keep := e.Cfg.Ban.PermExpire.Duration
	if keep <= 0 || keep == config.Permanent {
		return nil, nil
	}
	entries, err := lists.Load(e.Cfg.Paths.DenyList)
	if err != nil {
		return nil, err
	}
	now := e.Now()
	var gone []lists.Entry
	for _, en := range entries {
		if t, ok := autoBanTime(en.Comment); ok && now.Sub(t) >= keep {
			if n, err := lists.Remove(e.Cfg.Paths.DenyList, en.Prefix); err != nil {
				return gone, err
			} else if n > 0 {
				gone = append(gone, en)
			}
		}
	}
	if len(gone) > 0 && live() {
		return gone, e.reapply()
	}
	return gone, nil
}

// Protected returns addresses that must never be blocked automatically:
// allow list, ignore list, temporary allows, loopback/link-local and
// (optionally) the server's own addresses.
func (e *Engine) Protected() (*lists.Set, error) {
	allow, _, err := e.loadWithShared(e.Cfg.Paths.AllowList, "allow")
	if err != nil {
		return nil, err
	}
	ignore, err := lists.Load(e.Cfg.Paths.IgnoreList)
	if err != nil {
		return nil, err
	}
	s := lists.NewSet(allow, ignore)
	for _, p := range e.dynPrefixes() {
		s.Add(p)
	}
	for _, p := range []string{"127.0.0.0/8", "::1/128", "0.0.0.0/32", "::/128", "fe80::/10", "169.254.0.0/16"} {
		s.Add(netip.MustParsePrefix(p))
	}
	if st, err := state.Open(e.Cfg.Paths.StateDir); err == nil {
		now := e.Now()
		for _, t := range st.TempAllow {
			if p, err := t.Prefix(); err == nil && t.Until.After(now) {
				s.Add(p)
			}
		}
		st.Close()
	}
	if e.Cfg.Ban.IgnoreServerIPs {
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if ad, ok := netip.AddrFromSlice(ipn.IP); ok {
						ad = ad.Unmap()
						s.Add(netip.PrefixFrom(ad, ad.BitLen()))
					}
				}
			}
		}
	}
	return s, nil
}

// Finding is one place where an address was found.
type Finding struct {
	Where  string
	Detail string
}

// Grep reports every list, temporary entry and live set containing a.
func (e *Engine) Grep(a netip.Addr) ([]Finding, error) {
	a = a.Unmap()
	var out []Finding
	sources := map[string]string{"allow list": e.Cfg.Paths.AllowList,
		"deny list": e.Cfg.Paths.DenyList, "ignore list": e.Cfg.Paths.IgnoreList}
	if p := e.SharedPath("allow"); p != "" {
		sources["shared allow list (central panel)"] = p
		sources["shared deny list (central panel)"] = e.SharedPath("deny")
	}
	for name, path := range sources {
		es, fs, err := lists.LoadAll(path)
		if err != nil {
			return nil, err
		}
		for _, x := range es {
			if x.Prefix.Contains(a) {
				out = append(out, Finding{name, fmt.Sprintf("%s:%d %s # %s", path, x.Line, lists.FormatPrefix(x.Prefix), x.Comment)})
			}
		}
		for _, x := range fs {
			if x.Contains(a) {
				out = append(out, Finding{name + " (filter)", fmt.Sprintf("%s:%d %s # %s", path, x.Line, x.Raw, x.Comment)})
			}
		}
	}
	if hs, err := e.DynHosts(); err == nil && e.Cfg.DynDNS.Interval.Duration != 0 {
		for _, h := range hs {
			for _, x := range h.Addrs {
				if p, err := lists.ParseIP(x); err == nil && p.Contains(a) {
					how := "allowed"
					if e.Cfg.DynDNS.Ignore {
						how = "never banned"
					}
					out = append(out, Finding{"dyndns", fmt.Sprintf("%s: %s (%s)", e.Cfg.Paths.DynDNSList, h.Name, how)})
				}
			}
		}
	}
	st, err := state.Open(e.Cfg.Paths.StateDir)
	if err != nil {
		return nil, err
	}
	now := e.Now()
	for name, ts := range map[string][]state.Temp{"temporary deny": st.TempDeny, "temporary allow": st.TempAllow} {
		for _, t := range ts {
			if p, err := t.Prefix(); err == nil && p.Contains(a) && t.Until.After(now) {
				where := ""
				if len(t.Ports) > 0 {
					where = " on " + t.PortsText()
				}
				out = append(out, Finding{name, fmt.Sprintf("%s%s expires in %s (%s %s)", t.IP, where,
					t.Until.Sub(now).Round(time.Second), t.Rule, t.Reason)})
			}
		}
	}
	st.Close()
	for _, f := range e.Feeds().Lookup(e.Cfg, a) {
		out = append(out, Finding{"external list", f})
	}
	if live() {
		v := "4"
		if a.Is6() {
			v = "6"
		}
		// Blocklists and countries are answered from the cache above: asking
		// nft about sets with hundreds of thousands of entries takes seconds.
		for _, base := range []string{"allow", "deny", "tempallow", "tempdeny", "tempport"} {
			if nft.GetElement(base+v, a) {
				out = append(out, Finding{"live nftables set", base + v})
			}
		}
	}
	return out, nil
}

// Ignore adds p to the ignore list (never banned by the daemon, but still
// filtered by the firewall).
func (e *Engine) Ignore(p netip.Prefix, comment string) (bool, error) {
	return lists.Append(e.Cfg.Paths.IgnoreList, p, comment)
}

// RemoveFrom removes p from a single list: "allow", "deny", "ignore" or
// "temp" (temporary allows and denies).
func (e *Engine) RemoveFrom(list string, p netip.Prefix) (int, error) {
	var n int
	var err error
	switch list {
	case "allow":
		n, err = lists.Remove(e.Cfg.Paths.AllowList, p)
	case "deny":
		n, err = lists.Remove(e.Cfg.Paths.DenyList, p)
	case "ignore":
		return lists.Remove(e.Cfg.Paths.IgnoreList, p)
	case "temp":
		st, oerr := state.Open(e.Cfg.Paths.StateDir)
		if oerr != nil {
			return 0, oerr
		}
		n = st.RemoveIP(lists.FormatPrefix(p))
		err = st.Save()
	default:
		return 0, fmt.Errorf("unknown list %q", list)
	}
	if err != nil {
		return 0, err
	}
	if n > 0 && live() {
		return n, e.reapply()
	}
	return n, nil
}

// ConfigText returns the configuration file as written by the admin.
func (e *Engine) ConfigText() (string, error) {
	b, err := os.ReadFile(e.CfgPath)
	return string(b), err
}

// CheckConfig validates configuration text without saving it.
func (e *Engine) CheckConfig(text string) error {
	_, err := config.Parse([]byte(text))
	return err
}

// SaveConfig validates text and atomically replaces the configuration file.
// It does not reload the firewall; call Start for that.
func (e *Engine) SaveConfig(text string) error {
	c, err := config.Parse([]byte(text))
	if err != nil {
		return err
	}
	perm := os.FileMode(0o600)
	uid, gid := -1, -1
	if st, err := os.Stat(e.CfgPath); err == nil {
		perm = st.Mode().Perm()
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(sys.Uid), int(sys.Gid)
		}
	}
	if err := lists.WriteAtomic(e.CfgPath, []byte(text), perm); err != nil {
		return err
	}
	if uid >= 0 {
		os.Chown(e.CfgPath, uid, gid) // keep root:mdshield-web so the web UI can read it
	}
	e.Cfg = c
	return nil
}

// Status is a snapshot for the dashboard.
type Status struct {
	Active          bool          `json:"active"`
	Testing         bool          `json:"testing"`
	PendingDeadline *time.Time    `json:"pending_deadline,omitempty"`
	Allow           int           `json:"allow"`
	Deny            int           `json:"deny"`
	Ignore          int           `json:"ignore"`
	SharedAllow     int           `json:"shared_allow,omitempty"`
	SharedDeny      int           `json:"shared_deny,omitempty"`
	TempDeny        []state.Temp  `json:"temp_deny"`
	TempAllow       []state.Temp  `json:"temp_allow"`
	RecentBans      []state.Event `json:"recent_bans"`
	BansLast24h     int           `json:"bans_last_24h"`
	// Blocklists and their download state (the panel shows them per server).
	Blocklists []feeds.Status `json:"blocklists,omitempty"`
	// Country codes in [countries]: the panel downloads their data once.
	Countries []string `json:"countries,omitempty"`
}

// GetStatus collects the dashboard snapshot.
func (e *Engine) GetStatus() (Status, error) {
	var s Status
	for _, f := range e.Feeds().Statuses(e.Cfg) {
		if f.Kind == "blocklist" {
			s.Blocklists = append(s.Blocklists, f)
		}
	}
	s.Countries = append(append([]string{}, e.Cfg.Countries.Deny...), e.Cfg.Countries.AllowOnly...)
	s.Active = live()
	s.Testing = e.Cfg.General.Testing
	if _, d, ok := e.Pending(); ok {
		s.PendingDeadline = &d
	}
	for _, x := range []struct {
		path string
		n    *int
	}{{e.Cfg.Paths.AllowList, &s.Allow}, {e.Cfg.Paths.DenyList, &s.Deny}, {e.Cfg.Paths.IgnoreList, &s.Ignore},
		{e.SharedPath("allow"), &s.SharedAllow}, {e.SharedPath("deny"), &s.SharedDeny}} {
		if x.path == "" {
			continue
		}
		es, fs, err := lists.LoadAll(x.path)
		if err != nil {
			return s, err
		}
		*x.n = len(es) + len(fs)
	}
	st, err := state.Open(e.Cfg.Paths.StateDir)
	if err != nil {
		return s, err
	}
	defer st.Close()
	now := e.Now()
	for _, t := range st.TempDeny {
		if t.Until.After(now) {
			s.TempDeny = append(s.TempDeny, t)
		}
	}
	for _, t := range st.TempAllow {
		if t.Until.After(now) {
			s.TempAllow = append(s.TempAllow, t)
		}
	}
	for i := len(st.History) - 1; i >= 0; i-- {
		ev := st.History[i]
		if now.Sub(ev.Time) < 24*time.Hour {
			s.BansLast24h++
		}
		if len(s.RecentBans) < 50 {
			s.RecentBans = append(s.RecentBans, ev)
		}
	}
	return s, nil
}

// Reapply reloads the ruleset (without testing mode) if the firewall is
// running; used after list changes that only add or remove external lists.
func (e *Engine) Reapply() error {
	if !live() {
		return nil
	}
	return e.reapply()
}

// BlocklistsText returns the blocklists file.
func (e *Engine) BlocklistsText() (string, error) {
	b, err := os.ReadFile(e.Cfg.Paths.Blocklists)
	if os.IsNotExist(err) {
		return "", nil
	}
	return string(b), err
}

// SaveBlocklists validates text and replaces the blocklists file, keeping
// its owner and mode. Names must not clash with [[blocklist]] entries that
// are still in the main configuration.
func (e *Engine) SaveBlocklists(text string) error {
	bl, err := config.ParseBlocklists([]byte(text))
	if err != nil {
		return err
	}
	main, err := config.Parse(mustRead(e.CfgPath))
	if err != nil {
		return err
	}
	main.Blocklist = append(main.Blocklist, bl...)
	if err := main.Validate(); err != nil {
		return err
	}
	perm := os.FileMode(0o644)
	uid, gid := -1, -1
	if st, err := os.Stat(e.Cfg.Paths.Blocklists); err == nil {
		perm = st.Mode().Perm()
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(sys.Uid), int(sys.Gid)
		}
	}
	if err := lists.WriteAtomic(e.Cfg.Paths.Blocklists, []byte(text), perm); err != nil {
		return err
	}
	if uid >= 0 {
		os.Chown(e.Cfg.Paths.Blocklists, uid, gid)
	}
	return nil
}

func mustRead(path string) []byte {
	b, _ := os.ReadFile(path)
	return b
}

// AddFilter adds an advanced filter to the allow or deny list and reloads
// the ruleset (filters are rules, not set elements).
func (e *Engine) AddFilter(list string, f lists.Filter, comment string) (bool, error) {
	path := e.Cfg.Paths.AllowList
	if list == "deny" {
		path = e.Cfg.Paths.DenyList
	} else if list != "allow" {
		return false, fmt.Errorf("filters belong in the allow or deny list, not %q", list)
	}
	added, err := lists.AppendFilter(path, f, comment)
	if err != nil || !added {
		return added, err
	}
	return true, e.Reapply()
}

// RemoveFilter removes an advanced filter from the allow and/or deny list
// ("allow", "deny" or "" for both) and reloads the ruleset.
func (e *Engine) RemoveFilter(list string, f lists.Filter) (int, error) {
	n := 0
	for name, path := range map[string]string{"allow": e.Cfg.Paths.AllowList, "deny": e.Cfg.Paths.DenyList} {
		if list != "" && list != name {
			continue
		}
		k, err := lists.RemoveFilter(path, f)
		if err != nil {
			return n, err
		}
		n += k
	}
	if n > 0 {
		return n, e.Reapply()
	}
	return 0, nil
}
