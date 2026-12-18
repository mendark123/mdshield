// Command mdshield is the firewall CLI and daemon.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/audit"
	"github.com/mendark123/mdshield/internal/central"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/daemon"
	"github.com/mendark123/mdshield/internal/engine"
	"github.com/mendark123/mdshield/internal/feeds"
	"github.com/mendark123/mdshield/internal/hostenv"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/nft"
	"github.com/mendark123/mdshield/internal/panel"
	"github.com/mendark123/mdshield/internal/rbl"
	"github.com/mendark123/mdshield/internal/rules"
	"github.com/mendark123/mdshield/internal/state"
	"github.com/mendark123/mdshield/internal/systrack"
	"github.com/mendark123/mdshield/internal/weblogs"
)

var version = "0.1.0-dev"

const usage = `mdshield - nftables firewall and intrusion prevention for EL9/EL10

Usage: mdshield [-c config] <command> [arguments]

Firewall:
  start | restart       reload the firewall atomically, then the detection
                        daemon (configuration, rules, lists): run it after
                        editing any file in /etc/mdshield
  stop                  remove all mdshield rules (server left unfiltered)
  confirm               keep the new rules (testing mode)
  status                show firewall state and temporary bans
  check                 validate configuration, lists, rules and ruleset
  config-update [--dry-run]  add the settings of a new version to the
                        configuration files (values already set stay)
  render                print the generated nftables ruleset

Addresses (IP or CIDR, or a CSF-style filter such as tcp|in|d=22|s=1.2.3.4):
  allow <ip|filter> [comment]    permanently allow (an address: every port, never banned;
                                 a filter like 'tcp|in|d=22|s=IP': that port only)
  deny  <ip|filter> [comment]    permanently block (--force: even your SSH address)
  tempdeny  <ip> <duration> [comment]   e.g. tempdeny 192.0.2.7 1h
  tempallow <ip> <duration> [comment]
  remove <ip>                    remove from allow, deny and temporary lists
  ignore <ip> [comment]          never ban this address; opens no port (reverse proxies)
  unignore <ip>                  remove from the ignore list
  dyndns [add|remove|refresh]    allow by host name, for dynamic IPs (home.ddns.net)
  weblogs                        the websites' access logs the web rules read
  grep <ip>                      show every place an address appears
  bans                           list temporary bans

Blocklists and countries:
  update-lists                   download blocklists and country data now
  rbl                            check this server's public addresses on DNS blacklists now
  audit [--email]                check the server's security settings (SSH, kernel, services...)
  lists                          show blocklists and country blocking

System checks:
  integrity [--accept]           check system files now (--accept: record the
                                 current state as the new baseline)
  knock <host> <port> <port>...  send a port-knocking sequence (client side)

Detection:
  daemon                         run the log-watching daemon
  detect                         show detected panel and active rules
  test-rule <rule-file|name> <log-file>   try rules against a log file

Web interface:
  web                            run the web interface (mdshield-web.service)
  web-user add|reset|2fa|role|del|list   manage web interface users

Alerts:
  test-alert                     send a test e-mail with the [alerts] settings
  smtp-password                  store the SMTP password (alerts.smtp_password_file)

Central panel (optional, manages several servers):
  join <panel> <token> [--read-only]   connect this server to a panel
  leave                          disconnect this server from the panel
  central [token]                run the panel / create a join token
  central-user add|reset|2fa|role|del|list   manage panel users

  version

CSF-style options also work: -r (restart), -s/-e (start), -f/-x (stop),
-a/-d (allow/deny), -ar/-dr/-tr (remove from allow/deny/temporary),
-td/-ta <ip> <seconds|duration> (temporary deny/allow), -t (bans), -g (grep),
-l (status), -v (version).
`

// csfAliases lets CSF users keep their habits: mdshield -r, -a, -d, -g, ...
var csfAliases = map[string]string{
	"-s": "start", "-e": "start", "-r": "restart", "-ra": "restart", "-q": "restart",
	"-f": "stop", "-x": "stop", "-a": "allow", "-d": "deny", "-ar": "remove-allow",
	"-dr": "remove-deny", "-td": "tempdeny", "-ta": "tempallow", "-tr": "remove-temp",
	"-t": "bans", "-g": "grep", "-l": "status", "-v": "version", "-h": "help",
}

// rewriteAliases replaces a CSF-style option in command position.
func rewriteAliases(args []string) []string {
	out := append([]string(nil), args...)
	for i := 0; i < len(out); i++ {
		if out[i] == "-c" {
			i++ // skip the config path
			continue
		}
		if cmd, ok := csfAliases[out[i]]; ok {
			out[i] = cmd
		}
		break
	}
	return out
}

func init() {
	// a server joined to a central panel takes the panel's copies of lists
	engine.PanelFeeds = central.NewFeedClient
}

func main() {
	os.Args = append(os.Args[:1], rewriteAliases(os.Args[1:])...)
	cfgPath := flag.String("c", config.DefaultPath, "configuration file")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*cfgPath, args[0], args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "mdshield:", err)
		os.Exit(1)
	}
}

func need(args []string, n int, syntax string) error {
	if len(args) < n {
		return fmt.Errorf("usage: mdshield %s", syntax)
	}
	return nil
}

func run(cfgPath, cmd string, args []string) error {
	switch cmd {
	case "version", "-v", "--version":
		fmt.Println("mdshield", version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "knock": // a client command: no configuration, no root
		return cmdKnock(args)
	case "central": // the panel has its own configuration file
		return cmdCentral(args)
	case "central-user":
		return cmdCentralUser(args)
	case "config-update": // works even if the configuration does not load
		return cmdConfigUpdate(cfgPath, args)
	}
	switch cmd {
	case "web":
		return cmdWeb(cfgPath)
	case "web-user":
		return cmdWebUser(cfgPath, args)
	case "smtp-password":
		return cmdSMTPPassword(cfgPath)
	case "test-alert":
		return cmdTestAlert(cfgPath)
	case "join":
		return cmdJoin(cfgPath, args)
	case "leave":
		return cmdLeave(cfgPath)
	}
	eng, err := engine.Load(cfgPath)
	if err != nil {
		return err
	}
	eng.Version = version
	switch cmd {
	case "update-lists":
		return cmdUpdateLists(eng)
	case "rbl":
		return cmdRBL(eng)
	case "audit":
		return cmdAudit(eng, args)
	case "integrity":
		return cmdIntegrity(eng, args)
	case "lists":
		return cmdLists(eng)
	case "start", "restart", "reload":
		boot := len(args) > 0 && args[0] == "--boot"
		if err := cmdStart(eng, boot); err != nil {
			return err
		}
		if !boot {
			reloadDaemon(eng)
		}
		return nil
	case "remove-allow", "remove-deny", "remove-temp":
		if err := need(args, 1, cmd+" <ip>"); err != nil {
			return err
		}
		if lists.IsFilter(args[0]) && cmd != "remove-temp" {
			return cmdRemoveFilter(eng, strings.TrimPrefix(cmd, "remove-"), args[0])
		}
		p, err := lists.ParseIP(args[0])
		if err != nil {
			return err
		}
		list := strings.TrimPrefix(cmd, "remove-")
		n, err := eng.RemoveFrom(list, p)
		if err != nil {
			return err
		}
		if n == 0 {
			fmt.Printf("%s was not in the %s list.\n", lists.FormatPrefix(p), list)
		} else {
			fmt.Printf("Removed %s from the %s list.\n", lists.FormatPrefix(p), list)
		}
		return nil
	case "stop":
		if err := eng.Stop(); err != nil {
			return err
		}
		fmt.Println("Firewall stopped: all mdshield rules removed.")
		return nil
	case "confirm":
		if err := eng.Confirm(); err != nil {
			return err
		}
		fmt.Println("Confirmed. The new rules stay in place.")
		for _, d := range eng.TakeOver() {
			fmt.Println("Note:", d)
		}
		return nil
	case "rollback":
		return cmdRollback(eng, args)
	case "status":
		return cmdStatus(eng)
	case "check":
		return cmdCheck(eng)
	case "render":
		rs, err := eng.Render()
		if err != nil {
			return err
		}
		fmt.Print(rs)
		return nil
	case "allow":
		return cmdAllow(eng, args)
	case "ignore":
		return cmdIgnore(eng, args)
	case "unignore":
		if err := need(args, 1, "unignore <ip>"); err != nil {
			return err
		}
		p, err := lists.ParseIP(args[0])
		if err != nil {
			return err
		}
		n, err := eng.RemoveFrom("ignore", p)
		if err != nil {
			return err
		}
		if n == 0 {
			fmt.Printf("%s was not in the ignore list.\n", lists.FormatPrefix(p))
		} else {
			fmt.Printf("Removed %s from the ignore list.\n", lists.FormatPrefix(p))
		}
		return nil
	case "dyndns":
		return cmdDynDNS(eng, args)
	case "weblogs":
		return cmdWebLogs(eng, args)
	case "deny":
		return cmdDeny(eng, args)
	case "tempdeny", "tempallow":
		return cmdTemp(eng, cmd, args)
	case "remove":
		if err := need(args, 1, "remove <ip|filter>"); err != nil {
			return err
		}
		if lists.IsFilter(args[0]) {
			return cmdRemoveFilter(eng, "", args[0])
		}
		p, err := lists.ParseIP(args[0])
		if err != nil {
			return err
		}
		n, err := eng.Remove(p)
		if err != nil {
			return err
		}
		if n == 0 {
			fmt.Printf("%s was not listed.\n", lists.FormatPrefix(p))
		} else {
			fmt.Printf("Removed %s (%d entries).\n", lists.FormatPrefix(p), n)
		}
		return nil
	case "grep":
		return cmdGrep(eng, args)
	case "bans":
		return cmdBans(eng)
	case "daemon":
		events := daemon.NewEventLog(300, slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: daemon.LogLevel(eng.Cfg)}))
		slog.SetDefault(slog.New(events))
		return daemon.New(eng, events, version).Run(context.Background())
	case "detect":
		return cmdDetect(eng)
	case "test-rule":
		return cmdTestRule(eng, args)
	}
	return fmt.Errorf("unknown command %q (see mdshield help)", cmd)
}

func cmdStart(eng *engine.Engine, boot bool) error {
	res, err := eng.Start(boot)
	if err != nil {
		return err
	}
	for _, w := range res.Warnings {
		fmt.Println("Warning:", w)
	}
	if res.Testing {
		fmt.Printf("Firewall loaded in TESTING mode.\n"+
			"Run 'mdshield confirm' before %s (in %s) or the previous rules are restored automatically.\n"+
			"Set testing = false in %s once you are happy with the configuration.\n",
			res.Deadline.Format("15:04:05"), eng.Cfg.General.TestingTimeout, eng.CfgPath)
	} else {
		fmt.Println("Firewall loaded.")
		if !boot { // at boot, systemd keeps them apart (Conflicts= in mdshield.service)
			for _, d := range eng.TakeOver() {
				fmt.Println("Note:", d)
			}
		}
	}
	return nil
}

// cmdFilter adds a CSF-style advanced filter (tcp|in|d=22|s=1.2.3.4).
func cmdFilter(eng *engine.Engine, list string, args []string, force bool) error {
	f, err := lists.ParseFilter(args[0])
	if err != nil {
		return err
	}
	if list == "deny" && f.Dir == "in" && !force {
		if me, ok := sshClient(); ok && f.Contains(me) {
			return fmt.Errorf("refusing: this filter matches your SSH address %s (use --force to override)", me)
		}
	}
	added, err := eng.AddFilter(list, f, comment(args[1:]))
	if err != nil {
		return err
	}
	if !added {
		fmt.Printf("%s is already in the %s list.\n", f.Raw, list)
		return nil
	}
	verb := map[string]string{"allow": "Allowed", "deny": "Denied"}[list]
	fmt.Printf("%s: %s\n", verb, f.Raw)
	return nil
}

func cmdRemoveFilter(eng *engine.Engine, list, text string) error {
	f, err := lists.ParseFilter(text)
	if err != nil {
		return err
	}
	n, err := eng.RemoveFilter(list, f)
	if err != nil {
		return err
	}
	if n == 0 {
		fmt.Printf("%s was not listed.\n", f.Raw)
	} else {
		fmt.Printf("Removed %s.\n", f.Raw)
	}
	return nil
}

// reloadDaemon makes the running daemon re-read the configuration, rules
// and lists (and download newly enabled lists), like csf -ra restarts lfd.
func reloadDaemon(eng *engine.Engine) {
	if err := api.NewClient(eng.Cfg.Paths.Socket).Reload(); err != nil {
		if api.IsDaemonError(err) {
			fmt.Println("Detection daemon:", err)
		} else {
			fmt.Println("Detection daemon is not running; start it with: systemctl start mdshield-daemon")
		}
		return
	}
	fmt.Println("Detection daemon reloaded: configuration, rules and lists.")
}

func cmdRollback(eng *engine.Engine, args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	wait := fs.Int("wait", 0, "seconds to wait first")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: mdshield rollback [--wait seconds] <token>")
	}
	if *wait > 0 {
		time.Sleep(time.Duration(*wait) * time.Second)
	}
	done, err := eng.Rollback(fs.Arg(0))
	if done {
		fmt.Fprintln(os.Stderr, "mdshield: testing period expired without confirmation; previous rules restored")
	}
	return err
}

func cmdStatus(eng *engine.Engine) error {
	c := eng.Cfg
	if nft.Exists() {
		fmt.Println("Firewall:  active")
	} else {
		fmt.Println("Firewall:  inactive (run 'mdshield start')")
	}
	if _, deadline, ok := eng.Pending(); ok {
		fmt.Printf("Testing:   waiting for 'mdshield confirm', rollback in %s\n", time.Until(deadline).Round(time.Second))
	} else if c.General.Testing {
		fmt.Println("Testing:   enabled (mdshield restart/-r must be confirmed; not at boot)")
	}
	for _, l := range []struct{ name, list, path string }{{"Allow", "allow", c.Paths.AllowList}, {"Deny", "deny", c.Paths.DenyList}, {"Ignore", "", c.Paths.IgnoreList}} {
		es, fs, err := lists.LoadAll(l.path)
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%-10s %s", l.name+":", countText(len(es), len(fs)))
		if sp := eng.SharedPath(l.list); l.list != "" && sp != "" {
			if ses, sfs, err := lists.LoadAll(sp); err == nil && len(ses)+len(sfs) > 0 {
				line += ", plus " + countText(len(ses), len(sfs)) + " from the central panel"
			}
		}
		fmt.Printf("%s (%s)\n", line, l.path)
	}
	if hs, err := eng.DynHosts(); err == nil && len(hs) > 0 {
		how := "allowed"
		if c.DynDNS.Ignore {
			how = "never banned"
		}
		if c.DynDNS.Interval.Duration == 0 {
			fmt.Printf("DynDNS:    %d %s, not used (dyndns.interval = \"0\")\n", len(hs), plural(len(hs), "host name", "host names"))
		} else {
			fmt.Printf("DynDNS:    %d %s (%s), looked up every %s\n", len(hs), plural(len(hs), "host name", "host names"), how, c.DynDNS.Interval)
		}
	}
	if c.Ban.PortOnly {
		fmt.Println("Bans:      temporary bans block only the attacked service's ports (ban.port_only)")
	}
	fmt.Printf("Panel:     %s\n", orNone(panel.Detect(c.General.Panel)))
	dockerOn, why := hostenv.Docker(c)
	if dockerOn {
		fmt.Printf("Docker:    %s; deny lists apply to containers", why)
		if c.Docker.RestrictPublished {
			fmt.Print("; published ports restricted")
		}
		fmt.Println()
	} else {
		fmt.Printf("Docker:    %s\n", why)
	}
	fmt.Printf("SELinux:   %s\n", hostenv.SELinuxSummary())
	for _, w := range hostenv.Conflicts() {
		fmt.Println("WARNING:  ", w)
	}
	if len(c.Blocklist) > 0 || c.Countries.Active() {
		total, lists := 0, 0
		for _, st := range eng.Feeds().Statuses(c) {
			if st.Kind == "blocklist" && st.Enabled {
				lists++
				total += st.Entries
			}
		}
		if lists > 0 {
			fmt.Printf("Blocklists: %d %s, %d networks (details: mdshield lists)\n", lists, plural(lists, "list", "lists"), total)
		}
		if len(c.Countries.Deny) > 0 {
			fmt.Printf("Countries: blocking %s\n", strings.Join(c.Countries.Deny, ", "))
		}
		if len(c.Countries.AllowOnly) > 0 {
			ports := "all ports"
			if len(c.Countries.AllowOnlyPorts) > 0 {
				ports = "ports " + strings.Join(c.Countries.AllowOnlyPorts, ", ")
			}
			fmt.Printf("Countries: only %s may connect (%s)\n", strings.Join(c.Countries.AllowOnly, ", "), ports)
		}
		for _, w := range eng.FeedWarnings() {
			fmt.Println("Warning:  ", w)
		}
	}
	return cmdBans(eng)
}

func orNone(s string) string {
	if s == "" {
		return "none detected"
	}
	return s
}

func cmdCheck(eng *engine.Engine) error {
	fmt.Printf("config     %s: ok\n", eng.CfgPath)
	for _, p := range []string{eng.Cfg.Paths.AllowList, eng.Cfg.Paths.DenyList, eng.Cfg.Paths.IgnoreList} {
		es, err := lists.Load(p)
		if err != nil {
			return err
		}
		fmt.Printf("list       %s: %d entries\n", p, len(es))
	}
	rs, err := rules.LoadDir(eng.Cfg.Paths.RulesDir)
	if err != nil {
		return err
	}
	fmt.Printf("rules      %s: %d rules\n", eng.Cfg.Paths.RulesDir, len(rs))
	for _, r := range rs {
		if r.IsEnabled() {
			if why := r.UnmetText(eng.Cfg); why != "" {
				fmt.Printf("WARNING    rule %s %s\n", r.Name, why)
			}
		}
	}
	ruleset, err := eng.Render()
	if err != nil {
		return err
	}
	if err := nft.Check(ruleset); err != nil {
		return err
	}
	fmt.Println("ruleset    accepted by nftables")
	for _, w := range hostenv.Conflicts() {
		fmt.Println("WARNING   ", w)
	}
	return nil
}

// sshClient returns the address of the current SSH session, if any.
func sshClient() (netip.Addr, bool) {
	for _, v := range []string{"SSH_CLIENT", "SSH_CONNECTION"} {
		if f := strings.Fields(os.Getenv(v)); len(f) > 0 {
			if a, err := netip.ParseAddr(f[0]); err == nil {
				return a.Unmap(), true
			}
		}
	}
	return netip.Addr{}, false
}

func splitForce(args []string) ([]string, bool) {
	var out []string
	force := false
	for _, a := range args {
		if a == "--force" || a == "-f" {
			force = true
			continue
		}
		out = append(out, a)
	}
	return out, force
}

func comment(args []string) string {
	c := strings.Join(args, " ")
	stamp := time.Now().Format("2006-01-02 15:04:05")
	if c == "" {
		return "manual - " + stamp
	}
	return c + " - " + stamp
}

func guardSelf(p netip.Prefix, force bool) error {
	if me, ok := sshClient(); ok && p.Contains(me) && !force {
		return fmt.Errorf("refusing to block %s: it contains your SSH address %s (use --force to override)", lists.FormatPrefix(p), me)
	}
	return nil
}

func cmdAllow(eng *engine.Engine, args []string) error {
	if err := need(args, 1, "allow <ip|filter> [comment]"); err != nil {
		return err
	}
	if lists.IsFilter(args[0]) {
		return cmdFilter(eng, "allow", args, false)
	}
	p, err := lists.ParseIP(args[0])
	if err != nil {
		return err
	}
	added, err := eng.Allow(p, comment(args[1:]))
	if err != nil {
		return err
	}
	if added {
		fmt.Printf("Allowed %s.\n", lists.FormatPrefix(p))
	} else {
		fmt.Printf("%s is already in the allow list.\n", lists.FormatPrefix(p))
	}
	return nil
}

func cmdWebLogs(eng *engine.Engine, args []string) error {
	all := len(args) > 0 && (args[0] == "--all" || args[0] == "-a")
	c := eng.WebLogs()
	fmt.Printf("Panel:   %s\n", orNone(c.Panel))
	fmt.Printf("Written by: %s\n", c.Server)
	fmt.Printf("Searched: %s\n", strings.Join(c.Globs, " "))
	if len(c.Files) == 0 {
		fmt.Println("No access logs found. If the sites log somewhere else, set weblogs.files in mdshield.toml.")
		return nil
	}
	fmt.Printf("Logs:    %d (one per site and protocol; new sites are picked up within %s)\n", len(c.Files), daemon.RescanInterval)
	show := c.Files
	if !all && len(show) > 20 {
		show = show[:20]
	}
	for _, f := range show {
		fmt.Println("  " + f)
	}
	if len(show) < len(c.Files) {
		fmt.Printf("  ... and %d more (mdshield weblogs --all)\n", len(c.Files)-len(show))
	}
	if len(c.Files) >= weblogs.MaxFiles {
		fmt.Printf("Only the first %d logs are read.\n", weblogs.MaxFiles)
	}
	return nil
}

func cmdDynDNS(eng *engine.Engine, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := eng.Cfg
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	off := func() {
		if c.DynDNS.Interval.Duration == 0 {
			fmt.Println("Note: dyndns.interval is \"0\" in mdshield.toml, so these names are not used.")
		}
	}
	switch sub {
	case "list":
		hs, err := eng.DynHosts()
		if err != nil {
			return err
		}
		if len(hs) == 0 {
			fmt.Println("No host names. Add one with: mdshield dyndns add home.ddns.net \"my home\"")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "HOST NAME\tADDRESSES\tCHECKED\tCOMMENT")
		for _, h := range hs {
			addrs := strings.Join(h.Addrs, ", ")
			if addrs == "" {
				addrs = "-"
			}
			if h.Error != "" {
				addrs += " (last lookup: " + h.Error + ")"
			}
			checked := "never"
			if !h.Checked.IsZero() {
				checked = time.Since(h.Checked).Round(time.Second).String() + " ago"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", h.Name, addrs, checked, h.Comment)
		}
		w.Flush()
		off()
		return nil
	case "add":
		if err := need(args, 1, "dyndns add <host name> [comment]"); err != nil {
			return err
		}
		h, added, err := eng.DynAdd(ctx, args[0], comment(args[1:]))
		if err != nil {
			return err
		}
		if !added {
			fmt.Printf("%s is already in %s.\n", h.Name, c.Paths.DynDNSList)
		} else {
			fmt.Printf("Added %s.\n", h.Name)
		}
		switch {
		case len(h.Addrs) > 0 && c.DynDNS.Ignore:
			fmt.Printf("Its address %s is never banned; looked up again every %s.\n", strings.Join(h.Addrs, ", "), c.DynDNS.Interval)
		case len(h.Addrs) > 0:
			fmt.Printf("Its address %s is allowed; looked up again every %s.\n", strings.Join(h.Addrs, ", "), c.DynDNS.Interval)
		default:
			fmt.Printf("It has no public address right now (%s); it is looked up again every %s.\n", orNone(h.Error), c.DynDNS.Interval)
		}
		off()
		return nil
	case "remove":
		if err := need(args, 1, "dyndns remove <host name>"); err != nil {
			return err
		}
		n, err := eng.DynRemove(args[0])
		if err != nil {
			return err
		}
		if n == 0 {
			fmt.Printf("%s is not in %s.\n", args[0], c.Paths.DynDNSList)
		} else {
			fmt.Printf("Removed %s; its address is no longer allowed.\n", args[0])
		}
		return nil
	case "refresh":
		changes, err := eng.DynRefresh(ctx)
		if err != nil {
			return err
		}
		if len(changes) == 0 {
			fmt.Println("No address changed.")
		}
		for _, ch := range changes {
			fmt.Printf("%s: %s -> %s\n", ch.Name, orNone(strings.Join(ch.Old, ", ")), orNone(strings.Join(ch.New, ", ")))
		}
		off()
		return nil
	}
	return fmt.Errorf("usage: mdshield dyndns [list | add <host name> [comment] | remove <host name> | refresh]")
}

// countText says "3 addresses, 2 filters" for a list.
func countText(addrs, filters int) string {
	s := fmt.Sprintf("%d %s", addrs, plural(addrs, "address", "addresses"))
	if filters > 0 {
		s += fmt.Sprintf(", %d %s", filters, plural(filters, "filter", "filters"))
	}
	return s
}

func cmdAudit(eng *engine.Engine, args []string) error {
	text := audit.Text(audit.Run(eng.Cfg))
	fmt.Print(text)
	if len(args) > 0 && (args[0] == "--email" || args[0] == "-m") {
		if eng.Cfg.Alerts.Email == "" {
			return errors.New("no e-mail address in [alerts]")
		}
		host, _ := os.Hostname()
		if err := daemon.NewMailer(eng.Cfg).Send("Security check of "+host, text); err != nil {
			return err
		}
		fmt.Println("\nSent to", eng.Cfg.Alerts.Email)
	}
	return nil
}

func cmdRBL(eng *engine.Engine) error {
	c := eng.Cfg
	addrs := rbl.Public(c.RBL.Addresses)
	if len(addrs) == 0 {
		fmt.Print(rbl.Text(rbl.Report{}))
		return nil
	}
	fmt.Printf("Checking %s on %d blacklists...\n", strings.Join(addrs, ", "), len(c.RBL.Lists))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r := rbl.Check(ctx, rbl.DefaultResolver, addrs, c.RBL.Lists)
	fmt.Print(rbl.Text(r))
	if c.RBL.Enabled {
		// the daemon reports changes against this check from now on
		rbl.Save(filepath.Join(c.Paths.StateDir, "rbl.json"), r)
	}
	return nil
}

func cmdIgnore(eng *engine.Engine, args []string) error {
	if err := need(args, 1, "ignore <ip> [comment]"); err != nil {
		return err
	}
	p, err := lists.ParseIP(args[0])
	if err != nil {
		return err
	}
	added, err := eng.Ignore(p, comment(args[1:]))
	if err != nil {
		return err
	}
	if added {
		fmt.Printf("Ignored %s: it is never banned (no port is opened for it).\n", lists.FormatPrefix(p))
	} else {
		fmt.Printf("%s is already in the ignore list.\n", lists.FormatPrefix(p))
	}
	return nil
}

func cmdDeny(eng *engine.Engine, args []string) error {
	args, force := splitForce(args)
	if err := need(args, 1, "deny <ip|filter> [comment] [--force]"); err != nil {
		return err
	}
	if lists.IsFilter(args[0]) {
		return cmdFilter(eng, "deny", args, force)
	}
	p, err := lists.ParseIP(args[0])
	if err != nil {
		return err
	}
	if err := guardSelf(p, force); err != nil {
		return err
	}
	added, err := eng.Deny(p, comment(args[1:]), force)
	if errors.Is(err, engine.ErrAllowed) {
		return fmt.Errorf("%s is in the allow or ignore list; remove it first or use --force", lists.FormatPrefix(p))
	}
	if err != nil {
		return err
	}
	if added {
		fmt.Printf("Denied %s.\n", lists.FormatPrefix(p))
	} else {
		fmt.Printf("%s is already in the deny list.\n", lists.FormatPrefix(p))
	}
	return nil
}

func cmdTemp(eng *engine.Engine, cmd string, args []string) error {
	args, force := splitForce(args)
	if err := need(args, 2, cmd+" <ip> <duration> [comment]"); err != nil {
		return err
	}
	p, err := lists.ParseIP(args[0])
	if err != nil {
		return err
	}
	ttl := args[1]
	if _, err := strconv.Atoi(ttl); err == nil {
		ttl += "s" // csf style: seconds
	}
	d, err := config.ParseDuration(ttl)
	if err != nil {
		return err
	}
	if d <= 0 {
		return errors.New("duration must be positive, e.g. 30m, 2h, 7d (use deny for permanent)")
	}
	reason := strings.Join(args[2:], " ")
	if cmd == "tempdeny" {
		if err := guardSelf(p, force); err != nil {
			return err
		}
		if err := eng.TempDeny(p, d, "manual", reason); err != nil {
			return err
		}
		fmt.Printf("Blocked %s for %s.\n", lists.FormatPrefix(p), config.FormatDuration(d))
		return nil
	}
	if err := eng.TempAllow(p, d, reason); err != nil {
		return err
	}
	fmt.Printf("Allowed %s for %s.\n", lists.FormatPrefix(p), config.FormatDuration(d))
	return nil
}

func cmdGrep(eng *engine.Engine, args []string) error {
	if err := need(args, 1, "grep <ip>"); err != nil {
		return err
	}
	p, err := lists.ParseIP(args[0])
	if err != nil {
		return err
	}
	found, err := eng.Grep(p.Addr())
	if err != nil {
		return err
	}
	if len(found) == 0 {
		fmt.Printf("%s: not found in any list.\n", p.Addr())
		return nil
	}
	for _, f := range found {
		fmt.Printf("%-18s %s\n", f.Where+":", f.Detail)
	}
	return nil
}

func cmdBans(eng *engine.Engine) error {
	st, err := state.Open(eng.Cfg.Paths.StateDir)
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now()
	var active []state.Temp
	for _, t := range st.TempDeny {
		if t.Until.After(now) {
			active = append(active, t)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Until.Before(active[j].Until) })
	fmt.Printf("Temporary bans: %d\n", len(active))
	if len(active) == 0 {
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "  ADDRESS\tBLOCKED ON\tEXPIRES IN\tRULE\tREASON")
	for _, t := range active {
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\n", t.IP, t.PortsText(), t.Until.Sub(now).Round(time.Second), t.Rule, t.Reason)
	}
	return w.Flush()
}

func cmdDetect(eng *engine.Engine) error {
	pn := panel.Detect(eng.Cfg.General.Panel)
	fmt.Printf("Panel: %s (setting: %s; supported: %s)\n\n", orNone(pn), eng.Cfg.General.Panel, strings.Join(panel.Names(), ", "))
	rs, err := rules.LoadDir(eng.Cfg.Paths.RulesDir)
	if err != nil {
		return err
	}
	srcs, skipped := rules.Plan(rs, pn, eng.WebLogs().Files)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "RULE\tSTATUS\tSOURCE")
	active := map[string][]string{}
	for _, s := range srcs {
		for _, r := range s.Rules {
			active[r.Name] = append(active[r.Name], s.Key)
		}
	}
	for _, r := range rs {
		if src, ok := active[r.Name]; ok {
			fmt.Fprintf(w, "%s\tactive\t%s\n", r.Name, strings.Join(src, ", "))
		} else {
			fmt.Fprintf(w, "%s\tinactive\t%s\n", r.Name, skipped[r.Name])
		}
	}
	return w.Flush()
}

func cmdTestRule(eng *engine.Engine, args []string) error {
	if err := need(args, 2, "test-rule <rule-file|rule-name> <log-file>"); err != nil {
		return err
	}
	var rs []*rules.Rule
	var err error
	if strings.HasSuffix(args[0], ".toml") || strings.Contains(args[0], "/") {
		rs, err = rules.LoadFile(args[0])
	} else {
		var all []*rules.Rule
		all, err = rules.LoadDir(eng.Cfg.Paths.RulesDir)
		for _, r := range all {
			if r.Name == args[0] {
				rs = append(rs, r)
			}
		}
		if err == nil && len(rs) == 0 {
			err = fmt.Errorf("no rule named %q in %s", args[0], eng.Cfg.Paths.RulesDir)
		}
	}
	if err != nil {
		return err
	}
	f, err := os.Open(args[1])
	if err != nil {
		return err
	}
	defer f.Close()
	type result struct {
		hits    int
		perIP   map[string]int
		samples []string
		// distinct addresses per account: failures and logins
		fails, logins map[string]map[string]bool
	}
	res := make([]*result, len(rs))
	for i := range res {
		res[i] = &result{perIP: map[string]int{}, fails: map[string]map[string]bool{}, logins: map[string]map[string]bool{}}
	}
	note := func(m map[string]map[string]bool, user, ip string) {
		if m[user] == nil {
			m[user] = map[string]bool{}
		}
		m[user][ip] = true
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	lines := 0
	for sc.Scan() {
		lines++
		for i, r := range rs {
			key := ""
			if r.IsAlert() {
				// alert rules report every match: count by who and from where
				m, ok := r.Alert(sc.Text())
				if !ok {
					continue
				}
				key = m.User
				if key == "" {
					key = "(no user)"
				}
				if m.IP.IsValid() {
					key += " from " + m.IP.String()
				}
			} else if a, user, ok := r.Login(sc.Text()); ok {
				note(res[i].logins, user, a.String())
				continue
			} else if a, ok := r.Match(sc.Text()); ok {
				key = a.String()
				if user := r.Account(sc.Text()); user != "" {
					note(res[i].fails, user, a.String())
				}
			} else {
				continue
			}
			res[i].hits++
			res[i].perIP[key]++
			if len(res[i].samples) < 3 {
				res[i].samples = append(res[i].samples, sc.Text())
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	fmt.Printf("Read %d lines from %s\n", lines, filepath.Base(args[1]))
	for i, r := range rs {
		x := res[i]
		if r.IsAlert() {
			fmt.Printf("\nRule %q (alert, no ban): %d %s would be reported\n", r.Name, x.hits, plural(x.hits, "event", "events"))
			keys := make([]string, 0, len(x.perIP))
			for k := range x.perIP {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for j, k := range keys {
				if j == 10 {
					fmt.Printf("  ... and %d more\n", len(keys)-10)
					break
				}
				fmt.Printf("  %-40s %d\n", k, x.perIP[k])
			}
			for _, s := range x.samples {
				fmt.Printf("  sample: %s\n", s)
			}
			continue
		}
		fmt.Printf("\nRule %q: %d matching lines, %d distinct addresses (threshold %d in %s, ban %s)\n",
			r.Name, x.hits, len(x.perIP), r.Threshold, r.Window, r.Ban)
		type kv struct {
			ip string
			n  int
		}
		var top []kv
		for ip, n := range x.perIP {
			top = append(top, kv{ip, n})
		}
		sort.Slice(top, func(a, b int) bool { return top[a].n > top[b].n || top[a].n == top[b].n && top[a].ip < top[b].ip })
		over := 0
		for _, t := range top {
			if t.n >= r.Threshold {
				over++
			}
		}
		for j, t := range top {
			if j == 10 {
				fmt.Printf("  ... and %d more\n", len(top)-10)
				break
			}
			mark := ""
			if t.n >= r.Threshold {
				mark = "  <- reaches threshold"
			}
			fmt.Printf("  %-40s %s%s\n", t.ip, strconv.Itoa(t.n), mark)
		}
		fmt.Printf("  %d addresses reach the threshold (ignoring timing)\n", over)
		for _, s := range x.samples {
			fmt.Printf("  sample: %s\n", s)
		}
		need := eng.Cfg.Distributed.Addresses
		for _, m := range []struct {
			label string
			accs  map[string]map[string]bool
			has   bool
		}{{"failed", x.fails, r.HasAccounts()}, {"logged in", x.logins, r.HasLogins()}} {
			if !m.has {
				continue
			}
			type acc struct {
				user string
				n    int
			}
			var accs []acc
			for u, ips := range m.accs {
				accs = append(accs, acc{u, len(ips)})
			}
			sort.Slice(accs, func(a, b int) bool {
				return accs[a].n > accs[b].n || accs[a].n == accs[b].n && accs[a].user < accs[b].user
			})
			fmt.Printf("  accounts that %s: %d (distributed.addresses = %d)\n", m.label, len(accs), need)
			for j, a := range accs {
				if j == 5 {
					fmt.Printf("    ... and %d more\n", len(accs)-5)
					break
				}
				mark := ""
				if a.n >= need {
					mark = "  <- from enough addresses (ignoring timing)"
				}
				fmt.Printf("    %-38s %d %s%s\n", a.user, a.n, plural(a.n, "address", "addresses"), mark)
			}
		}
	}
	return nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func cmdUpdateLists(eng *engine.Engine) error {
	c := eng.Cfg
	if len(c.Blocklist) == 0 && !c.Countries.Active() {
		fmt.Println("No blocklists or countries configured (see [[blocklist]] and [countries] in the configuration).")
		return nil
	}
	fmt.Println("Downloading...")
	res := eng.UpdateFeeds(context.Background(), true)
	for _, st := range eng.Feeds().Statuses(c) {
		if !st.Enabled {
			continue
		}
		switch {
		case st.Error != "":
			fmt.Printf("  %-16s failed: %s\n", st.Name, st.Error)
		case st.Kind == "countries":
			fmt.Printf("  %-16s %d networks for %s\n", st.Name, st.Entries, strings.Join(append(append([]string{}, c.Countries.Deny...), c.Countries.AllowOnly...), ", "))
		default:
			extra := ""
			if st.Skipped > 0 {
				extra = fmt.Sprintf(" (%d private/reserved ranges ignored)", st.Skipped)
			}
			fmt.Printf("  %-16s %d %s%s\n", st.Name, st.Entries, plural(st.Entries, "network", "networks"), extra)
		}
	}
	if c.Countries.Active() {
		fmt.Println("Country data:", feeds.Attribution)
	}
	if res.Changed() {
		if nft.Exists() {
			fmt.Println("Firewall reloaded with the new lists.")
		} else {
			fmt.Println("Saved. The lists are loaded when the firewall starts.")
		}
	}
	if len(res.Errors) > 0 {
		return fmt.Errorf("%d download(s) failed; previous data is kept", len(res.Errors))
	}
	return nil
}

func cmdLists(eng *engine.Engine) error {
	c := eng.Cfg
	sts := eng.Feeds().Statuses(c)
	if len(sts) == 0 {
		fmt.Println("No blocklists or countries configured.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "LIST\tNETWORKS\tUPDATED\tSTATUS\tSOURCE")
	for _, st := range sts {
		updated := "never"
		if !st.LastSuccess.IsZero() {
			updated = config.FormatDuration(time.Since(st.LastSuccess).Truncate(time.Minute)) + " ago"
			if time.Since(st.LastSuccess) < time.Minute {
				updated = "just now"
			}
		}
		status := "ok"
		switch {
		case !st.Enabled:
			status = "disabled"
		case st.Error != "":
			status = "error: " + st.Error
		case st.LastSuccess.IsZero():
			status = "waiting for first download"
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", st.Name, st.Entries, updated, status, st.Source)
	}
	w.Flush()
	for _, x := range eng.FeedWarnings() {
		fmt.Println("Warning:", x)
	}
	if c.Countries.Active() {
		fmt.Println("Country data:", feeds.Attribution)
	}
	return nil
}

func cmdIntegrity(eng *engine.Engine, args []string) error {
	db := filepath.Join(eng.Cfg.Paths.StateDir, "integrity.json")
	if len(args) > 0 && args[0] == "--accept" {
		os.Remove(db)
	}
	fs, created := systrack.ScanIntegrity(eng.Cfg.Integrity, db)
	if created > 0 {
		fmt.Printf("Baseline recorded: %d files. Changes from now on are reported.\n", created)
	}
	if len(fs) == 0 && created > 0 {
		return nil
	}
	if len(fs) == 0 {
		fmt.Println("No unexpected changes.")
		return nil
	}
	for _, f := range fs {
		fmt.Println(" ", f.Summary())
	}
	fmt.Println("These changes are now part of the baseline and will not be reported again.")
	return nil
}

// cmdKnock sends a knock sequence: a short connection attempt to each port.
func cmdKnock(args []string) error {
	if len(args) < 3 {
		return errors.New("usage: mdshield knock <host> <port> <port> [port...]\n" +
			"example: mdshield knock server.example.com 7000 8000 9000 && ssh server.example.com")
	}
	host := args[0]
	for _, p := range args[1:] {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port %q", p)
		}
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, p), 300*time.Millisecond)
		if err == nil {
			c.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Printf("Knocked on %s: %s. The protected port is open for your address for a few seconds.\n", host, strings.Join(args[1:], " "))
	return nil
}
