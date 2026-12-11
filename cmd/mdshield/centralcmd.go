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
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/central"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/engine"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/nft"
)

// CentralGroup is the system group of the panel service.
const CentralGroup = "mdshield-central"

const centralUsage = `usage:
  mdshield central [--config FILE]                 run the central panel (mdshield-central.service)
  mdshield central token [--group G] [--name N] [--ttl 24h] [--config FILE]
                                                   create a one-time join token
  mdshield central smtp-password                   store the SMTP password for panel alerts
  mdshield central test-alert                      send a test alert with [alerts]
  mdshield central backup [--output FILE]          save the panel (CA, servers, users, settings)
  mdshield central restore FILE                    put a backup back (service stopped)
  mdshield central-user add|reset|2fa|role|del|list ...
                                                   manage panel users (like web-user)

On each server to connect:
  mdshield join <panel> <token> [--read-only]      connect this server to the panel
  mdshield leave                                   disconnect it

The panel's settings are in /etc/mdshield-central/central.toml.`

func cmdCentral(args []string) error {
	fs := flag.NewFlagSet("central", flag.ContinueOnError)
	cfgPath := fs.String("config", central.DefaultConfigPath, "panel configuration file")
	group := fs.String("group", central.DefaultGroup, "group for the new server")
	name := fs.String("name", "", "name for the new server (default: its host name)")
	ttl := fs.String("ttl", "24h", "how long the token stays valid")
	output := fs.String("output", "", "backup file to write")
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, centralUsage) }
	if err := fs.Parse(args); err != nil {
		return err
	}
	if sub == "" && fs.NArg() > 0 { // options before the subcommand
		sub = fs.Arg(0)
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return err
		}
	}
	var restoreFile string
	if sub == "restore" && fs.NArg() == 1 {
		restoreFile = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q\n\n%s", fs.Arg(0), centralUsage)
	}
	if sub != "" && sub != "token" && sub != "smtp-password" && sub != "test-alert" && sub != "backup" && sub != "restore" {
		return fmt.Errorf("unknown command %q\n\n%s", sub, centralUsage)
	}
	cfg, err := central.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	switch sub {
	case "":
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
		if os.Geteuid() == 0 {
			slog.Warn("running the central panel as root; mdshield-central.service runs it as the unprivileged mdshield-central user")
		}
		s, err := central.NewServer(cfg, version)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		return s.Run(ctx)
	case "smtp-password":
		return centralSMTPPassword(cfg)
	case "backup":
		return centralBackup(cfg, *output)
	case "restore":
		if restoreFile == "" {
			return errors.New("usage: mdshield central restore <backup file>")
		}
		return centralRestore(cfg, restoreFile)
	case "test-alert":
		a := cfg.Alerts
		if a.Email == "" {
			return fmt.Errorf("[alerts] email is empty in %s", *cfgPath)
		}
		fmt.Printf("Sending a test alert to %s...\n", a.Email)
		host, _ := os.Hostname()
		if err := central.PanelMailer(a).Send("central: test alert", "This is a test alert from the MDShield central panel on "+host+".\nIf you can read it, panel alerts work.\n"); err != nil {
			return err
		}
		fmt.Println("Sent. Check the mailbox (and the spam folder).")
		return nil
	case "token":
		d, err := config.ParseDuration(*ttl)
		if err != nil || d <= 0 || d > 30*24*time.Hour {
			return errors.New("--ttl must be between 1m and 30d")
		}
		store, err := central.OpenStore(cfg.DataDir)
		if err != nil {
			return err
		}
		ca, err := central.LoadOrCreateCA(cfg.DataDir)
		if err != nil {
			return err
		}
		chownTree(cfg.DataDir)
		tok, err := store.NewToken(ca.Fingerprint(), *name, *group, "cli", d)
		if err != nil {
			return err
		}
		chownTree(cfg.DataDir)
		addr := cfg.PublicURL
		if addr == "" {
			host, _ := os.Hostname()
			addr = cfg.AgentURL(host)
		}
		fmt.Printf("Run this on the server you want to connect (valid once, for %s):\n\n  mdshield join %s %s\n\n", config.FormatDuration(d), addr, tok)
		if cfg.PublicURL == "" {
			fmt.Println("If the server reaches this panel at another address, use that address instead\n(set public_url in central.toml to make it the default).")
		}
		return nil
	}
	return errors.New(centralUsage)
}

// chownTree hands files root created in the data directory to the panel's
// user, so the service can read them.
func chownTree(dir string) {
	u, err := user.Lookup(CentralGroup)
	if err != nil {
		return
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	filepath.Walk(dir, func(p string, _ os.FileInfo, err error) error {
		if err == nil {
			os.Lchown(p, uid, gid)
		}
		return nil
	})
}

func cmdCentralUser(args []string) error {
	fs := flag.NewFlagSet("central-user", flag.ContinueOnError)
	cfgPath := fs.String("config", central.DefaultConfigPath, "panel configuration file")
	var rest []string
	for i := 0; i < len(args); i++ { // allow --config anywhere
		if args[i] == "--config" && i+1 < len(args) {
			fs.Parse(args[i : i+2])
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	cfg, err := central.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	ut = userTool{cmd: "central-user", path: cfg.Users, group: CentralGroup, label: "MDShield central"}
	return cmdUsers(rest)
}

// openPanelOut lets join reach the panel when outgoing traffic is
// filtered: it opens the panel's address and port in the loaded ruleset
// and returns the rule handles. After a successful join the rules stay
// (the daemon connects through them) until the next load of the ruleset,
// which has the permanent "central panel" rule instead.
func openPanelOut(cfg *config.Config, panel string) []string {
	if !cfg.Ports.EgressFiltering || !nft.Exists() {
		return nil
	}
	u, err := url.Parse(panel)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		addrs = []netip.Addr{a}
	} else if ips, err := net.LookupIP(u.Hostname()); err == nil {
		for _, ip := range ips {
			if a, ok := netip.AddrFromSlice(ip); ok {
				addrs = append(addrs, a.Unmap())
			}
		}
	}
	var handles []string
	for _, a := range addrs {
		if (a.Is6() && !cfg.General.IPv6) || a.IsLoopback() {
			continue
		}
		h, err := nft.OpenOut(a, port)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mdshield: could not open %s:%d outgoing (%v); allow it yourself if join cannot connect\n", a, port, err)
			continue
		}
		if h != "" {
			handles = append(handles, h)
		}
	}
	if len(handles) > 0 {
		fmt.Printf("Outgoing traffic is filtered: opened port %d to the panel for the join.\n", port)
	}
	return handles
}

// normalizePanel turns "panel.example.com" into "https://panel.example.com:8445".
func normalizePanel(s string) (string, error) {
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", fmt.Errorf("%q is not a panel address (example: https://panel.example.com:8445)", s)
	}
	if u.Port() == "" {
		u.Host += ":8445"
	}
	return "https://" + u.Host, nil
}

func cmdJoin(cfgPath string, args []string) error {
	readOnly := false
	var rest []string
	for _, a := range args {
		if a == "--read-only" {
			readOnly = true
		} else {
			rest = append(rest, a)
		}
	}
	if len(rest) != 2 {
		return errors.New("usage: mdshield join <panel address> <token> [--read-only]\n\nCreate the token in the panel under \"Add a server\"; it shows the full command.")
	}
	panel, err := normalizePanel(rest[0])
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("run join as root: it writes to /etc/mdshield")
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	opened := openPanelOut(cfg, panel)
	id, err := central.Join(panel, rest[1], cfg.Central.Dir)
	if err != nil {
		for _, h := range opened {
			nft.DeleteRule("output", h)
		}
		return err
	}
	text, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	kv := [][2]string{{"enabled", "true"}, {"url", strconv.Quote(panel)}, {"read_only", strconv.FormatBool(readOnly)}}
	updated := config.SetKeys(string(text), "central", kv)
	if _, err := config.Parse([]byte(updated)); err != nil {
		return fmt.Errorf("joined, but updating %s failed (%v): set enabled = true and url = %q in [central] yourself", cfgPath, err, panel)
	}
	if err := writeKeepMode(cfgPath, []byte(updated)); err != nil {
		return err
	}
	fmt.Printf("Joined the panel at %s (server id %s).\n", panel, id)
	if readOnly {
		fmt.Println("The panel can view this server but not change anything (read_only = true).")
	}
	if err := api.NewClient(cfg.Paths.Socket).Reload(); err != nil {
		fmt.Println("Start the daemon to connect: systemctl start mdshield-daemon")
	} else {
		fmt.Println("The daemon reloaded and connects within a few seconds.")
	}
	return nil
}

func cmdLeave(cfgPath string) error {
	if os.Geteuid() != 0 {
		return errors.New("run leave as root: it writes to /etc/mdshield")
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	text, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	// the panel's blocklists stay: they move into the local blocklists.toml
	kept := 0
	if data, err := os.ReadFile(filepath.Join(cfg.Central.Dir, config.PanelBlocklistsFile)); err == nil {
		panel, err := config.ParseBlocklists(data)
		if err != nil {
			return fmt.Errorf("the panel's blocklists cannot be read, nothing changed: %w", err)
		}
		if len(panel) > 0 {
			local, err := os.ReadFile(cfg.Paths.Blocklists)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			out := config.AdoptBlocklists(string(local), panel, "From the MDShield central panel, kept after leaving it on "+time.Now().Format("2006-01-02"))
			if _, err := config.ParseBlocklists([]byte(out)); err != nil {
				return fmt.Errorf("keeping the panel's blocklists failed, nothing changed: %w", err)
			}
			if err := lists.WriteAtomic(cfg.Paths.Blocklists, []byte(out), 0o644); err != nil {
				return err
			}
			kept = len(panel)
		}
	}
	if err := writeKeepMode(cfgPath, []byte(config.SetKeys(string(text), "central", [][2]string{{"enabled", "false"}}))); err != nil {
		return err
	}
	for _, f := range []string{central.NodeKeyFile, central.NodeCertFile, central.CAFile,
		engine.SharedAllowFile, engine.SharedDenyFile, engine.SharedVersionFile,
		config.PanelBlocklistsFile, engine.BundleVersionFile} {
		os.Remove(filepath.Join(cfg.Central.Dir, f))
	}
	api.NewClient(cfg.Paths.Socket).Reload()
	fmt.Println("Disconnected from the panel and deleted this server's panel certificate and shared lists.")
	if kept > 0 {
		fmt.Printf("The panel's %d %s now in %s and stay in use.\n", kept, plural(kept, "blocklist is", "blocklists are"), cfg.Paths.Blocklists)
	}
	fmt.Println("Remove the server in the panel too, if it is still listed.")
	return nil
}

// writeKeepMode replaces a file atomically, keeping its mode and owner.
func writeKeepMode(path string, data []byte) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := lists.WriteAtomic(path, data, st.Mode().Perm()); err != nil {
		return err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		os.Chown(path, int(sys.Uid), int(sys.Gid))
	}
	return nil
}

func centralSMTPPassword(cfg *central.Config) error {
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	pw, err := readSecret(fmt.Sprintf("SMTP password for %s: ", orNone(cfg.Alerts.SMTPUser)), bufio.NewReader(os.Stdin))
	if err != nil {
		return err
	}
	if pw == "" {
		return errors.New("empty password: nothing saved")
	}
	path := cfg.Alerts.SMTPPasswordFile
	if err := lists.WriteAtomic(path, []byte(pw+"\n"), 0o600); err != nil {
		return err
	}
	// The panel runs as mdshield-central: the file is its own, unreadable to others.
	if u, err := user.Lookup(CentralGroup); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		os.Chown(path, uid, gid)
	}
	fmt.Printf("Saved to %s (readable by the panel only). Test it with: mdshield central test-alert\n", path)
	return nil
}

func centralBackup(cfg *central.Config, out string) error {
	if out == "" {
		out = "mdshield-central-" + time.Now().Format("20060102-150405") + ".tar.gz"
	}
	in := bufio.NewReader(os.Stdin)
	pass, err := readSecret("Passphrase to encrypt the backup (empty for none): ", in)
	if err != nil {
		return err
	}
	if pass != "" {
		again, err := readSecret("Repeat it: ", in)
		if err != nil {
			return err
		}
		if again != pass {
			return errors.New("the passphrases differ")
		}
		if len(pass) < 10 {
			return errors.New("use at least 10 characters, or none")
		}
		if !strings.HasSuffix(out, ".enc") {
			out = strings.TrimSuffix(out, ".tar.gz") + ".enc"
		}
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := central.WriteBackup(cfg, cfg.Path(), version, f, pass); err != nil {
		f.Close()
		os.Remove(out)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("Backup written to %s.\n", out)
	if pass == "" {
		fmt.Println("It is not encrypted and contains the panel's certificate authority key: keep it safe.")
	}
	return nil
}

func centralRestore(cfg *central.Config, file string) error {
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	if out, _ := exec.Command("systemctl", "is-active", "mdshield-central").Output(); strings.TrimSpace(string(out)) == "active" {
		return errors.New("stop the panel first: systemctl stop mdshield-central")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	pass := ""
	if central.Encrypted(data) {
		if pass, err = readSecret("Passphrase: ", bufio.NewReader(os.Stdin)); err != nil {
			return err
		}
	}
	man, files, err := central.ReadBackup(data, pass)
	if err != nil {
		return err
	}
	fmt.Printf("Backup of %s from %s, %d servers.\n", man.Host, man.Created.Local().Format("2006-01-02 15:04"), man.Servers)
	kept, err := central.RestoreBackup(cfg, cfg.Path(), files)
	if err != nil {
		return err
	}
	chownTree(cfg.DataDir)
	if g, err := user.LookupGroup(CentralGroup); err == nil {
		gid, _ := strconv.Atoi(g.Gid)
		for _, p := range []string{cfg.Path(), cfg.Users} {
			os.Chown(p, 0, gid)
		}
	}
	if u, err := user.Lookup(CentralGroup); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		os.Chown(cfg.Alerts.SMTPPasswordFile, uid, gid)
	}
	if kept != "" {
		fmt.Printf("The previous data is kept in %s.\n", kept)
	}
	fmt.Println("Restored. Start the panel: systemctl start mdshield-central")
	return nil
}
