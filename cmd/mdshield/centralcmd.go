package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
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
)

// CentralGroup is the system group of the panel service.
const CentralGroup = "mdshield-central"

const centralUsage = `usage:
  mdshield central [--config FILE]                 run the central panel (mdshield-central.service)
  mdshield central token [--group G] [--name N] [--ttl 24h] [--config FILE]
                                                   create a one-time join token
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
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q\n\n%s", fs.Arg(0), centralUsage)
	}
	if sub != "" && sub != "token" {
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
	id, err := central.Join(panel, rest[1], cfg.Central.Dir)
	if err != nil {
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
	if err := writeKeepMode(cfgPath, []byte(config.SetKeys(string(text), "central", [][2]string{{"enabled", "false"}}))); err != nil {
		return err
	}
	for _, f := range []string{central.NodeKeyFile, central.NodeCertFile, central.CAFile,
		engine.SharedAllowFile, engine.SharedDenyFile, engine.SharedVersionFile} {
		os.Remove(filepath.Join(cfg.Central.Dir, f))
	}
	api.NewClient(cfg.Paths.Socket).Reload()
	fmt.Println("Disconnected from the panel and deleted this server's panel certificate and shared lists.\nRemove the server in the panel too, if it is still listed.")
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
