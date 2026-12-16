package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/auth"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/qr"
	"github.com/mendark123/mdshield/internal/web"
)

func cmdWeb(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if !cfg.Web.Enabled {
		// Exit cleanly: mdshield-web.service restarts on failure, and a
		// service left enabled after [web] was turned off (from the panel,
		// say) would otherwise restart every few seconds forever.
		fmt.Fprintln(os.Stderr, "mdshield: the web interface is disabled ([web] enabled = false); not starting. Turn the service off with: systemctl disable --now mdshield-web")
		return nil
	}
	if os.Geteuid() == 0 {
		slog.Warn("running the web interface as root; mdshield-web.service runs it as the unprivileged mdshield-web user")
	}
	stateDir := os.Getenv("STATE_DIRECTORY") // set by systemd StateDirectory=
	if stateDir == "" {
		stateDir = "/var/lib/mdshield-web"
	}
	s, err := web.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return s.Run(ctx, stateDir)
}

// readSecret reads a line from the terminal without echo. When stdin is not
// a terminal (scripts), it reads a plain line.
func readSecret(prompt string, in *bufio.Reader) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	var old syscall.Termios
	isTTY := ioctl(fd, syscall.TCGETS, &old) == nil
	if isTTY {
		noEcho := old
		noEcho.Lflag &^= syscall.ECHO
		ioctl(fd, syscall.TCSETS, &noEcho)
		defer func() { ioctl(fd, syscall.TCSETS, &old); fmt.Fprintln(os.Stderr) }()
	}
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func ioctl(fd int, req uintptr, t *syscall.Termios) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(t)))
	if e != 0 {
		return e
	}
	return nil
}

// userTool describes one users file: the web interface's or the panel's.
type userTool struct {
	cmd   string // "web-user" or "central-user"
	path  string
	group string // service group that must read the file
	label string // shown in authenticator apps
}

var ut userTool // set by cmdWebUser / cmdCentralUser

// saveUsers writes the users file readable by the service group.
func saveUsers(path string, users []auth.User) error {
	if err := auth.SaveUsers(path, users); err != nil {
		return err
	}
	if g, err := user.LookupGroup(ut.group); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil {
			os.Chown(path, 0, gid)
		}
	}
	return nil
}

func userUsage() string {
	return strings.ReplaceAll(`usage:
  mdshield CMD add <name> [--no-2fa] [--viewer]     create a user
  mdshield CMD reset <name> [--no-2fa] [--viewer]   set a new password (and 2FA key)
  mdshield CMD 2fa <name> on|off                    turn two-factor authentication on or off
  mdshield CMD role <name> admin|viewer             change what the user may do
  mdshield CMD del <name>                           delete a user
  mdshield CMD list                                 list users

Two-factor authentication (an authenticator app code at sign-in) is on by
default; --no-2fa creates the user with a password only. Viewers can see
everything but change nothing; administrators can do everything.`, "CMD", ut.cmd)
}

func cmdWebUser(cfgPath string, args []string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	ut = userTool{cmd: "web-user", path: cfg.Paths.WebUsers, group: api.WebGroup, label: "MDShield"}
	return cmdUsers(args)
}

func cmdUsers(args []string) error {
	webUserUsage := userUsage()
	if len(args) == 0 {
		return errors.New(webUserUsage)
	}
	path := ut.path
	users, err := auth.LoadUsers(path)
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		if len(users) == 0 {
			fmt.Printf("No users. Create one with: mdshield %s add admin\n", ut.cmd)
		}
		for _, u := range users {
			mode := "password + 2FA"
			if !u.HasTOTP() {
				mode = "password only"
			}
			fmt.Printf("%-20s %-8s %s\n", u.Name, u.RoleName(), mode)
		}
		return nil
	case "role":
		if len(args) != 3 || (args[2] != auth.RoleAdmin && args[2] != auth.RoleViewer) {
			return errors.New(webUserUsage)
		}
		u, ok := auth.Find(users, args[1])
		if !ok {
			return fmt.Errorf("no user %q", args[1])
		}
		u.Role = args[2]
		if u.Role == auth.RoleAdmin {
			u.Role = ""
		}
		if err := saveUsers(path, replaceUser(users, u)); err != nil {
			return err
		}
		fmt.Printf("%s is now %s. Open sessions keep their old rights until they sign in again.\n", u.Name, args[2])
		return nil
	case "2fa":
		if len(args) != 3 || (args[2] != "on" && args[2] != "off") {
			return errors.New(webUserUsage)
		}
		u, ok := auth.Find(users, args[1])
		if !ok {
			return fmt.Errorf("no user %q", args[1])
		}
		if args[2] == "off" {
			u.TOTP = ""
			if err := saveUsers(path, replaceUser(users, u)); err != nil {
				return err
			}
			fmt.Printf("Two-factor authentication is off for %s: password only.\n", u.Name)
			return nil
		}
		secret, err := enrollTOTP(u.Name, bufio.NewReader(os.Stdin))
		if err != nil {
			return err
		}
		u.TOTP = secret
		if err := saveUsers(path, replaceUser(users, u)); err != nil {
			return err
		}
		fmt.Printf("Two-factor authentication is on for %s.\n", u.Name)
		return nil
	case "del", "delete":
		if len(args) != 2 {
			return errors.New(webUserUsage)
		}
		out := users[:0]
		found := false
		for _, u := range users {
			if strings.EqualFold(u.Name, args[1]) {
				found = true
				continue
			}
			out = append(out, u)
		}
		if !found {
			return fmt.Errorf("no user %q", args[1])
		}
		if err := saveUsers(path, out); err != nil {
			return err
		}
		fmt.Printf("Deleted %s. Their open sessions end within the session timeout.\n", args[1])
		return nil
	case "add", "reset":
		no2fa, viewer := false, false
		var rest []string
		for _, a := range args[1:] {
			switch a {
			case "--no-2fa":
				no2fa = true
			case "--viewer":
				viewer = true
			default:
				rest = append(rest, a)
			}
		}
		if len(rest) != 1 {
			return errors.New(webUserUsage)
		}
		args = append(args[:1], rest...)
		name := strings.ToLower(args[1])
		if !auth.ValidUserName(name) {
			return errors.New("user names are 2-32 characters: lowercase letters, digits, '.', '_' or '-', starting with a letter")
		}
		_, exists := auth.Find(users, name)
		if args[0] == "add" && exists {
			return fmt.Errorf("user %s already exists; use 'mdshield %s reset %s'", name, ut.cmd, name)
		}
		if args[0] == "reset" && !exists {
			return fmt.Errorf("no user %q", name)
		}
		role := ""
		if viewer {
			role = auth.RoleViewer
		}
		return setupUser(path, users, name, !no2fa, role)
	}
	return errors.New(webUserUsage)
}

func replaceUser(users []auth.User, u auth.User) []auth.User {
	out := []auth.User{}
	for _, x := range users {
		if !strings.EqualFold(x.Name, u.Name) {
			out = append(out, x)
		}
	}
	return append(out, u)
}

func setupUser(path string, users []auth.User, name string, with2FA bool, role string) error {
	in := bufio.NewReader(os.Stdin)
	pw, err := readSecret("Password (at least 10 characters): ", in)
	if err != nil {
		return err
	}
	pw2, err := readSecret("Repeat password: ", in)
	if err != nil {
		return err
	}
	if pw != pw2 {
		return errors.New("passwords do not match")
	}
	fmt.Fprintln(os.Stderr, "Hashing password...")
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	u := auth.User{Name: name, Password: hash, Role: role}
	if with2FA {
		if u.TOTP, err = enrollTOTP(name, in); err != nil {
			return err
		}
	}
	if err := saveUsers(path, replaceUser(users, u)); err != nil {
		return err
	}
	if with2FA {
		fmt.Printf("Saved. %s signs in with password + authenticator code.\n", name)
	} else {
		fmt.Printf("Saved. %s signs in with a password only (turn on 2FA later: mdshield %s 2fa %s on).\n", name, ut.cmd, name)
	}
	return nil
}

// enrollTOTP shows a new secret and returns it once the user proves their
// app produces matching codes.
func enrollTOTP(name string, in *bufio.Reader) (string, error) {
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return "", err
	}
	host, _ := os.Hostname()
	if ut.label != "MDShield" {
		host = "central " + host
	}
	uri := auth.OTPAuthURI(secret, name, host)
	fmt.Print("\nTwo-factor authentication\n")
	if code, err := qr.Encode([]byte(uri), qr.M); err == nil {
		fmt.Print("Scan this code with your authenticator app (Google Authenticator,\nMicrosoft Authenticator, Aegis, 1Password, ...):\n\n")
		fmt.Print(code.Terminal())
		fmt.Print("\nIf the code does not scan, choose \"Enter a setup key\" in the app instead:\n")
	} else {
		fmt.Print("In your authenticator app choose \"Enter a setup key\":\n")
	}
	fmt.Printf(`
  Account:  MDShield %s (%s)
  Key:      %s
  Type:     time based

`, name, host, groupKey(secret))
	for attempt := 0; attempt < 3; attempt++ {
		fmt.Fprint(os.Stderr, "Enter the 6-digit code your app shows now: ")
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return "", err
		}
		if _, ok := auth.CheckTOTP(secret, line, time.Now()); ok {
			return secret, nil
		}
		fmt.Fprintln(os.Stderr, "That code does not match. Check the key and that the server clock is correct.")
	}
	return "", errors.New("not saved: the authenticator code could not be verified")
}

// groupKey splits the secret in groups of four for easier typing.
func groupKey(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}
