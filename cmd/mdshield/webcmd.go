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
	"github.com/mendark123/mdshield/internal/web"
)

func cmdWeb(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if !cfg.Web.Enabled {
		return errors.New("the web interface is disabled; set enabled = true in [web]")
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

// saveUsers writes the users file readable by the web service group.
func saveUsers(path string, users []auth.User) error {
	if err := auth.SaveUsers(path, users); err != nil {
		return err
	}
	if g, err := user.LookupGroup(api.WebGroup); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil {
			os.Chown(path, 0, gid)
		}
	}
	return nil
}

const webUserUsage = `usage:
  mdshield web-user add <name>      create a user (password + authenticator app)
  mdshield web-user reset <name>    new password and new authenticator secret
  mdshield web-user del <name>      delete a user
  mdshield web-user list            list users`

func cmdWebUser(cfgPath string, args []string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return errors.New(webUserUsage)
	}
	path := cfg.Paths.WebUsers
	users, err := auth.LoadUsers(path)
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		if len(users) == 0 {
			fmt.Println("No web users. Create one with: mdshield web-user add admin")
		}
		for _, u := range users {
			fmt.Println(u.Name)
		}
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
		if len(args) != 2 {
			return errors.New(webUserUsage)
		}
		name := strings.ToLower(args[1])
		if !auth.ValidUserName(name) {
			return errors.New("user names are 2-32 characters: lowercase letters, digits, '.', '_' or '-', starting with a letter")
		}
		_, exists := auth.Find(users, name)
		if args[0] == "add" && exists {
			return fmt.Errorf("user %s already exists; use 'mdshield web-user reset %s'", name, name)
		}
		if args[0] == "reset" && !exists {
			return fmt.Errorf("no user %q", name)
		}
		return setupUser(path, users, name)
	}
	return errors.New(webUserUsage)
}

func setupUser(path string, users []auth.User, name string) error {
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
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	fmt.Printf(`
Two-factor authentication
In your authenticator app (Google Authenticator, Microsoft Authenticator,
Aegis, 1Password, ...) choose "Enter a setup key" and type:

  Account:  MDShield %s (%s)
  Key:      %s
  Type:     time based

Or import this link:
  %s

`, name, host, groupKey(secret), auth.OTPAuthURI(secret, name, host))
	for attempt := 0; attempt < 3; attempt++ {
		fmt.Fprint(os.Stderr, "Enter the 6-digit code your app shows now: ")
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return err
		}
		if _, ok := auth.CheckTOTP(secret, line, time.Now()); ok {
			out := []auth.User{}
			for _, u := range users {
				if !strings.EqualFold(u.Name, name) {
					out = append(out, u)
				}
			}
			out = append(out, auth.User{Name: name, Password: hash, TOTP: secret})
			if err := saveUsers(path, out); err != nil {
				return err
			}
			fmt.Printf("Saved. %s can now sign in to the web interface.\n", name)
			return nil
		}
		fmt.Fprintln(os.Stderr, "That code does not match. Check the key and that the server clock is correct.")
	}
	return errors.New("not saved: the authenticator code could not be verified")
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
