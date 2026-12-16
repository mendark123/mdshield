// Package update checks for and installs new MDShield packages with dnf.
// The installation runs in its own transient systemd unit: upgrading the
// package restarts mdshield-daemon, and the update must survive that.
package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Unit is the transient systemd unit that runs the update.
const Unit = "mdshield-update"

// Every is how often the daemon looks for a new version.
var Every = 6 * time.Hour

// Run executes a command and returns its output and exit code (tests
// replace it).
var Run = func(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.Bytes(), ee.ExitCode(), nil
	}
	if err != nil {
		return out.Bytes(), -1, err
	}
	return out.Bytes(), 0, nil
}

// LookPath finds a program (tests replace it).
var LookPath = exec.LookPath

// Info is what a server knows about its updates.
type Info struct {
	Installed  string    `json:"installed"`
	Available  string    `json:"available,omitempty"`
	Checked    time.Time `json:"checked,omitempty"`
	CheckError string    `json:"check_error,omitempty"`
	Checking   bool      `json:"checking,omitempty"`
	Running    bool      `json:"running,omitempty"`
	Started    time.Time `json:"started,omitempty"`
	LastResult string    `json:"last_result,omitempty"` // "ok" or what failed
	LastLog    string    `json:"last_log,omitempty"`
	Supported  bool      `json:"supported"`
	// Channel is "stable" or "testing" (test versions too, from the
	// mdshield-testing repository).
	Channel string `json:"channel,omitempty"`
	Reason  string `json:"reason,omitempty"` // why updates are not available here
}

// Manager keeps the update state of this server.
type Manager struct {
	StateDir string // update.log goes here

	mu       sync.Mutex
	info     Info
	checking bool
}

func (m *Manager) logPath() string { return filepath.Join(m.StateDir, "update.log") }

func (m *Manager) channelPath() string { return filepath.Join(m.StateDir, "update.channel") }

// TestingRepo is the repository with test versions (dist/mdshield.repo).
const TestingRepo = "mdshield-testing"

// Channel returns "testing" when this server takes test versions too.
func (m *Manager) Channel() string {
	b, _ := os.ReadFile(m.channelPath())
	if strings.TrimSpace(string(b)) == "testing" {
		return "testing"
	}
	return "stable"
}

// SetChannel chooses whether this server takes test versions too.
func (m *Manager) SetChannel(channel string) error {
	if channel != "stable" && channel != "testing" {
		return errors.New("channel must be stable or testing")
	}
	if channel == "stable" {
		if err := os.Remove(m.channelPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else if err := os.WriteFile(m.channelPath(), []byte("testing\n"), 0o644); err != nil {
		return err
	}
	m.mu.Lock()
	m.info.Available = "" // the next check answers for the new channel
	m.mu.Unlock()
	slog.Info("update channel changed", "channel", channel)
	return nil
}

// repoArgs adds the testing repository for the testing channel.
func (m *Manager) repoArgs() []string {
	if m.Channel() == "testing" {
		return []string{"--enablerepo=" + TestingRepo}
	}
	return nil
}

func (m *Manager) supported() (bool, string) {
	for _, p := range []string{"dnf", "rpm", "systemd-run"} {
		if _, err := LookPath(p); err != nil {
			return false, "updates from MDShield need " + p + " (Enterprise Linux); update the package with your system's tools"
		}
	}
	return true, ""
}

// Info returns the current state.
func (m *Manager) Info() Info {
	m.mu.Lock()
	info := m.info
	info.Checking = m.checking
	m.mu.Unlock()
	info.Supported, info.Reason = m.supported()
	info.Channel = m.Channel()
	if !info.Supported {
		return info
	}
	info.Installed = installed()
	if !info.Started.IsZero() && time.Since(info.Started) < time.Hour {
		out, _, _ := Run(context.Background(), "systemctl", "is-active", Unit)
		st := strings.TrimSpace(string(out))
		info.Running = st == "active" || st == "activating"
	}
	if b, err := os.ReadFile(m.logPath()); err == nil {
		info.LastLog, info.LastResult = summarize(string(b))
	}
	if info.Available != "" && info.Installed == info.Available {
		info.Available = "" // installed since the last check
	}
	return info
}

func installed() string {
	out, code, err := Run(context.Background(), "rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", "mdshield")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// summarize returns the last lines of an update log and its result.
func summarize(log string) (tail, result string) {
	lines := strings.Split(strings.TrimRight(log, "\n"), "\n")
	result = "unknown"
	for _, l := range lines {
		if strings.HasPrefix(l, "exit=") {
			if l == "exit=0" {
				result = "ok"
			} else {
				result = "failed (" + l + ")"
			}
		}
	}
	if len(lines) > 15 {
		lines = lines[len(lines)-15:]
	}
	return strings.Join(lines, "\n"), result
}

// Check asks dnf whether a newer mdshield package exists.
func (m *Manager) Check(ctx context.Context) {
	if ok, _ := m.supported(); !ok {
		return
	}
	m.mu.Lock()
	if m.checking {
		m.mu.Unlock()
		return
	}
	m.checking = true
	m.mu.Unlock()
	c, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	// dnf writes its cache and log, which the daemon's sandbox does not
	// allow (ProtectSystem=strict): run it in a short-lived unit of its own.
	// Its output goes to a file rather than through systemd-run --pipe:
	// --pipe hands the daemon's pipes to systemd, which SELinux (enforcing)
	// can refuse, and systemd then drops the connection ("Connection reset
	// by peer"). Exit 100 means "updates available".
	outFile := filepath.Join(m.StateDir, "update-check.out")
	os.Remove(outFile)
	repo := ""
	for _, a := range m.repoArgs() {
		repo += " " + a
	}
	script := fmt.Sprintf("dnf -q --refresh%s check-update mdshield > %q 2>&1; echo \"exit=$?\" >> %q", repo, outFile, outFile)
	args := []string{"--unit=" + Unit + "-check", "--wait", "--collect", "--quiet",
		"--property=TimeoutStartSec=170", "/bin/sh", "-c", script}
	out, code, err := Run(c, "systemd-run", args...)
	if b, rerr := os.ReadFile(outFile); rerr == nil {
		out, code = splitExit(b)
	}
	// Decide "update available" by dnf's output, which lists the package,
	// rather than by the exit code alone (systemd versions differ in passing
	// it through when the output came over the unit).
	if err == nil && (code == 0 || code == 100) {
		if hasPackageLine(string(out)) {
			code = 100
		} else {
			code = 0
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checking = false
	m.info.Checked = time.Now()
	m.info.CheckError, m.info.Available = "", ""
	switch {
	case err != nil:
		m.info.CheckError = err.Error()
	case code == 0: // up to date
	case code == 100: // updates available
		m.info.Available = parseAvailable(string(out))
	default:
		m.info.CheckError = fmt.Sprintf("dnf check-update: exit %d: %s", code, lastLine(string(out)))
	}
	if m.info.Available != "" {
		slog.Info("MDShield update available", "version", m.info.Available)
	}
}

// splitExit separates the "exit=N" line the check script appends from
// dnf's output.
func splitExit(b []byte) ([]byte, int) {
	text := strings.TrimRight(string(b), "\n")
	i := strings.LastIndex(text, "exit=")
	if i < 0 || (i > 0 && text[i-1] != '\n') {
		return b, -1
	}
	code, err := strconv.Atoi(strings.TrimSpace(text[i+len("exit="):]))
	if err != nil {
		return b, -1
	}
	return []byte(text[:i]), code
}

// CheckAsync starts a check in the background.
func (m *Manager) CheckAsync() { go m.Check(context.Background()) }

func hasPackageLine(out string) bool {
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && strings.HasPrefix(f[0], "mdshield.") {
			return true
		}
	}
	return false
}

func parseAvailable(out string) string {
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && strings.HasPrefix(f[0], "mdshield.") {
			v := f[1]
			if i := strings.Index(v, ":"); i >= 0 { // epoch
				v = v[i+1:]
			}
			return v
		}
	}
	return "newer version"
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Install starts the update in its own systemd unit and returns at once.
func (m *Manager) Install() error {
	if ok, why := m.supported(); !ok {
		return errors.New(why)
	}
	if m.Info().Running {
		return errors.New("an update is already running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	Run(ctx, "systemctl", "reset-failed", Unit) // a failed earlier run keeps the name
	log := m.logPath()
	// mdshield-selinux only where it is installed: dnf refuses to upgrade a
	// package that is not.
	repo := ""
	for _, a := range m.repoArgs() {
		repo += " " + a
	}
	script := fmt.Sprintf("{ date; p=mdshield; rpm -q mdshield-selinux >/dev/null 2>&1 && p=\"$p mdshield-selinux\"; "+
		"dnf -y --refresh%s upgrade $p --setopt=install_weak_deps=False; echo \"exit=$?\"; } > %q 2>&1", repo, log)
	out, code, err := Run(ctx, "systemd-run", "--unit="+Unit, "--collect", "--quiet",
		"--property=TimeoutStartSec=900", "/bin/sh", "-c", script)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("systemd-run: %s", lastLine(string(out)))
	}
	m.mu.Lock()
	m.info.Started = time.Now()
	m.mu.Unlock()
	slog.Warn("MDShield update started", "unit", Unit)
	return nil
}

// Loop checks for updates shortly after start, then every Every.
func (m *Manager) Loop(ctx context.Context) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.Check(ctx)
		t.Reset(Every)
	}
}
