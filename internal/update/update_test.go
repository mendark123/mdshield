package update

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fake(t *testing.T, handle func(name string, args []string) (string, int)) *[]string {
	oldR, oldL := Run, LookPath
	t.Cleanup(func() { Run, LookPath = oldR, oldL })
	LookPath = func(string) (string, error) { return "/usr/bin/x", nil }
	var calls []string
	Run = func(_ context.Context, name string, args ...string) ([]byte, int, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		out, code := handle(name, args)
		return []byte(out), code, nil
	}
	return &calls
}

func TestCheckAndInstall(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{StateDir: dir}
	active := "inactive"
	calls := fake(t, func(name string, args []string) (string, int) {
		switch name {
		case "rpm":
			return "0.1.0-0.1.beta12.el10", 0
		case "systemd-run":
			if strings.Contains(strings.Join(args, " "), "check-update") {
				return "\nmdshield.x86_64   0.1.0-0.1.beta13.el10   mdshield-testing\n", 100
			}
			return "", 0
		case "systemctl":
			return active, 0
		}
		return "", 0
	})
	m.Check(context.Background())
	i := m.Info()
	if !i.Supported || i.Installed != "0.1.0-0.1.beta12.el10" || i.Available != "0.1.0-0.1.beta13.el10" {
		t.Fatalf("info: %+v", i)
	}
	if err := m.Install(); err != nil {
		t.Fatal(err)
	}
	var run string
	for _, c := range *calls {
		if strings.HasPrefix(c, "systemd-run ") {
			run = c
		}
	}
	if !strings.Contains(run, "--unit=mdshield-update") || !strings.Contains(run, "dnf -y --refresh upgrade $p") || !strings.Contains(run, "install_weak_deps=False") {
		t.Errorf("systemd-run: %s", run)
	}
	active = "active"
	if err := m.Install(); err == nil {
		t.Error("second update started while one runs")
	}
	os.WriteFile(filepath.Join(dir, "update.log"), []byte("Thu Dec 3\nUpgraded: mdshield\nexit=0\n"), 0o600)
	if i := m.Info(); i.LastResult != "ok" || !strings.Contains(i.LastLog, "Upgraded") {
		t.Errorf("result: %+v", i)
	}
}

func TestUpToDateAndErrors(t *testing.T) {
	m := &Manager{StateDir: t.TempDir()}
	code := 0
	fake(t, func(name string, args []string) (string, int) {
		if name == "systemd-run" {
			return "Error: Failed to download metadata for repo 'mdshield'", code
		}
		return "0.1.0-1.el10", 0
	})
	m.Check(context.Background())
	if i := m.Info(); i.Available != "" || i.CheckError != "" {
		t.Errorf("up to date: %+v", i)
	}
	code = 1
	m.Check(context.Background())
	if i := m.Info(); !strings.Contains(i.CheckError, "Failed to download metadata") {
		t.Errorf("error: %+v", i)
	}
	LookPath = func(p string) (string, error) {
		if p == "dnf" {
			return "", os.ErrNotExist
		}
		return "/x", nil
	}
	if i := m.Info(); i.Supported || !strings.Contains(i.Reason, "dnf") {
		t.Errorf("unsupported: %+v", i)
	}
}

// systemd-run --wait with SuccessExitStatus=100 exits 0 even when dnf
// found an update (seen on AlmaLinux 10): the output decides.
func TestCheckExitZeroWithUpdate(t *testing.T) {
	m := &Manager{StateDir: t.TempDir()}
	fake(t, func(name string, args []string) (string, int) {
		switch name {
		case "rpm":
			return "0.1.0-0.1.beta13.el10", 0
		case "systemd-run":
			return "\nmdshield.x86_64   0.1.0-0.1.beta14.el10   mdshield-testing\n", 0
		}
		return "", 0
	})
	m.Check(context.Background())
	if i := m.Info(); i.Available != "0.1.0-0.1.beta14.el10" || i.CheckError != "" {
		t.Errorf("info: %+v", i)
	}
}

func TestChannel(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{StateDir: dir}
	calls := fake(t, func(name string, args []string) (string, int) {
		if name == "systemctl" {
			return "inactive", 0
		}
		return "", 0
	})
	if m.Channel() != "stable" || m.Info().Channel != "stable" {
		t.Fatal("default channel")
	}
	if err := m.SetChannel("nightly"); err == nil {
		t.Fatal("unknown channel accepted")
	}
	if err := m.SetChannel("testing"); err != nil {
		t.Fatal(err)
	}
	m.Check(context.Background())
	m.Install()
	joined := strings.Join(*calls, "\n")
	if !strings.Contains(joined, "dnf -q --refresh --enablerepo=mdshield-testing check-update mdshield") ||
		!strings.Contains(joined, "dnf -y --refresh --enablerepo=mdshield-testing upgrade $p") {
		t.Fatalf("testing repo not used:\n%s", joined)
	}
	if err := m.SetChannel("stable"); err != nil {
		t.Fatal(err)
	}
	*calls = nil
	m.Check(context.Background())
	if strings.Contains(strings.Join(*calls, "\n"), "enablerepo") {
		t.Fatal("stable channel still uses testing")
	}
	if _, err := os.Stat(filepath.Join(dir, "update.channel")); !os.IsNotExist(err) {
		t.Fatal("channel file left")
	}
}

// The check's output comes back in a file written by the unit (no --pipe:
// SELinux may refuse to hand the daemon's pipes to systemd).
func TestCheckThroughFile(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{StateDir: dir}
	var script string
	fake(t, func(name string, args []string) (string, int) {
		switch name {
		case "rpm":
			return "0.5.14-1.el10", 0
		case "systemd-run":
			script = args[len(args)-1]
			os.WriteFile(filepath.Join(dir, "update-check.out"), []byte("\nmdshield.x86_64   0.5.15-1.el10   mdshield\nexit=100\n"), 0o600)
			return "", 0
		}
		return "", 0
	})
	m.Check(context.Background())
	if i := m.Info(); i.Available != "0.5.15-1.el10" || i.CheckError != "" {
		t.Fatalf("info: %+v", i)
	}
	if strings.Contains(script, "--pipe") || !strings.Contains(script, "update-check.out") {
		t.Errorf("script: %s", script)
	}
	// dnf failed: its message is the error
	fake(t, func(name string, args []string) (string, int) {
		if name == "systemd-run" {
			os.WriteFile(filepath.Join(dir, "update-check.out"), []byte("Error: Failed to download metadata for repo 'mdshield'\nexit=1\n"), 0o600)
		}
		return "0.5.14-1.el10", 0
	})
	m.Check(context.Background())
	if i := m.Info(); !strings.Contains(i.CheckError, "exit 1: Error: Failed to download metadata") {
		t.Fatalf("error: %+v", i)
	}
}

func TestSplitExit(t *testing.T) {
	out, code := splitExit([]byte("a\nb\nexit=100\n"))
	if string(out) != "a\nb\n" || code != 100 {
		t.Fatalf("%q %d", out, code)
	}
	if _, code := splitExit([]byte("no code")); code != -1 {
		t.Fatal(code)
	}
}
