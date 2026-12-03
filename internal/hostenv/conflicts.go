package hostenv

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// UnitState asks systemd about a unit: is-active and is-enabled answers
// ("active", "inactive", "enabled", "disabled", "masked", "not-found", ...).
// Tests replace it.
var UnitState = func(unit string) (active, enabled string) {
	run := func(verb string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, _ := exec.CommandContext(ctx, "systemctl", verb, unit).Output()
		return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "", ""
	}
	return run("is-active"), run("is-enabled")
}

// otherFirewalls are firewall managers that must not run next to MDShield.
// takeOver: MDShield turns them off itself once its rules are loaded (plain
// firewall managers); full security suites are only reported, the admin
// decides.
var otherFirewalls = []struct {
	unit, name, fix string
	takeOver        bool
}{
	{"firewalld.service", "firewalld", "systemctl disable --now firewalld && systemctl mask firewalld", true},
	{"ufw.service", "ufw", "ufw disable && systemctl disable --now ufw && systemctl mask ufw", true},
	{"seclayer-firewall.service", "SecLayer", "systemctl disable --now seclayer-lfd seclayer-firewall", false},
	{"csf.service", "CSF", "csf -x && systemctl disable --now lfd csf", false},
	{"apf.service", "APF", "systemctl disable --now apf (and remove its cron jobs in /etc/cron.d)", false},
}

// Conflicts lists other firewall managers that are running, or will start
// at boot, next to MDShield. With two firewalls a packet must be accepted by
// both, so ports open in MDShield can stay closed.
func Conflicts() []string {
	var out []string
	for _, f := range otherFirewalls {
		active, enabled := UnitState(f.unit)
		switch {
		case active == "active" || active == "activating" || active == "reloading":
			out = append(out, fmt.Sprintf("%s is running next to MDShield: traffic must pass both firewalls, so ports open here can stay closed. Turn it off: %s", f.name, f.fix))
		case enabled == "enabled" || enabled == "enabled-runtime":
			out = append(out, fmt.Sprintf("%s is enabled and starts again at the next reboot, next to MDShield. Turn it off: %s", f.name, f.fix))
		}
	}
	return out
}

// Systemctl runs a systemctl command (tests replace it).
var Systemctl = func(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", args...).Run()
}

// TakeOver stops, disables and masks other firewall managers once MDShield
// has its rules loaded. It returns what it did, for the user.
func TakeOver() []string {
	var done []string
	for _, f := range otherFirewalls {
		if !f.takeOver {
			continue
		}
		active, enabled := UnitState(f.unit)
		running := active == "active" || active == "activating" || active == "reloading"
		if !running && enabled != "enabled" && enabled != "enabled-runtime" && enabled != "disabled" {
			continue // not installed, or already masked
		}
		if err := Systemctl("disable", "--now", f.unit); err != nil {
			done = append(done, fmt.Sprintf("could not turn off %s (%v): run %s", f.name, err, f.fix))
			continue
		}
		Systemctl("mask", f.unit)
		if running {
			done = append(done, fmt.Sprintf("stopped, disabled and masked %s: MDShield replaces it (undo: systemctl unmask %s)", f.name, f.unit))
		} else {
			done = append(done, fmt.Sprintf("disabled and masked %s so it does not start next to MDShield (undo: systemctl unmask %s)", f.name, f.unit))
		}
	}
	return done
}
