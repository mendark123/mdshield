package hostenv

import (
	"strings"
	"testing"
)

func TestConflicts(t *testing.T) {
	old := UnitState
	defer func() { UnitState = old }()
	states := map[string][2]string{}
	UnitState = func(u string) (string, string) { s := states[u]; return s[0], s[1] }

	states["firewalld.service"] = [2]string{"inactive", "masked"}
	states["ufw.service"] = [2]string{"", "not-found"}
	if c := Conflicts(); len(c) != 0 {
		t.Errorf("masked firewalld reported: %v", c)
	}
	states["firewalld.service"] = [2]string{"inactive", "enabled"}
	if c := Conflicts(); len(c) != 1 || !strings.Contains(c[0], "next reboot") {
		t.Errorf("enabled firewalld: %v", c)
	}
	states["firewalld.service"] = [2]string{"active", "enabled"}
	states["ufw.service"] = [2]string{"active", "enabled"}
	if c := Conflicts(); len(c) != 2 || !strings.Contains(c[0], "is running") || !strings.Contains(c[1], "ufw") {
		t.Errorf("running firewalls: %v", c)
	}
}

func TestTakeOver(t *testing.T) {
	oldU, oldS := UnitState, Systemctl
	defer func() { UnitState, Systemctl = oldU, oldS }()
	states := map[string][2]string{
		"firewalld.service": {"active", "enabled"},
		"ufw.service":       {"", "not-found"},
	}
	UnitState = func(u string) (string, string) { s := states[u]; return s[0], s[1] }
	var calls []string
	Systemctl = func(a ...string) error { calls = append(calls, strings.Join(a, " ")); return nil }
	done := TakeOver()
	if len(done) != 1 || !strings.Contains(done[0], "stopped, disabled and masked firewalld") {
		t.Errorf("done: %v", done)
	}
	if strings.Join(calls, ";") != "disable --now firewalld.service;mask firewalld.service" {
		t.Errorf("calls: %v", calls)
	}
	states["firewalld.service"] = [2]string{"inactive", "masked"}
	calls = nil
	if done := TakeOver(); len(done) != 0 || len(calls) != 0 {
		t.Errorf("masked firewalld touched: %v %v", done, calls)
	}
}

func TestSuitesReportedNotTakenOver(t *testing.T) {
	oldU, oldS := UnitState, Systemctl
	defer func() { UnitState, Systemctl = oldU, oldS }()
	UnitState = func(u string) (string, string) {
		if u == "seclayer-firewall.service" || u == "csf.service" {
			return "active", "enabled"
		}
		return "", "not-found"
	}
	var calls []string
	Systemctl = func(a ...string) error { calls = append(calls, strings.Join(a, " ")); return nil }
	c := Conflicts()
	if len(c) != 2 || !strings.Contains(c[0], "SecLayer is running") || !strings.Contains(c[1], "CSF") {
		t.Errorf("conflicts: %v", c)
	}
	if done := TakeOver(); len(done) != 0 || len(calls) != 0 {
		t.Errorf("a security suite was turned off: %v %v", done, calls)
	}
}
