package rules

import (
	"fmt"
	"net/netip"

	"github.com/mendark123/mdshield/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sshdRule = `
[[rule]]
name = "sshd"
files = ["/var/log/secure"]
journal = ["sshd.service"]
patterns = [
  'Failed password for (?:invalid user )?\S+ from %IP% port',
  'Invalid user \S+ from %IP%',
  'client (?P<ip>\S+) closed',
]
ignore = ['from 10\.']
threshold = 3
window = "10m"
ban = "1h"
`

func load(t *testing.T, content string) []*Rule {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.toml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestMatch(t *testing.T) {
	r := load(t, sshdRule)[0]
	cases := map[string]string{
		"Dec  1 22:00:01 srv sshd[123]: Failed password for root from 203.0.113.9 port 4242 ssh2":             "203.0.113.9",
		"Dec  1 22:00:01 srv sshd[123]: Failed password for invalid user bob from 2001:db8::7 port 4242 ssh2": "2001:db8::7",
		"sshd[1]: Invalid user admin from ::ffff:198.51.100.4 port 22":                                        "198.51.100.4",
		"client 192.0.2.1:5555 closed": "192.0.2.1",
	}
	for line, want := range cases {
		a, ok := r.Match(line)
		if !ok || a.String() != want {
			t.Errorf("%q: got %v %v, want %s", line, a, ok, want)
		}
	}
	for _, line := range []string{
		"Failed password for root from 10.0.0.5 port 22",         // ignored
		"Failed password for root from 999.1.1.1 port 22",        // invalid ip
		"Failed password for root from ; nft flush ruleset port", // injection attempt
		"Accepted publickey for root from 203.0.113.9 port 22",
	} {
		if a, ok := r.Match(line); ok {
			t.Errorf("%q: unexpected match %v", line, a)
		}
	}
}

func TestValidation(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "bad.toml"), []byte(`
[[rule]]
name = "Bad Name"
files = ["relative.log"]
patterns = ['no capture here', '(unclosed']
threshold = 0
window = "10m"
ban = "1h"
`), 0o600)
	_, err := LoadDir(dir)
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"name must be", "absolute path", "must capture", "unclosed", "threshold"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
}

func TestDuplicateNames(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.toml"), []byte(sshdRule), 0o600)
	os.WriteFile(filepath.Join(dir, "b.toml"), []byte(sshdRule), 0o600)
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Fatalf("expected duplicate error, got %v", err)
	}
}

func TestTracker(t *testing.T) {
	tr := NewTracker()
	a := netip.MustParseAddr("203.0.113.9")
	now := time.Now()
	if n := tr.Hit("sshd", a, now, time.Minute); n != 1 {
		t.Fatal(n)
	}
	tr.Hit("sshd", a, now.Add(10*time.Second), time.Minute)
	if n := tr.Hit("sshd", a, now.Add(65*time.Second), time.Minute); n != 2 {
		t.Fatalf("window not sliding: %d", n)
	}
	tr.Reset("sshd", a)
	if n := tr.Hit("sshd", a, now.Add(70*time.Second), time.Minute); n != 1 {
		t.Fatal(n)
	}
}

func TestShippedRules(t *testing.T) {
	dir := filepath.Join("..", "..", "etc", "rules.d")
	if _, err := os.Stat(dir); err != nil {
		t.Skip("no shipped rules")
	}
	rs, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 {
		t.Fatal("no rules loaded")
	}
}

func TestRequires(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "present")
	os.WriteFile(present, nil, 0o600)
	logf := filepath.Join(dir, "shared.log")
	os.WriteFile(logf, nil, 0o600)
	mk := func(name, req string) *Rule {
		r := &Rule{Name: name, Files: []string{logf}, Patterns: []string{"x %IP%"}, Threshold: 1,
			Window: config.Duration{Duration: time.Minute}, Ban: config.Duration{Duration: time.Hour}, Requires: []string{req}}
		if err := r.Compile(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	srcs, skipped := Plan([]*Rule{mk("installed", present), mk("missing", filepath.Join(dir, "nope"))}, "", nil)
	if len(srcs) != 1 || len(srcs[0].Rules) != 1 || srcs[0].Rules[0].Name != "installed" {
		t.Fatalf("wrong plan: %+v", srcs)
	}
	if !strings.HasPrefix(skipped["missing"], "not installed") {
		t.Fatalf("skip reason: %q", skipped["missing"])
	}
}

func TestUnmet(t *testing.T) {
	c := config.Default()
	r := &Rule{Name: "portscan", Patterns: []string{`mdshield-in-drop: .*? SRC=%IP% DST=`}}
	if got := r.Unmet(c); len(got) != 1 || got[0] != "general.log_dropped" {
		t.Fatalf("implicit need: %v", got)
	}
	if !strings.Contains(r.UnmetText(c), "general.log_dropped = true") {
		t.Fatal(r.UnmetText(c))
	}
	c.General.LogDropped = true
	if got := r.Unmet(c); len(got) != 0 {
		t.Fatalf("met: %v", got)
	}
	bad := &Rule{Name: "x", Files: []string{"/var/log/x"}, Patterns: []string{"%IP%"}, Threshold: 1, Needs: []string{"general.nope"}}
	if err := bad.Compile(); err == nil || !strings.Contains(err.Error(), "unknown setting") {
		t.Fatalf("unknown need: %v", err)
	}
}

func TestBanPorts(t *testing.T) {
	old := SSHPorts
	SSHPorts = func() []int { return []int{2222, 22} }
	defer func() { SSHPorts = old }()
	r := &Rule{Name: "x", Files: []string{"/var/log/x"}, Patterns: []string{"from %IP%"}, Threshold: 1,
		Window: config.Duration{Duration: time.Minute}, Ban: config.Duration{Duration: time.Hour},
		Ports: []string{"993", "ssh", "2082-2083", "22"}}
	if err := r.Compile(); err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(r.BanPorts())
	if got != "[22 993 2082 2083 2222]" {
		t.Fatalf("BanPorts = %s", got)
	}
	for _, bad := range [][]string{{"imap"}, {"0"}, {"1-100"}} {
		r.Ports = bad
		if err := r.Compile(); err == nil {
			t.Errorf("ports %v accepted", bad)
		}
	}
	r.Ports = nil
	if r.Compile() != nil || r.BanPorts() != nil {
		t.Fatal("no ports must mean every port")
	}
}

func TestAccountTracker(t *testing.T) {
	tr := NewAccountTracker()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}) }
	for i := 1; i <= 2; i++ { // the same address again is not a new one
		if act, _ := tr.Hit("failure|dovecot|bob", addr(1), now, time.Hour, 3); act != nil {
			t.Fatal("triggered too early")
		}
	}
	tr.Hit("failure|dovecot|bob", addr(2), now, time.Hour, 3)
	tr.Hit("failure|dovecot|alice", addr(3), now, time.Hour, 3) // another account
	act, first := tr.Hit("failure|dovecot|bob", addr(4), now.Add(time.Minute), time.Hour, 3)
	if !first || fmt.Sprint(act) != "[203.0.113.1 203.0.113.2 203.0.113.4]" {
		t.Fatalf("trigger: %v %v", act, first)
	}
	// while the attack lasts, each address that tries is acted on at once
	if act, first := tr.Hit("failure|dovecot|bob", addr(9), now.Add(50*time.Minute), time.Hour, 3); first || fmt.Sprint(act) != "[203.0.113.9]" {
		t.Fatalf("during the attack: %v %v", act, first)
	}
	// an hour without hits ends it; old addresses no longer count
	if act, _ := tr.Hit("failure|dovecot|bob", addr(10), now.Add(3*time.Hour), time.Hour, 3); act != nil {
		t.Fatalf("after the attack: %v", act)
	}
	tr.GC(now.Add(5*time.Hour), time.Hour)
	if len(tr.accs) != 0 {
		t.Fatalf("GC left %d", len(tr.accs))
	}
}
