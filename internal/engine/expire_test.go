package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/lists"
)

func TestExpirePermanent(t *testing.T) {
	dir := t.TempDir()
	c := config.Default()
	c.Paths.DenyList = filepath.Join(dir, "deny.list")
	c.Paths.StateDir = dir
	c.Ban.PermExpire = config.Duration{Duration: 30 * 24 * time.Hour}
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.Local)
	old := now.Add(-31 * 24 * time.Hour).Format("2006-01-02 15:04:05")
	fresh := now.Add(-2 * 24 * time.Hour).Format("2006-01-02 15:04:05")
	os.WriteFile(c.Paths.DenyList, []byte(
		"203.0.113.1 # mdshield: sshd, 4 bans - 5 failures - "+old+"\n"+
			"203.0.113.2 # mdshield: sshd, 4 bans - a - b - "+fresh+"\n"+
			"203.0.113.3 # spam - "+old+"\n"+
			"198.51.100.0/24 # manual - "+old+"\n"), 0o644)
	e := &Engine{Cfg: c, Now: func() time.Time { return now }}
	gone, err := e.ExpirePermanent()
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != 1 || gone[0].Prefix.String() != "203.0.113.1/32" {
		t.Fatalf("gone: %v", gone)
	}
	left, _ := lists.Load(c.Paths.DenyList)
	if len(left) != 3 {
		t.Fatalf("left: %v", left)
	}
	c.Ban.PermExpire = config.Duration{}
	if g, _ := e.ExpirePermanent(); len(g) != 0 {
		t.Fatal("0 must keep everything")
	}
}

func TestPortOnlyBan(t *testing.T) {
	dir := t.TempDir()
	c := config.Default()
	c.Paths.DenyList = filepath.Join(dir, "deny.list")
	c.Paths.AllowList = filepath.Join(dir, "allow.list")
	c.Paths.IgnoreList = filepath.Join(dir, "ignore.list")
	c.Paths.StateDir = dir
	c.Ban.PermAfter = 3
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.Local)
	e := &Engine{Cfg: c, Now: func() time.Time { return now }}
	a := netip.MustParseAddr("203.0.113.7")
	res, err := e.Ban(a, time.Hour, "dovecot", "5 failures", 143, 993)
	if err != nil || res.Permanent || len(res.Ports) != 2 {
		t.Fatalf("first ban: %+v %v", res, err)
	}
	if res, _ := e.Ban(a, time.Hour, "dovecot", "again", 143, 993); !res.Already {
		t.Fatal("same ports must count as already banned")
	}
	// another service: a second port-only ban next to the first
	if res, _ := e.Ban(a, time.Hour, "sshd", "5 failures", 22); res.Already || res.Permanent {
		t.Fatalf("ssh ban: %+v", res)
	}
	in, err := e.BuildInput()
	if err != nil {
		t.Fatal(err)
	}
	if len(in.TempDeny) != 0 || len(in.TempPortDeny) != 2 {
		t.Fatalf("input: full %v ports %v", in.TempDeny, in.TempPortDeny)
	}
	// the third ban in perm_window blocks every port, permanently
	if res, _ := e.Ban(a, time.Hour, "postfix-sasl", "x", 25); !res.Permanent {
		t.Fatalf("third ban: %+v", res)
	}
	deny, _ := lists.Load(c.Paths.DenyList)
	if len(deny) != 1 {
		t.Fatalf("deny: %v", deny)
	}
}
