package engine

import (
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
