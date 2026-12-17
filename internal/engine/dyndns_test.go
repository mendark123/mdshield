package engine

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/dyndns"
)

func TestDynDNS(t *testing.T) {
	old := dyndns.Lookup
	dyndns.Lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.44")}, nil
	}
	defer func() { dyndns.Lookup = old }()
	dir := t.TempDir()
	c := config.Default()
	c.Paths.DenyList = filepath.Join(dir, "deny.list")
	c.Paths.AllowList = filepath.Join(dir, "allow.list")
	c.Paths.IgnoreList = filepath.Join(dir, "ignore.list")
	c.Paths.DynDNSList = filepath.Join(dir, "dyndns.list")
	c.Paths.StateDir = dir
	e := &Engine{Cfg: c, Now: time.Now}
	h, added, err := e.DynAdd(context.Background(), "home.ddns.net", "home")
	if err != nil || !added || len(h.Addrs) != 1 {
		t.Fatalf("DynAdd: %+v %v %v", h, added, err)
	}
	a := netip.MustParseAddr("203.0.113.44")
	in, _ := e.BuildInput()
	if len(in.Allow) != 1 || in.Allow[0].Addr() != a {
		t.Fatalf("allow: %v", in.Allow)
	}
	if p, _ := e.Protected(); !p.Contains(a) {
		t.Fatal("a dyndns address must never be banned")
	}
	c.DynDNS.Ignore = true
	if in, _ := e.BuildInput(); len(in.Allow) != 0 {
		t.Fatalf("ignore mode must not open ports: %v", in.Allow)
	}
	if p, _ := e.Protected(); !p.Contains(a) {
		t.Fatal("ignore mode still protects")
	}
	if n, err := e.DynRemove("home.ddns.net"); err != nil || n != 1 {
		t.Fatalf("DynRemove: %d %v", n, err)
	}
	if p, _ := e.Protected(); p.Contains(a) {
		t.Fatal("a removed name must not protect its address")
	}
}
