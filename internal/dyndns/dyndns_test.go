package dyndns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"Home.DDNS.net.": "home.ddns.net", " a-b.example.ro ": "a-b.example.ro"} {
		if got, err := Normalize(in); err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"localhost", "203.0.113.7", "-x.example.com", "a..b", "a_b.example.com", "x.example.com;rm", ""} {
		if _, err := Normalize(bad); err == nil {
			t.Errorf("Normalize(%q) accepted", bad)
		}
	}
}

func TestAddRemoveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dyndns.list")
	os.WriteFile(path, []byte("# header\nold.example.com # kept"), 0o600)
	if n, added, err := Add(path, "Home.DDNS.net", "my\nhome"); err != nil || !added || n != "home.ddns.net" {
		t.Fatalf("Add: %q %v %v", n, added, err)
	}
	if _, added, _ := Add(path, "home.ddns.net", ""); added {
		t.Fatal("a name must not be added twice")
	}
	hs, err := Load(path)
	if err != nil || len(hs) != 2 || hs[1].Name != "home.ddns.net" || hs[1].Comment != "my home" || hs[0].Comment != "kept" {
		t.Fatalf("Load: %+v %v", hs, err)
	}
	if n, err := Remove(path, "OLD.example.com"); err != nil || n != 1 {
		t.Fatalf("Remove: %d %v", n, err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "# header\nhome.ddns.net # my home\n" {
		t.Fatalf("file: %q", data)
	}
	os.WriteFile(path, []byte("bad name!\n"), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("a bad line must be reported")
	}
}

func TestRefresh(t *testing.T) {
	answers := map[string][]string{
		"home.ddns.net":  {"203.0.113.7", "2001:db8::7", "127.0.0.1"},
		"sink.example":   {"0.0.0.0"},
		"office.example": {"198.51.100.9"},
	}
	fail := map[string]bool{}
	old := Lookup
	Lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
		if fail[name] {
			return nil, errors.New("timeout")
		}
		var out []netip.Addr
		for _, a := range answers[name] {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	defer func() { Lookup = old }()

	hosts := []Host{{Name: "home.ddns.net"}, {Name: "sink.example"}, {Name: "office.example"}}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	st, ch := Refresh(context.Background(), hosts, State{Hosts: map[string]Resolved{}}, now)
	if got := fmt.Sprint(st.Hosts["home.ddns.net"].Addrs); got != "[2001:db8::7 203.0.113.7]" {
		t.Fatalf("home: %s", got)
	}
	if r := st.Hosts["sink.example"]; len(r.Addrs) != 0 || r.Error != "no public address" {
		t.Fatalf("sinkhole: %+v", r)
	}
	if len(ch) != 2 {
		t.Fatalf("changes: %+v", ch)
	}

	// the address changes; a failed lookup keeps the old one
	answers["home.ddns.net"] = []string{"203.0.113.8"}
	fail["office.example"] = true
	st2, ch := Refresh(context.Background(), hosts, st, now.Add(10*time.Minute))
	if len(ch) != 1 || ch[0].Name != "home.ddns.net" || fmt.Sprint(ch[0].New) != "[203.0.113.8]" {
		t.Fatalf("changes: %+v", ch)
	}
	if r := st2.Hosts["office.example"]; fmt.Sprint(r.Addrs) != "[198.51.100.9]" || r.Error == "" || !r.Changed.Equal(now) {
		t.Fatalf("office after a failed lookup: %+v", r)
	}
	if ps := st2.Prefixes(hosts); len(ps) != 2 {
		t.Fatalf("prefixes: %v", ps)
	}

	// a removed name is reported, so the firewall drops its address
	_, ch = Refresh(context.Background(), hosts[:1], st2, now.Add(20*time.Minute))
	if len(ch) != 1 || ch[0].Name != "office.example" || len(ch[0].New) != 0 {
		t.Fatalf("removed: %+v", ch)
	}

	path := filepath.Join(t.TempDir(), "dyndns.json")
	if err := st2.Save(path); err != nil {
		t.Fatal(err)
	}
	if back := LoadState(path); fmt.Sprint(back.Hosts["home.ddns.net"].Addrs) != "[203.0.113.8]" {
		t.Fatalf("saved state: %+v", back)
	}
}
