package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	ok := map[string]time.Duration{"30s": 30 * time.Second, "1h": time.Hour, "7d": 7 * 24 * time.Hour,
		"1d12h": 36 * time.Hour, "perm": Permanent, "0": 0}
	for in, want := range ok {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("%s: got %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "x", "-1h", "1w"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestParsePort(t *testing.T) {
	for in, want := range map[string]string{"22": "22", "1000:2000": "1000-2000", "30000-35000": "30000-35000"} {
		p, err := ParsePort(in)
		if err != nil || p.String() != want {
			t.Errorf("%s: %v %v", in, p, err)
		}
	}
	for _, bad := range []string{"0", "65536", "2000:1000", "ssh", "22;rm"} {
		if _, err := ParsePort(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestLoadAndValidate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "mdshield.toml")
	os.WriteFile(p, []byte(`
[general]
testing = false
[ports]
tcp_in = [22, "80", "30000:35000"]
[[protection.conn_limit]]
port = 80
limit = 50
`), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.General.Testing || len(c.Ports.TCPIn) != 3 || c.Protection.ConnLimit[0].Limit != 50 || c.Ban.PermAfter != 4 {
		t.Fatalf("bad config %+v", c)
	}
	os.WriteFile(p, []byte("[ports]\ntcp_in = [\"22\", \"99999\"]\n[general]\npanel = \"foo\""), 0o600)
	_, err = Load(p)
	if err == nil || !strings.Contains(err.Error(), "99999") || !strings.Contains(err.Error(), "foo") {
		t.Fatalf("want both errors reported, got %v", err)
	}
}

func TestDefaultValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestShippedConfig(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "etc", "mdshield.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Docker.Mode != "auto" || !c.General.Testing {
		t.Fatalf("unexpected shipped defaults: %+v", c)
	}
}

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{10 * time.Minute: "10m", time.Hour: "1h", 90 * time.Minute: "1h30m",
		7 * 24 * time.Hour: "7d", 36 * time.Hour: "1d12h", Permanent: "permanent", 30 * time.Second: "30s"} {
		if got := FormatDuration(d); got != want {
			t.Errorf("%v: got %s want %s", d, got, want)
		}
	}
}

func TestShippedBlocklists(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "etc", "blocklists.toml"))
	if err != nil {
		t.Fatal(err)
	}
	bl, err := ParseBlocklists(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(bl) < 5 {
		t.Fatalf("only %d lists", len(bl))
	}
	for _, b := range bl {
		if b.IsEnabled() {
			t.Errorf("%s: shipped lists must be disabled by default", b.Name)
		}
	}
}

func TestBlocklistsFileMerged(t *testing.T) {
	dir := t.TempDir()
	bl := filepath.Join(dir, "bl.toml")
	os.WriteFile(bl, []byte("[[blocklist]]\nname = \"x\"\nurl = \"https://e.example/x.txt\"\n"), 0o600)
	p := filepath.Join(dir, "m.toml")
	os.WriteFile(p, []byte("[paths]\nblocklists = \""+bl+"\"\n"), 0o600)
	c, err := Load(p)
	if err != nil || len(c.Blocklist) != 1 || c.Blocklist[0].Interval.Duration != 24*time.Hour {
		t.Fatalf("%+v %v", c.Blocklist, err)
	}
	os.WriteFile(bl, []byte("[[blocklist]]\nname = \"x\"\nurl = \"ftp://bad\"\n"), 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "bl.toml") {
		t.Fatalf("bad blocklists file not reported with its name: %v", err)
	}
}
