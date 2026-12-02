package lists

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseFilter(t *testing.T) {
	ok := map[string][2]string{
		"tcp|in|d=22|s=1.2.3.4":                {"tcp|in|d=22|s=1.2.3.4", "ip saddr 1.2.3.4 tcp dport { 22 }"},
		"d=22|s=1.2.3.4":                       {"tcp|in|d=22|s=1.2.3.4", "ip saddr 1.2.3.4 tcp dport { 22 }"},
		"udp|in|d=53,123|s=10.0.0.0/8":         {"udp|in|d=53,123|s=10.0.0.0/8", "ip saddr 10.0.0.0/8 udp dport { 53, 123 }"},
		"tcp|out|d=3306|d=10.0.0.5":            {"tcp|out|d=3306|d=10.0.0.5", "ip daddr 10.0.0.5 tcp dport { 3306 }"},
		"tcp|out|d=80|u=48":                    {"tcp|out|d=80|u=48", "tcp dport { 80 } meta skuid 48"},
		"tcp|in|d=30000_35000|s=2001:db8::/32": {"tcp|in|d=30000_35000|s=2001:db8::/32", "ip6 saddr 2001:db8::/32 tcp dport { 30000-35000 }"},
		"tcp|in|s=1.2.3.4":                     {"tcp|in|s=1.2.3.4", "ip saddr 1.2.3.4 meta l4proto tcp"},
		"tcp|in|s=1.2.3.4|d=80,22":             {"tcp|in|d=22,80|s=1.2.3.4", "ip saddr 1.2.3.4 tcp dport { 22, 80 }"},
	}
	for in, want := range ok {
		f, err := ParseFilter(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if f.Raw != want[0] || f.NFT() != want[1] {
			t.Errorf("%s: raw %q nft %q", in, f.Raw, f.NFT())
		}
	}
	for _, bad := range []string{
		"tcp|in|d=22",      // no address
		"tcp|in|d=22|u=48", // uid on inbound
		"tcp|in|d=99999|s=1.2.3.4",
		"tcp|in|d=22|s=1.2.3.4;flush ruleset",
		"icmp|in|s=1.2.3.4",
		"tcp|in|x=1|s=1.2.3.4",
		"tcp|out|s=1.2.3.4|d=2001:db8::1",
		"tcp|in|s=1.2.3.4|s=5.6.7.8",
	} {
		if _, err := ParseFilter(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestListFileWithFilters(t *testing.T) {
	p := filepath.Join(t.TempDir(), "allow.list")
	os.WriteFile(p, []byte("1.2.3.4 # plain\ntcp|in|d=22|s=5.6.7.8 # ssh only\n"), 0o600)
	es, fs, err := LoadAll(p)
	if err != nil || len(es) != 1 || len(fs) != 1 || fs[0].Comment != "ssh only" {
		t.Fatalf("%v %v %v", es, fs, err)
	}
	f, _ := ParseFilter("d=22|s=5.6.7.8") // same filter, other spelling
	if added, _ := AppendFilter(p, f, "dup"); added {
		t.Fatal("duplicate filter added")
	}
	g, _ := ParseFilter("tcp|in|d=443|s=5.6.7.8")
	AppendFilter(p, g, "web")
	if n, _ := RemoveFilter(p, f); n != 1 {
		t.Fatal("filter not removed")
	}
	if n, _ := Remove(p, netip.MustParsePrefix("1.2.3.4/32")); n != 1 {
		t.Fatal("plain entry not removed")
	}
	data, _ := os.ReadFile(p)
	if strings.TrimSpace(string(data)) != "tcp|in|d=443|s=5.6.7.8 # web" {
		t.Fatalf("file now: %q", data)
	}
	os.WriteFile(p, []byte("tcp|in|d=22\n"), 0o600)
	if _, _, err := LoadAll(p); err == nil || !strings.Contains(err.Error(), ":1:") {
		t.Fatalf("invalid filter must fail with line number: %v", err)
	}
}
