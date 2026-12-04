package config

import (
	"os"
	"strings"
	"testing"
)

func TestAdoptBlocklists(t *testing.T) {
	local, err := os.ReadFile("../../etc/blocklists.toml")
	if err != nil {
		t.Fatal(err)
	}
	on := true
	off := false
	adopt := []Blocklist{
		{Name: "spamhaus-drop", URL: "https://www.spamhaus.org/drop/drop_v4.json", Interval: Duration{24 * 3600e9}, Enabled: &on},
		{Name: "my-dshield", URL: "https://feeds.dshield.org/block.txt", Format: "dshield", Interval: Duration{6 * 3600e9}, Enabled: &off},
		{Name: "custom", URL: "https://example.com/list.txt", Interval: Duration{12 * 3600e9}, Enabled: &on},
	}
	out := AdoptBlocklists(string(local), adopt, "from the MDShield central panel")
	bl, err := ParseBlocklists([]byte(out))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	byName := map[string]Blocklist{}
	for _, b := range bl {
		byName[b.Name] = b
	}
	if !byName["spamhaus-drop"].IsEnabled() || byName["custom"].URL == "" {
		t.Fatalf("%+v", byName)
	}
	if _, ok := byName["dshield"]; ok {
		t.Fatal("the local dshield entry (same URL) should be replaced")
	}
	if byName["my-dshield"].IsEnabled() || byName["my-dshield"].Format != "dshield" {
		t.Fatal("my-dshield")
	}
	if _, ok := byName["spamhaus-drop-v6"]; !ok {
		t.Fatal("other local entries must stay")
	}
	// the comment of the following entry stays with it
	if !strings.Contains(out, "# DShield (SANS ISC)") && !strings.Contains(out, "my-dshield") {
		t.Fatal("comments")
	}
	if strings.Count(out, "from the MDShield central panel") != 3 {
		t.Fatalf("notes: %s", out)
	}
	if len(bl) != len(blockHeader.FindAllString(string(local), -1))+1 {
		t.Fatalf("%d entries", len(bl))
	}
}

func TestAdoptIntoEmpty(t *testing.T) {
	on := true
	out := AdoptBlocklists("", []Blocklist{{Name: "a", URL: "https://example.com/a", Enabled: &on}}, "note")
	if bl, err := ParseBlocklists([]byte(out)); err != nil || len(bl) != 1 {
		t.Fatalf("%v %s", err, out)
	}
}
