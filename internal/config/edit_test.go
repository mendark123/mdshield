package config

import (
	"testing"
	"time"
)

func TestSetKeys(t *testing.T) {
	in := "[web]\nenabled = false\n\n[central]\n# The panel address\n# enabled = false\nurl = \"\"\n\n[paths]\nx = 1\n"
	got := SetKeys(in, "central", [][2]string{{"enabled", "true"}, {"url", `"https://p:8445"`}, {"read_only", "true"}})
	want := "[web]\nenabled = false\n\n[central]\nread_only = true\n# The panel address\nenabled = true\nurl = \"https://p:8445\"\n\n[paths]\nx = 1\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	got = SetKeys("[web]\nenabled = false\n", "central", [][2]string{{"enabled", "true"}})
	if got != "[web]\nenabled = false\n\n[central]\nenabled = true\n" {
		t.Errorf("append: %q", got)
	}
}

func TestBanDuration(t *testing.T) {
	h := time.Hour
	b := Ban{Escalation: "double", EscalateAfter: 1, EscalationCap: Duration{24 * h}}
	for i, want := range []time.Duration{4 * h, 8 * h, 16 * h, 24 * h, 24 * h} {
		if got := b.BanDuration(4*h, i+1); got != want {
			t.Errorf("ban %d: %s, want %s", i+1, got, want)
		}
	}
	b.EscalateAfter = 3
	if b.BanDuration(4*h, 3) != 4*h || b.BanDuration(4*h, 4) != 8*h {
		t.Error("escalate_after not honored")
	}
	b.EscalationCap = Duration{h} // a cap below the rule's own ban never shortens it
	if b.BanDuration(4*h, 9) != 4*h {
		t.Error("cap shortened the base ban")
	}
	if (Ban{Escalation: "none"}).BanDuration(4*h, 9) != 4*h {
		t.Error("none escalated")
	}
}
