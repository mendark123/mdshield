package api

import "testing"

func TestSource(t *testing.T) {
	for user, want := range map[string]string{"": "web", "ana": "web:ana", "central:boss": "central:boss", "central": "central"} {
		if got := source(user); got != want {
			t.Errorf("source(%q) = %q, want %q", user, got, want)
		}
	}
	if got := tempReason("", "central:boss"); got != "by central:boss" {
		t.Errorf("empty comment: %q", got)
	}
	if got := tempReason("scanner", "central:boss"); got != "scanner (by central:boss)" {
		t.Errorf("with comment: %q", got)
	}
	if got := tempReason("x", ""); got != "x" {
		t.Errorf("cli: %q", got)
	}
}
