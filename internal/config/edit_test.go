package config

import "testing"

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
