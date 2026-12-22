package lists

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReplace(t *testing.T) {
	p := filepath.Join(t.TempDir(), "allow.list")
	const text = "# header\n1.2.3.4 # office\n\ntcp|in|d=22|s=5.6.7.8 # ssh\n9.9.9.9"
	write := func() { os.WriteFile(p, []byte(text), 0o600) }
	for _, c := range []struct{ old, new, comment, want string }{
		{"1.2.3.4", "tcp|in|d=443,22|s=1.2.3.4", "office", "# header\ntcp|in|d=22,443|s=1.2.3.4 # office\n\ntcp|in|d=22|s=5.6.7.8 # ssh\n9.9.9.9"},
		{"d=22|s=5.6.7.8", "tcp|in|d=22,8000_8010|s=5.6.7.8", "a\nb", "# header\n1.2.3.4 # office\n\ntcp|in|d=22,8000_8010|s=5.6.7.8 # a b\n9.9.9.9"},
		{"9.9.9.9", "9.9.9.0/24", "", "# header\n1.2.3.4 # office\n\ntcp|in|d=22|s=5.6.7.8 # ssh\n9.9.9.0/24\n"},
		{"1.2.3.4", "1.2.3.4", "new note", "# header\n1.2.3.4 # new note\n\ntcp|in|d=22|s=5.6.7.8 # ssh\n9.9.9.9"},
	} {
		write()
		prev, err := Replace(p, c.old, c.new, c.comment)
		got, _ := os.ReadFile(p)
		if err != nil || string(got) != c.want || string(prev) != text {
			t.Errorf("%s -> %s: %v\n%q\nwant\n%q", c.old, c.new, err, got, c.want)
		}
	}
	write()
	if _, err := Replace(p, "8.8.8.8", "8.8.4.4", ""); !errors.Is(err, ErrNotListed) {
		t.Errorf("missing entry: %v", err)
	}
	if _, err := Replace(p, "1.2.3.4", "9.9.9.9", ""); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := Replace(p, "1.2.3.4", "tcp|in|d=0|s=1.2.3.4", ""); err == nil {
		t.Error("bad filter accepted")
	}
	if got, _ := os.ReadFile(p); string(got) != text {
		t.Errorf("a refused change altered the file: %q", got)
	}
}
