package history

import (
	"strings"
	"testing"
)

func TestStore(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	if ok, err := s.Record("config", "a = 1\n", "server", "first"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, _ := s.Record("config", "a = 1\n", "web:ana", ""); ok {
		t.Error("identical version stored twice")
	}
	s.Record("config", "a = 2\n", "central:boss", "")
	vs, _ := s.List("config")
	if len(vs) != 2 || vs[0].User != "central:boss" || vs[1].Note != "first" {
		t.Fatalf("versions: %+v", vs)
	}
	v, text, err := s.Get("config", vs[1].ID)
	if err != nil || text != "a = 1\n" || v.User != "server" {
		t.Errorf("get: %v %q %+v", err, text, v)
	}
	for _, bad := range []string{"../x", "rules/../../etc", "rules/A.toml", "x"} {
		if _, err := s.Record(bad, "", "", ""); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
	if _, _, err := s.Get("config", "../../etc/passwd"); err == nil {
		t.Error("bad id accepted")
	}
	s.Record("rules/custom.toml", "x", "server", "")
	if vs, _ := s.List("rules/custom.toml"); len(vs) != 1 {
		t.Error("rule file history")
	}
	for i := 0; i < Keep+5; i++ {
		s.Record("blocklists", strings.Repeat("x", i), "server", "")
	}
	if vs, _ := s.List("blocklists"); len(vs) != Keep {
		t.Errorf("kept %d versions", len(vs))
	}
}

func TestDiff(t *testing.T) {
	old := "a\nb\nc\nd\ne\nf\ng\nh\n"
	new := "a\nb\nC\nd\ne\nf\ng\nh\ni\n"
	got := Diff(old, new, 1)
	var b strings.Builder
	for _, l := range got {
		if l.Gap {
			b.WriteString("...\n")
			continue
		}
		b.WriteByte(l.Kind)
		b.WriteString(l.Text + "\n")
	}
	want := " b\n-c\n+C\n d\n...\n h\n+i\n"
	if b.String() != want {
		t.Errorf("diff:\n%s\nwant:\n%s", b.String(), want)
	}
	if Diff("same\n", "same", 3) != nil {
		t.Error("identical texts gave a diff")
	}
}
