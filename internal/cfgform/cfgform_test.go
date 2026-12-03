package cfgform

import (
	"os"
	"strings"
	"testing"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/toml"
)

func sample(t *testing.T) string {
	b, err := os.ReadFile("../../etc/mdshield.toml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func find(f *Form, name string) *Field {
	for si := range f.Sections {
		for gi := range f.Sections[si].Groups {
			for fi := range f.Sections[si].Groups[gi].Fields {
				if fl := &f.Sections[si].Groups[gi].Fields[fi]; fl.Name() == name {
					return fl
				}
			}
		}
	}
	return nil
}

func TestBuildShippedConfig(t *testing.T) {
	f, err := Build(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	if f.Sections[0].Name != "general" {
		t.Fatalf("first section %q", f.Sections[0].Name)
	}
	tcp := find(f, "ports.tcp_in")
	if tcp == nil || tcp.Value != "22, 80, 443" || tcp.Kind != Inline || !tcp.InFile {
		t.Fatalf("tcp_in: %+v", tcp)
	}
	if p := find(f, "integrity.paths"); p == nil || p.Kind != Lines || !strings.Contains(p.Value, "/etc/pam.d\n/etc/profile.d") {
		t.Fatalf("integrity.paths: %+v", p)
	}
	if c := find(f, "connection_tracking.ports"); c == nil || !strings.Contains(c.Note, "count only") {
		t.Fatalf("note: %+v", c)
	}
	if m := find(f, "docker.mode"); m == nil || m.Kind != Choice || len(m.Options) != 3 {
		t.Fatalf("docker.mode: %+v", m)
	}
	if c := find(f, "central.enabled"); c == nil || !c.ReadOnly {
		t.Fatalf("central: %+v", c)
	}
	// every simple setting of the struct is in the form
	for _, sf := range schema() {
		if find(f, sf.section+"."+sf.key) == nil {
			t.Errorf("missing %s.%s", sf.section, sf.key)
		}
	}
	// the help of the testing group comes from the comment above it
	g := f.Sections[0].Groups[0]
	if len(g.Fields) != 2 || !strings.Contains(g.Help[0].Text, "TESTING MODE") {
		t.Fatalf("group: %+v", g)
	}
	// example lines stay as code
	var code bool
	for _, g := range f.Sections[1].Groups {
		for _, h := range g.Help {
			if h.Code && strings.Contains(h.Text, "DirectAdmin 2222") {
				code = true
			}
		}
	}
	if !code {
		t.Fatal("port examples not kept as code")
	}
}

func TestApplyNoChange(t *testing.T) {
	text := sample(t)
	f, _ := Build(text)
	sub := map[string]string{}
	for _, s := range f.Sections {
		for _, g := range s.Groups {
			for _, fl := range g.Fields {
				sub[fl.Name()] = fl.Value
			}
		}
	}
	sub["ports.tcp_in"] = " 22,80 ,443 " // typed differently, same list
	out, changed, errs := Apply(text, sub)
	if len(errs) > 0 || len(changed) > 0 || out != text {
		t.Fatalf("changed=%v errs=%v", changed, errs)
	}
}

func TestApplyChanges(t *testing.T) {
	text := sample(t)
	out, changed, errs := Apply(text, map[string]string{
		"ports.tcp_in":                "22, 80, 443, 2083, 30000:35000",
		"general.testing":             "false",
		"ban.escalation":              "double",
		"connection_tracking.ports":   "80\n443",
		"integrity.paths":             "/usr/bin\n/etc/ssh/sshd_config",
		"process_tracking.ignore_exe": `^/opt/my\.app/`,
		"central.enabled":             "true", // read-only: ignored
	})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(changed) != 6 {
		t.Fatalf("changed %v", changed)
	}
	for _, want := range []string{
		`tcp_in = ["22", "80", "443", "2083", "30000:35000"]`,
		"testing         = false\n",
		`escalation     = "double"`,
		`ports          = ["80", "443"]        # count only`,
		`paths = ["/usr/bin", "/etc/ssh/sshd_config"]` + "\nignore = []",
		`ignore_exe   = ['^/opt/my\.app/']`,
		"# TESTING MODE", // comments stay
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	c := config.Default()
	if err := toml.Unmarshal([]byte(out), c); err != nil {
		t.Fatal(err)
	}
	if c.Central.Enabled || c.General.Testing || len(c.Integrity.Paths) != 2 || c.Process.IgnoreExe[0] != `^/opt/my\.app/` {
		t.Fatalf("decoded %+v", c)
	}
	// a second pass with the same values changes nothing
	out2, ch2, _ := Apply(out, map[string]string{"ports.tcp_in": "22, 80, 443, 2083, 30000:35000"})
	if out2 != out || len(ch2) != 0 {
		t.Fatal("not idempotent")
	}
}

func TestApplyAddsMissing(t *testing.T) {
	text := "[general]\ntesting = true\n\n[ports]\ntcp_in = [\"22\"] # ssh\n"
	out, changed, errs := Apply(text, map[string]string{
		"ports.udp_in":        "53",
		"ports.icmp_in":       "true", // default: not written
		"web.session_timeout": "1h",
	})
	if len(errs) > 0 || len(changed) != 2 {
		t.Fatalf("%v %v", changed, errs)
	}
	want := "[general]\ntesting = true\n\n[ports]\ntcp_in = [\"22\"] # ssh\nudp_in = [\"53\"]\n\n[web]\nsession_timeout = \"1h\"\n"
	if out != want {
		t.Fatalf("got\n%s", out)
	}
}

func TestApplyBadValues(t *testing.T) {
	_, _, errs := Apply(sample(t), map[string]string{"ban.perm_after": "four", "general.testing_timeout": "5 minutes"})
	if len(errs) != 2 {
		t.Fatalf("%v", errs)
	}
}

func TestAttachErrors(t *testing.T) {
	f, _ := Build(sample(t))
	f.AttachErrors([]string{"general.log_level must be debug, info, warn or error", "ports.tcp_in: bad port \"x\"", "something else"})
	if find(f, "general.log_level").Error == "" || find(f, "ports.tcp_in").Error != `bad port "x"` {
		t.Fatal("not attached")
	}
	if len(f.Errors) != 1 || f.ErrorCount() != 2 {
		t.Fatalf("%v %d", f.Errors, f.ErrorCount())
	}
}

func TestLongListWraps(t *testing.T) {
	v := strings.Repeat("/usr/local/some/long/path\n", 5)
	l := Literal(Lines, v, "")
	if !strings.HasPrefix(l, "[\n    \"/usr") || !strings.HasSuffix(l, ",\n]") {
		t.Fatal(l)
	}
	var m map[string]any
	m, err := toml.Parse([]byte("x = " + l))
	if err != nil || len(m["x"].([]any)) != 5 {
		t.Fatal(err)
	}
}

func TestPanelChoicesIncludeWebuzo(t *testing.T) {
	f, _ := Build(sample(t))
	if p := find(f, "general.panel"); p == nil || !contains(p.Options, "webuzo") {
		t.Fatalf("%+v", p)
	}
	c := config.Default()
	c.General.Panel = "webuzo"
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "general.panel") {
		t.Fatal(err)
	}
}
