package toml

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseBasics(t *testing.T) {
	doc := `
# comment
title = "mdshield" # trailing
n = 1_000
hex = 0xff
f = 1.5
on = true
regex = 'Failed password for .* from (\S+)'
ports = [
  "22", 80,   # mixed
  "1000:2000",
]
inline = { a = 1, b = "x" }
a.b.c = "dotted"

[general]
testing = false

[[rule]]
name = "one"
[rule.extra]
k = 1

[[rule]]
name = "two"
[rule.extra]
k = 2

multi = """
line1 \
  continued"""
`
	m, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if m["n"].(int64) != 1000 || m["hex"].(int64) != 255 || m["f"].(float64) != 1.5 || m["on"] != true {
		t.Fatalf("scalars wrong: %#v", m)
	}
	if m["regex"] != `Failed password for .* from (\S+)` {
		t.Fatalf("literal string wrong: %q", m["regex"])
	}
	if !reflect.DeepEqual(m["ports"], []any{"22", int64(80), "1000:2000"}) {
		t.Fatalf("array wrong: %#v", m["ports"])
	}
	if m["a"].(map[string]any)["b"].(map[string]any)["c"] != "dotted" {
		t.Fatal("dotted key wrong")
	}
	rules := m["rule"].([]any)
	if len(rules) != 2 || rules[1].(map[string]any)["extra"].(map[string]any)["k"].(int64) != 2 {
		t.Fatalf("array of tables wrong: %#v", rules)
	}
	if got := rules[1].(map[string]any)["extra"].(map[string]any)["multi"]; got != "line1 continued" {
		t.Fatalf("multiline wrong: %q", got)
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"dup":          "a = 1\na = 2",
		"table twice":  "[a]\n[a]",
		"bad escape":   `r = "\d+"`,
		"unquoted":     "a = hello",
		"date":         "d = 2024-01-01",
		"unterminated": `a = "x`,
		"garbage":      "a = 1 b",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	_, err := Parse([]byte("a = 1\n\nb = \"\\d\""))
	if err == nil || !strings.Contains(err.Error(), "line 3") || !strings.Contains(err.Error(), "single quotes") {
		t.Errorf("want helpful error on line 3, got %v", err)
	}
}

type dur struct{ time.Duration }

func (d *dur) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	d.Duration = v
	return err
}

type sub struct {
	Port  int    `toml:"port"`
	Proto string `toml:"proto"`
}

type cfg struct {
	Name    string            `toml:"name"`
	Ports   []string          `toml:"ports"`
	Enabled *bool             `toml:"enabled"`
	Wait    dur               `toml:"wait"`
	Subs    []sub             `toml:"sub"`
	Inner   struct{ X bool }  `toml:"inner"`
	Map     map[string]string `toml:"map"`
	Keep    string            `toml:"keep"`
}

func TestDecode(t *testing.T) {
	c := cfg{Keep: "default"}
	err := Unmarshal([]byte(`
name = "x"
ports = [22, "80"]
enabled = false
wait = "90s"
[[sub]]
port = 22
proto = "tcp"
[inner]
x = true
[map]
k = "v"
`), &c)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "x" || !reflect.DeepEqual(c.Ports, []string{"22", "80"}) || c.Enabled == nil || *c.Enabled ||
		c.Wait.Duration != 90*time.Second || len(c.Subs) != 1 || c.Subs[0].Port != 22 || !c.Inner.X ||
		c.Map["k"] != "v" || c.Keep != "default" {
		t.Fatalf("decoded wrong: %+v", c)
	}
	if err := Unmarshal([]byte("nmae = \"typo\""), &c); err == nil || !strings.Contains(err.Error(), `unknown setting "nmae"`) {
		t.Fatalf("expected unknown key error, got %v", err)
	}
	if err := Unmarshal([]byte("[[sub]]\nport = \"x\""), &c); err == nil || !strings.Contains(err.Error(), "sub[0].port") {
		t.Fatalf("expected typed error with path, got %v", err)
	}
}
