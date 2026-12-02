package main

import (
	"reflect"
	"testing"
)

func TestRewriteAliases(t *testing.T) {
	cases := map[string][2][]string{
		"restart":        {{"-r"}, {"restart"}},
		"with config":    {{"-c", "/x.toml", "-d", "1.2.3.4"}, {"-c", "/x.toml", "deny", "1.2.3.4"}},
		"force after":    {{"deny", "1.2.3.4", "-f"}, {"deny", "1.2.3.4", "-f"}},
		"temp remove":    {{"-tr", "1.2.3.4"}, {"remove-temp", "1.2.3.4"}},
		"plain command":  {{"status"}, {"status"}},
		"unknown option": {{"-z"}, {"-z"}},
	}
	for name, c := range cases {
		if got := rewriteAliases(c[0]); !reflect.DeepEqual(got, c[1]) {
			t.Errorf("%s: got %v want %v", name, got, c[1])
		}
	}
}
