package rules

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/mendark123/mdshield/internal/weblogs"
)

// UnitDirs are searched for systemd unit files.
var UnitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// ExistingUnits returns the units that are installed on this system.
// "kernel" (the kernel log) always exists.
func ExistingUnits(units []string) []string {
	var out []string
	for _, u := range units {
		if u == "kernel" {
			out = append(out, u)
			continue
		}
		name := u
		if !strings.Contains(name, ".") {
			name += ".service"
		}
		for _, d := range UnitDirs {
			if _, err := os.Stat(filepath.Join(d, name)); err == nil {
				out = append(out, u)
				break
			}
		}
	}
	return out
}

// Source is one log stream and the rules reading it.
type Source struct {
	Key   string // "file:/var/log/secure" or "journal:sshd.service"
	File  string
	Units []string
	Rules []*Rule
}

// Plan resolves which sources to follow for the detected panel. A rule uses
// every listed file that exists; only when none exist does it fall back to
// its journal units. Rules sharing a source share one follower. web are the
// websites' access logs, for rules with files = ["%WEBLOGS%"].
func Plan(rs []*Rule, panelName string, web []string) (srcs []*Source, skipped map[string]string) {
	skipped = map[string]string{}
	byKey := map[string]*Source{}
	get := func(key string, mk func() *Source) *Source {
		if s, ok := byKey[key]; ok {
			return s
		}
		s := mk()
		byKey[key] = s
		srcs = append(srcs, s)
		return s
	}
	for _, r := range rs {
		switch {
		case !r.IsEnabled():
			skipped[r.Name] = "disabled"
			continue
		case !r.AppliesTo(panelName):
			skipped[r.Name] = "not for this panel (" + strings.Join(r.Panels, ", ") + ")"
			continue
		case !r.Installed():
			skipped[r.Name] = "not installed (" + strings.Join(r.Requires, ", ") + ")"
			continue
		}
		files := r.ExistingFiles(web)
		if len(files) > 0 {
			for _, f := range files {
				s := get("file:"+f, func() *Source { return &Source{Key: "file:" + f, File: f} })
				s.Rules = append(s.Rules, r)
			}
			continue
		}
		if units := ExistingUnits(r.Journal); len(units) > 0 {
			key := "journal:" + strings.Join(units, ",")
			s := get(key, func() *Source { return &Source{Key: key, Units: units} })
			s.Rules = append(s.Rules, r)
			continue
		}
		why := "no log file found: " + strings.Join(r.Files, ", ")
		if len(r.Files) == 1 && r.Files[0] == weblogs.Macro {
			why = "no website access logs found (mdshield weblogs)"
		}
		if len(r.Journal) > 0 {
			why = "service not installed (" + strings.Join(r.Journal, ", ") + ") and " + why
		}
		skipped[r.Name] = why
	}
	return srcs, skipped
}
