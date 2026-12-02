package config

import (
	"regexp"
	"strings"
)

// SetKeys sets keys in a [section] of a TOML document, keeping comments and
// everything else as written. values must already be TOML literals
// (`true`, `"text"`). A commented-out line ("# key = ...") in the section is
// replaced; missing keys are added after the header; a missing section is
// appended.
func SetKeys(text, section string, values [][2]string) string {
	lines := strings.Split(text, "\n")
	header := regexp.MustCompile(`^\s*\[` + regexp.QuoteMeta(section) + `\]\s*(#.*)?$`)
	start := -1
	for i, l := range lines {
		if header.MatchString(l) {
			start = i
			break
		}
	}
	if start < 0 {
		var b strings.Builder
		b.WriteString(strings.TrimRight(text, "\n"))
		b.WriteString("\n\n[" + section + "]\n")
		for _, kv := range values {
			b.WriteString(kv[0] + " = " + kv[1] + "\n")
		}
		return b.String()
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if t := strings.TrimSpace(lines[i]); strings.HasPrefix(t, "[") {
			end = i
			break
		}
	}
	var missing []string
	for _, kv := range values {
		re := regexp.MustCompile(`^\s*#?\s*` + regexp.QuoteMeta(kv[0]) + `\s*=`)
		found := false
		for i := start + 1; i < end; i++ {
			if re.MatchString(lines[i]) {
				lines[i] = kv[0] + " = " + kv[1]
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, kv[0]+" = "+kv[1])
		}
	}
	if len(missing) > 0 {
		out := append([]string{}, lines[:start+1]...)
		out = append(out, missing...)
		lines = append(out, lines[start+1:]...)
	}
	return strings.Join(lines, "\n")
}
