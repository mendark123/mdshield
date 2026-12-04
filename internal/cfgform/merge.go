package cfgform

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/mendark123/mdshield/internal/toml"
)

// Merge adds to a configuration file the settings that a newer default
// file has and it lacks, each with its explanation, next to the setting
// that comes before it in the default file. Whole sections the file lacks
// are added at the end. Nothing already in the file is changed: a value
// that is set, or a setting commented out on purpose ("# key = ..."),
// stays as it is. It returns the new text and the added settings.
func Merge(current, defaults string) (string, []string, error) {
	curVals, err := toml.Parse([]byte(current))
	if err != nil {
		return current, nil, fmt.Errorf("the configuration cannot be read: %w", err)
	}
	if _, err := toml.Parse([]byte(defaults)); err != nil {
		return current, nil, fmt.Errorf("the default configuration cannot be read: %w", err)
	}
	cur, def := scanText(current), scanText(defaults)

	have := map[string]bool{}
	end := map[string]int{} // section -> end of the setting, by full name
	for _, e := range cur.entries {
		have[e.section+"."+e.key] = true
		end[e.section+"."+e.key] = e.lineEnd
	}
	headerEnd := map[string]int{}
	for _, s := range cur.sections {
		if _, ok := headerEnd[s.name]; !ok {
			headerEnd[s.name] = headerLineEnd(current, s.name)
		}
	}
	for name := range commentedKeys(current) {
		have[name] = true
	}

	type insert struct {
		at   int
		text string
		seq  int
	}
	var ins []insert
	var added []string
	var tail strings.Builder
	prev := map[string]string{} // section -> previous setting in the default
	newSections := map[string]bool{}
	for i, e := range def.entries {
		name := e.section + "." + e.key
		block := blockText(defaults, e)
		p := prev[e.section]
		prev[e.section] = name
		if have[name] {
			continue
		}
		if _, ok := headerEnd[e.section]; !ok {
			// the whole section is new
			if !newSections[e.section] {
				newSections[e.section] = true
				for _, s := range def.sections {
					if s.name == e.section {
						tail.WriteString("\n")
						for _, c := range s.intro {
							tail.WriteString(c + "\n")
						}
						tail.WriteString("[" + e.section + "]\n")
						break
					}
				}
				tail.WriteString(strings.TrimLeft(block, "\n") + "\n")
			} else {
				tail.WriteString(strings.TrimPrefix(block, "\n") + "\n")
			}
			added = append(added, name)
			continue
		}
		// after the setting that precedes it in the default file, if the
		// file has it; otherwise right after the section header
		at, after := headerEnd[e.section], false
		for q := p; q != ""; q = previousIn(def.entries, q) {
			if pos, ok := end[q]; ok {
				at, after = pos, true
				break
			}
		}
		text := block
		if !after {
			text = strings.TrimLeft(block, "\n") + "\n"
		} else {
			text = strings.TrimSuffix(text, "\n")
		}
		ins = append(ins, insert{at, text, i})
		added = append(added, name)
		// a following new setting goes after this one
		end[name] = at
	}
	// several insertions at the same place keep the default file's order
	sort.SliceStable(ins, func(a, b int) bool {
		if ins[a].at != ins[b].at {
			return ins[a].at > ins[b].at
		}
		return ins[a].seq > ins[b].seq
	})
	out := current
	for _, x := range ins {
		out = out[:x.at] + x.text + out[x.at:]
	}
	if tail.Len() > 0 {
		if !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += tail.String()
	}
	if len(added) == 0 {
		return current, nil, nil
	}
	// the result must read, and every value already set must be unchanged
	newVals, err := toml.Parse([]byte(out))
	if err != nil {
		return current, nil, fmt.Errorf("merging produced an unreadable file (nothing changed): %w", err)
	}
	for sec, v := range curVals {
		if fmt.Sprint(newVals[sec]) != fmt.Sprint(v) && !sameKeys(v, newVals[sec]) {
			return current, nil, fmt.Errorf("merging would change [%s] (nothing changed)", sec)
		}
	}
	return out, added, nil
}

// sameKeys reports whether every key of a (a table) has the same value in b.
func sameKeys(a, b any) bool {
	ta, ok1 := a.(map[string]any)
	tb, ok2 := b.(map[string]any)
	if !ok1 || !ok2 {
		return false
	}
	for k, v := range ta {
		if fmt.Sprint(tb[k]) != fmt.Sprint(v) {
			return false
		}
	}
	return true
}

func previousIn(es []entry, name string) string {
	for i, e := range es {
		if e.section+"."+e.key == name {
			for j := i - 1; j >= 0; j-- {
				if es[j].section == e.section {
					return es[j].section + "." + es[j].key
				}
			}
			return ""
		}
	}
	return ""
}

// blockText is the setting with the comment above it, starting with the
// newline that ends the previous line; a blank line comes first when the
// default file has one.
func blockText(text string, e entry) string {
	var b strings.Builder
	if e.groupStart {
		b.WriteString("\n")
	}
	b.WriteString("\n")
	for _, c := range e.help {
		b.WriteString(c + "\n")
	}
	b.WriteString(text[e.lineStart:e.lineEnd])
	return b.String()
}

func headerLineEnd(text, section string) int {
	re := regexp.MustCompile(`(?m)^[ \t]*\[` + regexp.QuoteMeta(section) + `\][^\n]*\n?`)
	loc := re.FindStringIndex(text)
	if loc == nil {
		return len(text)
	}
	return loc[1]
}

var commentedKey = regexp.MustCompile(`^#\s*([A-Za-z0-9_]+)\s*=`)

// commentedKeys finds settings commented out in a section ("# key = x").
func commentedKeys(text string) map[string]bool {
	out := map[string]bool{}
	section := ""
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "[["):
			section = ""
		case strings.HasPrefix(t, "["):
			section = strings.Trim(strings.SplitN(t, "#", 2)[0], "[] \t")
		case section != "":
			if m := commentedKey.FindStringSubmatch(t); m != nil && !strings.HasPrefix(t, "#  ") {
				out[section+"."+m[1]] = true
			}
		}
	}
	return out
}
