package config

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// TOML writes the blocklist as a [[blocklist]] entry.
func (b Blocklist) TOML() string {
	var s strings.Builder
	fmt.Fprintf(&s, "[[blocklist]]\nname     = %s\nurl      = %s\n", strconv.Quote(b.Name), strconv.Quote(b.URL))
	if b.Format != "" && b.Format != "auto" {
		fmt.Fprintf(&s, "format   = %s\n", strconv.Quote(b.Format))
	}
	if b.Interval.Duration > 0 {
		fmt.Fprintf(&s, "interval = %s\n", strconv.Quote(b.Interval.String()))
	}
	if b.MaxEntries > 0 && b.MaxEntries != 200000 {
		fmt.Fprintf(&s, "max_entries = %d\n", b.MaxEntries)
	}
	fmt.Fprintf(&s, "enabled  = %t\n", b.IsEnabled())
	return s.String()
}

var (
	blockHeader = regexp.MustCompile(`(?m)^[ \t]*\[\[blocklist\]\][ \t]*(#.*)?$`)
	blockName   = regexp.MustCompile(`(?m)^[ \t]*name[ \t]*=[ \t]*["']([^"']*)["']`)
	blockURL    = regexp.MustCompile(`(?m)^[ \t]*url[ \t]*=[ \t]*["']([^"']*)["']`)
)

// AdoptBlocklists writes blocklists into the text of a blocklists.toml
// file: an entry with the same name or URL is replaced in place, others
// are added at the end, each under the note. Used when a server leaves the
// central panel, so the panel's lists stay on it.
func AdoptBlocklists(local string, adopt []Blocklist, note string) string {
	type block struct{ start, end int }
	var blocks []block
	locs := blockHeader.FindAllStringIndex(local, -1)
	for i, l := range locs {
		end := len(local)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		// comment and blank lines right above the next entry belong to it
		body := local[l[0]:end]
		lines := strings.SplitAfter(body, "\n")
		cut := len(lines)
		for cut > 1 {
			t := strings.TrimSpace(lines[cut-1])
			if t == "" || strings.HasPrefix(t, "#") {
				cut--
				continue
			}
			break
		}
		blocks = append(blocks, block{l[0], l[0] + len(strings.Join(lines[:cut], ""))})
	}
	type edit struct {
		start, end int
		text       string
	}
	var edits []edit
	var tail []string
	for _, b := range adopt {
		entry := "# " + note + "\n" + b.TOML()
		done := false
		for _, bl := range blocks {
			body := local[bl.start:bl.end]
			n, u := blockName.FindStringSubmatch(body), blockURL.FindStringSubmatch(body)
			if (n != nil && n[1] == b.Name) || (u != nil && u[1] == b.URL) {
				text := entry
				if !strings.HasSuffix(body, "\n") {
					text = strings.TrimSuffix(text, "\n")
				}
				edits = append(edits, edit{bl.start, bl.end, text})
				done = true
				break
			}
		}
		if !done {
			tail = append(tail, entry)
		}
	}
	// later edits first, so earlier offsets stay valid
	for i := 0; i < len(edits); i++ {
		for j := i + 1; j < len(edits); j++ {
			if edits[j].start > edits[i].start {
				edits[i], edits[j] = edits[j], edits[i]
			}
		}
	}
	out := local
	last := -1
	for _, e := range edits {
		if e.start == last { // two panel lists matched one local entry
			continue
		}
		out = out[:e.start] + e.text + out[e.end:]
		last = e.start
	}
	if len(tail) > 0 {
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += "\n" + strings.Join(tail, "\n")
	}
	return out
}
