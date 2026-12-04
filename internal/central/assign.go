package central

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/config"
)

// Target says where something from the panel applies: every server, the
// servers of one group, or one server.
type Target struct {
	Group string `json:"group,omitempty"` // "" = all groups
	Node  string `json:"node,omitempty"`  // one server (the group is then ignored)
}

// Matches reports whether the target covers the server.
func (t Target) Matches(n Node) bool {
	if t.Node != "" {
		return t.Node == n.ID
	}
	return t.Group == "" || t.Group == n.Group
}

// Assign is where an item applies: any of the targets, minus the excluded
// servers. An excluded server is told explicitly that the item is off, so
// a local copy of it (a blocklist of the same name) is off there too.
type Assign struct {
	Targets []Target `json:"targets"`
	Exclude []string `json:"exclude,omitempty"` // server ids
}

// For reports how the item applies to a server: "on", "excluded" (sent,
// turned off) or "" (not sent: the server decides itself).
func (a Assign) For(n Node) string {
	hit := false
	for _, t := range a.Targets {
		if t.Matches(n) {
			hit = true
			break
		}
	}
	switch {
	case !hit:
		return ""
	case slices.Contains(a.Exclude, n.ID):
		return "excluded"
	}
	return "on"
}

// normalize drops duplicate targets and keeps one-server targets free of a
// group (a server can move between groups).
func (a *Assign) normalize() {
	var ts []Target
	for _, t := range a.Targets {
		if t.Node != "" {
			t.Group = ""
		}
		if !slices.Contains(ts, t) {
			ts = append(ts, t)
		}
	}
	a.Targets = ts
	slices.Sort(a.Exclude)
	a.Exclude = slices.Compact(a.Exclude)
}

// SharedBlocklist is a blocklist managed in the panel. Servers download it
// themselves; the panel only sends its definition.
type SharedBlocklist struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	URL        string `json:"url"`
	Format     string `json:"format,omitempty"`
	Interval   string `json:"interval"`
	MaxEntries int    `json:"max_entries,omitempty"`
	// Source: "panel" (the panel downloads it once and hands it out; the
	// default) or "direct" (every server downloads it).
	Source  string    `json:"source,omitempty"`
	Enabled bool      `json:"enabled"`
	Comment string    `json:"comment,omitempty"`
	Assign  Assign    `json:"assign"`
	By      string    `json:"by"`
	Changed time.Time `json:"changed"`
}

// check validates the definition like a [[blocklist]] of blocklists.toml.
func (b *SharedBlocklist) check() error {
	b.Name = strings.TrimSpace(b.Name)
	b.URL = strings.TrimSpace(b.URL)
	b.Comment = strings.Join(strings.Fields(strings.ReplaceAll(b.Comment, "#", "")), " ")
	if len(b.Comment) > 200 {
		b.Comment = b.Comment[:200]
	}
	if b.Format == "" {
		b.Format = "auto"
	}
	if b.Interval == "" {
		b.Interval = "24h"
	}
	if b.Source == "" {
		b.Source = "panel"
	}
	if b.Source != "panel" && b.Source != "direct" {
		return errors.New("source must be panel or direct")
	}
	if _, err := config.ParseBlocklists([]byte(b.toml(true))); err != nil {
		return err
	}
	b.Assign.normalize()
	return nil
}

// toml writes the definition as a [[blocklist]] entry.
func (b SharedBlocklist) toml(enabled bool) string {
	var s strings.Builder
	if b.Comment != "" {
		fmt.Fprintf(&s, "# %s\n", b.Comment)
	}
	fmt.Fprintf(&s, "[[blocklist]]\nname     = %s\nurl      = %s\n", strconv.Quote(b.Name), strconv.Quote(b.URL))
	if b.Format != "" && b.Format != "auto" {
		fmt.Fprintf(&s, "format   = %s\n", strconv.Quote(b.Format))
	}
	fmt.Fprintf(&s, "interval = %s\n", strconv.Quote(b.Interval))
	if b.MaxEntries > 0 {
		fmt.Fprintf(&s, "max_entries = %d\n", b.MaxEntries)
	}
	src := b.Source
	if src == "" {
		src = "panel"
	}
	fmt.Fprintf(&s, "source   = %q\n", src)
	fmt.Fprintf(&s, "enabled  = %t\n", enabled)
	return s.String()
}

// SharedBlocklists returns the panel's blocklists, by name.
func (s *Store) SharedBlocklists() []SharedBlocklist {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.blocklists)
	slices.SortFunc(out, func(a, b SharedBlocklist) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// SharedBlocklist returns one blocklist.
func (s *Store) SharedBlocklist(id string) (SharedBlocklist, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.blocklists {
		if b.ID == id {
			return b, true
		}
	}
	return SharedBlocklist{}, false
}

// SaveBlocklist adds a blocklist (empty ID) or replaces one.
func (s *Store) SaveBlocklist(b SharedBlocklist) (SharedBlocklist, error) {
	if err := b.check(); err != nil {
		return b, err
	}
	if err := s.checkAssign(b.Assign); err != nil {
		return b, err
	}
	b.Changed = time.Now()
	s.mu.Lock()
	for _, x := range s.blocklists {
		if x.ID != b.ID && x.Name == b.Name {
			s.mu.Unlock()
			return b, fmt.Errorf("a blocklist named %s already exists", b.Name)
		}
		if x.ID != b.ID && x.URL == b.URL {
			s.mu.Unlock()
			return b, fmt.Errorf("the blocklist %s already downloads %s", x.Name, b.URL)
		}
	}
	if b.ID == "" {
		id := make([]byte, 8)
		rand.Read(id)
		b.ID = hex.EncodeToString(id)
		s.blocklists = append(s.blocklists, b)
	} else {
		i := slices.IndexFunc(s.blocklists, func(x SharedBlocklist) bool { return x.ID == b.ID })
		if i < 0 {
			s.mu.Unlock()
			return b, errors.New("no such blocklist")
		}
		s.blocklists[i] = b
	}
	s.touch()
	s.mu.Unlock()
	return b, s.Save()
}

// DeleteBlocklist removes a blocklist from the panel (and from the servers).
func (s *Store) DeleteBlocklist(id string) (SharedBlocklist, error) {
	s.mu.Lock()
	i := slices.IndexFunc(s.blocklists, func(x SharedBlocklist) bool { return x.ID == id })
	if i < 0 {
		s.mu.Unlock()
		return SharedBlocklist{}, errors.New("no such blocklist")
	}
	b := s.blocklists[i]
	s.blocklists = slices.Delete(s.blocklists, i, i+1)
	s.touch()
	s.mu.Unlock()
	return b, s.Save()
}

// checkAssign refuses unknown groups and servers.
func (s *Store) checkAssign(a Assign) error {
	for _, t := range a.Targets {
		if t.Node != "" {
			if _, ok := s.Node(t.Node); !ok {
				return errors.New("that server is no longer in the panel")
			}
		} else if t.Group != "" {
			if _, ok := s.Group(t.Group); !ok {
				return fmt.Errorf("no group %q", t.Group)
			}
		}
	}
	return nil
}

// forgetAssigned drops a server or a group from every assignment (called
// with s.mu held, when one is removed).
func (s *Store) forgetAssigned(node, group string) {
	for i := range s.blocklists {
		a := &s.blocklists[i].Assign
		a.Targets = slices.DeleteFunc(a.Targets, func(t Target) bool {
			return (node != "" && t.Node == node) || (group != "" && t.Node == "" && t.Group == group)
		})
		if node != "" {
			a.Exclude = slices.DeleteFunc(a.Exclude, func(id string) bool { return id == node })
		}
	}
}

// Bundle is what the panel manages on one server besides the allow and
// deny lists: today its blocklists. An empty Version means nothing.
type Bundle struct {
	Version    string `json:"version"`
	Blocklists string `json:"blocklists"` // blocklists.toml format
}

// BundleFor renders what applies to a server.
func (s *Store) BundleFor(n Node) Bundle {
	var b strings.Builder
	for _, x := range s.SharedBlocklists() {
		on := x.Assign.For(n)
		if on == "" {
			continue
		}
		b.WriteString("\n" + x.toml(on == "on" && x.Enabled))
	}
	if b.Len() == 0 {
		return Bundle{}
	}
	text := "# Blocklists from the MDShield central panel. Do not edit: the panel\n" +
		"# replaces this file. Change them in the panel, under Blocklists. A list\n" +
		"# here replaces a list of the same name or URL in /etc/mdshield/blocklists.toml.\n" + b.String()
	sum := sha256.Sum256([]byte(text))
	return Bundle{Version: hex.EncodeToString(sum[:8]), Blocklists: text}
}
