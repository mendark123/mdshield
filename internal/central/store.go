package central

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/lists"
)

// Node is one enrolled server.
type Node struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Group       string              `json:"group"`
	CertFP      string              `json:"cert_fp"`
	Enrolled    time.Time           `json:"enrolled"`
	LastSeen    time.Time           `json:"last_seen"`
	Addr        string              `json:"addr"`
	Hostname    string              `json:"hostname"`
	Version     string              `json:"version"`
	Policy      Policy              `json:"policy"`
	Shared      string              `json:"shared_version,omitempty"`
	Bundle      string              `json:"bundle_version,omitempty"`
	BundleOK    bool                `json:"bundle_ok,omitempty"`
	BundleError string              `json:"bundle_error,omitempty"`
	Boot        int64               `json:"boot"`
	LastSeq     uint64              `json:"last_seq"`
	Status      *api.StatusResponse `json:"status,omitempty"`
}

// Online reports whether the server synced recently.
func (n Node) Online() bool { return time.Since(n.LastSeen) < OfflineTime }

// SharedEntry is an address (or filter) on the shared allow or deny list of
// all servers, or of one group.
type SharedEntry struct {
	ID      string    `json:"id"`
	List    string    `json:"list"`              // "allow" or "deny"
	IP      string    `json:"ip"`                // address, network or filter
	Scope   string    `json:"scope"`             // "" = all servers, else a group name
	Exclude []string  `json:"exclude,omitempty"` // server ids it does not go to
	Comment string    `json:"comment,omitempty"`
	By      string    `json:"by"`
	Added   time.Time `json:"added"`
}

// AppliesTo says whether the entry goes to the server n: its scope covers
// n's group and n is not excluded.
func (x SharedEntry) AppliesTo(n Node) bool {
	if x.Scope != "" && x.Scope != n.Group {
		return false
	}
	for _, id := range x.Exclude {
		if id == n.ID {
			return false
		}
	}
	return true
}

// Group is a set of servers that can share bans and receive actions together.
type Group struct {
	Name      string `json:"name"`
	ShareBans bool   `json:"share_bans"`
}

// FleetEvent is a server event (or a panel event when Node is empty).
type FleetEvent struct {
	Node string `json:"node"`
	api.Event
}

// Token is a one-time enrollment token. Only its hash is stored.
type Token struct {
	Hash    string    `json:"hash"`
	Hint    string    `json:"hint"` // first characters, to tell tokens apart
	Name    string    `json:"name,omitempty"`
	Group   string    `json:"group"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	By      string    `json:"by"`
}

const (
	DefaultGroup = "default"
	maxEvents    = 5000
)

// Store keeps the panel's data in dir.
type Store struct {
	dir string

	mu         sync.Mutex
	nodes      map[string]*Node
	groups     map[string]*Group
	shared     []SharedEntry
	blocklists []SharedBlocklist
	events     []FleetEvent // oldest first
	dirty      bool
}

type stateFile struct {
	Nodes      []*Node           `json:"nodes"`
	Groups     []*Group          `json:"groups"`
	Shared     []SharedEntry     `json:"shared,omitempty"`
	Blocklists []SharedBlocklist `json:"blocklists,omitempty"`
}

// OpenStore loads the data directory (created if needed).
func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, nodes: map[string]*Node{}, groups: map[string]*Group{}}
	var st stateFile
	if err := readJSON(filepath.Join(dir, "state.json"), &st); err != nil {
		return nil, err
	}
	for _, n := range st.Nodes {
		s.nodes[n.ID] = n
	}
	for _, g := range st.Groups {
		s.groups[g.Name] = g
	}
	s.shared = st.Shared
	s.blocklists = st.Blocklists
	if s.groups[DefaultGroup] == nil {
		s.groups[DefaultGroup] = &Group{Name: DefaultGroup}
	}
	if err := readJSON(filepath.Join(dir, "events.json"), &s.events); err != nil {
		return nil, err
	}
	return s, nil
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return lists.WriteAtomic(path, data, 0o600)
}

// Save writes everything now.
func (s *Store) Save() error {
	s.mu.Lock()
	st := stateFile{}
	for _, n := range s.nodes {
		cp := *n
		st.Nodes = append(st.Nodes, &cp)
	}
	for _, g := range s.groups {
		cp := *g
		st.Groups = append(st.Groups, &cp)
	}
	st.Shared = append([]SharedEntry(nil), s.shared...)
	st.Blocklists = append([]SharedBlocklist(nil), s.blocklists...)
	events := append([]FleetEvent(nil), s.events...)
	s.dirty = false
	s.mu.Unlock()
	sort.Slice(st.Nodes, func(i, j int) bool { return st.Nodes[i].ID < st.Nodes[j].ID })
	sort.Slice(st.Groups, func(i, j int) bool { return st.Groups[i].Name < st.Groups[j].Name })
	if err := writeJSON(filepath.Join(s.dir, "state.json"), st); err != nil {
		return err
	}
	return writeJSON(filepath.Join(s.dir, "events.json"), events)
}

// SaveIfDirty writes pending changes (called periodically).
func (s *Store) SaveIfDirty() error {
	s.mu.Lock()
	d := s.dirty
	s.mu.Unlock()
	if !d {
		return nil
	}
	return s.Save()
}

func (s *Store) touch() { s.dirty = true }

// Nodes returns copies of all servers, sorted by name.
func (s *Store) Nodes() []Node {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

// Node returns a copy of one server.
func (s *Store) Node(id string) (Node, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.nodes[id]
	if !ok {
		return Node{}, false
	}
	return *n, true
}

// update changes a server under the lock.
func (s *Store) update(id string, f func(n *Node)) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.nodes[id]
	if ok {
		f(n)
		s.touch()
	}
	return ok
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ValidName checks server and group names.
func ValidName(n string) bool { return nameRe.MatchString(n) }

// Rename gives a server a new display name.
func (s *Store) Rename(id, name string) error {
	if !ValidName(name) {
		return errors.New("names are 1-63 characters: letters, digits, '.', '_' or '-'")
	}
	s.mu.Lock()
	for _, n := range s.nodes {
		if n.ID != id && strings.EqualFold(n.Name, name) {
			s.mu.Unlock()
			return fmt.Errorf("another server is already called %s", name)
		}
	}
	s.mu.Unlock()
	s.update(id, func(n *Node) { n.Name = name })
	return s.Save()
}

// SetGroup moves a server to a group.
func (s *Store) SetGroup(id, group string) error {
	s.mu.Lock()
	_, ok := s.groups[group]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("no group %q", group)
	}
	s.update(id, func(n *Node) { n.Group = group })
	return s.Save()
}

// Remove deletes a server; its certificate stops working immediately.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	delete(s.nodes, id)
	s.forgetAssigned(id, "")
	s.touch()
	s.mu.Unlock()
	return s.Save()
}

// Groups returns all groups sorted by name.
func (s *Store) Groups() []Group {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Group, 0, len(s.groups))
	for _, g := range s.groups {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Group returns one group.
func (s *Store) Group(name string) (Group, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[name]
	if !ok {
		return Group{}, false
	}
	return *g, true
}

// PutGroup creates or updates a group.
func (s *Store) PutGroup(g Group) error {
	if !ValidName(g.Name) {
		return errors.New("group names are 1-63 characters: letters, digits, '.', '_' or '-'")
	}
	s.mu.Lock()
	s.groups[g.Name] = &g
	s.touch()
	s.mu.Unlock()
	return s.Save()
}

// DeleteGroup removes an empty group.
func (s *Store) DeleteGroup(name string) error {
	if name == DefaultGroup {
		return errors.New("the default group cannot be deleted")
	}
	s.mu.Lock()
	for _, n := range s.nodes {
		if n.Group == name {
			s.mu.Unlock()
			return fmt.Errorf("group %s still has servers; move them first", name)
		}
	}
	delete(s.groups, name)
	s.forgetAssigned("", name)
	s.touch()
	s.mu.Unlock()
	return s.Save()
}

// Shared returns the shared list entries, in the order they were added.
func (s *Store) Shared() []SharedEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SharedEntry(nil), s.shared...)
}

// AddShared adds an entry; the same address on the same list and scope is
// refused.
func (s *Store) AddShared(e SharedEntry) error {
	if e.List != "allow" && e.List != "deny" {
		return errors.New("choose the allow or the deny list")
	}
	if e.Scope != "" {
		if _, ok := s.Group(e.Scope); !ok {
			return fmt.Errorf("no group %q", e.Scope)
		}
	}
	e.Comment = strings.Join(strings.Fields(strings.ReplaceAll(e.Comment, "#", "")), " ")
	if len(e.Comment) > 200 {
		e.Comment = e.Comment[:200]
	}
	s.mu.Lock()
	for _, x := range s.shared {
		if x.List == e.List && x.Scope == e.Scope && strings.EqualFold(x.IP, e.IP) {
			s.mu.Unlock()
			return fmt.Errorf("%s is already on that list", e.IP)
		}
	}
	b := make([]byte, 8)
	rand.Read(b)
	e.ID = hex.EncodeToString(b)
	e.Added = time.Now()
	s.shared = append(s.shared, e)
	s.touch()
	s.mu.Unlock()
	return s.Save()
}

// UpdateShared changes where an entry applies and its note; the address
// and the list stay. Unknown server ids in exclude are dropped.
func (s *Store) UpdateShared(id, scope, comment string, exclude []string) (SharedEntry, error) {
	if scope != "" {
		if _, ok := s.Group(scope); !ok {
			return SharedEntry{}, fmt.Errorf("no group %q", scope)
		}
	}
	comment = strings.Join(strings.Fields(strings.ReplaceAll(comment, "#", "")), " ")
	if len(comment) > 200 {
		comment = comment[:200]
	}
	known := map[string]bool{}
	for _, n := range s.Nodes() {
		known[n.ID] = true
	}
	var ex []string
	seen := map[string]bool{}
	for _, x := range exclude {
		if known[x] && !seen[x] {
			seen[x] = true
			ex = append(ex, x)
		}
	}
	sort.Strings(ex)
	s.mu.Lock()
	idx := -1
	for i, x := range s.shared {
		if x.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return SharedEntry{}, errors.New("no such entry")
	}
	cur := s.shared[idx]
	for _, x := range s.shared {
		if x.ID != id && x.List == cur.List && x.Scope == scope && strings.EqualFold(x.IP, cur.IP) {
			s.mu.Unlock()
			return SharedEntry{}, fmt.Errorf("%s is already on that list for those servers", cur.IP)
		}
	}
	cur.Scope, cur.Comment, cur.Exclude = scope, comment, ex
	s.shared[idx] = cur
	s.touch()
	s.mu.Unlock()
	return cur, s.Save()
}

// RemoveShared deletes an entry by id.
func (s *Store) RemoveShared(id string) (SharedEntry, error) {
	s.mu.Lock()
	for i, x := range s.shared {
		if x.ID == id {
			s.shared = append(s.shared[:i:i], s.shared[i+1:]...)
			s.touch()
			s.mu.Unlock()
			return x, s.Save()
		}
	}
	s.mu.Unlock()
	return SharedEntry{}, errors.New("no such entry")
}

// SharedFor renders the shared lists that apply to the server n.
func (s *Store) SharedFor(n Node) SharedLists {
	var allow, deny strings.Builder
	head := "# Shared list from the MDShield central panel. Do not edit: the panel\n# replaces this file. Change it in the panel, under Shared lists.\n"
	allow.WriteString(head)
	deny.WriteString(head)
	for _, x := range s.Shared() {
		if !x.AppliesTo(n) {
			continue
		}
		b := &allow
		if x.List == "deny" {
			b = &deny
		}
		note := x.Comment
		if x.Scope != "" {
			note = strings.TrimSpace(note + " (group " + x.Scope + ")")
		}
		fmt.Fprintf(b, "%s # %s\n", x.IP, strings.TrimSpace(note+" - "+x.By))
	}
	sum := sha256.Sum256([]byte(allow.String() + "\x00" + deny.String()))
	return SharedLists{Version: hex.EncodeToString(sum[:8]), Allow: allow.String(), Deny: deny.String()}
}

// AddEvents appends server events.
func (s *Store) AddEvents(evs []FleetEvent) {
	if len(evs) == 0 {
		return
	}
	s.mu.Lock()
	s.events = append(s.events, evs...)
	if len(s.events) > maxEvents {
		s.events = append([]FleetEvent(nil), s.events[len(s.events)-maxEvents:]...)
	}
	s.touch()
	s.mu.Unlock()
}

// Events returns up to max events, newest first, optionally only for one
// server and only those keep accepts.
func (s *Store) Events(node string, max int, keep func(FleetEvent) bool) []FleetEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []FleetEvent
	for i := len(s.events) - 1; i >= 0 && len(out) < max; i-- {
		e := s.events[i]
		if (node == "" || e.Node == node) && (keep == nil || keep(e)) {
			out = append(out, e)
		}
	}
	return out
}

// ---- enrollment tokens (tokens.json, shared with the CLI under a lock) ----

func (s *Store) withTokens(f func(ts []Token) ([]Token, error)) error {
	lock, err := os.OpenFile(filepath.Join(s.dir, "tokens.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	path := filepath.Join(s.dir, "tokens.json")
	var ts []Token
	if err := readJSON(path, &ts); err != nil {
		return err
	}
	keep := ts[:0]
	for _, t := range ts {
		if time.Now().Before(t.Expires) {
			keep = append(keep, t)
		}
	}
	out, err := f(keep)
	if err != nil {
		return err
	}
	return writeJSON(path, out)
}

// NewToken creates an enrollment token valid for ttl. The returned string
// is shown once: secret + "." + CA fingerprint.
func (s *Store) NewToken(caFP, name, group, by string, ttl time.Duration) (string, error) {
	if group == "" {
		group = DefaultGroup
	}
	if _, ok := s.Group(group); !ok {
		return "", fmt.Errorf("no group %q", group)
	}
	if name != "" && !ValidName(name) {
		return "", errors.New("server names are 1-63 characters: letters, digits, '.', '_' or '-'")
	}
	b := make([]byte, 18)
	rand.Read(b)
	secret := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(secret))
	t := Token{Hash: hex.EncodeToString(sum[:]), Hint: secret[:6], Name: name, Group: group,
		Created: time.Now(), Expires: time.Now().Add(ttl), By: by}
	err := s.withTokens(func(ts []Token) ([]Token, error) { return append(ts, t), nil })
	return secret + "." + caFP, err
}

// Tokens lists unexpired tokens.
func (s *Store) Tokens() ([]Token, error) {
	var out []Token
	err := s.withTokens(func(ts []Token) ([]Token, error) {
		out = append(out, ts...)
		return ts, nil
	})
	return out, err
}

// RevokeToken deletes a token by its hash.
func (s *Store) RevokeToken(hash string) error {
	return s.withTokens(func(ts []Token) ([]Token, error) {
		out := ts[:0]
		for _, t := range ts {
			if t.Hash != hash {
				out = append(out, t)
			}
		}
		return out, nil
	})
}

// consumeToken checks and deletes a token (single use).
func (s *Store) consumeToken(secret string) (Token, error) {
	sum := sha256.Sum256([]byte(secret))
	h := hex.EncodeToString(sum[:])
	var found *Token
	err := s.withTokens(func(ts []Token) ([]Token, error) {
		out := ts[:0]
		for _, t := range ts {
			if found == nil && subtle.ConstantTimeCompare([]byte(t.Hash), []byte(h)) == 1 {
				cp := t
				found = &cp
				continue
			}
			out = append(out, t)
		}
		return out, nil
	})
	if err != nil {
		return Token{}, err
	}
	if found == nil {
		return Token{}, errors.New("unknown or expired token: create a new one in the panel")
	}
	return *found, nil
}

// enroll registers a new server.
func (s *Store) enroll(t Token, hostname, certFP, addr string) *Node {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := make([]byte, 10)
	rand.Read(b)
	id := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	name := t.Name
	if name == "" {
		name = hostname
		if !ValidName(name) {
			name = "server-" + id[:6]
		}
	}
	taken := func(n string) bool {
		for _, x := range s.nodes {
			if strings.EqualFold(x.Name, n) {
				return true
			}
		}
		return false
	}
	base := name
	for i := 2; taken(name); i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	group := t.Group
	if s.groups[group] == nil {
		group = DefaultGroup
	}
	n := &Node{ID: id, Name: name, Group: group, CertFP: certFP, Enrolled: time.Now(), Hostname: hostname, Addr: addr}
	s.nodes[id] = n
	s.touch()
	cp := *n
	return &cp
}
