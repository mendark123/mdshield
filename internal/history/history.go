// Package history keeps earlier versions of the files MDShield edits
// (mdshield.toml, blocklists.toml, rules.d/*.toml), with who changed them
// and when, so a change can be reviewed and undone.
package history

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mendark123/mdshield/internal/lists"
)

// Keep is how many versions are kept per file.
const Keep = 50

// Version describes one saved version.
type Version struct {
	ID   string    `json:"id"`
	Key  string    `json:"key"`
	Time time.Time `json:"time"`
	User string    `json:"user"` // central:<user>, web:<user>, or "server" for edits outside MDShield
	Note string    `json:"note,omitempty"`
	Size int       `json:"size"`
	Hash string    `json:"hash"`
}

// Store keeps versions in Dir, one sub-directory per file.
type Store struct {
	Dir string
	mu  sync.Mutex
}

var keyRe = regexp.MustCompile(`^(config|blocklists|rules/[a-z0-9][a-z0-9_-]{0,63}\.toml)$`)

// ValidKey reports whether key names a file kept in history.
func ValidKey(key string) bool { return keyRe.MatchString(key) }

func (s *Store) dir(key string) string {
	return filepath.Join(s.Dir, strings.ReplaceAll(key, "/", "_"))
}

func hash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:8])
}

// Record stores text as the newest version of key, unless it is identical
// to the newest one already stored. It reports whether it stored anything.
func (s *Store) Record(key, text, user, note string) (bool, error) {
	if !ValidKey(key) {
		return false, fmt.Errorf("history: invalid key %q", key)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	vs, _ := s.list(key)
	h := hash(text)
	if len(vs) > 0 && vs[0].Hash == h {
		return false, nil
	}
	d := s.dir(key)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return false, err
	}
	now := time.Now()
	id := strconv.FormatInt(now.UnixNano(), 10)
	if len(vs) > 0 && vs[0].ID >= id { // clock went back: stay ordered
		n, _ := strconv.ParseInt(vs[0].ID, 10, 64)
		id = strconv.FormatInt(n+1, 10)
	}
	v := Version{ID: id, Key: key, Time: now, User: user, Note: note, Size: len(text), Hash: h}
	meta, _ := json.Marshal(v)
	if err := lists.WriteAtomic(filepath.Join(d, id+".txt"), []byte(text), 0o600); err != nil {
		return false, err
	}
	if err := lists.WriteAtomic(filepath.Join(d, id+".json"), meta, 0o600); err != nil {
		return false, err
	}
	vs = append([]Version{v}, vs...)
	for _, old := range vs[min(len(vs), Keep):] {
		os.Remove(filepath.Join(d, old.ID+".txt"))
		os.Remove(filepath.Join(d, old.ID+".json"))
	}
	return true, nil
}

// List returns the versions of key, newest first.
func (s *Store) List(key string) ([]Version, error) {
	if !ValidKey(key) {
		return nil, fmt.Errorf("history: invalid key %q", key)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.list(key)
}

func (s *Store) list(key string) ([]Version, error) {
	ents, err := os.ReadDir(s.dir(key))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Version
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.dir(key), e.Name()))
		if err != nil {
			continue
		}
		var v Version
		if json.Unmarshal(b, &v) == nil && v.ID+".json" == e.Name() {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

var idRe = regexp.MustCompile(`^[0-9]{1,20}$`)

// Get returns one version and its text.
func (s *Store) Get(key, id string) (Version, string, error) {
	if !ValidKey(key) || !idRe.MatchString(id) {
		return Version{}, "", errors.New("history: no such version")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.dir(key)
	b, err := os.ReadFile(filepath.Join(d, id+".json"))
	if err != nil {
		return Version{}, "", errors.New("history: no such version")
	}
	var v Version
	if err := json.Unmarshal(b, &v); err != nil {
		return Version{}, "", err
	}
	t, err := os.ReadFile(filepath.Join(d, id+".txt"))
	if err != nil {
		return Version{}, "", err
	}
	return v, string(t), nil
}
