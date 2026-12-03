package api

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/mendark123/mdshield/internal/engine"
	"github.com/mendark123/mdshield/internal/history"
)

// HistoryStore is where earlier versions of the edited files are kept.
func HistoryStore(e *engine.Engine) *history.Store {
	return &history.Store{Dir: filepath.Join(e.Cfg.Paths.StateDir, "history")}
}

// CurrentText returns the file a history key stands for, as it is now.
func CurrentText(e *engine.Engine, key string) (string, error) {
	switch {
	case key == "config":
		return e.ConfigText()
	case key == "blocklists":
		return e.BlocklistsText()
	case strings.HasPrefix(key, "rules/") && history.ValidKey(key):
		b, err := os.ReadFile(filepath.Join(e.Cfg.Paths.RulesDir, strings.TrimPrefix(key, "rules/")))
		if os.IsNotExist(err) {
			return "", nil
		}
		return string(b), err
	}
	return "", errors.New("unknown file")
}

// SnapshotAll records the current version of every edited file, noting
// edits made on the server outside MDShield (vi + mdshield -r).
func SnapshotAll(e *engine.Engine) {
	st := HistoryStore(e)
	keys := []string{"config", "blocklists"}
	if ents, err := os.ReadDir(e.Cfg.Paths.RulesDir); err == nil {
		for _, f := range ents {
			if k := "rules/" + f.Name(); history.ValidKey(k) {
				keys = append(keys, k)
			}
		}
	}
	for _, k := range keys {
		text, err := CurrentText(e, k)
		if err != nil {
			continue
		}
		note := "changed on the server"
		if vs, _ := st.List(k); len(vs) == 0 {
			note = "first version seen"
		}
		st.Record(k, text, "server", note)
	}
}

// recordSave keeps the version before a change (if history did not have
// it yet: an edit outside MDShield) and the version after it, with the user.
func recordSave(r *http.Request, e *engine.Engine, key, before, after string) {
	st := HistoryStore(e)
	note := "changed on the server"
	if vs, _ := st.List(key); len(vs) == 0 {
		note = "before the first change through MDShield"
	}
	st.Record(key, before, "server", note)
	user := r.Header.Get(UserHeader)
	if user == "" {
		user = "cli"
	}
	st.Record(key, after, source(user), "")
}

// HistoryVersion is one version with its differences to the current file.
type HistoryVersion struct {
	Version history.Version `json:"version"`
	Text    string          `json:"text"`
	Diff    []history.Line  `json:"diff"` // what restoring changes: '-' lines leave the current file, '+' lines come back
	Current bool            `json:"current"`
}

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if !history.ValidKey(key) {
		fail(w, http.StatusBadRequest, errors.New("unknown file"))
		return
	}
	vs, err := HistoryStore(s.host.Engine()).List(key)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if vs == nil {
		vs = []history.Version{}
	}
	reply(w, vs)
}

func (s *Server) historyVersion(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	e := s.host.Engine()
	v, text, err := HistoryStore(e).Get(q.Get("key"), q.Get("id"))
	if err != nil {
		fail(w, http.StatusNotFound, err)
		return
	}
	cur, err := CurrentText(e, v.Key)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	d := history.Diff(cur, text, 3)
	reply(w, HistoryVersion{Version: v, Text: text, Diff: d, Current: d == nil})
}
