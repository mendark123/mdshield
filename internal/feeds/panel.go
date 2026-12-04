package feeds

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"time"

	"github.com/mendark123/mdshield/internal/config"
)

// Panel hands out the central panel's copies of lists, so that a list is
// downloaded once for all servers.
type Panel interface {
	// Get returns a blocklist (kind "bl") or the networks of one country
	// (kind "cc"). have is the version this server has; the answer is
	// NotModified when it is still current.
	Get(ctx context.Context, kind, name, have string) (PanelCopy, error)
}

// PanelCopy is the panel's answer.
type PanelCopy struct {
	NotModified bool
	Version     string
	Prefixes    []netip.Prefix
	Skipped     int
	Source      string // what the panel downloaded
}

// ErrPending means the panel knows the list but has not downloaded it yet.
var ErrPending = errors.New("the panel has not downloaded it yet")

const (
	// panelCheck is how often a server asks the panel for news (a
	// "not modified" answer is a few bytes).
	panelCheck = 15 * time.Minute
	// pendingWait is how long a server without any data waits for the
	// panel's first download before downloading the list itself.
	pendingWait = 10 * time.Minute
)

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// blocklistFromPanel updates a list from the panel. It returns false when
// the server should download the list itself: it has no data and the panel
// cannot give any, or its data is older than two intervals.
func (s *Store) blocklistFromPanel(ctx context.Context, b config.Blocklist, st *Status, now time.Time, force bool, res *Result) bool {
	have := exists(s.blPath(b.Name))
	if !force && st.Via == "panel" && st.Error == "" && have && now.Sub(st.LastAttempt) < panelCheck {
		return true
	}
	st.Name, st.Kind, st.Source, st.LastAttempt = b.Name, "blocklist", b.URL, now
	version := ""
	if have {
		version = st.Version
	}
	cp, err := s.Panel.Get(ctx, "bl", b.Name, version)
	if err == nil {
		if !cp.NotModified {
			if err := writePrefixes(s.blPath(b.Name), cp.Prefixes); err != nil {
				st.Error = err.Error()
				res.Errors = append(res.Errors, err)
				return true
			}
			st.Entries, st.Skipped, st.Version = len(cp.Prefixes), cp.Skipped, cp.Version
			res.Updated = append(res.Updated, b.Name)
		}
		st.Error, st.LastSuccess, st.Via, st.WaitSince = "", now, "panel", time.Time{}
		return true
	}
	return s.panelFailed(err, have, b.Interval.Duration, st, now, res)
}

// panelFailed decides what a failed request to the panel means: wait for
// its first download, keep the data the server has, or download directly.
func (s *Store) panelFailed(err error, have bool, interval time.Duration, st *Status, now time.Time, res *Result) bool {
	if errors.Is(err, ErrPending) && !have {
		if st.WaitSince.IsZero() {
			st.WaitSince = now
		}
		if now.Sub(st.WaitSince) < pendingWait {
			st.Error = ""
			res.retrySoon = true
			return true
		}
		st.Error = "the panel has not downloaded it after " + pendingWait.String()
		return false
	}
	st.Error = "central panel: " + err.Error()
	if have && !st.LastSuccess.IsZero() && now.Sub(st.LastSuccess) < 2*interval {
		return true // the data the server has is recent enough
	}
	return false
}

// countriesFromPanel updates the country data from the panel, one country
// at a time; false means download the DB-IP file directly.
func (s *Store) countriesFromPanel(ctx context.Context, cfg *config.Config, st *Status, now time.Time, force bool, res *Result) bool {
	codes := append(append([]string{}, cfg.Countries.Deny...), cfg.Countries.AllowOnly...)
	haveAll := true
	for _, cc := range codes {
		if !exists(s.ccPath(cc)) || st.Versions[cc] == "" && st.Via == "panel" {
			haveAll = false
		}
	}
	if !force && st.Via == "panel" && st.Error == "" && haveAll && now.Sub(st.LastAttempt) < panelCheck {
		return true
	}
	st.Name, st.Kind, st.LastAttempt = countriesKey, "countries", now
	if st.Versions == nil || st.Via != "panel" {
		st.Versions, st.Counts = map[string]string{}, map[string]int{}
	}
	if st.Counts == nil {
		st.Counts = map[string]int{}
	}
	changed := false
	var firstErr error
	allHave := true
	for _, cc := range codes {
		have := exists(s.ccPath(cc))
		version := ""
		if have {
			version = st.Versions[cc]
		}
		cp, err := s.Panel.Get(ctx, "cc", cc, version)
		if err != nil {
			if firstErr == nil || errors.Is(firstErr, ErrPending) {
				firstErr = err
			}
			if !have {
				allHave = false
			}
			continue
		}
		if !cp.NotModified {
			if err := writePrefixes(s.ccPath(cc), cp.Prefixes); err != nil {
				res.Errors = append(res.Errors, err)
				firstErr = err
				continue
			}
			st.Versions[cc], st.Counts[cc] = cp.Version, len(cp.Prefixes)
			if cp.Source != "" {
				st.Source = cp.Source
			}
			changed = true
		}
	}
	if firstErr == nil {
		total := 0
		for _, cc := range codes {
			total += st.Counts[cc]
		}
		st.Error, st.LastSuccess, st.Via, st.WaitSince, st.Entries = "", now, "panel", time.Time{}, total
		if changed {
			res.Updated = append(res.Updated, countriesKey)
		}
		return true
	}
	if changed {
		res.Updated = append(res.Updated, countriesKey)
	}
	return s.panelFailed(firstErr, allHave, cfg.Countries.Interval.Duration, st, now, res)
}
