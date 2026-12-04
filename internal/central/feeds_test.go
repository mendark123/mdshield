package central

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/feeds"
)

func TestPanelFeeds(t *testing.T) {
	s, _, panel := setupPanel(t)
	st := s.Hub().Store
	var mu sync.Mutex
	var fetched []string
	s.hub.Feeds.store.Fetch = func(ctx context.Context, url string) ([]byte, error) {
		mu.Lock()
		fetched = append(fetched, url)
		mu.Unlock()
		if strings.Contains(url, "dbip") {
			var b bytes.Buffer
			zw := gzip.NewWriter(&b)
			zw.Write([]byte("5.2.64.0,5.2.127.255,RO\n2.16.0.0,2.16.15.255,DE\n"))
			zw.Close()
			return b.Bytes(), nil
		}
		return []byte("5.8.0.0/16\n37.9.0.0/16\n10.0.0.0/8\n"), nil
	}
	tok, _ := st.NewToken(s.Hub().CA.Fingerprint(), "srv1", DefaultGroup, "test", time.Hour)
	dir := t.TempDir()
	if _, err := Join(panel, tok, dir); err != nil {
		t.Fatal(err)
	}
	cl := NewFeedClient(config.Central{Enabled: true, URL: panel, Dir: dir})
	ctx := context.Background()

	// unknown list
	if _, err := cl.Get(ctx, "bl", "nope", ""); err == nil || !strings.Contains(err.Error(), "does not download") {
		t.Fatalf("unknown: %v", err)
	}
	st.SaveBlocklist(SharedBlocklist{Name: "drop", URL: "https://example.com/drop.txt", Enabled: true, Assign: Assign{Targets: []Target{{}}}})
	st.SaveBlocklist(SharedBlocklist{Name: "each", URL: "https://example.com/each.txt", Source: "direct", Enabled: true, Assign: Assign{Targets: []Target{{}}}})
	// known, not downloaded yet
	if _, err := cl.Get(ctx, "bl", "drop", ""); !errors.Is(err, feeds.ErrPending) {
		t.Fatalf("pending: %v", err)
	}
	if _, err := cl.Get(ctx, "bl", "each", ""); err == nil {
		t.Fatal("a direct list must not be served")
	}
	s.hub.Feeds.Update(ctx)
	if len(fetched) != 1 || fetched[0] != "https://example.com/drop.txt" {
		t.Fatalf("panel downloaded %v", fetched)
	}
	cp, err := cl.Get(ctx, "bl", "drop", "")
	if err != nil || len(cp.Prefixes) != 2 || cp.Skipped != 1 || cp.Version == "" || cp.Source != "https://example.com/drop.txt" {
		t.Fatalf("copy: %+v %v", cp, err)
	}
	if again, err := cl.Get(ctx, "bl", "drop", cp.Version); err != nil || !again.NotModified {
		t.Fatalf("not modified: %+v %v", again, err)
	}
	v1 := s.hub.Feeds.Version()
	if v1 == "" {
		t.Fatal("no feeds version")
	}

	// a country nobody reported yet: pending, then downloaded once
	if _, err := cl.Get(ctx, "cc", "RO", ""); !errors.Is(err, feeds.ErrPending) {
		t.Fatalf("cc pending: %v", err)
	}
	if _, err := cl.Get(ctx, "cc", "../etc", ""); err == nil {
		t.Fatal("bad code accepted")
	}
	s.hub.Feeds.Update(ctx)
	ro, err := cl.Get(ctx, "cc", "RO", "")
	if err != nil || len(ro.Prefixes) == 0 {
		t.Fatalf("RO: %+v %v", ro, err)
	}
	if s.hub.Feeds.Version() == v1 {
		t.Fatal("feeds version did not change")
	}

	// a server's feed store takes the panel's copy
	on := true
	cfg := config.Default()
	cfg.Paths.StateDir = t.TempDir()
	cfg.Blocklist = []config.Blocklist{{Name: "drop", URL: "https://example.com/drop.txt", Format: "auto", Interval: config.Duration{Duration: 24 * time.Hour},
		MaxEntries: 1000, Enabled: &on, Source: "panel", Panel: true}}
	cfg.Countries.Deny = []string{"RO"}
	fs := feeds.NewStore(cfg, "test")
	fs.Panel = cl
	fs.Fetch = func(ctx context.Context, url string) ([]byte, error) {
		return nil, errors.New("direct download not expected: " + url)
	}
	res := fs.Update(ctx, cfg, false)
	if len(res.Errors) > 0 {
		t.Fatal(res.Errors)
	}
	d := fs.Load(cfg)
	if len(d.Blocklist) != 2 || len(d.Deny) == 0 {
		t.Fatalf("server data: %v %v", d.Blocklist, d.Deny)
	}
	for _, s := range fs.Statuses(cfg) {
		if s.Via != "panel" {
			t.Fatalf("%s via %q", s.Name, s.Via)
		}
	}
	// the panel's own state is there for the overview
	if ps, ok := s.hub.Feeds.StatusOf("drop"); !ok || ps.Entries != 2 {
		t.Fatalf("panel status %+v", ps)
	}
	// a removed server cannot fetch
	for _, n := range st.Nodes() {
		st.Remove(n.ID)
	}
	if _, err := cl.Get(ctx, "bl", "drop", ""); err == nil {
		t.Fatal("removed server fetched a list")
	}
}
