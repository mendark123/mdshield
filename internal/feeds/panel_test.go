package feeds

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
)

// fakePanel answers like the central panel.
type fakePanel struct {
	mu      sync.Mutex
	lists   map[string][]netip.Prefix // "bl/name" or "cc/RO"
	version map[string]string
	err     error // answer every request with this
	calls   []string
}

func (f *fakePanel) Get(ctx context.Context, kind, name, have string) (PanelCopy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := kind + "/" + name
	f.calls = append(f.calls, key+"@"+have)
	if f.err != nil {
		return PanelCopy{}, f.err
	}
	ps, ok := f.lists[key]
	if !ok {
		return PanelCopy{}, ErrPending
	}
	if have != "" && have == f.version[key] {
		return PanelCopy{NotModified: true, Version: have}, nil
	}
	return PanelCopy{Version: f.version[key], Prefixes: ps, Source: "https://panel.example/" + name}, nil
}

func panelSetup(t *testing.T) (*Store, *fakePanel, *config.Config, *[]string, *time.Time) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	direct := []string{}
	p := &fakePanel{lists: map[string][]netip.Prefix{}, version: map[string]string{}}
	st := &Store{Dir: t.TempDir(), Now: func() time.Time { return now }, Panel: p,
		Fetch: func(ctx context.Context, url string) ([]byte, error) {
			direct = append(direct, url)
			return []byte("45.12.0.0/16\n"), nil
		}}
	on := true
	cfg := config.Default()
	cfg.Blocklist = []config.Blocklist{
		{Name: "drop", URL: "https://example.com/drop.txt", Format: "auto", Interval: config.Duration{Duration: 24 * time.Hour}, MaxEntries: 1000, Enabled: &on, Source: "panel", Panel: true},
		{Name: "mine", URL: "https://example.com/mine.txt", Format: "auto", Interval: config.Duration{Duration: 24 * time.Hour}, MaxEntries: 1000, Enabled: &on},
	}
	return st, p, cfg, &direct, &now
}

func TestPanelBlocklist(t *testing.T) {
	st, p, cfg, direct, now := panelSetup(t)
	ctx := context.Background()

	// the panel has not downloaded "drop" yet: wait, ask again soon; the
	// local list downloads directly as before
	res := st.Update(ctx, cfg, false)
	if !res.RetrySoon() || len(*direct) != 1 || (*direct)[0] != "https://example.com/mine.txt" {
		t.Fatalf("pending: retry=%v direct=%v", res.RetrySoon(), *direct)
	}
	// the panel has it now
	p.lists["bl/drop"] = []netip.Prefix{netip.MustParsePrefix("5.8.0.0/16"), netip.MustParsePrefix("37.9.0.0/16")}
	p.version["bl/drop"] = "v1"
	*now = now.Add(time.Minute)
	res = st.Update(ctx, cfg, false)
	d := st.Load(cfg)
	if res.RetrySoon() || len(d.Blocklist) != 3 {
		t.Fatalf("from panel: %v", d.Blocklist)
	}
	sts := st.Statuses(cfg)
	if sts[0].Via != "panel" || sts[0].Entries != 2 || sts[0].Version != "v1" {
		t.Fatalf("status %+v", sts[0])
	}
	// within 15 minutes nothing is asked; after that, "not modified"
	n := len(p.calls)
	*now = now.Add(5 * time.Minute)
	st.Update(ctx, cfg, false)
	if len(p.calls) != n {
		t.Fatal("asked the panel too often")
	}
	*now = now.Add(15 * time.Minute)
	if res := st.Update(ctx, cfg, false); res.Changed() || p.calls[len(p.calls)-1] != "bl/drop@v1" {
		t.Fatalf("not modified: %v %v", res.Updated, p.calls)
	}
	// the panel is gone: the data stays for two intervals, then the server
	// downloads the list itself
	p.err = errors.New("connection refused")
	*now = now.Add(20 * time.Hour)
	st.Update(ctx, cfg, false)
	if len(*direct) != 1 {
		t.Fatalf("fell back too early: %v", *direct)
	}
	if s := st.Statuses(cfg)[0]; s.Error == "" || s.Via != "panel" {
		t.Fatalf("error not shown: %+v", s)
	}
	*now = now.Add(30 * time.Hour)
	st.Update(ctx, cfg, false)
	if len(*direct) != 3 || (*direct)[1] != "https://example.com/drop.txt" {
		t.Fatalf("no fallback: %v", *direct)
	}
	if s := st.Statuses(cfg)[0]; s.Via != "direct" || s.Entries != 1 {
		t.Fatalf("after fallback: %+v", s)
	}
	// the panel is back: its copy is used again at the next check
	p.err = nil
	*now = now.Add(15 * time.Minute)
	st.Update(ctx, cfg, false)
	if s := st.Statuses(cfg)[0]; s.Via != "panel" || s.Entries != 2 {
		t.Fatalf("back to the panel: %+v", s)
	}
}

func TestPanelPendingTooLong(t *testing.T) {
	st, _, cfg, direct, now := panelSetup(t)
	cfg.Blocklist = cfg.Blocklist[:1]
	st.Update(context.Background(), cfg, false)
	*now = now.Add(11 * time.Minute)
	st.Update(context.Background(), cfg, false)
	if len(*direct) != 1 {
		t.Fatalf("still waiting after 11 minutes: %v", *direct)
	}
}

func TestPanelUnreachableWithoutData(t *testing.T) {
	st, p, cfg, direct, _ := panelSetup(t)
	cfg.Blocklist = cfg.Blocklist[:1]
	p.err = errors.New("no route to host")
	st.Update(context.Background(), cfg, false)
	if len(*direct) != 1 {
		t.Fatal("a server without data must download directly at once")
	}
}

func TestPanelCountries(t *testing.T) {
	st, p, cfg, direct, now := panelSetup(t)
	cfg.Blocklist = nil
	cfg.Countries.Deny = []string{"RU", "CN"}
	p.lists["cc/RU"] = []netip.Prefix{netip.MustParsePrefix("5.8.0.0/16")}
	p.version["cc/RU"] = "r1"
	p.lists["cc/CN"] = []netip.Prefix{netip.MustParsePrefix("1.0.1.0/24"), netip.MustParsePrefix("1.0.2.0/23")}
	p.version["cc/CN"] = "c1"
	res := st.Update(context.Background(), cfg, false)
	d := st.Load(cfg)
	if !res.Changed() || len(d.Deny) != 3 || len(*direct) != 0 {
		t.Fatalf("countries: %v %v", d.Deny, *direct)
	}
	s := st.Statuses(cfg)[0]
	if s.Via != "panel" || s.Entries != 3 {
		t.Fatalf("status %+v", s)
	}
	*now = now.Add(20 * time.Minute)
	if res := st.Update(context.Background(), cfg, false); res.Changed() {
		t.Fatal("not modified expected")
	}
	// a new country the panel has not got yet: wait for it
	cfg.Countries.Deny = append(cfg.Countries.Deny, "KP")
	*now = now.Add(time.Minute)
	if res := st.Update(context.Background(), cfg, false); !res.RetrySoon() || len(*direct) != 0 {
		t.Fatal("should wait for the panel")
	}
}
