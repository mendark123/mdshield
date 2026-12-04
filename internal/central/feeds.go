package central

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/feeds"
	"github.com/mendark123/mdshield/internal/lists"
)

// ---- on the panel: download once, hand out to every server ----

// PanelFeeds downloads the blocklists whose source is the panel, and the
// country data the servers use, once for all of them. Servers fetch the
// copies over their panel connection.
type PanelFeeds struct {
	hub     *Hub
	store   *feeds.Store
	trigger chan struct{}
	run     sync.Mutex // one download run at a time

	mu      sync.Mutex
	cache   map[string]feedFile // path -> version, by size and time
	wanted  map[string]bool     // countries asked for before any server reported them
	version string              // changes when any copy changes
}

type feedFile struct {
	size    int64
	mod     time.Time
	version string
	gz      []byte
	count   int
}

// NewPanelFeeds keeps the copies in dir (data_dir/feeds).
func NewPanelFeeds(hub *Hub, dir, version string) *PanelFeeds {
	st := &feeds.Store{Dir: dir, Fetch: feeds.HTTPFetcher(version + " central"), Now: time.Now}
	return &PanelFeeds{hub: hub, store: st, trigger: make(chan struct{}, 1),
		cache: map[string]feedFile{}, wanted: map[string]bool{}}
}

// Trigger asks for a run now (a list was added or changed).
func (p *PanelFeeds) Trigger() {
	select {
	case p.trigger <- struct{}{}:
	default:
	}
}

// Version changes whenever a copy changes; servers ask for news when it does.
func (p *PanelFeeds) Version() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.version
}

// Run downloads what is due every 5 minutes, and on Trigger.
func (p *PanelFeeds) Run(ctx context.Context) {
	t := time.NewTimer(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-p.trigger:
		}
		p.Update(ctx)
		t.Reset(5 * time.Minute)
	}
}

// config builds the lists to download: the panel's own lists that are in
// use, and the countries any server uses.
func (p *PanelFeeds) config() *config.Config {
	c := config.Default()
	on := true
	for _, b := range p.hub.Store.SharedBlocklists() {
		if !b.panelSource() || !b.Enabled || len(b.Assign.Targets) == 0 {
			continue
		}
		d, err := config.ParseDuration(b.Interval)
		if err != nil {
			continue
		}
		max := b.MaxEntries
		if max == 0 {
			max = 200000
		}
		format := b.Format
		if format == "" {
			format = "auto"
		}
		c.Blocklist = append(c.Blocklist, config.Blocklist{Name: b.Name, URL: b.URL, Format: format,
			Interval: config.Duration{Duration: d}, MaxEntries: max, Enabled: &on})
	}
	ccs := map[string]bool{}
	for _, n := range p.hub.Store.Nodes() {
		if n.Status != nil {
			for _, cc := range n.Status.Countries {
				ccs[cc] = true
			}
		}
	}
	p.mu.Lock()
	for cc := range p.wanted {
		ccs[cc] = true
	}
	p.mu.Unlock()
	for cc := range ccs {
		c.Countries.Deny = append(c.Countries.Deny, cc)
	}
	sort.Strings(c.Countries.Deny)
	return c
}

// Update downloads what is due.
func (p *PanelFeeds) Update(ctx context.Context) {
	p.run.Lock()
	defer p.run.Unlock()
	c := p.config()
	if len(c.Blocklist) > 0 || c.Countries.Active() {
		res := p.store.Update(ctx, c, false)
		if res.Changed() {
			slog.Info("central: lists downloaded for the servers", "lists", strings.Join(res.Updated, ","))
			p.hub.Log("INFO", "lists downloaded for the servers", map[string]string{"lists": strings.Join(res.Updated, ", ")})
		}
		for _, err := range res.Errors {
			slog.Warn("central: list download failed", "err", err)
		}
	}
	// the version: every copy's size and time
	var b strings.Builder
	for _, l := range c.Blocklist {
		if fi, err := os.Stat(p.store.BlocklistFile(l.Name)); err == nil {
			fmt.Fprintf(&b, "%s %d %d\n", l.Name, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	for _, cc := range c.Countries.Deny {
		if fi, err := os.Stat(p.store.CountryFile(cc)); err == nil {
			fmt.Fprintf(&b, "%s %d %d\n", cc, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	v := hex.EncodeToString(sum[:6])
	p.mu.Lock()
	changed := p.version != "" && p.version != v
	p.version = v
	p.mu.Unlock()
	if changed {
		p.hub.WakeAll() // servers learn the new version and ask right away
	}
}

// StatusOf is the panel's own download state of a list.
func (p *PanelFeeds) StatusOf(name string) (feeds.Status, bool) { return p.store.StatusOf(name) }

// read returns a copy, compressed, with its version (cached while the file
// does not change).
func (p *PanelFeeds) read(path string) (feedFile, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return feedFile{}, err
	}
	p.mu.Lock()
	if f, ok := p.cache[path]; ok && f.size == fi.Size() && f.mod.Equal(fi.ModTime()) {
		p.mu.Unlock()
		return f, nil
	}
	p.mu.Unlock()
	data, err := os.ReadFile(path)
	if err != nil {
		return feedFile{}, err
	}
	sum := sha256.Sum256(data)
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	zw.Write(data)
	zw.Close()
	f := feedFile{size: fi.Size(), mod: fi.ModTime(), version: hex.EncodeToString(sum[:8]), gz: gz.Bytes(),
		count: bytes.Count(data, []byte{'\n'})}
	p.mu.Lock()
	p.cache[path] = f
	p.mu.Unlock()
	return f, nil
}

var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)

// serve answers GET /agent/v1/feed/{kind}/{name}?have=<version>.
func (p *PanelFeeds) serve(w http.ResponseWriter, r *http.Request) {
	kind, name := r.PathValue("kind"), r.PathValue("name")
	var path, source, key string
	skipped := 0
	switch kind {
	case "bl":
		b, ok := p.listByName(name)
		if !ok || !b.panelSource() {
			agentFail(w, http.StatusNotFound, "the panel does not download "+name)
			return
		}
		path, source, key = p.store.BlocklistFile(name), b.URL, name
		if st, ok := p.store.StatusOf(name); ok {
			skipped = st.Skipped
		}
	case "cc":
		if !countryCode.MatchString(name) {
			agentFail(w, http.StatusNotFound, "not a country code")
			return
		}
		path, key = p.store.CountryFile(name), feeds.CountriesKey
		if st, ok := p.store.StatusOf(key); ok {
			source = st.Source
		}
	default:
		agentFail(w, http.StatusNotFound, "unknown kind")
		return
	}
	f, err := p.read(path)
	if err != nil {
		// not downloaded yet: say why, and fetch it now
		if kind == "cc" {
			p.mu.Lock()
			p.wanted[name] = true
			p.mu.Unlock()
		}
		p.Trigger()
		if st, ok := p.store.StatusOf(key); ok && st.Error != "" && st.LastSuccess.IsZero() {
			agentFail(w, http.StatusBadGateway, "the panel's download failed: "+st.Error)
			return
		}
		agentFail(w, http.StatusServiceUnavailable, "pending")
		return
	}
	w.Header().Set("X-Feed-Version", f.version)
	if r.URL.Query().Get("have") == f.version {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("X-Feed-Source", source)
	w.Header().Set("X-Feed-Skipped", strconv.Itoa(skipped))
	w.Write(f.gz)
}

func (p *PanelFeeds) listByName(name string) (SharedBlocklist, bool) {
	for _, b := range p.hub.Store.SharedBlocklists() {
		if b.Name == name {
			return b, true
		}
	}
	return SharedBlocklist{}, false
}

// panelSource reports whether the panel downloads the list ("panel" is the
// default).
func (b SharedBlocklist) panelSource() bool { return b.Source != "direct" }

// ---- on the server: fetch the panel's copies ----

// FeedClient fetches the panel's copies for a server joined to it.
type FeedClient struct {
	cfg config.Central

	once   sync.Once
	client *http.Client
	err    error
}

// NewFeedClient is set as engine.PanelFeeds by the program.
func NewFeedClient(c config.Central) feeds.Panel { return &FeedClient{cfg: c} }

// Get fetches one copy.
func (c *FeedClient) Get(ctx context.Context, kind, name, have string) (feeds.PanelCopy, error) {
	c.once.Do(func() { c.client, c.err = NodeClient(c.cfg.Dir) })
	if c.err != nil {
		return feeds.PanelCopy{}, c.err
	}
	u := strings.TrimRight(c.cfg.URL, "/") + "/agent/v1/feed/" + kind + "/" + url.PathEscape(name) + "?have=" + url.QueryEscape(have)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return feeds.PanelCopy{}, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return feeds.PanelCopy{}, err
	}
	defer resp.Body.Close()
	version := resp.Header.Get("X-Feed-Version")
	switch resp.StatusCode {
	case http.StatusNotModified:
		return feeds.PanelCopy{NotModified: true, Version: version}, nil
	case http.StatusServiceUnavailable:
		return feeds.PanelCopy{}, feeds.ErrPending
	case http.StatusOK:
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var e struct{ Error string }
		if jsonErr := json.Unmarshal(msg, &e); jsonErr == nil && e.Error != "" {
			return feeds.PanelCopy{}, errors.New(e.Error)
		}
		return feeds.PanelCopy{}, fmt.Errorf("the panel answered %s", resp.Status)
	}
	zr, err := gzip.NewReader(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return feeds.PanelCopy{}, err
	}
	var ps []netip.Prefix
	sc := bufio.NewScanner(io.LimitReader(zr, 256<<20))
	for sc.Scan() {
		if p, err := lists.ParseIP(sc.Text()); err == nil {
			ps = append(ps, p)
		}
	}
	if err := sc.Err(); err != nil {
		return feeds.PanelCopy{}, err
	}
	skipped, _ := strconv.Atoi(resp.Header.Get("X-Feed-Skipped"))
	return feeds.PanelCopy{Version: version, Prefixes: slices.Clip(ps), Skipped: skipped, Source: resp.Header.Get("X-Feed-Source")}, nil
}
