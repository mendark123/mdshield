package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
)

func prefixes(ps []netip.Prefix) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, " ")
}

func TestParseFormats(t *testing.T) {
	spamhaus := `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2a06:e480::/29","sblid":"SBL301771","rir":"ripencc"}
{"type":"metadata","timestamp":1764633600,"size":1234,"records":2}`
	ps, err := Parse(strings.NewReader(spamhaus), "auto", 100)
	if err != nil || prefixes(ps) != "1.10.16.0/20 2a06:e480::/29" {
		t.Fatalf("spamhaus json: %v %v", prefixes(ps), err)
	}
	plain := "# comment\n; also comment\n45.12.0.0/16 ; SBL123\n185.220.101.7\n\nnot an ip\n2001:4860::1 # v6\n"
	ps, _ = Parse(strings.NewReader(plain), "auto", 100)
	if prefixes(ps) != "45.12.0.0/16 185.220.101.7/32 2001:4860::1/128" {
		t.Fatalf("plain: %v", prefixes(ps))
	}
	dshield := "#   comments\n83.222.191.0\t83.222.191.255\t24\t2579\tGCN-AS GCN AD\tBG\tnoc@gcn.bg\n165.232.35.0\t165.232.35.255\t24\t1614\tDIGITALOCEAN\tUS\tabuse@x\n"
	ps, _ = Parse(strings.NewReader(dshield), "dshield", 100)
	if prefixes(ps) != "83.222.191.0/24 165.232.35.0/24" {
		t.Fatalf("dshield: %v", prefixes(ps))
	}
	if _, err := Parse(strings.NewReader(strings.Repeat("1.2.3.4\n", 11)), "auto", 10); err == nil {
		t.Fatal("max_entries not enforced")
	}
}

func TestFilterReserved(t *testing.T) {
	in := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.90.0/24"),
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("45.12.0.0/16"), netip.MustParsePrefix("fe80::/64")}
	kept, skipped := FilterReserved(in)
	if prefixes(kept) != "45.12.0.0/16" || skipped != 4 {
		t.Fatalf("kept %v skipped %d", prefixes(kept), skipped)
	}
}

func TestRangeToPrefixes(t *testing.T) {
	cases := map[[2]string]string{
		{"1.0.0.0", "1.0.0.255"}:                              "1.0.0.0/24",
		{"1.0.0.0", "1.0.1.127"}:                              "1.0.0.0/24 1.0.1.0/25",
		{"10.0.0.1", "10.0.0.6"}:                              "10.0.0.1/32 10.0.0.2/31 10.0.0.4/31 10.0.0.6/32",
		{"0.0.0.0", "255.255.255.255"}:                        "0.0.0.0/0",
		{"2001:db8::", "2001:db8:0:ffff:ffff:ffff:ffff:ffff"}: "2001:db8::/48",
		{"255.255.255.255", "255.255.255.255"}:                "255.255.255.255/32",
	}
	for in, want := range cases {
		got := prefixes(RangeToPrefixes(netip.MustParseAddr(in[0]), netip.MustParseAddr(in[1])))
		if got != want {
			t.Errorf("%v: got %s want %s", in, got, want)
		}
	}
}

func TestParseDBIPMergesAdjacent(t *testing.T) {
	csv := "1.0.0.0,1.0.0.255,AU\n2.16.0.0,2.16.127.255,RO\n2.16.128.0,2.16.255.255,RO\n5.2.0.0,5.2.0.255,DE\n2a02:2f00::,2a02:2f0f:ffff:ffff:ffff:ffff:ffff:ffff,RO\n"
	m, err := ParseDBIP(strings.NewReader(csv), map[string]bool{"RO": true})
	if err != nil {
		t.Fatal(err)
	}
	if prefixes(m["RO"]) != "2.16.0.0/16 2a02:2f00::/28" || len(m["DE"]) != 0 {
		t.Fatalf("got %v", m)
	}
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

func TestUpdateAndLoad(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	calls := map[string]int{}
	fail := false
	s := &Store{Dir: t.TempDir(), Now: func() time.Time { return now }}
	s.Fetch = func(_ context.Context, url string) ([]byte, error) {
		calls[url]++
		switch {
		case fail:
			return nil, fmt.Errorf("network down")
		case url == "https://lists.example/drop.txt":
			return []byte("45.12.0.0/16\n10.0.0.0/8\n"), nil
		case strings.Contains(url, "2026-12"):
			return nil, &HTTPError{Code: http.StatusNotFound, Status: "404 Not Found"}
		case strings.Contains(url, "2026-11"):
			return gz("2.16.0.0,2.16.255.255,RO\n5.2.0.0,5.2.0.255,CN\n"), nil
		}
		return nil, fmt.Errorf("unexpected %s", url)
	}
	cfg := config.Default()
	cfg.Blocklist = []config.Blocklist{{Name: "drop", URL: "https://lists.example/drop.txt"}}
	cfg.Countries.Deny = []string{"CN"}
	cfg.Countries.AllowOnly = []string{"RO"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	res := s.Update(context.Background(), cfg, false)
	if len(res.Errors) != 0 || !res.Changed() {
		t.Fatalf("update: %+v", res)
	}
	d := s.Load(cfg)
	if prefixes(d.Blocklist) != "45.12.0.0/16" || prefixes(d.Deny) != "5.2.0.0/24" || prefixes(d.Allow) != "2.16.0.0/16" || len(d.Missing) != 0 {
		t.Fatalf("load: %+v", d)
	}
	if got := s.Lookup(cfg, netip.MustParseAddr("2.16.4.4")); len(got) != 1 || got[0] != "country RO (allowed)" {
		t.Fatalf("lookup: %v", got)
	}
	st := s.Statuses(cfg)
	if len(st) != 2 || st[0].Entries != 1 || st[0].Skipped != 1 || !strings.Contains(st[1].Source, "2026-11") {
		t.Fatalf("statuses: %+v", st)
	}

	// not due yet: nothing is downloaded again
	before := len(calls)
	now = now.Add(time.Hour)
	if res := s.Update(context.Background(), cfg, false); res.Changed() || len(calls) != before {
		t.Fatalf("downloaded although not due: %+v %v", res, calls)
	}
	// due, but the network fails: old data is kept, retried only after an hour
	now = now.Add(24 * time.Hour)
	fail = true
	if res := s.Update(context.Background(), cfg, false); len(res.Errors) == 0 {
		t.Fatal("expected errors")
	}
	if d := s.Load(cfg); prefixes(d.Blocklist) != "45.12.0.0/16" {
		t.Fatal("old data lost after a failed download")
	}
	n := calls["https://lists.example/drop.txt"]
	now = now.Add(10 * time.Minute)
	s.Update(context.Background(), cfg, false)
	if calls["https://lists.example/drop.txt"] != n {
		t.Fatal("retried before an hour passed")
	}
	// a new country without data is fetched immediately
	fail = false
	cfg.Countries.Deny = append(cfg.Countries.Deny, "RU")
	if d := s.Load(cfg); len(d.Missing) != 1 || d.Missing[0] != "RU" {
		t.Fatalf("missing: %v", d.Missing)
	}
}

// TestLiveFeeds downloads the real lists (CI job "live-feeds"; needs
// internet): MDSHIELD_LIVE_FEEDS=1 go test -run Live -v ./internal/feeds
func TestLiveFeeds(t *testing.T) {
	if os.Getenv("MDSHIELD_LIVE_FEEDS") == "" {
		t.Skip("set MDSHIELD_LIVE_FEEDS=1")
	}
	fetch := HTTPFetcher("ci")
	ctx := context.Background()
	shipped, err := os.ReadFile(filepath.Join("..", "..", "etc", "blocklists.toml"))
	if err != nil {
		t.Fatal(err)
	}
	lists, err := config.ParseBlocklists(shipped)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range lists {
		data, err := fetch(ctx, b.URL)
		if err != nil {
			t.Errorf("%s (%s): %v", b.Name, b.URL, err)
			continue
		}
		if len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b {
			data, _ = gunzip(data)
		}
		ps, err := Parse(bytes.NewReader(data), b.Format, b.MaxEntries)
		kept, skipped := FilterReserved(ps)
		t.Logf("%-18s %8d bytes %7d entries %4d reserved skipped  first %v", b.Name, len(data), len(kept), skipped, kept[:min(2, len(kept))])
		if err != nil || len(kept) < 5 {
			t.Errorf("%s: parsed %d entries, err %v", b.Name, len(kept), err)
		}
	}
	now := time.Now().UTC()
	var data []byte
	for _, m := range []time.Time{now, now.AddDate(0, -1, 0)} {
		u := fmt.Sprintf(DBIPURL, m.Format("2006-01"))
		if data, err = fetch(ctx, u); err == nil {
			t.Logf("%s: %d bytes", u, len(data))
			break
		}
		t.Logf("%s: %v", u, err)
	}
	if err != nil {
		t.Fatalf("DB-IP: %v", err)
	}
	start := time.Now()
	raw, err := gunzip(data)
	if err != nil {
		t.Fatal(err)
	}
	byCC, err := ParseDBIP(bytes.NewReader(raw), map[string]bool{"RO": true, "US": true, "CN": true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("DB-IP parsed in %v: RO %d, CN %d, US %d prefixes", time.Since(start).Round(time.Millisecond), len(byCC["RO"]), len(byCC["CN"]), len(byCC["US"]))
	if len(byCC["RO"]) < 50 || len(byCC["US"]) < 1000 {
		t.Errorf("too few prefixes: RO %d US %d", len(byCC["RO"]), len(byCC["US"]))
	}
}
