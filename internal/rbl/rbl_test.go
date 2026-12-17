package rbl

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

type fakeDNS map[string][]string

func (f fakeDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := f[h]; ok {
		if v == nil {
			return nil, &net.DNSError{Err: "timeout", Name: h, IsTimeout: true}
		}
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func (f fakeDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	return []string{"Listed for spam, see https://example.org/" + n}, nil
}

func TestPublic(t *testing.T) {
	save := Interfaces
	defer func() { Interfaces = save }()
	Interfaces = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.168.1.5"),
			netip.MustParseAddr("100.64.1.1"), netip.MustParseAddr("203.0.113.5"),
			netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("10.0.0.1")}
	}
	got := Public([]string{"198.51.100.7", "203.0.113.5", "10.1.1.1"})
	if strings.Join(got, ",") != "198.51.100.7,203.0.113.5" {
		t.Fatalf("%v", got)
	}
}

func TestCheck(t *testing.T) {
	dns := fakeDNS{
		"5.113.0.203.zen.spamhaus.org":       {"127.0.0.4"},
		"5.113.0.203.bl.spamcop.net":         nil, // timeout
		"5.113.0.203.b.barracudacentral.org": {"127.255.255.254"},
	}
	r := Check(context.Background(), dns, []string{"203.0.113.5"},
		[]string{"zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org", "psbl.surriel.com"})
	if len(r.Results) != 4 {
		t.Fatalf("%+v", r.Results)
	}
	l := r.Listed()
	if len(l) != 1 || l[0].List != "zen.spamhaus.org" || l[0].Answer != "127.0.0.4" || !strings.Contains(l[0].Reason, "Listed for spam") {
		t.Fatalf("listed: %+v", l)
	}
	txt := Text(r)
	for _, want := range []string{"LISTED   203.0.113.5", "Refused the query: b.barracudacentral.org", "No answer: bl.spamcop.net (no answer)"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text lacks %q:\n%s", want, txt)
		}
	}

	// delisted from zen; spamcop still not answering says nothing
	prev := r
	cur := Check(context.Background(), fakeDNS{"5.113.0.203.bl.spamcop.net": nil}, []string{"203.0.113.5"},
		[]string{"zen.spamhaus.org", "bl.spamcop.net"})
	added, removed := Changes(prev, cur)
	if len(added) != 0 || len(removed) != 1 || removed[0].List != "zen.spamhaus.org" {
		t.Fatalf("changes: %+v %+v", added, removed)
	}
	added, _ = Changes(Report{}, prev)
	if len(added) != 1 {
		t.Fatalf("first report: %+v", added)
	}

	p := filepath.Join(t.TempDir(), "rbl.json")
	if err := Save(p, prev); err != nil {
		t.Fatal(err)
	}
	if got := Load(p); len(got.Listed()) != 1 {
		t.Fatalf("load: %+v", got)
	}
}

func TestNoPublicAddress(t *testing.T) {
	if !strings.Contains(Text(Report{}), "No public IPv4 address") {
		t.Fatal(Text(Report{}))
	}
}
