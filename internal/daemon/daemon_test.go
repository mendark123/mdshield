package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/rbl"
)

func TestRecentLogins(t *testing.T) {
	var r recentLogins
	if !r.first("ssh|root|1.2.3.4", time.Minute) {
		t.Fatal("first")
	}
	if r.first("ssh|root|1.2.3.4", time.Minute) {
		t.Fatal("second within the window must be skipped")
	}
	if !r.first("ssh|root|5.6.7.8", time.Minute) {
		t.Fatal("another address is a new login")
	}
	r.seen["ssh|root|1.2.3.4"] = time.Now().Add(-2 * time.Minute)
	if !r.first("ssh|root|1.2.3.4", time.Minute) {
		t.Fatal("after the window it is new again")
	}
}

func TestRBLFinding(t *testing.T) {
	prev := rbl.Report{Addrs: []string{"203.0.113.5"}, Results: []rbl.Result{{Addr: "203.0.113.5", List: "bl.spamcop.net"}}}
	cur := rbl.Report{Addrs: []string{"203.0.113.5"}, Results: []rbl.Result{{Addr: "203.0.113.5", List: "bl.spamcop.net", Listed: true, Answer: "127.0.0.2"}}}
	f, ok := rblFinding(prev, cur)
	if !ok || f.Reason != "blacklist: 203.0.113.5 listed on bl.spamcop.net" || !strings.Contains(f.Detail, "NEW") {
		t.Fatalf("%v %+v", ok, f)
	}
	if _, ok := rblFinding(cur, cur); ok {
		t.Fatal("no change reported")
	}
}
