package daemon

import (
	"testing"
	"time"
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
