package central

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/engine"
)

func TestMonitor(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHub(st, nil)
	now := time.Now()
	a := st.enroll(Token{Group: DefaultGroup, Name: "alpha"}, "a", "", "192.0.2.1")
	b := st.enroll(Token{Group: DefaultGroup, Name: "beta"}, "b", "", "192.0.2.2")
	ok := &api.StatusResponse{Status: engine.Status{Active: true}}
	st.update(a.ID, func(n *Node) { n.LastSeen, n.Status = now, ok })
	st.update(b.ID, func(n *Node) { n.LastSeen, n.Status = now, &api.StatusResponse{Status: engine.Status{Active: false}} })

	var mu sync.Mutex
	var mails []string
	m := NewMonitor(h, Alerts{Email: "x@example.com", OfflineAfter: config.Duration{Duration: 3 * time.Minute}, MaxPerHour: 10, Notify: ProblemKinds})
	m.send = func(subject, body string) error {
		mu.Lock()
		mails = append(mails, subject+"\n"+body)
		mu.Unlock()
		return nil
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(mails) }
	last := func() string { mu.Lock(); defer mu.Unlock(); return mails[len(mails)-1] }

	m.Check(now) // first check: beta's firewall is already off, nothing sent
	time.Sleep(50 * time.Millisecond)
	if count() != 0 {
		t.Fatalf("first check sent mail: %v", mails)
	}
	// alpha goes silent, beta's firewall comes back: one mail with both.
	st.update(b.ID, func(n *Node) { n.Status, n.LastSeen = ok, now.Add(4*time.Minute) })
	m.Check(now.Add(4 * time.Minute))
	waitFor(t, "digest", func() bool { return count() == 1 })
	if mail := last(); !strings.Contains(mail, "2 changes") || !strings.Contains(mail, "PROBLEM  alpha is offline") || !strings.Contains(mail, "OK       beta: the firewall is running again") {
		t.Errorf("digest:\n%s", mail)
	}
	// Still offline: nothing new.
	st.update(b.ID, func(n *Node) { n.LastSeen = now.Add(5 * time.Minute) })
	m.Check(now.Add(5 * time.Minute))
	time.Sleep(50 * time.Millisecond)
	if count() != 1 {
		t.Error("repeated alert")
	}
	// alpha returns with rules waiting for confirmation.
	dl := now.Add(10 * time.Minute)
	st.update(b.ID, func(n *Node) { n.LastSeen = now.Add(6 * time.Minute) })
	st.update(a.ID, func(n *Node) {
		n.LastSeen = now.Add(6 * time.Minute)
		n.Status = &api.StatusResponse{Status: engine.Status{Active: true, PendingDeadline: &dl}}
	})
	m.Check(now.Add(6 * time.Minute))
	waitFor(t, "back online", func() bool { return count() == 2 })
	if mail := last(); !strings.Contains(mail, "alpha is back online") || !strings.Contains(mail, "waiting for confirmation") {
		t.Errorf("recovery:\n%s", mail)
	}
	if evs := st.Events("", 10, func(e FleetEvent) bool { return e.Msg == "server problem" }); len(evs) != 2 {
		t.Errorf("activity has %d problems", len(evs))
	}
}
