package alert

import (
	"errors"
	"fmt"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type outbox struct {
	mu    sync.Mutex
	err   error
	tries int
	sent  []string
}

func (o *outbox) send(subject, body string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.tries++
	if o.err != nil {
		return o.err
	}
	o.sent = append(o.sent, subject+"\n"+body)
	return nil
}

func (o *outbox) set(err error) { o.mu.Lock(); o.err = err; o.mu.Unlock() }

func (o *outbox) state() (int, []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.tries, append([]string{}, o.sent...)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timeout: " + what)
}

func TestQueue(t *testing.T) {
	old := retryWaits
	retryWaits = []time.Duration{50 * time.Millisecond}
	defer func() { retryWaits = old }()
	path := filepath.Join(t.TempDir(), "mail-queue.json")

	// the DNS lookup fails for a while: sent later, in order, saying so
	o := &outbox{err: errors.New("lookup mail.example.com: server misbehaving")}
	q := &Queue{Path: path, Send: o.send}
	q.Add("9 packages updated", "kernel")
	q.Add("second", "two")
	waitFor(t, "a few tries", func() bool { n, _ := o.state(); return n >= 3 })
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("queue not saved: %v", err)
	}
	o.set(nil)
	waitFor(t, "sent", func() bool { return q.Len() == 0 })
	_, sent := o.state()
	if len(sent) != 2 || !strings.HasPrefix(sent[0], "9 packages updated\nThis alert is late") ||
		!strings.Contains(sent[0], "server misbehaving") || !strings.HasSuffix(sent[0], "kernel") || sent[1] != "second\ntwo" {
		t.Fatalf("sent: %q", sent)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("an empty queue leaves no file")
	}

	// a final refusal (5xx) is not repeated and does not hold up the rest
	o = &outbox{err: fmt.Errorf("smtp login: %w", &textproto.Error{Code: 535, Msg: "bad password"})}
	q = &Queue{Path: path, Send: o.send}
	q.Add("refused", "x")
	waitFor(t, "given up", func() bool { return q.Len() == 0 })
	time.Sleep(150 * time.Millisecond)
	if n, _ := o.state(); n != 1 {
		t.Fatalf("a refused alert was tried %d times", n)
	}
}

func TestQueueAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mail-queue.json")
	o := &outbox{err: errors.New("network is unreachable")}
	q := &Queue{Path: path, Send: o.send}
	q.Add("before the reboot", "x")
	waitFor(t, "first try", func() bool {
		b, _ := os.ReadFile(path)
		return strings.Contains(string(b), "network is unreachable")
	})
	o2 := &outbox{}
	q2 := &Queue{Path: path, Send: o2.send}
	q2.Start()
	waitFor(t, "sent after the restart", func() bool { _, s := o2.state(); return len(s) == 1 })
}
