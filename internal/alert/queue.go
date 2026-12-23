package alert

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/textproto"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Queue sends alerts in the background and keeps those that could not be
// sent (DNS or the mail server down for a while), trying again until they
// leave or are MaxAge old. It is saved to disk before the first try, so a
// restart in between, usual after a system update, loses nothing.
type Queue struct {
	Path string // JSON file; "" keeps the queue in memory only
	Send func(subject, body string) error

	once  sync.Once
	mu    sync.Mutex
	items []queued
	kick  chan struct{}
}

type queued struct {
	Time    time.Time `json:"time"`
	Subject string    `json:"subject"`
	Body    string    `json:"body"`
	Error   string    `json:"error,omitempty"` // why the last try failed
}

// Limits of the queue.
const (
	MaxQueued = 200
	MaxAge    = 3 * 24 * time.Hour
)

// Waits between tries (the last one repeats).
var retryWaits = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}

// Start loads what an earlier run left unsent and starts sending. Add
// does it too; calling it again does nothing.
func (q *Queue) Start() {
	q.once.Do(func() {
		q.kick = make(chan struct{}, 1)
		q.mu.Lock()
		if q.Path != "" {
			if b, err := os.ReadFile(q.Path); err == nil {
				if json.Unmarshal(b, &q.items) != nil {
					q.items = nil
				}
			}
		}
		left := len(q.items)
		q.mu.Unlock()
		if left > 0 {
			slog.Info("sending alerts left from before the restart", "count", left)
			q.kick <- struct{}{}
		}
		go q.loop()
	})
}

// Add queues an alert; it is sent right away when mail works.
func (q *Queue) Add(subject, body string) {
	q.Start()
	q.mu.Lock()
	if len(q.items) >= MaxQueued {
		slog.Warn("alert dropped: too many wait to be sent", "subject", q.items[0].Subject)
		q.items = append([]queued{}, q.items[1:]...)
	}
	q.items = append(q.items, queued{Time: time.Now(), Subject: subject, Body: body})
	q.save()
	q.mu.Unlock()
	select {
	case q.kick <- struct{}{}:
	default:
	}
}

// Len is how many alerts wait to be sent.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

func (q *Queue) loop() {
	fails := 0
	var again <-chan time.Time
	for {
		select {
		case <-q.kick:
		case <-again:
		}
		again = nil
		err := q.flush()
		if err == nil {
			fails = 0
			continue
		}
		wait := retryWaits[min(fails, len(retryWaits)-1)]
		fails++
		slog.Warn("alert not sent, trying again later", "err", err, "waiting", q.Len(), "retry_in", wait.String())
		again = time.After(wait)
	}
}

// refused reports whether the mail server gave a final answer (5xx): the
// same message, or the same wrong password, is not worth repeating.
func refused(err error) bool {
	var te *textproto.Error
	return errors.As(err, &te) && te.Code >= 500
}

// flush sends the queue in order, stopping at the first failure that may
// pass (one try at a time while mail is down).
func (q *Queue) flush() error {
	for {
		q.mu.Lock()
		if len(q.items) == 0 {
			q.mu.Unlock()
			return nil
		}
		it := q.items[0]
		q.mu.Unlock()

		body := it.Body
		if it.Error != "" {
			body = fmt.Sprintf("This alert is late: it dates from %s and could not be sent then\n(%s).\n\n%s",
				it.Time.Format("Mon, 02 Jan 2006 15:04"), it.Error, it.Body)
		}
		err := q.Send(it.Subject, body)

		q.mu.Lock()
		// a full queue may have dropped its head meanwhile
		head := len(q.items) > 0 && q.items[0].Time.Equal(it.Time) && q.items[0].Subject == it.Subject
		switch {
		case err != nil && !refused(err) && time.Since(it.Time) < MaxAge:
			if head {
				q.items[0].Error = err.Error()
				q.save()
			}
			q.mu.Unlock()
			return err
		case err != nil:
			slog.Warn("alert not sent, giving up", "subject", it.Subject, "err", err)
		case it.Error != "":
			slog.Info("late alert sent", "subject", it.Subject, "from", it.Time.Format("2006-01-02 15:04:05"))
		}
		if head {
			q.items = append([]queued{}, q.items[1:]...)
			q.save()
		}
		q.mu.Unlock()
	}
}

// save writes the queue (caller holds mu).
func (q *Queue) save() {
	if q.Path == "" {
		return
	}
	if len(q.items) == 0 {
		os.Remove(q.Path)
		return
	}
	b, err := json.Marshal(q.items)
	if err == nil {
		os.MkdirAll(filepath.Dir(q.Path), 0o700)
		tmp := q.Path + ".tmp"
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, q.Path)
		}
	}
	if err != nil {
		slog.Warn("saving the alert queue failed", "err", err)
	}
}
