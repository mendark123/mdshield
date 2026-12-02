package daemon

import (
	"context"
	"log/slog"
	"sync"

	"github.com/mendark123/mdshield/internal/api"
)

// EventLog is a slog.Handler that forwards records to an inner handler and
// keeps the most recent ones in memory for the web interface.
type EventLog struct {
	inner slog.Handler
	attrs []slog.Attr
	ring  *ring
}

type ring struct {
	mu   sync.Mutex
	buf  []api.Event
	next int
	full bool
	seq  uint64
	wake chan struct{} // signalled on every stored event
}

// NewEventLog keeps size events; inner may be nil (store only).
func NewEventLog(size int, inner slog.Handler) *EventLog {
	return &EventLog{inner: inner, ring: &ring{buf: make([]api.Event, size), wake: make(chan struct{}, 1)}}
}

func (h *EventLog) Enabled(ctx context.Context, l slog.Level) bool {
	if h.inner != nil {
		return h.inner.Enabled(ctx, l)
	}
	return l >= slog.LevelInfo
}

func (h *EventLog) Handle(ctx context.Context, r slog.Record) error {
	ev := api.Event{Time: r.Time, Level: r.Level.String(), Msg: r.Message, Attrs: map[string]string{}}
	for _, a := range h.attrs {
		ev.Attrs[a.Key] = a.Value.String()
	}
	r.Attrs(func(a slog.Attr) bool {
		ev.Attrs[a.Key] = a.Value.String()
		return true
	})
	if r.Level >= slog.LevelInfo {
		h.ring.mu.Lock()
		h.ring.seq++
		ev.Seq = h.ring.seq
		h.ring.buf[h.ring.next] = ev
		h.ring.next = (h.ring.next + 1) % len(h.ring.buf)
		if h.ring.next == 0 {
			h.ring.full = true
		}
		h.ring.mu.Unlock()
		select {
		case h.ring.wake <- struct{}{}:
		default:
		}
	}
	if h.inner != nil {
		return h.inner.Handle(ctx, r)
	}
	return nil
}

func (h *EventLog) WithAttrs(as []slog.Attr) slog.Handler {
	cp := *h
	cp.attrs = append(append([]slog.Attr{}, h.attrs...), as...)
	if h.inner != nil {
		cp.inner = h.inner.WithAttrs(as)
	}
	return &cp
}

func (h *EventLog) WithGroup(name string) slog.Handler {
	cp := *h
	if h.inner != nil {
		cp.inner = h.inner.WithGroup(name)
	}
	return &cp
}

// Snapshot returns stored events, newest first.
func (h *EventLog) Snapshot() []api.Event {
	h.ring.mu.Lock()
	defer h.ring.mu.Unlock()
	n := h.ring.next
	if h.ring.full {
		n = len(h.ring.buf)
	}
	out := make([]api.Event, 0, n)
	for i := 0; i < n; i++ {
		idx := (h.ring.next - 1 - i + len(h.ring.buf)) % len(h.ring.buf)
		out = append(out, h.ring.buf[idx])
	}
	return out
}

// Since returns up to max events newer than seq, oldest first, and the
// latest sequence number. Events that already fell out of the buffer are
// skipped.
func (h *EventLog) Since(seq uint64, max int) ([]api.Event, uint64) {
	all := h.Snapshot() // newest first
	h.ring.mu.Lock()
	last := h.ring.seq
	h.ring.mu.Unlock()
	var out []api.Event
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Seq > seq {
			out = append(out, all[i])
			if len(out) == max {
				break
			}
		}
	}
	return out, last
}

// Wake is signalled when new events are stored (one listener).
func (h *EventLog) Wake() <-chan struct{} { return h.ring.wake }
