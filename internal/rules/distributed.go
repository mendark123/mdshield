package rules

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// AccountTracker counts, per account of a service, the distinct addresses
// seen within a window: failures for distributed attacks (CSF
// LF_DISTATTACK), successful logins for compromised accounts (CSF
// LF_DISTSMTP, LF_DISTFTP).
type AccountTracker struct {
	mu   sync.Mutex
	accs map[string]*accountHits
}

type accountHits struct {
	addrs     map[netip.Addr]time.Time
	triggered time.Time // when the account last crossed the threshold
	last      time.Time
}

// Limits keep memory bounded when an attack sprays random account names.
const (
	MaxTrackedAccounts = 20000
	MaxAddrsPerAccount = 2000
)

func NewAccountTracker() *AccountTracker {
	return &AccountTracker{accs: map[string]*accountHits{}}
}

// Hit records address a for an account (key: kind, rule and account) and
// returns the addresses to act on: every address seen within window when
// the account first reaches need distinct addresses (first is true), then,
// while the attack lasts (until window passes without a hit), each
// address right away. Otherwise it returns nil.
func (t *AccountTracker) Hit(key string, a netip.Addr, now time.Time, window time.Duration, need int) (act []netip.Addr, first bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.accs[key]
	if h == nil {
		if len(t.accs) >= MaxTrackedAccounts {
			t.gcLocked(now, window)
			if len(t.accs) >= MaxTrackedAccounts {
				return nil, false
			}
		}
		h = &accountHits{addrs: map[netip.Addr]time.Time{}}
		t.accs[key] = h
	}
	for x, seen := range h.addrs {
		if now.Sub(seen) >= window {
			delete(h.addrs, x)
		}
	}
	_, known := h.addrs[a]
	if known || len(h.addrs) < MaxAddrsPerAccount {
		h.addrs[a] = now
	}
	h.last = now
	if !h.triggered.IsZero() && now.Sub(h.triggered) < window {
		// the attack goes on: catch every address that tries again (one
		// still banned is reported as already banned by the engine; one
		// whose ban ended is banned again and counts towards perm_after)
		h.triggered = now
		return []netip.Addr{a}, false
	}
	if len(h.addrs) < need {
		return nil, false
	}
	h.triggered = now
	for x := range h.addrs {
		act = append(act, x)
	}
	sort.Slice(act, func(i, j int) bool { return act[i].Less(act[j]) })
	return act, true
}

// GC forgets accounts with no activity within window.
func (t *AccountTracker) GC(now time.Time, window time.Duration) {
	t.mu.Lock()
	t.gcLocked(now, window)
	t.mu.Unlock()
}

func (t *AccountTracker) gcLocked(now time.Time, window time.Duration) {
	for k, h := range t.accs {
		if now.Sub(h.last) >= window {
			delete(t.accs, k)
		}
	}
}
