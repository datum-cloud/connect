package networkdns

import (
	"sync"
	"time"
)

// HoldDown keeps the last resolver a NetworkContext yielded for a period
// after the NetworkContext stops yielding one. Galactic ends a session whose
// key routes change, so a resolver that disappears for a moment must not
// remove its route from every key and add it back. The zero value is ready
// to use. It lives in memory: after a restart, a resolver already missing is
// dropped at once.
type HoldDown struct {
	mu   sync.Mutex
	seen map[string]held
}

type held struct {
	candidate Candidate
	lost      time.Time
}

// Observe records the resolver derived for key at now and returns the one
// to grant. A non-nil candidate is returned as is and replaces anything held,
// so a resolver that moves takes effect at once. A nil candidate returns the
// last resolver seen for key until period has passed since it was first
// missing, then nil. While a lost resolver is held, the second result is how
// long is left of the hold: the time the caller must look again, since nothing
// else announces the end of a hold. It is zero otherwise.
func (h *HoldDown) Observe(key string, candidate *Candidate, now time.Time, period time.Duration) (*Candidate, time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.seen == nil {
		h.seen = map[string]held{}
	}
	if candidate != nil {
		h.seen[key] = held{candidate: *candidate}
		return candidate, 0
	}
	entry, ok := h.seen[key]
	if !ok {
		return nil, 0
	}
	if entry.lost.IsZero() {
		entry.lost = now
		h.seen[key] = entry
	}
	if now.Sub(entry.lost) >= period {
		delete(h.seen, key)
		return nil, 0
	}
	kept := entry.candidate
	return &kept, period - now.Sub(entry.lost)
}
