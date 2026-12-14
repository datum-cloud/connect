package networkdns

import (
	"sync"
	"time"
)

// Settle bounds how long a grant waits for a resolver that has not appeared.
// The wait ends one period after the object it waits on was created, and
// never later than one period after this process first waited, so a creation
// time ahead of the clock cannot stretch it. The zero value is ready to use.
// It lives in memory: after a restart the wait counts from the restart.
type Settle struct {
	mu    sync.Mutex
	first map[string]waitStart
}

// waitStart is when a wait on an object began being counted, for the
// incarnation of it created at created.
type waitStart struct{ created, first time.Time }

// Left returns how long key still waits, or zero once the wait is over.
// created is when the awaited object was created.
func (s *Settle) Left(key string, created, now time.Time, period time.Duration) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.first == nil {
		s.first = map[string]waitStart{}
	}
	start, ok := s.first[key]
	if !ok || !start.created.Equal(created) {
		// A new incarnation of the awaited object starts its own wait.
		start = waitStart{created: created, first: now}
		s.first[key] = start
	}
	end := created.Add(period)
	if limit := start.first.Add(period); limit.Before(end) {
		end = limit
	}
	return max(end.Sub(now), 0)
}

// Done forgets key, once its resolver has arrived.
func (s *Settle) Done(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.first, key)
}
