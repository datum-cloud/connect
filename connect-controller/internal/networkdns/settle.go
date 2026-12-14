package networkdns

import (
	"strings"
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
	left := max(end.Sub(now), 0)
	if left == 0 && !now.Before(created.Add(period)) {
		// The wait is over, and the creation time alone says so from now on,
		// so nothing needs to be kept. A creation time in the future is the
		// exception: the first-seen time is what ends that wait, so its
		// entry stays until the creation time has passed too, or until the
		// object goes (Forget) or its resolver arrives (Done).
		delete(s.first, key)
	}
	return left
}

// Forget drops every key that starts with prefix except keep, which may be
// empty. It runs when an endpoint ends, or when its network is recreated
// under a new identity, so no entry outlives the object it waited on.
func (s *Settle) Forget(prefix, keep string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key := range s.first {
		if key != keep && strings.HasPrefix(key, prefix) {
			delete(s.first, key)
		}
	}
}

// Len is the number of waits being counted.
func (s *Settle) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.first)
}

// Done forgets key, once its resolver has arrived.
func (s *Settle) Done(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.first, key)
}
