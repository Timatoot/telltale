package opengrep

import (
	"context"
	"sync"
)

// WeightedSemaphore bounds the aggregate weight of concurrent work. Each
// Opengrep invocation acquires its effective -j thread count and releases it
// when the subprocess exits, so analyzers sharing a semaphore cannot
// oversubscribe the host.
type WeightedSemaphore struct {
	mu      sync.Mutex
	limit   int
	used    int
	waiters []*semaphoreWaiter
	// waitersChanged is an optional test hook woken on waiter changes.
	waitersChanged chan struct{}
}

type semaphoreWaiter struct {
	weight  int
	ready   chan struct{}
	granted bool
}

// NewWeightedSemaphore returns a semaphore with capacity limit (at least 1).
func NewWeightedSemaphore(limit int) *WeightedSemaphore {
	return &WeightedSemaphore{limit: max(1, limit)}
}

// Acquire blocks until weight units are available or ctx is done. The returned
// release function returns the units and is safe to call more than once. A
// weight above the semaphore capacity is clamped to the capacity so a single
// caller can still run exclusively.
func (s *WeightedSemaphore) Acquire(ctx context.Context, weight int) (func(), error) {
	if s == nil {
		return func() {}, nil
	}
	weight = min(max(1, weight), s.limit)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	if len(s.waiters) == 0 && s.used+weight <= s.limit {
		s.used += weight
		s.mu.Unlock()
		return s.releaseFunc(weight), nil
	}
	waiter := &semaphoreWaiter{weight: weight, ready: make(chan struct{})}
	s.waiters = append(s.waiters, waiter)
	s.signalWaitersLocked()
	s.mu.Unlock()

	select {
	case <-waiter.ready:
		s.mu.Lock()
		if err := ctx.Err(); err != nil {
			s.used -= waiter.weight
			s.dispatchLocked()
			s.mu.Unlock()
			return nil, err
		}
		s.mu.Unlock()
		return s.releaseFunc(weight), nil
	case <-ctx.Done():
		s.mu.Lock()
		if waiter.granted {
			s.used -= waiter.weight
		} else {
			s.removeWaiterLocked(waiter)
		}
		s.dispatchLocked()
		s.signalWaitersLocked()
		s.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (s *WeightedSemaphore) signalWaitersLocked() {
	if s.waitersChanged == nil {
		return
	}
	select {
	case s.waitersChanged <- struct{}{}:
	default:
	}
}

func (s *WeightedSemaphore) releaseFunc(weight int) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.used -= weight
			s.dispatchLocked()
			s.mu.Unlock()
		})
	}
}

func (s *WeightedSemaphore) dispatchLocked() {
	dispatched := false
	for len(s.waiters) > 0 {
		waiter := s.waiters[0]
		if s.used+waiter.weight > s.limit {
			break
		}
		s.waiters[0] = nil
		s.waiters = s.waiters[1:]
		if len(s.waiters) == 0 {
			s.waiters = nil
		}
		s.used += waiter.weight
		waiter.granted = true
		close(waiter.ready)
		dispatched = true
	}
	if dispatched {
		s.signalWaitersLocked()
	}
}

func (s *WeightedSemaphore) removeWaiterLocked(target *semaphoreWaiter) {
	for i, waiter := range s.waiters {
		if waiter == target {
			copy(s.waiters[i:], s.waiters[i+1:])
			s.waiters[len(s.waiters)-1] = nil
			s.waiters = s.waiters[:len(s.waiters)-1]
			if len(s.waiters) == 0 {
				s.waiters = nil
			}
			return
		}
	}
}
