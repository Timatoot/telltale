package opengrep

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func semaphoreState(s *WeightedSemaphore) (used, waiting int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used, len(s.waiters)
}

func waitForSemaphoreWaiters(t *testing.T, s *WeightedSemaphore, want int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	s.mu.Lock()
	if s.waitersChanged == nil {
		s.waitersChanged = make(chan struct{}, 1)
	}
	changed := s.waitersChanged
	for {
		waiting := len(s.waiters)
		if waiting == want {
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			s.mu.Lock()
			waiting = len(s.waiters)
			s.mu.Unlock()
			t.Fatalf("semaphore waiters = %d, want %d", waiting, want)
		}
		s.mu.Lock()
	}
}

func acquireWithTimeout(t *testing.T, s *WeightedSemaphore, weight int, timeout time.Duration) (func(), error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	return s.Acquire(ctx, weight)
}

func TestWeightedSemaphoreCapsAndReleasesWeight(t *testing.T) {
	sem := NewWeightedSemaphore(4)
	release3, err := sem.Acquire(t.Context(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if used, waiting := semaphoreState(sem); used != 3 || waiting != 0 {
		t.Fatalf("state after acquire(3) = used %d waiting %d", used, waiting)
	}

	if release, err := acquireWithTimeout(t, sem, 2, 30*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) || release != nil {
		if release != nil {
			release()
		}
		t.Fatalf("acquire(2) while 3/4 held = %v", err)
	}
	if used, waiting := semaphoreState(sem); used != 3 || waiting != 0 {
		t.Fatalf("state after queued timeout = used %d waiting %d", used, waiting)
	}

	release1, err := acquireWithTimeout(t, sem, 1, time.Second)
	if err != nil {
		t.Fatalf("acquire remaining weight: %v", err)
	}
	if release, err := acquireWithTimeout(t, sem, 1, 30*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) || release != nil {
		if release != nil {
			release()
		}
		t.Fatalf("acquire(1) at capacity = %v", err)
	}
	release1()
	release1() // idempotent: must not free another caller's units.
	if used, waiting := semaphoreState(sem); used != 3 || waiting != 0 {
		t.Fatalf("state after idempotent release = used %d waiting %d", used, waiting)
	}
	release3()
	release3()
	if used, waiting := semaphoreState(sem); used != 0 || waiting != 0 {
		t.Fatalf("state after release = used %d waiting %d", used, waiting)
	}

	releaseFull, err := acquireWithTimeout(t, sem, 4, time.Second)
	if err != nil {
		t.Fatalf("full capacity not restored: %v", err)
	}
	releaseFull()
}

func TestWeightedSemaphoreConcurrentWorkersRespectCapacity(t *testing.T) {
	const limit = 4
	sem := NewWeightedSemaphore(limit)
	sem.mu.Lock()
	sem.waitersChanged = make(chan struct{}, 1)
	changed := sem.waitersChanged
	sem.mu.Unlock()
	var mu sync.Mutex
	active, peak, acquired := 0, 0, 0
	start := make(chan struct{})
	releaseGate := make(chan struct{})
	activeChanged := make(chan struct{}, 1)
	signalActive := func() {
		select {
		case activeChanged <- struct{}{}:
		default:
		}
	}
	errs := make(chan error, 12)
	var wg sync.WaitGroup
	for i := range 12 {
		weight := i%3 + 1
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			release, err := sem.Acquire(t.Context(), weight)
			if err != nil {
				errs <- err
				return
			}
			mu.Lock()
			active += weight
			acquired++
			if active > peak {
				peak = active
			}
			mu.Unlock()
			signalActive()
			<-releaseGate
			mu.Lock()
			active -= weight
			acquired--
			mu.Unlock()
			signalActive()
			release()
		}()
	}
	close(start)
	contendCtx, cancelContend := context.WithTimeout(t.Context(), time.Second)
	defer cancelContend()
	for {
		mu.Lock()
		heldWorkers := acquired
		mu.Unlock()
		_, waiting := semaphoreState(sem)
		if heldWorkers+waiting == 12 {
			break
		}
		select {
		case <-changed:
		case <-activeChanged:
		case <-contendCtx.Done():
			t.Fatalf("workers did not contend: acquired=%d waiting=%d", heldWorkers, waiting)
		}
	}
	close(releaseGate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent acquire: %v", err)
	}
	if peak > limit || peak == 0 {
		t.Fatalf("peak concurrent weight = %d, want within [1, %d]", peak, limit)
	}
	if used, waiting := semaphoreState(sem); used != 0 || waiting != 0 {
		t.Fatalf("state after workers = used %d waiting %d", used, waiting)
	}
	release, err := acquireWithTimeout(t, sem, limit, time.Second)
	if err != nil {
		t.Fatalf("full capacity not restored after workers: %v", err)
	}
	release()
}

func TestWeightedSemaphoreCancellationWhileQueued(t *testing.T) {
	t.Run("cancel preserves holder weight", func(t *testing.T) {
		sem := NewWeightedSemaphore(2)
		holder, err := sem.Acquire(t.Context(), 2)
		if err != nil {
			t.Fatal(err)
		}
		defer holder()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			release, err := sem.Acquire(ctx, 1)
			if release != nil {
				release()
			}
			result <- err
		}()
		waitForSemaphoreWaiters(t, sem, 1)
		cancel()
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("queued acquire error = %v, want context.Canceled", err)
			}
		case <-time.After(time.Second):
			t.Fatal("queued acquire did not return after cancel")
		}
		if used, waiting := semaphoreState(sem); used != 2 || waiting != 0 {
			t.Fatalf("state after queued cancel = used %d waiting %d", used, waiting)
		}
		if release, err := acquireWithTimeout(t, sem, 1, 30*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) || release != nil {
			if release != nil {
				release()
			}
			t.Fatalf("canceled waiter released holder weight: %v", err)
		}
	})

	t.Run("deadline while queued", func(t *testing.T) {
		sem := NewWeightedSemaphore(1)
		holder, err := sem.Acquire(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			release, err := sem.Acquire(ctx, 1)
			if release != nil {
				release()
			}
			result <- err
		}()
		waitForSemaphoreWaiters(t, sem, 1)
		select {
		case err := <-result:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("queued acquire error = %v, want context.DeadlineExceeded", err)
			}
			if elapsed := time.Since(started); elapsed > time.Second {
				t.Fatalf("queued deadline took %v", elapsed)
			}
		case <-time.After(time.Second):
			t.Fatal("queued acquire ignored deadline")
		}
		if used, waiting := semaphoreState(sem); used != 1 || waiting != 0 {
			t.Fatalf("state after queued deadline = used %d waiting %d", used, waiting)
		}
		holder()
		full, err := acquireWithTimeout(t, sem, 1, time.Second)
		if err != nil {
			t.Fatalf("capacity not restored after queued deadline: %v", err)
		}
		full()
	})

	t.Run("canceling head dispatches next waiter", func(t *testing.T) {
		sem := NewWeightedSemaphore(2)
		holder, err := sem.Acquire(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		defer holder()

		headCtx, cancelHead := context.WithCancel(t.Context())
		defer cancelHead()
		headResult := make(chan error, 1)
		go func() {
			release, err := sem.Acquire(headCtx, 2)
			if release != nil {
				release()
			}
			headResult <- err
		}()
		waitForSemaphoreWaiters(t, sem, 1)

		nextResult := make(chan func(), 1)
		nextErr := make(chan error, 1)
		go func() {
			release, err := sem.Acquire(t.Context(), 1)
			if err != nil {
				nextErr <- err
				return
			}
			nextResult <- release
		}()
		waitForSemaphoreWaiters(t, sem, 2)
		select {
		case release := <-nextResult:
			release()
			t.Fatal("next waiter bypassed queued head")
		case <-time.After(30 * time.Millisecond):
		}

		cancelHead()
		select {
		case err := <-headResult:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("head cancel error = %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("head waiter did not cancel")
		}
		select {
		case release := <-nextResult:
			release()
		case err := <-nextErr:
			t.Fatalf("next waiter failed after head cancel: %v", err)
		case <-time.After(time.Second):
			t.Fatal("next waiter not dispatched after head cancel")
		}
		if used, waiting := semaphoreState(sem); used != 1 || waiting != 0 {
			t.Fatalf("state after head cancel = used %d waiting %d", used, waiting)
		}
	})
}

func TestWeightedSemaphoreClampsOversizedWeight(t *testing.T) {
	sem := NewWeightedSemaphore(2)
	release, err := sem.Acquire(t.Context(), 5)
	if err != nil {
		t.Fatal(err)
	}
	if used, _ := semaphoreState(sem); used != 2 {
		t.Fatalf("oversized weight used = %d, want capacity 2", used)
	}
	if other, err := acquireWithTimeout(t, sem, 1, 30*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) || other != nil {
		if other != nil {
			other()
		}
		t.Fatalf("oversized acquisition left capacity free: %v", err)
	}
	release()
	full, err := acquireWithTimeout(t, sem, 2, time.Second)
	if err != nil {
		t.Fatalf("capacity not restored after oversized release: %v", err)
	}
	full()
}

func TestWeightedSemaphoreClearsWaiterPointersOnDequeueAndCancel(t *testing.T) {
	sem := NewWeightedSemaphore(1)
	holder, err := sem.Acquire(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}

	ctx1, cancel1 := context.WithCancel(t.Context())
	defer cancel1()
	res1 := make(chan error, 1)
	go func() {
		rel, err := sem.Acquire(ctx1, 1)
		if rel != nil {
			rel()
		}
		res1 <- err
	}()
	waitForSemaphoreWaiters(t, sem, 1)

	res2 := make(chan func(), 1)
	err2 := make(chan error, 1)
	go func() {
		rel, err := sem.Acquire(t.Context(), 1)
		if err != nil {
			err2 <- err
			return
		}
		res2 <- rel
	}()
	waitForSemaphoreWaiters(t, sem, 2)

	sem.mu.Lock()
	backing := sem.waiters[:cap(sem.waiters)]
	sem.mu.Unlock()

	cancel1()
	if err := <-res1; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled waiter err = %v", err)
	}

	sem.mu.Lock()
	if len(sem.waiters) != 1 {
		sem.mu.Unlock()
		t.Fatalf("waiters len after cancel = %d, want 1", len(sem.waiters))
	}
	if backing[1] != nil {
		sem.mu.Unlock()
		t.Fatal("removeWaiterLocked retained stale pointer in tail slot")
	}
	sem.mu.Unlock()

	holder()
	select {
	case rel := <-res2:
		rel()
	case err := <-err2:
		t.Fatalf("second waiter failed: %v", err)
	case <-time.After(time.Second):
		t.Fatal("second waiter did not acquire")
	}

	sem.mu.Lock()
	defer sem.mu.Unlock()
	if sem.waiters != nil {
		t.Fatalf("waiters slice not nil when empty: len=%d", len(sem.waiters))
	}
	for i, w := range backing {
		if w != nil {
			t.Fatalf("backing[%d] retained non-nil waiter pointer after dispatch/cancel", i)
		}
	}
}
