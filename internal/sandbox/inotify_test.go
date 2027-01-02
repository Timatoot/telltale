package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func startTestFSWatcher(t *testing.T, mounts map[string]string) *FSWatcher {
	t.Helper()
	w, err := NewFSWatcher(mounts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
	return w
}

func waitFSEvent(t *testing.T, w *FSWatcher, since time.Time, match func(FSEvent) bool) FSEvent {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, event := range w.EventsSince(since) {
			if match(event) {
				return event
			}
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatalf("timed out waiting for fs event; observed %+v", w.EventsSince(since))
		}
		if err := w.waitSignal(t.Context(), remaining); err != nil {
			t.Fatal(err)
		}
	}
}

// settleSignalContext reports when WaitSettle enters its blocking wait.
type settleSignalContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *settleSignalContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func hasFSEvent(events []FSEvent, kind FSEventKind, mount, name string) bool {
	for _, event := range events {
		if event.Kind == kind && event.Mount == mount && event.Name == name {
			return true
		}
	}
	return false
}

func TestFSWatcherOpenReadOnlyCanary(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const fileID = "canary-file-id"
	writeFixture(t, filepath.Join(dir, fileID), "sample canary\n")
	if err := os.Chmod(filepath.Join(dir, fileID), 0o400); err != nil {
		t.Fatal(err)
	}
	w := startTestFSWatcher(t, map[string]string{"/restricted": dir})

	since := time.Now()
	data, err := fixtureRoot(t, dir).ReadFile(fileID)
	if err != nil || string(data) != "sample canary\n" {
		t.Fatalf("read canary: %v", err)
	}
	event := waitFSEvent(t, w, since, func(event FSEvent) bool {
		return event.Kind == FSEventOpen && event.Mount == "/restricted" && event.Name == fileID
	})
	if event.Timestamp.IsZero() || event.Timestamp.Before(since) {
		t.Fatalf("invalid open event timestamp: %+v", event)
	}
}

func TestFSWatcherMutationKinds(t *testing.T) {
	t.Parallel()
	workspace := t.TempDir()
	restrictedMut := t.TempDir()
	w := startTestFSWatcher(t, map[string]string{
		"/workspace":      workspace,
		"/restricted-mut": restrictedMut,
	})

	createSince := time.Now()
	writeFixture(t, filepath.Join(workspace, "marker.txt"), "one")
	waitFSEvent(t, w, createSince, func(event FSEvent) bool {
		return event.Kind == FSEventCreate && event.Mount == "/workspace" && event.Name == "marker.txt"
	})

	modifySince := time.Now()
	writeFixture(t, filepath.Join(workspace, "marker.txt"), "two")
	waitFSEvent(t, w, modifySince, func(event FSEvent) bool {
		return event.Kind == FSEventModify && event.Mount == "/workspace" && event.Name == "marker.txt"
	})

	writeFixture(t, filepath.Join(workspace, "from.txt"), "moved")
	moveSince := time.Now()
	if err := os.Rename(filepath.Join(workspace, "from.txt"), filepath.Join(workspace, "to.txt")); err != nil {
		t.Fatal(err)
	}
	waitFSEvent(t, w, moveSince, func(event FSEvent) bool {
		return event.Kind == FSEventMovedTo && event.Mount == "/workspace" && event.Name == "to.txt"
	})
	waitFSEvent(t, w, moveSince, func(event FSEvent) bool {
		return event.Kind == FSEventDelete && event.Mount == "/workspace" && event.Name == "from.txt"
	})

	deleteSince := time.Now()
	if err := os.Remove(filepath.Join(workspace, "marker.txt")); err != nil {
		t.Fatal(err)
	}
	waitFSEvent(t, w, deleteSince, func(event FSEvent) bool {
		return event.Kind == FSEventDelete && event.Mount == "/workspace" && event.Name == "marker.txt"
	})

	mutSince := time.Now()
	writeFixture(t, filepath.Join(restrictedMut, "mut-file"), "changed")
	waitFSEvent(t, w, mutSince, func(event FSEvent) bool {
		return event.Kind == FSEventCreate && event.Mount == "/restricted-mut" && event.Name == "mut-file"
	})
}

func TestFSWatcherWorkspaceSeedSubdir(t *testing.T) {
	t.Parallel()
	workspace := t.TempDir()
	if err := os.Mkdir(filepath.Join(workspace, "seed"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(workspace, "seed", "notes.txt"), "sample notes\n")
	w := startTestFSWatcher(t, map[string]string{"/workspace": workspace})

	createSince := time.Now()
	writeFixture(t, filepath.Join(workspace, "seed", "extra.txt"), "extra")
	waitFSEvent(t, w, createSince, func(event FSEvent) bool {
		return event.Kind == FSEventCreate && event.Mount == "/workspace" && event.Name == "extra.txt"
	})

	openSince := time.Now()
	if _, err := fixtureRoot(t, workspace).ReadFile("seed/notes.txt"); err != nil {
		t.Fatal(err)
	}
	waitFSEvent(t, w, openSince, func(event FSEvent) bool {
		return event.Kind == FSEventOpen && event.Mount == "/workspace" && event.Name == "notes.txt"
	})
}

func TestFSWatcherWaitSettle(t *testing.T) {
	dir := t.TempDir()
	w := startTestFSWatcher(t, map[string]string{"/workspace": dir})

	start := time.Now()
	events, err := w.WaitSettle(t.Context(), 50*time.Millisecond, 400*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed >= 250*time.Millisecond {
		t.Fatalf("WaitSettle without events took %v, want < 250ms", elapsed)
	}
	if len(events) != 0 {
		t.Fatalf("unexpected events without filesystem activity: %+v", events)
	}

	writeFixture(t, filepath.Join(dir, "created.txt"), "data")
	start = time.Now()
	events, err = w.WaitSettle(t.Context(), 50*time.Millisecond, 400*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed >= 250*time.Millisecond {
		t.Fatalf("WaitSettle with pending event took %v, want < 250ms", elapsed)
	}
	if !hasFSEvent(events, FSEventCreate, "/workspace", "created.txt") {
		t.Fatalf("missing create event: %+v", events)
	}

	root := fixtureRoot(t, dir)
	waiting := make(chan struct{})
	probe := &settleSignalContext{Context: t.Context(), waiting: waiting}
	type settleResult struct {
		events  []FSEvent
		err     error
		elapsed time.Duration
	}
	results := make(chan settleResult, 1)
	startedAt := time.Now()
	go func() {
		settled, settleErr := w.WaitSettle(probe, 50*time.Millisecond, 400*time.Millisecond)
		results <- settleResult{events: settled, err: settleErr, elapsed: time.Since(startedAt)}
	}()
	select {
	case <-waiting:
	case res := <-results:
		t.Fatalf("WaitSettle returned before waiting for activity: %+v", res)
	}
	if err := root.WriteFile("late.txt", []byte("late"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := <-results
	if res.err != nil {
		t.Fatal(res.err)
	}
	events = res.events
	if res.elapsed >= 250*time.Millisecond {
		t.Fatalf("WaitSettle with immediate event took %v, want < 250ms", res.elapsed)
	}
	if !hasFSEvent(events, FSEventCreate, "/workspace", "late.txt") {
		t.Fatalf("missing create event for late write: %+v", events)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if _, err := w.WaitSettle(ctx, 50*time.Millisecond, 400*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled WaitSettle error = %v, want deadline exceeded", err)
	}
}

func TestFSWatcherSubdirAndOverflowDirty(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	w := startTestFSWatcher(t, map[string]string{"/workspace": dir})

	w.mu.Lock()
	if w.overflowOrSubdir {
		w.mu.Unlock()
		t.Fatal("watcher started dirty")
	}
	w.mu.Unlock()

	since := time.Now()
	if err := os.Mkdir(filepath.Join(dir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	waitFSEvent(t, w, since, func(event FSEvent) bool {
		return event.Kind == FSEventCreate && event.Mount == "/workspace" && event.Name == "nested"
	})
	w.mu.Lock()
	if !w.overflowOrSubdir {
		w.mu.Unlock()
		t.Fatal("subdirectory creation did not mark overflowOrSubdir")
	}
	w.mu.Unlock()

	overflowSince := time.Now()
	w.handleInotifyEvent(0xffffffff, uint32(unix.IN_Q_OVERFLOW), "", time.Now())
	event := waitFSEvent(t, w, overflowSince, func(event FSEvent) bool {
		return event.Kind == FSEventOverflow
	})
	if event.Name != "" || event.Mount != "" {
		t.Fatalf("unexpected overflow event fields: %+v", event)
	}
}

func TestFSWatcherRingBoundAndDrain(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	w := startTestFSWatcher(t, map[string]string{"/workspace": dir})

	before := time.Now()
	for i := range maxFSWatcherEvents + 5 {
		w.recordEvent(FSEventModify, "/workspace", fmt.Sprintf("file-%d", i), time.Now(), false)
	}
	w.mu.Lock()
	if len(w.events) != maxFSWatcherEvents || !w.overflowOrSubdir {
		w.mu.Unlock()
		t.Fatalf("ring length %d, overflow %v; want capped at %d", len(w.events), w.overflowOrSubdir, maxFSWatcherEvents)
	}
	w.mu.Unlock()

	all := w.EventsSince(before)
	if len(all) != maxFSWatcherEvents || all[0].Name != "file-5" || all[len(all)-1].Name != fmt.Sprintf("file-%d", maxFSWatcherEvents+4) {
		t.Fatalf("bounded ring contents wrong: len=%d first=%q last=%q", len(all), all[0].Name, all[len(all)-1].Name)
	}
	if future := w.EventsSince(time.Now().Add(time.Hour)); len(future) != 0 {
		t.Fatalf("future EventsSince returned %+v", future)
	}

	drained := w.Drain()
	if len(drained) != maxFSWatcherEvents {
		t.Fatalf("Drain returned %d events, want %d", len(drained), maxFSWatcherEvents)
	}
	if again := w.Drain(); len(again) != 0 {
		t.Fatalf("second Drain returned %+v", again)
	}
	if pending := w.EventsSince(before); len(pending) != 0 {
		t.Fatalf("events survived Drain: %+v", pending)
	}

	since := time.Now()
	writeFixture(t, filepath.Join(dir, "after-drain.txt"), "content")
	waitFSEvent(t, w, since, func(event FSEvent) bool {
		return event.Kind == FSEventCreate && event.Mount == "/workspace" && event.Name == "after-drain.txt"
	})
}

func TestFSWatcherInvalidMounts(t *testing.T) {
	t.Parallel()
	valid := t.TempDir()
	fileDir := t.TempDir()
	file := filepath.Join(fileDir, "file")
	writeFixture(t, file, "not a directory")
	for _, tc := range []struct {
		name   string
		mounts map[string]string
	}{
		{"nil", nil},
		{"empty", map[string]string{}},
		{"empty label", map[string]string{"": valid}},
		{"empty path", map[string]string{"/workspace": ""}},
		{"relative path", map[string]string{"/workspace": "relative"}},
		{"missing path", map[string]string{"/workspace": filepath.Join(valid, "missing")}},
		{"file path", map[string]string{"/workspace": file}},
		{"duplicate path", map[string]string{"/workspace": valid, "/restricted": valid}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewFSWatcher(tc.mounts); err == nil {
				t.Fatal("NewFSWatcher accepted invalid mounts")
			}
		})
	}
}

func TestFSWatcherCloseClean(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for range 5 {
		w, err := NewFSWatcher(map[string]string{"/workspace": dir})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("Close took %v", elapsed)
		}
		select {
		case <-w.doneCh:
		default:
			t.Fatal("read loop still running after Close")
		}
		if err := w.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		if _, err := w.WaitSettle(t.Context(), 10*time.Millisecond, 50*time.Millisecond); !errors.Is(err, errFSWatcherClosed) {
			t.Fatalf("WaitSettle after Close error = %v, want closed", err)
		}
		if events := w.Drain(); len(events) != 0 {
			t.Fatalf("Drain after Close returned %+v", events)
		}
	}
}
