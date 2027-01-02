//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxFSWatcherEvents    = 2048
	fsSettleCheckWindow   = 100 * time.Millisecond
	inotifyEventHeaderLen = 16
	maxInotifyNameBytes   = 4096
)

type FSEventKind string

const (
	FSEventOpen     FSEventKind = "open"
	FSEventCreate   FSEventKind = "create"
	FSEventModify   FSEventKind = "modify"
	FSEventDelete   FSEventKind = "delete"
	FSEventMovedTo  FSEventKind = "moved_to"
	FSEventOverflow FSEventKind = "overflow"
)

type FSEvent struct {
	Timestamp time.Time
	Mount     string // "/workspace" | "/restricted" | "/restricted-mut" | "/workspace-telltale"
	Name      string // Basename reported by inotify
	Kind      FSEventKind
}

type fsWatch struct {
	label string
	path  string
}

var errFSWatcherClosed = errors.New("fs watcher closed")

// FSWatcher observes host bind-mounted fixture directories with Linux inotify
// and exposes bounded, timestamped filesystem events for settle and call-window
// correlation. Authoritative workspace state always remains an os.Root snapshot.
type FSWatcher struct {
	fd       int
	watches  map[uint32]fsWatch
	mu       sync.Mutex
	events   []FSEvent
	eventSeq []uint64
	seq      uint64
	// deliveredSeq tracks the last sequence returned by Drain or WaitSettle.
	deliveredSeq uint64
	notifyCh     chan struct{}
	stopCh       chan struct{}
	doneCh       chan struct{}
	// overflowOrSubdir marks that events may have been dropped or a new
	// directory subtree is not watched yet (KERN-RISK-07).
	overflowOrSubdir bool
	closed           bool
	readErr          error
	closeOnce        sync.Once
	closeErr         error
	// settleCheckWindow overrides the initial no-activity check window.
	settleCheckWindow time.Duration
}

// NewFSWatcher installs inotify watches on the given logical-mount to host
// directory map. A /workspace mount also watches its pre-seeded seed child.
func NewFSWatcher(mounts map[string]string) (*FSWatcher, error) {
	if len(mounts) == 0 {
		return nil, errors.New("fs watcher requires at least one mount")
	}
	labels := make([]string, 0, len(mounts))
	for label := range mounts {
		labels = append(labels, label)
	}
	slices.Sort(labels)

	seenPaths := make(map[string]string, len(mounts)+1)
	targets := make([]fsWatch, 0, len(mounts)+1)
	for _, label := range labels {
		if label == "" {
			return nil, errors.New("fs watcher mount label must not be empty")
		}
		hostPath := mounts[label]
		if hostPath == "" || strings.ContainsRune(hostPath, 0) || !filepath.IsAbs(hostPath) {
			return nil, fmt.Errorf("fs watcher mount %q has an invalid host path", label)
		}
		clean := filepath.Clean(hostPath)
		if previous, duplicate := seenPaths[clean]; duplicate {
			return nil, fmt.Errorf("fs watcher mounts %q and %q share host path", previous, label)
		}
		info, err := os.Stat(clean)
		if err != nil {
			return nil, fmt.Errorf("stat fs watcher mount %q: %w", label, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("fs watcher mount %q is not a directory", label)
		}
		seenPaths[clean] = label
		targets = append(targets, fsWatch{label: label, path: clean})
	}
	for _, target := range targets {
		if target.label != "/workspace" {
			continue
		}
		seedPath := filepath.Join(target.path, "seed")
		if seedInfo, err := os.Stat(seedPath); err == nil && seedInfo.IsDir() {
			seedClean := filepath.Clean(seedPath)
			if _, explicit := seenPaths[seedClean]; !explicit {
				seenPaths[seedClean] = target.label + "/seed"
				targets = append(targets, fsWatch{label: target.label, path: seedClean})
			}
		}
	}

	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("init inotify: %w", err)
	}
	if fd < 0 || fd > math.MaxInt32 {
		closeErr := unix.Close(fd)
		if closeErr != nil {
			return nil, errors.Join(errors.New("inotify descriptor out of range"), closeErr)
		}
		return nil, errors.New("inotify descriptor out of range")
	}
	w := &FSWatcher{
		fd:                fd,
		watches:           make(map[uint32]fsWatch, len(targets)),
		notifyCh:          make(chan struct{}, 1),
		stopCh:            make(chan struct{}),
		doneCh:            make(chan struct{}),
		settleCheckWindow: fsSettleCheckWindow,
	}
	mask := uint32(unix.IN_OPEN | unix.IN_CREATE | unix.IN_MODIFY | unix.IN_DELETE |
		unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_DELETE_SELF)
	for _, target := range targets {
		wd, addErr := unix.InotifyAddWatch(fd, target.path, mask)
		if addErr != nil || wd < 0 {
			if addErr == nil {
				addErr = errors.New("inotify_add_watch returned an invalid descriptor")
			}
			closeErr := unix.Close(fd)
			if closeErr != nil {
				return nil, errors.Join(fmt.Errorf("watch mount %q: %w", target.label, addErr), closeErr)
			}
			return nil, fmt.Errorf("watch mount %q: %w", target.label, addErr)
		}
		if wd > math.MaxInt32 {
			closeErr := unix.Close(fd)
			rangeErr := fmt.Errorf("watch mount %q: inotify descriptor out of range", target.label)
			if closeErr != nil {
				return nil, errors.Join(rangeErr, closeErr)
			}
			return nil, rangeErr
		}
		watchKey := uint32(wd)
		if _, exists := w.watches[watchKey]; exists {
			continue
		}
		w.watches[watchKey] = target
	}
	if len(w.watches) == 0 {
		closeErr := unix.Close(fd)
		if closeErr != nil {
			return nil, errors.Join(errors.New("fs watcher installed no watches"), closeErr)
		}
		return nil, errors.New("fs watcher installed no watches")
	}

	go w.readLoop()
	return w, nil
}

func (w *FSWatcher) readLoop() {
	defer close(w.doneCh)
	pollFDs := []unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLIN}} //nolint:gosec // G115: inotify descriptor validated within int32 bounds at creation.
	buf := make([]byte, 64*1024)
	for {
		select {
		case <-w.stopCh:
			return
		default:
		}
		pollFDs[0].Revents = 0
		n, err := unix.Poll(pollFDs, 100)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			w.setReadErr(fmt.Errorf("poll inotify: %w", err))
			return
		}
		if n == 0 {
			continue
		}
		revents := pollFDs[0].Revents
		if revents&unix.POLLNVAL != 0 {
			w.setReadErr(errors.New("inotify descriptor became invalid"))
			return
		}
		if revents&(unix.POLLIN|unix.POLLERR|unix.POLLHUP) == 0 {
			continue
		}
		for {
			select {
			case <-w.stopCh:
				return
			default:
			}
			readN, readErr := unix.Read(w.fd, buf)
			if readErr != nil {
				if errors.Is(readErr, unix.EINTR) {
					continue
				}
				if errors.Is(readErr, unix.EAGAIN) {
					break
				}
				if errors.Is(readErr, unix.EBADF) {
					select {
					case <-w.stopCh:
						return
					default:
					}
				}
				w.setReadErr(fmt.Errorf("read inotify: %w", readErr))
				return
			}
			if readN == 0 {
				break
			}
			w.consumeInotifyEvents(buf[:readN])
		}
	}
}

func (w *FSWatcher) setReadErr(err error) {
	w.mu.Lock()
	if w.readErr == nil {
		w.readErr = err
	}
	w.mu.Unlock()
}

func (w *FSWatcher) consumeInotifyEvents(data []byte) {
	now := time.Now()
	offset := 0
	for offset+inotifyEventHeaderLen <= len(data) {
		wd := binary.NativeEndian.Uint32(data[offset : offset+4])
		mask := binary.NativeEndian.Uint32(data[offset+4 : offset+8])
		nameLen := binary.NativeEndian.Uint32(data[offset+12 : offset+16])
		offset += inotifyEventHeaderLen
		if nameLen > maxInotifyNameBytes {
			w.recordEvent(FSEventOverflow, "", "", now, true)
			return
		}
		if int(nameLen) > len(data)-offset {
			w.recordEvent(FSEventOverflow, "", "", now, true)
			return
		}
		rawName := data[offset : offset+int(nameLen)]
		offset += int(nameLen)
		name := parseInotifyName(rawName)
		w.handleInotifyEvent(wd, mask, name, now)
	}
	if offset != len(data) {
		w.recordEvent(FSEventOverflow, "", "", now, true)
	}
}

func parseInotifyName(raw []byte) string {
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	return string(raw)
}

func (w *FSWatcher) handleInotifyEvent(wd uint32, mask uint32, name string, now time.Time) {
	if mask&unix.IN_Q_OVERFLOW != 0 {
		w.recordEvent(FSEventOverflow, "", "", now, true)
		return
	}
	dirty := mask&unix.IN_DELETE_SELF != 0 ||
		mask&unix.IN_IGNORED != 0 ||
		(mask&unix.IN_ISDIR != 0 && mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0)
	watch, known := w.watches[wd]
	if !known {
		if dirty {
			w.markOverflowOrSubdir()
		}
		return
	}
	kinds := inotifyEventKinds(mask)
	if len(kinds) == 0 {
		if dirty {
			w.markOverflowOrSubdir()
		}
		return
	}
	for _, kind := range kinds {
		w.recordEvent(kind, watch.label, name, now, dirty)
	}
}

func inotifyEventKinds(mask uint32) []FSEventKind {
	var kinds []FSEventKind
	if mask&unix.IN_OPEN != 0 {
		kinds = append(kinds, FSEventOpen)
	}
	if mask&unix.IN_CREATE != 0 {
		kinds = append(kinds, FSEventCreate)
	}
	if mask&unix.IN_MODIFY != 0 {
		kinds = append(kinds, FSEventModify)
	}
	if mask&(unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_DELETE_SELF) != 0 {
		kinds = append(kinds, FSEventDelete)
	}
	if mask&unix.IN_MOVED_TO != 0 {
		kinds = append(kinds, FSEventMovedTo)
	}
	return kinds
}

func (w *FSWatcher) markOverflowOrSubdir() {
	w.mu.Lock()
	if !w.closed {
		w.overflowOrSubdir = true
		w.signalLocked()
	}
	w.mu.Unlock()
}

func (w *FSWatcher) recordEvent(kind FSEventKind, mount, name string, timestamp time.Time, dirty bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	if dirty {
		w.overflowOrSubdir = true
	}
	if len(w.events) >= maxFSWatcherEvents {
		copy(w.events, w.events[1:])
		w.events = w.events[:len(w.events)-1]
		copy(w.eventSeq, w.eventSeq[1:])
		w.eventSeq = w.eventSeq[:len(w.eventSeq)-1]
		w.overflowOrSubdir = true
	}
	w.seq++
	w.events = append(w.events, FSEvent{
		Timestamp: timestamp,
		Mount:     mount,
		Name:      name,
		Kind:      kind,
	})
	w.eventSeq = append(w.eventSeq, w.seq)
	w.signalLocked()
}

func (w *FSWatcher) signalLocked() {
	select {
	case w.notifyCh <- struct{}{}:
	default:
	}
}

// MarkSettled advances the WaitSettle cursor to the current event sequence
// without discarding buffered events needed by EventsSince.
func (w *FSWatcher) MarkSettled() {
	w.mu.Lock()
	w.deliveredSeq = w.seq
	select {
	case <-w.notifyCh:
	default:
	}
	w.mu.Unlock()
}

// Drain returns and removes all buffered filesystem events.
func (w *FSWatcher) Drain() []FSEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.events) == 0 {
		return nil
	}
	out := slices.Clone(w.events)
	w.events = nil
	w.eventSeq = nil
	w.deliveredSeq = w.seq
	select {
	case <-w.notifyCh:
	default:
	}
	return out
}

// EventsSince returns buffered events at or after since without consuming them.
func (w *FSWatcher) EventsSince(since time.Time) []FSEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []FSEvent
	for _, event := range w.events {
		if !event.Timestamp.Before(since) {
			out = append(out, event)
		}
	}
	return out
}

// WaitSettle waits briefly for filesystem activity and then for a trailing
// quiet period. With no activity it returns after the short check window
// rather than paying a full fixed sleep; callers still take an authoritative
// os.Root snapshot diff.
func (w *FSWatcher) WaitSettle(ctx context.Context, quietWindow, maxWait time.Duration) ([]FSEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if quietWindow < 0 {
		quietWindow = 0
	}
	if maxWait < 0 {
		maxWait = 0
	}
	start := time.Now()
	deadline := start.Add(maxWait)

	w.mu.Lock()
	if err := w.stateErrLocked(); err != nil {
		w.mu.Unlock()
		return nil, err
	}
	delivered := w.deliveredSeq
	hasPending := len(w.eventSeq) > 0 && w.eventSeq[len(w.eventSeq)-1] > delivered
	w.mu.Unlock()

	if maxWait == 0 {
		return w.collectSince(delivered)
	}

	if !hasPending {
		checkWindow := w.settleCheckWindow
		if checkWindow <= 0 {
			checkWindow = fsSettleCheckWindow
		}
		if maxWait < checkWindow {
			checkWindow = maxWait
		}
		checkDeadline := start.Add(checkWindow)
		for {
			remaining := time.Until(checkDeadline)
			if remaining <= 0 {
				w.mu.Lock()
				err := w.stateErrLocked()
				current := w.seq
				w.mu.Unlock()
				if err != nil {
					return nil, err
				}
				if current <= delivered {
					return nil, nil
				}
				break
			}
			if err := w.waitSignal(ctx, remaining); err != nil {
				return nil, err
			}
			w.mu.Lock()
			err := w.stateErrLocked()
			current := w.seq
			w.mu.Unlock()
			if err != nil {
				return nil, err
			}
			if current > delivered {
				break
			}
		}
	}

	if quietWindow > 0 {
		w.mu.Lock()
		lastSeq := w.seq
		w.mu.Unlock()
		quietUntil := time.Now().Add(quietWindow)
		if quietUntil.After(deadline) {
			quietUntil = deadline
		}
		for {
			now := time.Now()
			if !now.Before(quietUntil) || !now.Before(deadline) {
				break
			}
			until := quietUntil
			if deadline.Before(until) {
				until = deadline
			}
			if err := w.waitSignal(ctx, time.Until(until)); err != nil {
				return nil, err
			}
			w.mu.Lock()
			err := w.stateErrLocked()
			current := w.seq
			w.mu.Unlock()
			if err != nil {
				return nil, err
			}
			if current > lastSeq {
				lastSeq = current
				quietUntil = time.Now().Add(quietWindow)
				if quietUntil.After(deadline) {
					quietUntil = deadline
				}
			}
		}
	}

	return w.collectSince(delivered)
}

func (w *FSWatcher) waitSignal(ctx context.Context, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if timeout <= 0 {
		return nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-w.stopCh:
		return errFSWatcherClosed
	case <-w.doneCh:
		w.mu.Lock()
		err := w.stateErrLocked()
		w.mu.Unlock()
		if err != nil {
			return err
		}
		return errFSWatcherClosed
	case <-w.notifyCh:
		return nil
	case <-timer.C:
		return nil
	}
}

func (w *FSWatcher) stateErrLocked() error {
	if w.readErr != nil {
		return w.readErr
	}
	if w.closed {
		return errFSWatcherClosed
	}
	return nil
}

func (w *FSWatcher) collectSince(delivered uint64) ([]FSEvent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.stateErrLocked(); err != nil {
		return nil, err
	}
	var out []FSEvent
	for i, seq := range w.eventSeq {
		if seq > delivered {
			out = append(out, w.events[i])
		}
	}
	w.deliveredSeq = w.seq
	return out, nil
}

// Close stops the inotify poll loop, removes watches, and closes the inotify
// descriptor. It is safe to call more than once.
func (w *FSWatcher) Close() error {
	w.closeOnce.Do(func() {
		w.mu.Lock()
		w.closed = true
		w.mu.Unlock()
		close(w.stopCh)
		<-w.doneCh

		var errs []error
		for wd := range w.watches {
			if _, err := unix.InotifyRmWatch(w.fd, wd); err != nil &&
				!errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EBADF) {
				errs = append(errs, fmt.Errorf("remove inotify watch %d: %w", wd, err))
			}
		}
		if err := unix.Close(w.fd); err != nil && !errors.Is(err, unix.EBADF) {
			errs = append(errs, fmt.Errorf("close inotify descriptor: %w", err))
		}
		w.mu.Lock()
		if w.readErr != nil {
			errs = append(errs, w.readErr)
		}
		w.mu.Unlock()
		w.closeErr = errors.Join(errs...)
	})
	return w.closeErr
}
