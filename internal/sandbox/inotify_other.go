//go:build !linux

package sandbox

import (
	"context"
	"errors"
	"time"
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
	Mount     string
	Name      string
	Kind      FSEventKind
}

var errFSWatcherUnsupported = errors.New("inotify fs watcher requires linux")

type FSWatcher struct{}

func NewFSWatcher(map[string]string) (*FSWatcher, error) {
	return nil, errFSWatcherUnsupported
}

func (w *FSWatcher) MarkSettled() {}

func (w *FSWatcher) Drain() []FSEvent { return nil }

func (w *FSWatcher) WaitSettle(ctx context.Context, _, _ time.Duration) ([]FSEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errFSWatcherUnsupported
}

func (w *FSWatcher) EventsSince(time.Time) []FSEvent { return nil }

func (w *FSWatcher) Close() error { return nil }
