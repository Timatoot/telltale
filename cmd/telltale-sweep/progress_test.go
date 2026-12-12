package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type progressWriter struct{ lines chan string }

func (w progressWriter) Write(p []byte) (int, error) { w.lines <- string(p); return len(p), nil }

func TestSweepFlushesBeforeCompletionAndRetainsOnCancel(t *testing.T) {
	root := t.TempDir()
	repos := filepath.Join(root, "repos")
	writeFile(t, filepath.Join(repos, "a\u202ename", "ready.py"), hello)
	writeFile(t, filepath.Join(repos, "slow", "slow.py"), hello)
	reports := filepath.Join(root, "reports")
	aggregate := filepath.Join(root, "summary.json")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	analyzer := &callbackAnalyzer{analyze: func(ctx context.Context, snap *ingest.Snapshot) (opengrep.Result, error) {
		for _, f := range snap.Files {
			if f == "slow.py" {
				<-ctx.Done()
				return opengrep.Result{}, ctx.Err()
			}
		}
		return opengrep.Result{}, nil
	}}
	lines := make(chan string, 4)
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{repos, "--workers", "2", "--out-dir", reports, "--json", aggregate}, io.Discard, progressWriter{lines}, analyzer)
	}()
	select {
	case line := <-lines:
		if !strings.Contains(line, "[1/2] a<U+202E>name") || strings.Contains(line, "\u202e") {
			t.Fatalf("unsafe progress: %q", line)
		}
		entries, err := os.ReadDir(reports)
		if err != nil || len(entries) != 1 {
			t.Fatalf("report not flushed: %v %v", entries, err)
		}
		if _, err := os.Stat(aggregate); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("aggregate published early: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancel()
	if code := <-done; code != 2 {
		t.Fatalf("exit %d", code)
	}
	entries, err := os.ReadDir(reports)
	if err != nil || len(entries) != 1 {
		t.Fatalf("completed report lost: %v %v", entries, err)
	}
	if _, err := os.Stat(aggregate); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("aggregate published on cancel: %v", err)
	}
}
