package opengrep

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/ingest"
)

func readRootFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(path))
}

func TestSinkAnalyzerCommandSemaphoreAccounting(t *testing.T) {
	stage := t.TempDir()
	callLog := filepath.Join(t.TempDir(), "calls.log")
	fakeDir := t.TempDir()
	writeFakeOpengrep(t, fakeDir, `#!/bin/sh
set -eu
printf 'call\n' >> "$CALL_LOG"
printf 'ok\n'
`)
	t.Setenv("PATH", fakeDir)
	t.Setenv("CALL_LOG", callLog)

	sem := NewWeightedSemaphore(2)
	holder, err := sem.Acquire(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	a := SinkAnalyzer{Semaphore: sem}

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer cancel()
	if _, err := a.command(ctx, 2, stage, 1024, false, "--version"); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("queued command error = %v, want timeout wrapping DeadlineExceeded", err)
	}
	if _, statErr := os.Stat(callLog); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("subprocess ran while queued: %v", statErr)
	}
	if used, waiting := semaphoreState(sem); used != 1 || waiting != 0 {
		t.Fatalf("state after queued timeout = used %d waiting %d", used, waiting)
	}

	holder()
	out, err := a.command(t.Context(), 2, stage, 1024, false, "--version")
	if err != nil || string(out) != "ok\n" {
		t.Fatalf("unblocked command = %q, %v", out, err)
	}
	if data, err := readRootFile(callLog); err != nil || string(data) != "call\n" {
		t.Fatalf("subprocess log = %q, %v", data, err)
	}
	if used, waiting := semaphoreState(sem); used != 0 || waiting != 0 {
		t.Fatalf("state after success = used %d waiting %d", used, waiting)
	}
}

func TestSinkAnalyzerCommandReleasesWeightOnFailureAndCancel(t *testing.T) {
	stage := t.TempDir()
	startedFIFO := filepath.Join(t.TempDir(), "started")
	if err := syscall.Mkfifo(startedFIFO, 0o600); err != nil {
		t.Fatal(err)
	}
	fakeDir := t.TempDir()
	writeFakeOpengrep(t, fakeDir, `#!/bin/sh
set -eu
case "$1" in
  fail) exit 5 ;;
  slow)
    printf 'started\n' > "$STARTED_FIFO"
    sleep 10
    ;;
  *) printf 'ok\n' ;;
esac
`)
	t.Setenv("PATH", fakeDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STARTED_FIFO", startedFIFO)

	sem := NewWeightedSemaphore(2)
	a := SinkAnalyzer{Semaphore: sem}
	if _, err := a.command(t.Context(), 2, stage, 1024, false, "fail"); err == nil {
		t.Fatal("failing command succeeded")
	}
	if used, waiting := semaphoreState(sem); used != 0 || waiting != 0 {
		t.Fatalf("state after failed command = used %d waiting %d", used, waiting)
	}
	release, err := acquireWithTimeout(t, sem, 2, time.Second)
	if err != nil {
		t.Fatalf("weight leaked after failed command: %v", err)
	}
	release()

	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() {
		_, err := a.command(ctx, 2, stage, 1024, false, "slow")
		result <- err
	}()
	fifoDir, err := os.OpenRoot(filepath.Dir(startedFIFO))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fifoDir.Close() }()
	opened := make(chan *os.File, 1)
	openErr := make(chan error, 1)
	go func() {
		f, err := fifoDir.Open(filepath.Base(startedFIFO))
		if err != nil {
			openErr <- err
			return
		}
		opened <- f
	}()
	var started *os.File
	select {
	case started = <-opened:
	case err := <-openErr:
		cancel()
		t.Fatal(err)
	case <-time.After(time.Second):
		cancel()
		t.Fatal("slow command did not start")
	}
	line, readErr := bufio.NewReader(started).ReadString('\n')
	_ = started.Close()
	if readErr != nil || line != "started\n" {
		cancel()
		t.Fatalf("slow command start signal = %q, %v", line, readErr)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled command error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled command did not return")
	}
	if used, waiting := semaphoreState(sem); used != 0 || waiting != 0 {
		t.Fatalf("state after canceled command = used %d waiting %d", used, waiting)
	}
	release, err = acquireWithTimeout(t, sem, 2, time.Second)
	if err != nil {
		t.Fatalf("weight leaked after canceled command: %v", err)
	}
	release()
}

func TestSinkAnalyzerScanTargetsAppliesJobWeight(t *testing.T) {
	a := SinkAnalyzer{RunDir: t.TempDir(), Jobs: 2}
	jobs := a.effectiveJobs()
	callLog := filepath.Join(t.TempDir(), "calls.log")
	fakeDir := t.TempDir()
	writeFakeOpengrep(t, fakeDir, `#!/bin/sh
set -eu
printf 'call\n' >> "$CALL_LOG"
jobs=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-j" ]; then
    jobs="$arg"
  fi
  prev="$arg"
done
[ "$jobs" = "$EXPECT_JOBS" ]
printf '{"results":[],"errors":[],"paths":{"scanned":["ok"]}}'
`)
	t.Setenv("PATH", fakeDir)
	t.Setenv("CALL_LOG", callLog)
	t.Setenv("EXPECT_JOBS", strconv.Itoa(jobs))

	sem := NewWeightedSemaphore(jobs)
	holdWeight := max(1, jobs-1)
	holder, err := sem.Acquire(t.Context(), holdWeight)
	if err != nil {
		t.Fatal(err)
	}
	a.Semaphore = sem
	stage, target := t.TempDir(), t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer cancel()
	if _, err := a.scanTargets(ctx, stage, target, false, []string{target}); err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued scan error = %v, want DeadlineExceeded", err)
	}
	if _, err := os.Stat(callLog); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scan subprocess ran while weight was unavailable: %v", err)
	}
	if used, waiting := semaphoreState(sem); used != holdWeight || waiting != 0 {
		t.Fatalf("state after queued scan = used %d waiting %d", used, waiting)
	}
	holder()
	if _, err := a.scanTargets(t.Context(), stage, target, false, []string{target}); err != nil {
		t.Fatalf("scan after weight release: %v", err)
	}
	if data, err := readRootFile(callLog); err != nil || !strings.Contains(string(data), "call") {
		t.Fatalf("scan subprocess log = %q, %v", data, err)
	}
	if used, waiting := semaphoreState(sem); used != 0 || waiting != 0 {
		t.Fatalf("state after scan success = used %d waiting %d", used, waiting)
	}
}

func TestSinkAnalyzerShardedPlanPropagatesSemaphore(t *testing.T) {
	a := analyzer(t)
	a.Jobs = 2
	repo := t.TempDir()
	const sinkHeader = "import * as fs from \"node:fs\";\nimport * as cp from \"node:child_process\";\nimport * as path from \"node:path\";\nconst r = fs.realpathSync(\"/w\");\nfs.readFileSync(r); fs.writeFileSync(r, \"a\"); fs.unlinkSync(r); cp.exec(r); fetch(r); path.resolve(\"/w\", r); r.startsWith(\"/w\");\n"
	if err := os.WriteFile(filepath.Join(repo, "server.ts"), []byte(sinkHeader), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	plan, err := buildSnapshotPlan(snap, false)
	if err != nil {
		t.Fatal(err)
	}
	callLog := filepath.Join(t.TempDir(), "calls.log")
	fakeDir := t.TempDir()
	writeFakeOpengrep(t, fakeDir, `#!/bin/sh
set -eu
printf 'call\n' >> "$CALL_LOG"
printf '{"results":[],"errors":[],"paths":{"scanned":["server.ts"]}}'
`)
	t.Setenv("PATH", fakeDir)
	t.Setenv("CALL_LOG", callLog)

	sem := NewWeightedSemaphore(1)
	holder, err := sem.Acquire(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	a.Semaphore = sem

	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if _, err := a.analyzeShardedPlan(ctx, snap, plan, []string{"server.ts"}, nil, 2); err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued shard analyze error = %v, want DeadlineExceeded", err)
	}
	if _, err := os.Stat(callLog); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shard subprocess ran while limiter held: %v", err)
	}
	if used, waiting := semaphoreState(sem); used != 1 || waiting != 0 {
		t.Fatalf("state after queued shard = used %d waiting %d", used, waiting)
	}

	holder()
	if _, err := a.analyzeShardedPlan(t.Context(), snap, plan, []string{"server.ts"}, nil, 2); err != nil {
		t.Fatalf("sharded analyze after release: %v", err)
	}
	if data, err := readRootFile(callLog); err != nil || !strings.Contains(string(data), "call") {
		t.Fatalf("shard subprocess log = %q, %v", data, err)
	}
	if used, waiting := semaphoreState(sem); used != 0 || waiting != 0 {
		t.Fatalf("state after sharded analyze = used %d waiting %d", used, waiting)
	}
}
