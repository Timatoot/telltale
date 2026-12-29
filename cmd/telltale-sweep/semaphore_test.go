package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/audit"
	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const sweepFakeOpengrep = `#!/bin/sh
set -eu
if [ "$1" = "--version" ]; then
    printf '2.0.0\n'
    exit 0
fi
[ "$1" = scan ]
target=""
for arg in "$@"; do
    target="$arg"
done
if [ "$target" = "$PWD/fixture" ]; then
    printf '%s' '{"results":[{"check_id":"rules.python.fs-read","path":"selftest_fixture.py","start":{"line":2,"col":15},"end":{"line":2,"col":19}},{"check_id":"rules.typescript.fs-read","path":"selftest_fixture.ts","start":{"line":4,"col":28},"end":{"line":4,"col":32}},{"check_id":"rules.typescript.fs-read","path":"selftest_fixture.js","start":{"line":4,"col":28},"end":{"line":4,"col":32}}],"errors":[],"paths":{"scanned":["selftest_fixture.py","selftest_fixture.ts","selftest_fixture.js"]}}'
    exit 0
fi
if [ "$target" = "$PWD/interfile" ]; then
    printf '%s' '{"results":[{"check_id":"fs-read","path":"selftest_interfile_helper.py","start":{"line":2,"col":15},"end":{"line":2,"col":23},"extra":{"dataflow_trace":[{"kind":"source","location":{"path":"selftest_interfile_entry.py","start":{"line":1,"col":1},"end":{"line":1,"col":5}}}]}},{"check_id":"fs-read","path":"selftest_interfile_helper.ts","start":{"line":2,"col":15},"end":{"line":2,"col":23},"extra":{"dataflow_trace":[{"kind":"source","location":{"path":"selftest_interfile_entry.ts","start":{"line":1,"col":1},"end":{"line":1,"col":5}}}]}}],"errors":[],"paths":{"scanned":["selftest_interfile_entry.py","selftest_interfile_helper.py","selftest_interfile_entry.ts","selftest_interfile_helper.ts"]}}'
    exit 0
fi
printf 'start\n' >> "$CALL_LOG"
sleep 0.1
printf 'end\n' >> "$CALL_LOG"
printf '%s' '{"results":[],"errors":[],"paths":{"scanned":["server.py"]}}'
`

func readSweepRootFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(path))
}

func installSweepFakeOpengrep(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "opengrep")
	if err := os.WriteFile(path, []byte(sweepFakeOpengrep), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	callLog := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CALL_LOG", callLog)
	return callLog
}

func TestPreflightPipelinesInjectSharedOpengrepLimiter(t *testing.T) {
	for _, mode := range []interfileMode{interfileOff, interfileOn, interfileAuto} {
		t.Run(string(mode), func(t *testing.T) {
			callLog := installSweepFakeOpengrep(t)
			root := t.TempDir()
			repo := filepath.Join(root, "repo")
			writeFile(t, filepath.Join(repo, "server.py"), hello)

			limiter := opengrep.NewWeightedSemaphore(1)
			pipelines, err := preflightPipelines(t.Context(), mode, 1, sweepAnalyzers{}, limiter)
			if err != nil {
				t.Fatal(err)
			}
			type namedPipeline struct {
				name string
				p    audit.Pipeline
			}
			var checks []namedPipeline
			if mode != interfileOn {
				checks = append(checks, namedPipeline{name: "intra", p: pipelines.intra})
			}
			if mode != interfileOff {
				checks = append(checks, namedPipeline{name: "inter", p: pipelines.inter})
			}

			snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := snap.Close(); err != nil {
					t.Error(err)
				}
			})

			holder, err := limiter.Acquire(t.Context(), 1)
			if err != nil {
				t.Fatal(err)
			}
			held := true
			defer func() {
				if held {
					holder()
				}
			}()
			for _, check := range checks {
				ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
				_, err := check.p.ScanSnapshot(ctx, snap, "repo", config.Config{FailOn: "high"})
				cancel()
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("%s queued scan error = %v, want DeadlineExceeded", check.name, err)
				}
				if _, statErr := os.Stat(callLog); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("%s subprocess ran while limiter held: %v", check.name, statErr)
				}
			}
			holder()
			held = false
			for _, check := range checks {
				if _, err := check.p.ScanSnapshot(t.Context(), snap, "repo", config.Config{FailOn: "high"}); err != nil {
					t.Fatalf("%s scan after release: %v", check.name, err)
				}
			}
			data, err := readSweepRootFile(callLog)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(string(data), "start\n"); got != len(checks) {
				t.Fatalf("scan invocations = %d, want %d: %q", got, len(checks), data)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			release, err := limiter.Acquire(ctx, 1)
			if err != nil {
				t.Fatalf("limiter weight leaked after scans: %v", err)
			}
			release()
		})
	}
}

func TestSweepSharedSemaphorePreservesDeterministicOutput(t *testing.T) {
	callLog := installSweepFakeOpengrep(t)
	root := t.TempDir()
	repos := filepath.Join(root, "repos")
	for _, name := range []string{"a", "b", "c", "d"} {
		writeFile(t, filepath.Join(repos, name, "server.py"), hello)
	}
	limiter := opengrep.NewWeightedSemaphore(1)
	analyzer := opengrep.SinkAnalyzer{RunDir: t.TempDir(), Jobs: 1, Semaphore: limiter}

	var baselineJSON, baselineTable []byte
	for i, workers := range []int{1, 4} {
		if err := os.WriteFile(callLog, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		out := t.TempDir()
		dest := filepath.Join(out, "summary.json")
		var stdout, stderr bytes.Buffer
		code := runWithAnalyzers(t.Context(), []string{
			repos, "--workers", strconv.Itoa(workers), "--interfile=off",
			"--json", dest, "--out-dir", filepath.Join(out, "reports"),
		}, &stdout, &stderr, sweepAnalyzers{intra: analyzer})
		if code != 0 {
			t.Fatalf("workers=%d exit=%d stderr=%s", workers, code, &stderr)
		}
		data, err := readSweepRootFile(callLog)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		starts, active, peak := 0, 0, 0
		for _, line := range lines {
			switch line {
			case "start":
				starts++
				active++
				if active > peak {
					peak = active
				}
			case "end":
				active--
			default:
				t.Fatalf("unexpected call log line %q", line)
			}
			if active > 1 {
				t.Fatalf("workers=%d exceeded semaphore capacity: %q", workers, data)
			}
		}
		if active != 0 || starts != 4 || peak != 1 {
			t.Fatalf("workers=%d concurrency starts=%d peak=%d active=%d log=%q", workers, starts, peak, active, data)
		}
		raw := readFile(t, dest)
		if i == 0 {
			baselineJSON = raw
			baselineTable = stdout.Bytes()
		} else if !bytes.Equal(raw, baselineJSON) || !bytes.Equal(stdout.Bytes(), baselineTable) {
			t.Fatal("worker count or shared limiter changed sweep output")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	release, err := limiter.Acquire(ctx, 1)
	if err != nil {
		t.Fatalf("limiter weight leaked after sweep: %v", err)
	}
	release()
}
