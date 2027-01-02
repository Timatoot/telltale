package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
)

type interruptingWriter struct{ delivered <-chan os.Signal }

func (w interruptingWriter) Write(p []byte) (int, error) {
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		return 0, err
	}
	select {
	case <-w.delivered:
		// signal.Stop synchronizes on os/signal's internal handler mutex, so
		// returning proves the signal dispatch pass finished delivering SIGTERM
		// to runAudit's channel as well before Write returns.
		signal.Stop(make(chan os.Signal, 1))
		return len(p), nil
	case <-time.After(5 * time.Second):
		return 0, errors.New("signal delivery timed out")
	}
}

func TestPublicationSignalRollsBackArtifacts(t *testing.T) {
	// Deliberately process-wide. Run serially with a second listener to
	// acknowledge delivery while the terminal write is still in progress.
	delivered := make(chan os.Signal, 1)
	signal.Notify(delivered, syscall.SIGTERM)
	defer signal.Stop(delivered)
	dir := t.TempDir()
	original := filepath.Join(dir, "original.json")
	if err := os.WriteFile(original, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	code := runFixture([]string{"audit", t.TempDir(), "--json", original, "--html", filepath.Join(dir, "new.html")}, interruptingWriter{delivered}, &stderr)
	if code != exitFatalError || !bytes.Contains(stderr.Bytes(), []byte("context canceled")) {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	contents, err := root.ReadFile("original.json")
	if err != nil || string(contents) != "original" {
		t.Fatalf("original %q, %v", contents, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "original.json" {
		t.Fatalf("entries %v, %v", entries, err)
	}
}

func TestPublicationLockCancellation(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir) //nolint:gosec // Private test directory.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- report.Publish(ctx, []report.Artifact{{Name: "JSON", Path: filepath.Join(dir, "out.json")}}, func() error { return errors.New("unexpected terminal write") })
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("publication error %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("publication blocked by directory lock after cancellation")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("entries %v, %v", entries, err)
	}
}

func TestBlockedTerminalPipeCancellation(t *testing.T) {
	const childFlag = "TELLTALE_TEST_BLOCKED_STDOUT"
	if os.Getenv(childFlag) == "1" {
		var analyzer fixtureAnalyzer
		// Produce a report larger than the pipe capacity from distinct synthetic
		// diagnostics so ScanReport.Sort / SortParseErrors does not compact them.
		for i := range 2048 {
			analyzer.result.ParseErrors = append(analyzer.result.ParseErrors, model.ParseError{
				Path:   "fixture.py",
				Engine: "fixture",
				Reason: strconv.Itoa(i) + " " + strings.Repeat("sample ", 100),
			})
		}
		ready := os.NewFile(3, "readiness")
		realStdout := os.Stdout
		innerR, innerW, err := os.Pipe()
		if err != nil {
			os.Exit(3)
		}
		// Route os.Stdout through a test-owned pipe so readiness is signaled
		// explicitly once publication has completed and terminal output has
		// started, immediately before the child blocks on the parent's pipe.
		os.Stdout = innerW
		go func() {
			buf := make([]byte, 4096)
			n, readErr := innerR.Read(buf)
			if n > 0 {
				_, _ = ready.Write([]byte{'R'})
				_ = ready.Close()
				_, _ = realStdout.Write(buf[:n])
			}
			if readErr == nil {
				_, _ = io.Copy(realStdout, innerR)
			}
		}()
		os.Exit(runAudit([]string{"audit", ".", "--json", "out.json"}, os.Stdout, os.Stderr, analyzer, fixtureRuntime{}))
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	helper := requireTestHelper(t)
	cmd := &exec.Cmd{Path: helper, Args: []string{helper, "-test.run=^TestBlockedTerminalPipeCancellation$"}}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = readyR.Close() }()
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = readyW.Close()
		t.Fatal(err)
	}
	defer func() { _ = stdoutR.Close() }()
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), childFlag+"=1")
	cmd.Stdout = stdoutW
	cmd.Stderr = stdoutW
	cmd.ExtraFiles = []*os.File{readyW}
	if err := cmd.Start(); err != nil {
		_ = readyW.Close()
		_ = stdoutW.Close()
		t.Fatal(err)
	}
	stopContext := context.AfterFunc(ctx, func() { _ = cmd.Process.Kill() })
	defer stopContext()
	_ = readyW.Close()
	_ = stdoutW.Close()
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	var ready [1]byte
	if _, err := io.ReadFull(readyR, ready[:]); err != nil {
		output, _ := io.ReadAll(stdoutR)
		t.Fatalf("child readiness: %v (output %q)", err, output)
	}
	if ready[0] != 'R' {
		t.Fatalf("unexpected readiness byte %q", ready[0])
	}
	if _, err := os.Stat(filepath.Join(dir, "out.json")); err != nil {
		t.Fatalf("publication artifact missing before cancellation: %v", err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		_, _ = io.Copy(&output, stdoutR)
	}()
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.ExitCode() != exitFatalError {
		<-drainDone
		t.Fatalf("interrupted publisher exit: %v (output %q)", err, output.Bytes())
	}
	<-drainDone
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("artifacts after cancellation: %v, %v", entries, err)
	}
}
