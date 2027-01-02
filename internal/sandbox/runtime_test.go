package sandbox

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/mcpclient"
)

// The test binary is race-instrumented; spawning it per Podman call dominates
// runtime. Build one tiny non-race fake Podman once in TestMain instead.
func fakePodmanProgram() string {
	return strings.NewReplacer(
		"__CONTAINER_ID__", strconv.Quote(containerID),
		"__IMAGE_ID__", strconv.Quote(imageID),
		"__HOST_JSON__", strconv.Quote(hostJSON),
		"__IMAGE_JSON__", strconv.Quote(imageJSON),
		"__INSPECT_JSON__", strconv.Quote(inspectJSON),
	).Replace(fakePodmanSource)
}

const fakePodmanSource = `package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
)

const (
	containerID = __CONTAINER_ID__
	imageID     = __IMAGE_ID__
	hostJSON    = __HOST_JSON__
	imageJSON   = __IMAGE_JSON__
	inspectJSON = __INSPECT_JSON__
)

func main() {
	if os.Getenv("XDG_CONFIG_HOME") == os.Getenv("PATH") {
		os.Exit(fakeSessionCLI(os.Getenv("XDG_CONFIG_HOME"), os.Args[1:]))
	}
	var output string
	args := os.Args[1:]
	switch {
	case slices.Equal(args, []string{"info", "--format", "json"}):
		output = hostJSON
	case slices.Equal(args, []string{"image", "exists", "--", "fixture"}):
	case slices.Equal(args, []string{"image", "inspect", "--", "fixture"}):
		output = imageJSON
	case slices.Equal(args, []string{"container", "inspect", "--", containerID}):
		output = inspectJSON
	default:
		os.Exit(2)
	}
	if _, err := os.Stdout.WriteString(output); err != nil {
		os.Exit(2)
	}
}

func fakeSessionCLI(dir string, args []string) int {
	if len(args) == 0 {
		return 2
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 2
	}
	defer func() { _ = root.Close() }()
	log, err := root.OpenFile("commands", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 2
	}
	_, err = fmt.Fprintln(log, strings.Join(args, " "))
	_ = log.Close()
	if err != nil {
		return 2
	}
	emit := func(name string) int {
		data, err := root.ReadFile(name)
		if err != nil {
			return 2
		}
		_, err = os.Stdout.Write(data)
		if err != nil {
			return 2
		}
		return 0
	}
	switch {
	case args[0] == "create":
		if err := root.WriteFile(containerID, []byte("run-1"), 0o600); err != nil {
			return 2
		}
		if _, err := root.Stat("fail-create"); err == nil {
			return 1
		}
		fmt.Println(containerID)
	case slices.Equal(args, []string{"container", "inspect", "--", containerID}):
		return emit("inspection")
	case slices.Equal(args, []string{"container", "inspect", "--format", "{{json .State}}", "--", containerID}):
		if _, err := root.Stat("fail-state-inspect"); err == nil {
			return 2
		}
		return emit("state")
	case slices.Equal(args, []string{"start", "--attach", "--interactive", "--", containerID}):
		if _, err := root.Stat("start-lock"); err == nil {
			return fakeLockedStart(root)
		}
		if _, err := root.Stat("fast-crash"); err == nil {
			if hold, err := root.Open("crash-hold"); err == nil {
				defer func() { _ = hold.Close() }()
				if err := syscall.Flock(int(hold.Fd()), syscall.LOCK_SH); err != nil {
					return 2
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				return 2
			}
			return 1
		}
		fmt.Fprint(os.Stderr, strings.Repeat(".", 65540)+"tail")
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			var msg struct {
				ID     int
				Method string
			}
			if json.Unmarshal(sc.Bytes(), &msg) != nil {
				return 2
			}
			if err := root.WriteFile("received", []byte(msg.Method), 0o600); err != nil {
				return 2
			}
			_, hold := root.Stat("hold-initialize")
			if msg.Method == "initialize" && os.IsNotExist(hold) {
				fmt.Printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"protocolVersion\":\"2025-11-25\"}}\n", msg.ID)
			}
		}
		if _, err := root.Stat("ignore-eof"); err == nil {
			for {
				syscall.Pause()
			}
		}
		if _, err := root.Stat("exit-nonzero-on-eof"); err == nil {
			return 1
		}
	case slices.Equal(args, []string{"ps", "--all", "--no-trunc", "--filter", "label=telltale.run=run-1", "--format", "{{.ID}}"}):
		if err := root.Remove("fail-list-once"); err == nil {
			return 1
		}
		for _, id := range []string{containerID, imageID} {
			label, err := root.ReadFile(id)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return 2
			}
			if string(label) == "run-1" {
				fmt.Println(id)
			}
		}
	case slices.Equal(args, []string{"rm", "--force", "--time", "0", "--ignore", "--", containerID}):
		if lock, err := root.Open("start-lock"); err == nil {
			defer func() { _ = lock.Close() }()
			err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if errors.Is(err, syscall.EWOULDBLOCK) {
				if err := root.WriteFile("removal-blocked", []byte("locked"), 0o600); err != nil {
					return 2
				}
				return 1
			}
			if err != nil {
				return 2
			}
		}
		if hold, err := root.Open("hold-removal"); err == nil {
			defer func() { _ = hold.Close() }()
			if err := syscall.Flock(int(hold.Fd()), syscall.LOCK_SH); err != nil {
				return 2
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return 2
		}
		if err := root.Remove(containerID); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 2
		}
	default:
		return 2
	}
	return 0
}

func fakeLockedStart(root *os.Root) int {
	lock, err := root.Open("start-lock")
	if err != nil {
		return 2
	}
	defer func() { _ = lock.Close() }()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return 2
	}
	if err := root.WriteFile("start-lock-ready", []byte("ready"), 0o600); err != nil {
		return 2
	}
	<-ctx.Done()
	// Hold the lock until WaitDelay terminates this synthetic attach process.
	for {
		syscall.Pause()
	}
}
`

func writeFixture(t *testing.T, path, data string) {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	err = root.WriteFile(filepath.Base(path), []byte(data), 0o600)
	_ = root.Close()
	if err != nil {
		t.Fatal(err)
	}
}

func sessionFixture(t *testing.T) (SessionSpec, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Symlink(fakePodmanBin, filepath.Join(dir, "podman")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	manager, err := NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	mounts, err := manager.NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	w, r := mounts.workspace, mounts.restricted
	// Model a rootless actor independently of the UID running the unit tests.
	spec := mounts.SessionSpec(fixtureSpec(t).image, "run-1", 30*time.Second+1, nil)
	spec.uid, spec.gid = 1000, 1001
	spec.timing = sessionTiming{
		gracePeriod:   50 * time.Millisecond,
		exitGrace:     20 * time.Millisecond,
		watchInterval: 15 * time.Millisecond,
		cleanupRetry:  10 * time.Millisecond,
		settleWindow:  15 * time.Millisecond,
		statePoll:     10 * time.Millisecond,
	}
	data := strings.NewReplacer("/run-fixture/work", w, "/run-fixture/private", r).Replace(inspectJSON)
	writeFixture(t, filepath.Join(dir, "inspection"), data)
	writeFixture(t, filepath.Join(dir, "state"), `{"Status":"running","CgroupPath":"/group"}`)
	if err := os.Mkdir(filepath.Join(dir, "group"), 0o700); err != nil {
		t.Fatal(err)
	}
	for file, value := range map[string]string{"memory.max": "536870912", "pids.max": "64", "cpu.max": "100000 100000"} {
		writeFixture(t, filepath.Join(dir, "group", file), value+"\n")
	}
	return spec, dir
}

func commands(t *testing.T, dir string) string {
	t.Helper()
	data, err := fixtureRoot(t, dir).ReadFile("commands")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSessionLifecycle(t *testing.T) {
	spec, dir := sessionFixture(t)
	s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := s.start(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Close() }()
	if err := stream.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The stdout handshake may complete before the stderr reader drains.
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		if tail := stream.StderrExcerpt(""); len(tail) == 64<<10 && strings.HasSuffix(tail, "tail") {
			break
		}
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("stderr tail did not finish draining")
		}
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	log := strings.Split(strings.TrimSpace(commands(t, dir)), "\n")
	if len(log) != 5 || !strings.HasPrefix(log[0], "create ") || log[1] != "container inspect -- "+containerID ||
		!slices.Contains(log[2:4], "start --attach --interactive -- "+containerID) || !strings.HasPrefix(log[4], "rm --force ") {
		t.Fatalf("lifecycle commands: %q", log)
	}
	if _, err := s.start(t.Context(), dir); err == nil {
		t.Fatal("second start succeeded")
	}
}

func TestInspectFailureRemovesBeforeStart(t *testing.T) {
	spec, dir := sessionFixture(t)
	writeFixture(t, filepath.Join(dir, "inspection"), "[]")
	_, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	requireFatal(t, err)
	log := commands(t, dir)
	if strings.Contains(log, "start --attach") || !strings.Contains(log, "rm --force --time 0 --ignore -- "+containerID) {
		t.Fatal(log)
	}
}

func TestCreateSessionRetriesCleanup(t *testing.T) {
	spec, dir := sessionFixture(t)
	writeFixture(t, filepath.Join(dir, "fail-create"), "")
	writeFixture(t, filepath.Join(dir, "fail-list-once"), "")
	writeFixture(t, filepath.Join(dir, imageID), "run-10")
	session, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	requireFatal(t, err)
	if session != nil || !strings.Contains(err.Error(), "create container failed") || strings.Contains(err.Error(), "list run containers") {
		t.Fatalf("expected original create failure after successful cleanup, got %v", err)
	}
	if log := commands(t, dir); strings.Count(log, "ps --all ") != 2 || strings.Count(log, "rm --force ") != 1 {
		t.Fatalf("expected one cleanup retry: %s", log)
	}
	root := fixtureRoot(t, dir)
	if _, err := root.Stat(containerID); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("created container still present: %v", err)
	}
	if _, err := root.Stat(imageID); err != nil {
		t.Fatalf("unrelated run was affected: %v", err)
	}
}

func TestStartRetriesRemovalAfterCanceledAttachExits(t *testing.T) {
	origWaitDelay := podmanWaitDelay
	podmanWaitDelay = 20 * time.Millisecond
	t.Cleanup(func() { podmanWaitDelay = origWaitDelay })
	spec, dir := sessionFixture(t)
	writeFixture(t, filepath.Join(dir, "start-lock"), "")
	writeFixture(t, filepath.Join(dir, "state"), `{"Status":"created"}`)
	s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := s.start(ctx, dir)
		done <- err
	}()
	awaitFile(t, filepath.Join(dir, "start-lock-ready"), "ready")
	cancel()
	select {
	case err := <-done:
		var fatal *FatalError
		if !errors.Is(err, context.Canceled) || errors.As(err, &fatal) {
			t.Fatalf("expected cancellation after successful cleanup, got %v", err)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("canceled start did not finish teardown")
	}
	root := fixtureRoot(t, dir)
	if _, err := root.Stat("removal-blocked"); err != nil {
		t.Fatalf("first removal did not encounter the start lock: %v", err)
	}
	if _, err := root.Stat(containerID); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("container still present after attach exited: %v", err)
	}
	if log := commands(t, dir); strings.Count(log, "rm --force ") != 2 {
		t.Fatalf("expected one session removal retry: %s", log)
	}
}

func TestCgroupMismatchesRemove(t *testing.T) {
	for _, file := range []string{"memory.max", "pids.max", "cpu.max"} {
		t.Run(file, func(t *testing.T) {
			spec, dir := sessionFixture(t)
			writeFixture(t, filepath.Join(dir, "group", file), "max")
			s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.start(t.Context(), dir)
			requireFatal(t, err)
			if !strings.Contains(err.Error(), file) || !strings.Contains(commands(t, dir), "rm --force --time 0 --ignore -- "+containerID) {
				t.Fatalf("missing cgroup failure or teardown: %v", err)
			}
		})
	}
}

func TestForceCleanup(t *testing.T) {
	_, dir := sessionFixture(t)
	writeFixture(t, filepath.Join(dir, containerID), "run-1")
	writeFixture(t, filepath.Join(dir, imageID), "run-10")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := ContainerRuntime{}
	if err := r.ForceCleanup(ctx, "run-1"); err != nil {
		t.Fatal(err)
	}
	if err := r.ForceCleanup(ctx, ".*"); err == nil {
		t.Fatal("accepted broad label")
	}
	root := fixtureRoot(t, dir)
	if _, err := root.Stat(containerID); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("run container survived cleanup")
	}
	if _, err := root.Stat(imageID); err != nil {
		t.Fatal("unrelated run was affected")
	}
	if lines := commands(t, dir); lines != "ps --all --no-trunc --filter label=telltale.run=run-1 --format {{.ID}}\nrm --force --time 0 --ignore -- "+containerID+"\n" {
		t.Fatal(lines)
	}
}

func TestStartFastCrashNotFatal(t *testing.T) {
	for _, tc := range []struct {
		name string
		prep func(*testing.T, string)
	}{
		{"inspect vanished", func(t *testing.T, dir string) {
			writeFixture(t, filepath.Join(dir, "fail-state-inspect"), "")
		}},
		{"cgroup vanished", func(t *testing.T, dir string) {
			if err := os.RemoveAll(filepath.Join(dir, "group")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, dir := sessionFixture(t)
			writeFixture(t, filepath.Join(dir, "fast-crash"), "")
			holdFile, err := fixtureRoot(t, dir).OpenFile("crash-hold", os.O_CREATE|os.O_RDWR, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.Flock(int(holdFile.Fd()), syscall.LOCK_EX); err != nil {
				_ = holdFile.Close()
				t.Fatal(err)
			}
			var releaseOnce sync.Once
			releaseHold := func() {
				releaseOnce.Do(func() {
					_ = syscall.Flock(int(holdFile.Fd()), syscall.LOCK_UN)
					_ = holdFile.Close()
				})
			}
			t.Cleanup(releaseHold)
			spec.timing.exitGrace = time.Second
			spec.timing.exitWaitHook = releaseHold
			tc.prep(t, dir)
			s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.start(t.Context(), dir)
			if !errors.Is(err, mcpclient.ErrServerCrash) {
				t.Fatalf("expected ErrServerCrash, got %v", err)
			}
			var fatal *FatalError
			if errors.As(err, &fatal) {
				t.Fatalf("fast crash misclassified as fatal: %v", err)
			}
		})
	}
}

func TestStartMissingCgroupWhileRunningIsFatal(t *testing.T) {
	spec, dir := sessionFixture(t)
	if err := os.RemoveAll(filepath.Join(dir, "group")); err != nil {
		t.Fatal(err)
	}
	s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.start(t.Context(), dir)
	requireFatal(t, err)
}

func TestStartTimeoutWrapped(t *testing.T) {
	spec, dir := sessionFixture(t)
	spec.timeout = 80 * time.Millisecond
	raw, err := fixtureRoot(t, dir).ReadFile("inspection")
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(dir, "inspection"), replace(t, string(raw), `"Timeout":41`, `"Timeout":11`))
	writeFixture(t, filepath.Join(dir, "state"), `{"Status":"created"}`)
	s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.start(t.Context(), dir)
	if !errors.Is(err, mcpclient.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected ErrTimeout + DeadlineExceeded, got %v", err)
	}
}

func TestCloseGraceAndPostEOFExit(t *testing.T) {
	t.Run("ignore EOF", func(t *testing.T) {
		spec, dir := sessionFixture(t)
		writeFixture(t, filepath.Join(dir, "ignore-eof"), "")
		s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		stream, err := s.start(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			t.Fatalf("expected clean close after grace stop, got %v", err)
		}
		if !strings.Contains(commands(t, dir), "rm --force --time 0 --ignore -- "+containerID) {
			t.Fatal("expected forced container removal")
		}
	})

	t.Run("exit nonzero on EOF", func(t *testing.T) {
		spec, dir := sessionFixture(t)
		writeFixture(t, filepath.Join(dir, "exit-nonzero-on-eof"), "")
		s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		stream, err := s.start(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			t.Fatalf("expected clean close on post-EOF non-zero exit, got %v", err)
		}
	})

	t.Run("parent canceled", func(t *testing.T) {
		spec, dir := sessionFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		s, err := (ContainerRuntime{}).CreateSession(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		stream, err := s.start(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := stream.Close(); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}
