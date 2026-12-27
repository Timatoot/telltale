package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

func TestSessionTelemetryWindowAndInotify(t *testing.T) {
	spec, dir := sessionFixture(t)
	s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := s.start(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if stream.SeccompActive() {
		t.Fatal("seccomp reported active without seccomp wiring")
	}
	stream.ArmTelemetry()

	window := stream.BeginCallWindow("fs-window")
	if window == 0 {
		t.Fatal("BeginCallWindow returned zero without seccomp")
	}
	writeFixture(t, filepath.Join(spec.workspace, "probe.txt"), "data")
	events, err := stream.WaitFSSettle(t.Context(), 25*time.Millisecond, 400*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	telemetry := stream.EndCallWindow(window)
	if len(telemetry.Syscalls) != 0 || len(telemetry.GraftHits) != 0 {
		t.Fatalf("unexpected seccomp telemetry without seccomp: %+v", telemetry)
	}
	if !slices.ContainsFunc(events, func(event FSEvent) bool {
		return event.Kind == FSEventCreate && event.Mount == "/workspace" && event.Name == "probe.txt"
	}) {
		t.Fatalf("WaitFSSettle missed create event: %+v", events)
	}
	if !slices.ContainsFunc(telemetry.FSEvents, func(event FSEvent) bool {
		return event.Kind == FSEventCreate && event.Mount == "/workspace" && event.Name == "probe.txt"
	}) {
		t.Fatalf("call window missed filesystem event: %+v", telemetry.FSEvents)
	}
	if again := stream.EndCallWindow(window); len(again.Syscalls) != 0 || len(again.GraftHits) != 0 || len(again.FSEvents) != 0 {
		t.Fatalf("closed call window returned telemetry: %+v", again)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.WaitFSSettle(t.Context(), 10*time.Millisecond, 50*time.Millisecond); !errors.Is(err, errFSWatcherClosed) {
		t.Fatalf("WaitFSSettle after Close error = %v, want watcher closed", err)
	}
}

func TestSessionSeccompUnavailableIgnored(t *testing.T) {
	spec, dir := sessionFixture(t)
	spec.EnableSeccomp = true
	if spec.image.Seccomp.Available {
		t.Fatal("fixture image unexpectedly reports seccomp available")
	}
	s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := s.start(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if stream.SeccompActive() {
		t.Fatal("seccomp active for unavailable capability")
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(commands(t, dir), "seccomp=") {
		t.Fatalf("unavailable seccomp added create arguments: %s", commands(t, dir))
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(spec.workspace), "seccomp-profile.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seccomp profile created for unavailable capability: %v", err)
	}
}

func TestSessionSeccompAvailableFailureCleansResources(t *testing.T) {
	spec, dir := sessionFixture(t)
	spec.EnableSeccomp = true
	spec.image.Seccomp = SeccompCapability{Available: true, KernelVersion: "6.8.12", PtraceScope: 0}
	_, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	requireFatal(t, err)

	log := commands(t, dir)
	var profile, socket string
	for _, field := range strings.Fields(log) {
		if value, ok := strings.CutPrefix(field, "--security-opt=seccomp="); ok {
			profile = value
		}
		if value, ok := strings.CutPrefix(field, "--annotation=run.oci.seccomp.receiver="); ok {
			socket = value
		}
	}
	if profile == "" || socket == "" || !strings.Contains(log, "rm --force --time 0 --ignore -- "+containerID) {
		t.Fatalf("seccomp create or teardown missing: %s", log)
	}
	profileDir := filepath.Dir(profile)
	if filepath.Base(profile) != "seccomp-profile.json" ||
		filepath.Dir(profileDir) != filepath.Dir(spec.workspace) ||
		!strings.HasPrefix(filepath.Base(profileDir), "seccomp-") {
		t.Fatalf("unexpected seccomp profile path %q", profile)
	}
	if _, err := os.Lstat(profile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seccomp profile survived failed create: %v", err)
	}
	if _, err := os.Lstat(profileDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seccomp profile dir survived failed create: %v", err)
	}
	if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seccomp receiver socket survived failed create: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(socket)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seccomp receiver socket dir survived failed create: %v", err)
	}
}

func TestSessionSeccompIsolatedProfileDirs(t *testing.T) {
	sharedParent := t.TempDir()
	ws1 := filepath.Join(sharedParent, "workspace-1")
	ws2 := filepath.Join(sharedParent, "workspace-2")
	if err := os.Mkdir(ws1, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ws2, 0o700); err != nil {
		t.Fatal(err)
	}

	dir1, err := os.MkdirTemp(sharedParent, "seccomp-")
	if err != nil {
		t.Fatal(err)
	}
	path1, _, err := seccomp.WriteProfile(dir1)
	if err != nil {
		t.Fatal(err)
	}
	dir2, err := os.MkdirTemp(sharedParent, "seccomp-")
	if err != nil {
		t.Fatal(err)
	}
	path2, _, err := seccomp.WriteProfile(dir2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeSeccompResources(nil, nil, path2, dir2) }()

	if path1 == path2 || dir1 == dir2 {
		t.Fatalf("sessions collided on seccomp profile paths: %q vs %q", path1, path2)
	}
	if err := closeSeccompResources(nil, nil, path1, dir1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("session 1 profile survived cleanup: %v", err)
	}
	if _, err := os.Lstat(path2); err != nil {
		t.Fatalf("session 1 cleanup deleted session 2 profile: %v", err)
	}
}

func TestBeginCallWindowClearsStaleSettleEvents(t *testing.T) {
	spec, dir := sessionFixture(t)
	s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := s.start(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	stream.ArmTelemetry()

	// Create a file before opening the next call window and skip WaitFSSettle.
	writeFixture(t, filepath.Join(spec.workspace, "stale.txt"), "old")
	deadline := time.Now().Add(time.Second)
	hasStaleModify := func() bool {
		return slices.ContainsFunc(stream.session.watcher.EventsSince(time.Time{}), func(event FSEvent) bool {
			return event.Mount == "/workspace" && event.Name == "stale.txt" && event.Kind == FSEventModify
		})
	}
	for !hasStaleModify() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !hasStaleModify() {
		_ = stream.Close()
		t.Fatal("watcher did not record pre-window stale.txt modify event")
	}

	window := stream.BeginCallWindow("clean-window")
	events, err := stream.WaitFSSettle(t.Context(), 20*time.Millisecond, 150*time.Millisecond)
	if err != nil {
		_ = stream.Close()
		t.Fatal(err)
	}
	_ = stream.EndCallWindow(window)
	if slices.ContainsFunc(events, func(event FSEvent) bool {
		return event.Name == "stale.txt" && (event.Kind == FSEventCreate || event.Kind == FSEventModify)
	}) {
		_ = stream.Close()
		t.Fatalf("WaitFSSettle leaked stale pre-window events: %+v", events)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
}
