package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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
	if profile != filepath.Join(filepath.Dir(spec.workspace), "seccomp-profile.json") {
		t.Fatalf("unexpected seccomp profile path %q", profile)
	}
	if _, err := os.Lstat(profile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seccomp profile survived failed create: %v", err)
	}
	if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seccomp receiver socket survived failed create: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(socket)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seccomp receiver socket dir survived failed create: %v", err)
	}
}
