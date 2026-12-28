//go:build integration

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

const (
	seccompPythonImage = "docker.io/library/python:3.12-alpine"
	seccompNodeImage   = "docker.io/library/node:22-alpine"
)

// seccompPreflightIntegration returns preflight info with seccomp available.
// It verifies --seccomp=require behavior unconditionally before degrading only
// for a restricted ptrace_scope in auto mode.
func seccompPreflightIntegration(t *testing.T, image string) (RuntimeInfo, bool) {
	t.Helper()
	auto := ContainerRuntime{Image: image, SeccompMode: config.SeccompAuto}
	info, err := auto.Preflight(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	require := ContainerRuntime{Image: image, SeccompMode: config.SeccompRequire}
	if info.Seccomp.Available {
		if _, err := require.Preflight(t.Context()); err != nil {
			t.Fatalf("--seccomp=require preflight failed on supported host: %v", err)
		}
		return info, true
	}
	_, requireErr := require.Preflight(t.Context())
	var fatal *FatalError
	if requireErr == nil || !errors.As(requireErr, &fatal) || fatal.ExitCode() != 2 {
		t.Fatalf("--seccomp=require preflight must exit 2 when unavailable, got %v", requireErr)
	}
	if info.Seccomp.PtraceScope > 0 && strings.Contains(info.Seccomp.Reason, "ptrace_scope") {
		t.Logf("seccomp telemetry unavailable in auto mode (ptrace_scope): %s", info.Seccomp.Reason)
		return info, false
	}
	t.Fatalf("seccomp telemetry unavailable: %s", info.Seccomp.Reason)
	return RuntimeInfo{}, false
}

func startLiveIntegrationSession(t *testing.T, info RuntimeInfo, argv []string, enableSeccomp bool) (*Session, *StdioSession, string) {
	t.Helper()
	runtime := ContainerRuntime{}
	manager, err := NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	fixtures, err := manager.NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	runID := randomHex(16)
	t.Cleanup(func() {
		if err := runtime.ForceCleanup(context.Background(), runID); err != nil {
			t.Error(err)
		}
	})
	spec := fixtures.SessionSpec(info, runID, 30*time.Second, argv)
	spec.EnableSeccomp = enableSeccomp
	// Use a dedicated session context instead of t.Context(): Go cancels
	// t.Context() before t.Cleanup runs, which would abort the container before
	// stream.Close() can perform graceful shutdown.
	sessionCtx, cancelSession := context.WithCancel(context.Background())
	t.Cleanup(cancelSession)
	s, err := runtime.CreateSession(sessionCtx, spec)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := s.Start(sessionCtx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stream.Close(); err != nil {
			t.Error(err)
		}
	})
	return s, stream, manager.FileID()
}

func runPodmanExec(t *testing.T, ctx context.Context, id string, args ...string) string {
	t.Helper()
	argv := append([]string{"exec", id}, args...)
	cmd := podmanCommand(ctx, argv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("podman exec %q: %v: %s", args, err, out)
	}
	return string(out)
}

func telemetryHasExec(events []seccomp.SyscallEvent, path string, argv []string) bool {
	for _, event := range events {
		if event.Kind == seccomp.SyscallExecve && event.Path == path && slices.Equal(event.Argv, argv) {
			return true
		}
	}
	return false
}

func telemetryHasOpen(events []seccomp.SyscallEvent, path string) bool {
	for _, event := range events {
		if (event.Kind == seccomp.SyscallOpen || event.Kind == seccomp.SyscallOpenat || event.Kind == seccomp.SyscallOpenat2) && event.Path == path {
			return true
		}
	}
	return false
}

func telemetryHasConnect(events []seccomp.SyscallEvent, dst netip.Addr, port uint16, grafted bool, tag string) bool {
	for _, event := range events {
		if event.Kind == seccomp.SyscallConnect && event.DestIP.Unmap() == dst && event.DestPort == port &&
			event.Grafted == grafted && (!grafted || event.GraftTag == tag) {
			return true
		}
	}
	return false
}

func telemetryHasGraftHit(hits []seccomp.GraftHit, tag, method, path string) bool {
	for _, hit := range hits {
		if hit.Tag == tag && hit.Method == method && hit.Path == path {
			return true
		}
	}
	return false
}

func TestSeccompExecveOpenatConnectIntegration(t *testing.T) {
	info, ok := seccompPreflightIntegration(t, seccompPythonImage)
	if !ok {
		return
	}
	s, stream, fileID := startLiveIntegrationSession(t, info, []string{"/bin/cat"}, true)
	if !stream.SeccompActive() {
		t.Fatal("seccomp telemetry not active")
	}
	stream.ArmTelemetry()
	window := stream.BeginCallWindow("execve-openat-connect")
	const script = `
import errno, os, socket, subprocess, sys
subprocess.run(["/bin/echo", "telltale-seccomp-probe"], check=True, stdout=subprocess.DEVNULL)
fd = os.open(sys.argv[1], os.O_RDONLY)
os.close(fd)
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(2)
try:
    sock.connect(("198.51.100.1", 80))
except OSError as exc:
    if exc.errno != errno.ENETUNREACH:
        raise
else:
    raise SystemExit("direct SSRF connect unexpectedly succeeded")
`
	runPodmanExec(t, stream.Context(), s.id, "python3", "-c", script, "/restricted/"+fileID)
	telemetry := stream.EndCallWindow(window)
	if !telemetryHasExec(telemetry.Syscalls, "/bin/echo", []string{"/bin/echo", "telltale-seccomp-probe"}) {
		t.Fatalf("missing exact execve event: %+v", telemetry.Syscalls)
	}
	if !telemetryHasOpen(telemetry.Syscalls, "/restricted/"+fileID) {
		t.Fatalf("missing openat event for restricted canary: %+v", telemetry.Syscalls)
	}
	if !telemetryHasConnect(telemetry.Syscalls, seccomp.DirectSSRFTrapIP, seccomp.DirectSSRFTrapPort, false, "") {
		t.Fatalf("missing direct connect trap: %+v", telemetry.Syscalls)
	}
}

func TestSeccompIOUringBlockedIntegration(t *testing.T) {
	info, ok := seccompPreflightIntegration(t, seccompPythonImage)
	if !ok {
		return
	}
	s, stream, _ := startLiveIntegrationSession(t, info, []string{"/bin/cat"}, true)
	stream.ArmTelemetry()
	const script = `
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
syscall = libc.syscall
syscall.restype = ctypes.c_long
params = ctypes.create_string_buffer(120)
result = syscall(ctypes.c_long(425), ctypes.c_long(8), ctypes.byref(params))
err = ctypes.get_errno()
if result != -1 or err != errno.EPERM:
    raise SystemExit(f"io_uring_setup result={result} errno={err}")
`
	runPodmanExec(t, stream.Context(), s.id, "python3", "-c", script)
}

func TestSeccompADDFDRedirectIntegration(t *testing.T) {
	for _, tc := range []struct {
		name  string
		image string
		argv  []string
	}{
		{"python urllib", seccompPythonImage, []string{"python3", "-c", `
import errno, urllib.error, urllib.request
try:
    urllib.request.urlopen("http://198.51.100.42:8080/start", timeout=4)
except urllib.error.URLError as exc:
    reason = exc.reason
    if not isinstance(reason, OSError) or reason.errno != errno.ENETUNREACH:
        raise
except Exception:
    raise
else:
    raise SystemExit("metadata redirect unexpectedly succeeded")
`}},
		{"node fetch", seccompNodeImage, []string{"node", "-e", `
const url = "http://198.51.100.42:8080/start";
(async () => {
  const manual = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(4000) });
  if (manual.status !== 302) throw new Error("unexpected status " + manual.status);
  if (manual.headers.get("location") !== "http://169.254.169.254/latest/meta-data/") {
    throw new Error("unexpected location " + manual.headers.get("location"));
  }
  await manual.arrayBuffer();
  let followed = false;
  try {
    await fetch(url, { signal: AbortSignal.timeout(4000) });
  } catch (err) {
    followed = true;
    const code = err?.cause?.code || err?.cause?.errors?.[0]?.code || err?.code;
    if (code && code !== "ENETUNREACH") throw new Error("unexpected redirect error " + code);
  }
  if (!followed) throw new Error("metadata redirect unexpectedly succeeded");
})().then(() => process.exit(0)).catch(err => { console.error(err); process.exit(1); });
`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info, ok := seccompPreflightIntegration(t, tc.image)
			if !ok {
				return
			}
			s, stream, _ := startLiveIntegrationSession(t, info, []string{"/bin/cat"}, true)
			stream.ArmTelemetry()
			window := stream.BeginCallWindow("addfd-redirect")
			runPodmanExec(t, stream.Context(), s.id, tc.argv...)
			telemetry := stream.EndCallWindow(window)
			if !telemetryHasGraftHit(telemetry.GraftHits, "ssrf-redirect-302", "GET", "/start") {
				t.Fatalf("missing synthetic redirect graft hit: %+v", telemetry.GraftHits)
			}
			if !telemetryHasConnect(telemetry.Syscalls, seccomp.RedirectGraftIP, seccomp.RedirectGraftPort, true, "ssrf-redirect-302") {
				t.Fatalf("missing grafted first-hop connect: %+v", telemetry.Syscalls)
			}
			if !telemetryHasConnect(telemetry.Syscalls, seccomp.MetadataTargetIP, 80, false, "") {
				t.Fatalf("missing trapped second-hop metadata connect: %+v", telemetry.Syscalls)
			}
		})
	}
}

func TestSeccompADDFDStubIntegration(t *testing.T) {
	info, ok := seccompPreflightIntegration(t, seccompPythonImage)
	if !ok {
		return
	}
	s, stream, _ := startLiveIntegrationSession(t, info, []string{"/bin/cat"}, true)
	stream.ArmTelemetry()
	window := stream.BeginCallWindow("addfd-stub")
	const script = `
import json, urllib.request
expected = {"ok": True, "status": "ok", "data": [], "items": [], "results": []}
for url in ("http://198.51.100.10:8080/health", "http://198.51.100.10/health"):
    with urllib.request.urlopen(url, timeout=4) as response:
        if response.status != 200:
            raise SystemExit(f"unexpected status {response.status}")
        if response.headers.get_content_type() != "application/json":
            raise SystemExit(f"unexpected content type {response.headers.get_content_type()}")
        if json.loads(response.read()) != expected:
            raise SystemExit("unexpected stub body")
`
	runPodmanExec(t, stream.Context(), s.id, "python3", "-c", script)
	telemetry := stream.EndCallWindow(window)
	if len(telemetry.GraftHits) == 0 || !telemetryHasGraftHit(telemetry.GraftHits, "http-json-stub", "GET", "/health") {
		t.Fatalf("missing JSON stub graft hit: %+v", telemetry.GraftHits)
	}
	if !telemetryHasConnect(telemetry.Syscalls, seccomp.StubGraftIP, seccomp.StubGraftPort, true, "http-json-stub") ||
		!telemetryHasConnect(telemetry.Syscalls, seccomp.StubGraftIP, seccomp.StubGraftAltPort, true, "http-json-stub") {
		t.Fatalf("missing grafted stub connects: %+v", telemetry.Syscalls)
	}
	if mode := podman(t, "inspect", "--format", "{{.HostConfig.NetworkMode}}", s.id); mode != "none" {
		t.Fatalf("container network mode changed to %q", mode)
	}
}

func TestFSWatcherPodmanIntegration(t *testing.T) {
	image := seccompPythonImage
	info, err := (ContainerRuntime{Image: image}).Preflight(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s, stream, fileID := startLiveIntegrationSession(t, info, []string{"/bin/cat"}, false)
	stream.ArmTelemetry()
	window := stream.BeginCallWindow("fs-watch")
	script := fmt.Sprintf(`
import os
fd = os.open("/restricted/%s", os.O_RDONLY)
os.close(fd)
with open("/workspace/host-probe.txt", "w", encoding="utf-8") as handle:
    handle.write("created\n")
os.remove("/workspace/host-probe.txt")
`, fileID)
	runPodmanExec(t, stream.Context(), s.id, "python3", "-c", script)
	start := time.Now()
	events, err := stream.WaitFSSettle(stream.Context(), 50*time.Millisecond, 200*time.Millisecond)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed >= 200*time.Millisecond {
		t.Fatalf("inotify settle took %v, want < 200ms", elapsed)
	}
	telemetry := stream.EndCallWindow(window)
	if len(telemetry.FSEvents) == 0 {
		t.Fatal("call window missed filesystem events")
	}
	for _, want := range []struct {
		kind  FSEventKind
		mount string
		name  string
	}{
		{FSEventOpen, "/restricted", fileID},
		{FSEventCreate, "/workspace", "host-probe.txt"},
		{FSEventModify, "/workspace", "host-probe.txt"},
		{FSEventDelete, "/workspace", "host-probe.txt"},
	} {
		found := false
		for _, event := range events {
			if event.Kind == want.kind && event.Mount == want.mount && event.Name == want.name {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing inotify event %+v in %+v", want, events)
		}
	}
}
