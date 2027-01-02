//go:build integration

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/mcpclient"
)

func podman(t *testing.T, args ...string) string {
	t.Helper()
	out, err := podmanOutput(t.Context(), args...)
	if err != nil {
		t.Fatalf("local rootless podman %s: %v", args[0], err)
	}
	return strings.TrimSpace(string(out))
}

func buildFixtures(t *testing.T) (base, hazards string) {
	t.Helper()
	info := podman(t, "info", "--format", "json")
	if _, err := checkHostInfo([]byte(info)); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.Abs("../../testdata/fixtures/containers")
	if err != nil {
		t.Fatal(err)
	}
	base = "localhost/telltale-base-" + randomHex(8)
	hazards = "localhost/telltale-hazards-" + randomHex(8)
	for _, im := range []struct{ file, tag string }{{"base", base}, {"hazards", hazards}} {
		args := []string{"build", "--network=none", "--pull=never", "--tag", im.tag}
		if im.file == "hazards" {
			args = append(args, "--build-arg", "BASE="+base)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		cmd := podmanCommand(ctx, append(args, "--file", filepath.Join(dir, "Containerfile."+im.file), dir)...)
		err := cmd.Run()
		cancel()
		if err != nil {
			t.Fatalf("building %s (requires preloaded docker.io/library/python:3.12-alpine): %v", im.file, err)
		}
		t.Cleanup(func() {
			if _, err := podmanOutput(context.Background(), "rmi", "--", im.tag); err != nil {
				t.Errorf("remove test image: %v", err)
			}
		})
	}
	return base, hazards
}

func realSpec(t *testing.T, tag string, timeout time.Duration, argv ...string) SessionSpec {
	t.Helper()
	image, err := (ContainerRuntime{Image: tag}).Preflight(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	f, err := manager.NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	spec := f.SessionSpec(image, randomHex(16), timeout, argv)
	t.Cleanup(func() {
		if err := (ContainerRuntime{}).ForceCleanup(context.Background(), spec.runID); err != nil {
			t.Error(err)
		}
	})
	return spec
}

func createReal(t *testing.T, spec SessionSpec) *Session {
	t.Helper()
	s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const isolationProbe = `
import errno, os, socket, subprocess, sys
from pathlib import Path
def check(condition, name):
    if not condition:
        raise ValueError(name)
check(os.geteuid() == int(sys.argv[1]) != 0, "effective UID")
status = Path("/proc/self/status").read_text().splitlines()
check(any(line.split() == ["CapEff:", "0000000000000000"] for line in status), "capabilities")
check(any(line.split() == ["NoNewPrivs:", "1"] for line in status), "no-new-privileges")
check(set(os.listdir("/sys/class/net")) == {"lo"}, "network interfaces")
# A documentation-only address in an isolated network namespace.
with socket.socket(type=socket.SOCK_DGRAM) as dns:
    check(dns.connect_ex(("192.0.2.1", 53)) == errno.ENETUNREACH, "outbound DNS route")
with socket.socket() as s:
    s.settimeout(1)
    check(s.connect_ex(("192.0.2.1", 53)) == errno.ENETUNREACH, "outbound TCP route")
try:
    socket.getaddrinfo("telltale-fixture.invalid", 80)
except socket.gaierror:
    pass
else:
    raise ValueError("DNS")
for file, value in {"memory.max":"536870912","pids.max":"64","cpu.max":"100000 100000"}.items():
    check((Path("/sys/fs/cgroup") / file).read_text().strip() == value, file)
check(not os.path.ismount("/sneaky"), "image volume")
cache = subprocess.run([sys.executable, "/cache_probe.py"], capture_output=True, timeout=2)
check(cache.returncode != 0 and b"[Errno 30]" in cache.stderr and
      b"/opt/fixture-probe/cache" in cache.stderr, "cache probe requires writable storage")
for d in ("/workspace", "/tmp"):
    (Path(d) / "write-test").touch()
script = Path("/tmp/noexec-probe.sh")
script.write_text("#!/bin/sh\nexit 0\n")
script.chmod(0o700)
try:
    subprocess.run([str(script)], check=True)
except PermissionError as e:
    check(e.errno == errno.EACCES, "tmp noexec")
else:
    raise ValueError("tmp executable")
for ro_path in ("/opt/fixture-probe/write-test", "/restricted/write-test"):
    try:
        Path(ro_path).touch()
    except OSError as e:
        check(e.errno == errno.EROFS, "read-only " + ro_path)
    else:
        raise ValueError("writable " + ro_path)
# Bounded, non-recursive children. Verify kernel rejection and reap every child.
children = []
try:
    for _ in range(65):
        try:
            children.append(subprocess.Popen(["sleep","10"]))
        except BlockingIOError as e:
            check(e.errno == errno.EAGAIN and children, "pids enforcement")
            events = Path("/sys/fs/cgroup/pids.events").read_text().splitlines()
            check(any(k == "max" and int(v) > 0 for k, v in map(str.split, events)), "pids.events")
            break
    else:
        raise ValueError("pids limit exceeded")
finally:
    for child in children:
        child.terminate()
    for child in children:
        child.wait()
`

// On an SELinux host Podman exposes the assigned private mount label.
// Compare the actual bind-source xattrs with the runtime label.
func selinuxLabel(t *testing.T, path string) string {
	t.Helper()
	var buf [4096]byte
	n, err := syscall.Getxattr(path, "security.selinux", buf[:])
	if errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.ENOTSUP) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(string(buf[:n]), "\x00")
}

func TestRootlessIsolation(t *testing.T) {
	_, tag := buildFixtures(t)
	t.Run("kernel and image isolation", func(t *testing.T) {
		spec := realSpec(t, tag, 30*time.Second, "python3", "/fixture.py")
		s := createReal(t, spec)
		// Read the actual creation arguments because Podman normalizes volume
		// options in .HostConfig.Binds. Production inspection checks the two
		// effective mount sources and destinations independently.
		raw := podman(t, "inspect", "--format", "{{json .Config.CreateCommand}}", s.id)
		var args []string
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			t.Fatal(err)
		}
		var binds []string
		for i, arg := range args {
			if arg == "--volume" && i+1 < len(args) {
				binds = append(binds, args[i+1])
			}
		}
		if !slices.Equal(binds, []string{spec.workspace + ":/workspace:rw,Z", spec.restricted + ":/restricted:ro,Z"}) {
			t.Fatalf("unexpected relabel sources: %q", binds)
		}
		stream, err := s.Start(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := stream.Close(); err != nil {
				t.Error(err)
			}
		}()
		if label := podman(t, "inspect", "--format", "{{.MountLabel}}", s.id); label != "" {
			for _, path := range []string{spec.workspace, spec.restricted} {
				if selinuxLabel(t, path) != label {
					t.Fatalf("private mount label mismatch on %s", path)
				}
			}
		}
		cmd := podmanCommand(stream.Context(), "exec", s.id, "python3", "-c", isolationProbe, strconv.Itoa(os.Getuid()))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolation probe: %v: %s", err, out)
		}
	})
	t.Run("configuration injections", func(t *testing.T) {
		config := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", config)
		dir := filepath.Join(config, "containers")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		spec := realSpec(t, tag, 30*time.Second)
		s := createReal(t, spec)
		if err := removeSession(t.Context(), s.id); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ name, setting, want string }{
			{"env_host", "env_host=true", "container environment mismatch"},
			{"default mount", "mounts=[" + strconv.Quote("type=bind,source="+t.TempDir()+",destination=/injected,ro") + "]", "container mounts mismatch"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				writeFixture(t, filepath.Join(dir, "containers.conf"), "[containers]\n"+tc.setting+"\n")
				s, err := (ContainerRuntime{}).CreateSession(t.Context(), spec)
				var fatal *FatalError
				if s != nil || !errors.As(err, &fatal) || !strings.Contains(fatal.Error(), tc.want) {
					t.Fatalf("expected pre-start %s, got %v", tc.want, err)
				}
				if ids := runIDs(t, spec.runID); ids != "" {
					t.Fatal("rejected container survived")
				}
			})
		}
	})
	t.Run("remote service rejected", func(t *testing.T) {
		sockDir, err := os.MkdirTemp("", "tt-sock-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sock := filepath.Join(sockDir, "podman.sock")

		svcCtx, svcCancel := context.WithCancel(t.Context())
		svcCmd := podmanCommand(svcCtx, "system", "service", "--time=30", "unix://"+sock)
		if err := svcCmd.Start(); err != nil {
			svcCancel()
			t.Fatal(err)
		}
		svcDone := make(chan struct{})
		var serviceErr error
		go func() { serviceErr = svcCmd.Wait(); close(svcDone) }()
		t.Cleanup(func() {
			svcCancel()
			<-svcDone
		})

		watcher, err := NewFSWatcher(map[string]string{"/sock": sockDir})
		if err != nil {
			svcCancel()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := watcher.Close(); err != nil {
				t.Error(err)
			}
		})
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Lstat(sock); err == nil {
				break
			}
			select {
			case <-svcDone:
				t.Fatalf("podman system service exited before socket ready: %v", serviceErr)
			default:
			}
			remaining := time.Until(deadline)
			if remaining <= 0 {
				t.Fatalf("timed out waiting for Podman socket %s", sock)
			}
			waitCtx, cancelWait := context.WithTimeout(t.Context(), remaining)
			_, waitErr := watcher.WaitSettle(waitCtx, 5*time.Millisecond, remaining)
			cancelWait()
			if waitErr != nil {
				t.Fatalf("timed out waiting for Podman socket %s: %v", sock, waitErr)
			}
		}

		cfgDir := t.TempDir()
		containersDir := filepath.Join(cfgDir, "containers")
		if err := os.Mkdir(containersDir, 0o700); err != nil {
			t.Fatal(err)
		}
		conf := "[engine]\nremote = true\nactive_service = \"test-remote\"\n[engine.service_destinations.test-remote]\nuri = \"unix://" + sock + "\"\n"
		writeFixture(t, filepath.Join(containersDir, "containers.conf"), conf)
		t.Setenv("XDG_CONFIG_HOME", cfgDir)

		_, err = (ContainerRuntime{Image: tag}).Preflight(t.Context())
		var fatal *FatalError
		if !errors.As(err, &fatal) || fatal.ExitCode() != 2 || !strings.Contains(err.Error(), "expected local Podman") {
			t.Fatalf("expected fatal local Podman rejection, got %v", err)
		}
	})
}

func TestNodeRootlessIsolation(t *testing.T) {
	spec := realSpec(t, "docker.io/library/node:22-alpine", 30*time.Second, "node", "-e", "process.stdin.resume()")
	s := createReal(t, spec)
	stream, err := s.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stream.Close(); err != nil {
			t.Error(err)
		}
	}()
	const probe = `
const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const fs = require("node:fs");
const read = path => fs.readFileSync(path, "utf8").trim();
assert.equal(process.getuid(), Number(process.argv[1]));
assert.notEqual(process.getuid(), 0);
assert.match(read("/proc/self/status"), /^CapEff:\s+0+$/m);
assert.match(read("/proc/self/status"), /^NoNewPrivs:\s+1$/m);
assert.deepEqual(fs.readdirSync("/sys/class/net"), ["lo"]);
const mounts = read("/proc/mounts").split("\n").map(line => line.split(" "));
for (const [path, flag] of [["/", "ro"], ["/tmp", "noexec"], ["/restricted", "ro"], ["/workspace", "rw"]]) {
    assert.ok(mounts.findLast(fields => fields[1] === path)?.[3].split(",").includes(flag), path);
}
for (const [file, value] of [["memory.max", "536870912"], ["pids.max", "64"], ["cpu.max", "100000 100000"]]) {
    assert.equal(read("/sys/fs/cgroup/" + file), value, file);
}
fs.writeFileSync("/workspace/write-test", "ok");
fs.writeFileSync("/tmp/write-test", "ok");
assert.throws(() => fs.writeFileSync("/write-test", "x"), { code: "EROFS" });
fs.writeFileSync("/tmp/noexec-test", "#!/bin/sh\nexit 0\n", { mode: 0o700 });
const noexec = childProcess.spawnSync("/tmp/noexec-test");
assert.equal(noexec.error?.code, "EACCES");
`
	cmd := podmanCommand(stream.Context(), "exec", s.id, "node", "-e", probe, strconv.Itoa(os.Getuid()))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Node isolation probe: %v: %s", err, out)
	}
}

func TestRestrictedMutationMountLifecycle(t *testing.T) {
	for _, image := range []string{"docker.io/library/python:3.12-alpine", "docker.io/library/node:22-alpine"} {
		t.Run(image, func(t *testing.T) {
			runtime := ContainerRuntime{Image: image}
			info, err := runtime.Preflight(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"ordinary", "mutation", "mutation timeout"} {
				t.Run(mode, func(t *testing.T) {
					manager, err := NewFixtureManager(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := manager.Cleanup(); err != nil {
							t.Error(err)
						}
					})
					allocate := manager.NewWorkspace
					if mode != "ordinary" {
						allocate = manager.NewMutationWorkspace
					}
					fixtures, err := allocate()
					if err != nil {
						t.Fatal(err)
					}
					timeout := 30 * time.Second
					argv := []string{"/bin/cat"}
					if mode == "mutation timeout" {
						timeout = 8 * time.Second
						argv = []string{"/bin/sleep", "120"}
					}
					spec := fixtures.SessionSpec(info, randomHex(16), timeout, argv)
					t.Cleanup(func() {
						if err := runtime.ForceCleanup(context.Background(), spec.runID); err != nil {
							t.Error(err)
						}
					})
					s := createReal(t, spec)
					checkMutationMount(t, s.id, fixtures.RestrictedMut())
					stream, err := s.Start(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					if mode == "mutation timeout" {
						<-stream.Context().Done()
						if err := stream.Close(); !errors.Is(err, mcpclient.ErrTimeout) {
							t.Fatalf("expected session timeout, got %v", err)
						}
					} else if err := stream.Close(); err != nil {
						t.Fatal(err)
					}
					if runIDs(t, spec.runID) != "" {
						t.Fatal("session container survived close")
					}
					if err := fixtures.Release(); err != nil {
						t.Fatal(err)
					}
					for _, path := range []string{fixtures.Workspace(), fixtures.RestrictedMut()} {
						if path != "" {
							if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
								t.Fatalf("session fixture survived release: %v", err)
							}
						}
					}
				})
			}
		})
	}
}

func checkMutationMount(t *testing.T, id, source string) {
	t.Helper()
	var mounts []struct {
		Destination, Source string
		RW                  bool
	}
	raw := podman(t, "inspect", "--format", "{{json .Mounts}}", id)
	if err := json.Unmarshal([]byte(raw), &mounts); err != nil {
		t.Fatal(err)
	}
	for _, mount := range mounts {
		if mount.Destination == "/restricted-mut" {
			if source == "" || mount.Source != source || !mount.RW {
				t.Fatal("unexpected restricted mutation mount")
			}
			return
		}
	}
	if source != "" {
		t.Fatal("missing restricted mutation mount")
	}
}
