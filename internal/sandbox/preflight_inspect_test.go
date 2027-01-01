package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
)

const hostJSON = `{"version":{"Version":"5.8.0"},"host":{"security":{"rootless":true},"serviceIsRemote":false,"cgroupVersion":"v2","cgroupControllers":["cpu","memory","pids"],"ociRuntime":{"name":"crun"}}}`
const imageID = "abababababababababababababababababababababababababababababababab"
const imageJSON = `[{"Id":"` + imageID + `","Config":{"Env":["PATH=/app","HOME=/original"],"Entrypoint":["python3"],"Cmd":["/app/server.py"]}}]`

// Re-exec the test binary as a local fake CLI to cover the production
// subprocess and JSON paths without initializing Podman storage.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) != "podman" {
		os.Exit(m.Run())
	}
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
		os.Exit(1)
	}
	os.Exit(0)
}

func TestPodmanMetadataCommands(t *testing.T) {
	bin := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(bin, "podman")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	info, err := (ContainerRuntime{Image: "fixture"}).Preflight(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	spec := fixtureSpec(t)
	spec.image = info
	if err := spec.inspectCreated(t.Context(), containerID); err != nil {
		t.Fatal(err)
	}
}

func requireFatal(t *testing.T, err error) {
	t.Helper()
	var fatal *FatalError
	if !errors.As(err, &fatal) || fatal.ExitCode() != 2 {
		t.Fatalf("expected fatal exit 2, got %v", err)
	}
}

func TestPodmanCommand(t *testing.T) {
	want := []string{"LANG=C.UTF-8"}
	for _, key := range []string{"PATH", "HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME"} {
		t.Setenv(key, t.TempDir())
		want = append(want, key+"="+os.Getenv(key))
	}
	for _, key := range []string{"CONTAINER_HOST", "CONTAINER_CONNECTION", "DOCKER_HOST", "DOCKER_CONFIG", "AWS_SECRET_ACCESS_KEY", "LANG", "LD_PRELOAD"} {
		t.Setenv(key, "synthetic")
	}
	cmd := podmanCommand(t.Context(), "info", "--format", "json")
	if !slices.Equal(cmd.Env, want) || !slices.Equal(cmd.Args, []string{"podman", "info", "--format", "json"}) {
		t.Fatal("incorrect child environment or arguments")
	}
	if !cmd.SysProcAttr.Setpgid || cmd.SysProcAttr.Pdeathsig != syscall.SIGKILL || cmd.Cancel == nil || cmd.WaitDelay <= 0 || cmd.WaitDelay > time.Second {
		t.Fatal("missing subprocess lifetime bounds")
	}
	_, err := (ContainerRuntime{Image: "local-fixture"}).Preflight(t.Context())
	requireFatal(t, err) // empty PATH directory
}

func TestOutputBound(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o := metadataOutput{cancel: cancel}
	if _, err := o.Write(make([]byte, metadataLimit)); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Write([]byte{1}); err == nil || !o.overflow || ctx.Err() == nil || o.buf.Len() != metadataLimit {
		t.Fatal("metadata overflow did not cancel at the bound")
	}
}

func replace(t *testing.T, base, old, newText string) string {
	t.Helper()
	if !strings.Contains(base, old) {
		t.Fatalf("missing fixture fragment %q", old)
	}
	return strings.Replace(base, old, newText, 1)
}

func fixturePreflight(t *testing.T, host, image string, failAt int) (RuntimeInfo, error) {
	t.Helper()
	commands := [][]string{{"info", "--format", "json"}, {"image", "exists", "--", "fixture"}, {"image", "inspect", "--", "fixture"}}
	step := 0
	return (ContainerRuntime{Image: "fixture"}).preflight(t.Context(), func(ctx context.Context, args ...string) ([]byte, error) {
		if step >= len(commands) || !slices.Equal(args, commands[step]) || ctx != t.Context() {
			t.Fatalf("unexpected preflight step %d", step)
		}
		step++
		if step == failAt {
			return nil, syscall.ENOENT
		}
		outputs := []string{host, "", image}
		return []byte(outputs[step-1]), nil
	})
}

func TestPreflight(t *testing.T) {
	for _, version := range []string{"5.0", "5.0.0", "5.8.0", "10.0.1"} {
		info, err := fixturePreflight(t, replace(t, hostJSON, "5.8.0", version), imageJSON, 0)
		if err != nil || info.Version != version || info.ImageID() != imageID || info.imageEnv["PATH"] != "/app" ||
			!slices.Equal(info.imageArgv, []string{"python3", "/app/server.py"}) {
			t.Fatalf("failed to preflight version %q: %v", version, err)
		}
	}
	for _, version := range []string{"4.99.99", "5", "5.x.1", "5.0.0-rc1", "5.0.1junk", "5.1.1-01", "", "05.1.0"} {
		_, err := fixturePreflight(t, replace(t, hostJSON, "5.8.0", version), imageJSON, 0)
		requireFatal(t, err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"rootful", "true", "false"}, {"remote", "false", "true"},
		{"missing remote flag", `"serviceIsRemote":false,`, ""}, {"v1", "v2", "v1"},
		{"cpu", `"cpu",`, ""}, {"memory", `"memory",`, ""}, {"pids", `,"pids"`, ""},
		{"runtime", "crun", "runc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := fixturePreflight(t, replace(t, hostJSON, tc.from, tc.to), imageJSON, 0)
			requireFatal(t, err)
		})
	}
	for _, image := range []string{"{}", "[]", "[{},{}]", "[null]", imageJSON + "{}", replace(t, imageJSON, imageID, "fixture"), replace(t, imageJSON, "PATH=/app", "PATH")} {
		_, err := fixturePreflight(t, hostJSON, image, 0)
		requireFatal(t, err)
	}
	for step := 1; step <= 3; step++ {
		_, err := fixturePreflight(t, hostJSON, imageJSON, step)
		requireFatal(t, err)
		if !errors.Is(err, syscall.ENOENT) {
			t.Fatal("lost runtime error")
		}
	}
}

const containerID = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"

// Podman reports user bind mounts in Mounts, tmpfs options in HostConfig.Tmpfs,
// and keep-id mappings relative to its rootless parent namespace.
const inspectJSON = `[{
	"Id":"` + containerID + `","Image":"` + imageID + `","OCIRuntime":"crun","UseImageHosts":true,
	"Path":"python3","Args":["/app/server.py"],"EffectiveCaps":[],"BoundingCaps":null,
	"Mounts":[{"Type":"bind","Source":"/run-fixture/work","Destination":"/workspace","RW":true},
	          {"Type":"bind","Source":"/run-fixture/private","Destination":"/restricted","RW":false}],
	"Config":{"User":"1000:1001","Env":["HOME=/tmp","PYTHONDONTWRITEBYTECODE=1","PATH=/app"],
	          "Timeout":41,"OpenStdin":true,"Labels":{"telltale.run":"run-1"}},
	"HostConfig":{"ReadonlyRootfs":true,"Privileged":false,"AutoRemove":true,"LogConfig":{"Type":"none"},
	              "SecurityOpt":["no-new-privileges"],"NetworkMode":"none","UsernsMode":"private","PidMode":"private","IpcMode":"private",
	              "IDMappings":{"UidMap":["0:1:1000","1000:0:1"],"GidMap":["0:1:1001","1001:0:1"]},
	              "PidsLimit":64,"Memory":536870912,"MemorySwap":536870912,"CpuPeriod":100000,"CpuQuota":100000,
	              "Devices":[],"Tmpfs":{"/tmp":"rw,noexec,nosuid,nodev,size=64m,rprivate,tmpcopyup"}}
}]`

func fixtureSpec(t *testing.T) createSpec {
	t.Helper()
	info, err := fixturePreflight(t, hostJSON, imageJSON, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := newCreateSpec(info, "/run-fixture/work", "/run-fixture/private", "run-1", 30*time.Second+1, nil)
	s.uid, s.gid = 1000, 1001
	return s
}

func TestCreateArgs(t *testing.T) {
	s := fixtureSpec(t)
	args, err := s.args()
	want := []string{"create", "--interactive", "--rm", "--pull=never", "--log-driver=none", "--network=none", "--pid=private", "--ipc=private",
		"--no-hosts", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--image-volume=ignore",
		"--pids-limit=64", "--memory=512m", "--memory-swap=512m", "--cpus=1", "--userns=keep-id", "--user=1000:1001",
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m", "--volume", "/run-fixture/work:/workspace:rw,Z",
		"--volume", "/run-fixture/private:/restricted:ro,Z", "--env", "HOME=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
		"--label", "telltale.run=run-1", "--timeout=41", "--unsetenv", "container", "--", imageID}
	if err != nil || !slices.Equal(args, want) {
		t.Fatalf("create argv: %q, %v", args, err)
	}
	delete(s.image.imageEnv, "PATH")
	s.image.imageEnv["container"] = "from-image"
	s.override = []string{"/app/a b", "`literal`", "", "a\"b"}
	args, err = s.args()
	if err != nil || !slices.Equal(args[len(want)-4:], []string{"--unsetenv", "PATH", "--entrypoint", "[\"/app/a b\",\"`literal`\",\"\",\"a\\\"b\"]", "--", imageID}) {
		t.Fatalf("override create argv: %q, %v", args, err)
	}
}

func TestInvalidCreateSpec(t *testing.T) {
	for _, tc := range []func(*createSpec){
		func(s *createSpec) { s.uid = 0 }, func(s *createSpec) { s.timeout = 0 },
		func(s *createSpec) { s.workspace = "" }, func(s *createSpec) { s.workspace = "/root:ro" },
		func(s *createSpec) { s.workspace = s.restricted + "/child" }, func(s *createSpec) { s.restricted = "/" },
		func(s *createSpec) { s.image.imageID = "--latest" }, func(s *createSpec) { s.override = []string{""} },
	} {
		s := fixtureSpec(t)
		tc(&s)
		_, err := s.args()
		requireFatal(t, err)
	}
}

func TestTargetEnv(t *testing.T) {
	const value = "synthetic-secret = --extra"
	s := fixtureSpec(t)
	s.image.imageEnv["API_KEY"] = "image-default"
	target := []config.EnvVar{
		{Key: "API_KEY", Value: value},
		{Key: "EMPTY"},
		{Key: "container", Value: "synthetic"},
		{Key: "PYTHONDONTWRITEBYTECODE", Value: "1"},
	}
	fixtures := SessionFixtures{workspace: s.workspace, restricted: s.restricted}
	spec := fixtures.SessionSpec(s.image, s.runID, s.timeout, nil, target...)
	spec.uid, spec.gid = s.uid, s.gid
	target[0].Value = "changed-after-construction"
	args, err := spec.args()
	if err != nil {
		t.Fatal(err)
	}
	var env []string
	for i, arg := range args {
		if arg == "--env" && i+1 < len(args) {
			env = append(env, args[i+1])
		}
	}
	want := []string{"HOME=/tmp", "PYTHONDONTWRITEBYTECODE=1", "API_KEY=" + value, "EMPTY=", "container=synthetic"}
	if !slices.Equal(env, want) || slices.Contains(args, "--unsetenv") {
		t.Fatal("create arguments did not preserve literal target environment")
	}

	data := replace(t, inspectJSON, `"PATH=/app"`, `"PATH=/app","API_KEY=`+value+`","EMPTY=","container=synthetic"`)
	if err := spec.checkInspection(containerID, []byte(data)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"image default instead of requested value", value, "image-default"},
		{"missing requested empty value", `,"EMPTY="`, ""},
		{"injected host variable", `"PATH=/app"`, `"PATH=/app","XDG_RUNTIME_DIR=/synthetic-host"`},
		{"duplicate requested value", `"EMPTY="`, `"EMPTY=","EMPTY="`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := spec.checkInspection(containerID, []byte(replace(t, data, tc.from, tc.to)))
			requireFatal(t, err)
			if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), "synthetic-host") {
				t.Fatal("inspection error disclosed environment data")
			}
		})
	}
}

func TestInvalidTargetEnv(t *testing.T) {
	const value = "synthetic-secret"
	for _, tc := range []struct {
		name string
		env  []config.EnvVar
	}{
		{"invalid key", []config.EnvVar{{Key: "KEY=VALUE", Value: value}}},
		{"blocked key", []config.EnvVar{{Key: "ld_preload", Value: value}}},
		{"blocked PATH", []config.EnvVar{{Key: "PATH", Value: value}}},
		{"blocked HOME", []config.EnvVar{{Key: "HOME", Value: value}}},
		{"blocked PYTHONPATH", []config.EnvVar{{Key: "PYTHONPATH", Value: value}}},
		{"blocked NODE_OPTIONS", []config.EnvVar{{Key: "NODE_OPTIONS", Value: value}}},
		{"blocked HTTP_PROXY", []config.EnvVar{{Key: "HTTP_PROXY", Value: value}}},
		{"blocked CONTAINER_HOST", []config.EnvVar{{Key: "CONTAINER_HOST", Value: value}}},
		{"blocked DOCKER_HOST", []config.EnvVar{{Key: "DOCKER_HOST", Value: value}}},
		{"blocked PODMAN_USERNS", []config.EnvVar{{Key: "PODMAN_USERNS", Value: value}}},
		{"blocked XDG_RUNTIME_DIR", []config.EnvVar{{Key: "XDG_RUNTIME_DIR", Value: value}}},
		{"conflicting fixed value", []config.EnvVar{{Key: "PYTHONDONTWRITEBYTECODE", Value: value}}},
		{"duplicate key", []config.EnvVar{{Key: "API_KEY", Value: value}, {Key: "API_KEY"}}},
		{"NUL in value", []config.EnvVar{{Key: "API_KEY", Value: value + "\x00"}}},
		{"oversized value", []config.EnvVar{{Key: "API_KEY", Value: strings.Repeat(value, 4096)}}},
		{"too many pairs", make([]config.EnvVar, 33)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixtureSpec(t)
			s.TargetEnv = tc.env
			args, err := s.args()
			requireFatal(t, err)
			if args != nil || strings.Contains(err.Error(), value) {
				t.Fatal("invalid target environment reached create arguments or diagnostics")
			}
		})
	}
}

func TestInspection(t *testing.T) {
	s := fixtureSpec(t)
	if err := s.checkInspection(containerID, []byte(inspectJSON)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"env_host", `"PATH=/app"`, `"PATH=/app","XDG_RUNTIME_DIR=/synthetic-secret"`},
		{"different env value", "PATH=/app", "PATH=/synthetic-secret"},
		{"empty env injection", "PATH=/app", "INJECTED="},
		{"explicit env overridden", "HOME=/tmp", "HOME=/original"},
		{"missing explicit env", `"PYTHONDONTWRITEBYTECODE=1",`, ""},
		{"duplicate env", `"PATH=/app"`, `"PATH=/synthetic-secret","PATH=/app"`},
		{"extra default volume", `"Mounts":[`, `"Mounts":[{"Type":"volume","Destination":"/extra"},`},
		{"unexpected restricted-mut", `"Mounts":[`, `"Mounts":[{"Type":"bind","Source":"/unexpected","Destination":"/restricted-mut","RW":true},`},
		{"wrong source", "/run-fixture/private", "/elsewhere"}, {"bind type", `"Type":"bind"`, `"Type":"volume"`},
		{"writable restricted", `"RW":false`, `"RW":true`}, {"missing bind mode", `,"RW":false`, ""},
		{"read-only workspace", `"RW":true`, `"RW":false`},
		{"duplicate destination", `"/restricted"`, `"/workspace"`},
		{"extra tmpfs", `"Tmpfs":{`, `"Tmpfs":{"/extra":"rw",`},
		{"missing tmpfs", `"/tmp":`, `"/scratch":`},
		{"tmpfs size", "size=64m", "size=128m"}, {"conflicting tmpfs", "nodev,", "nodev,dev,"},
		{"tmpfs missing noexec", "noexec,", ""},
		{"tmpfs missing nosuid", "nosuid,", ""},
		{"tmpfs missing nodev", "nodev,", ""},
		{"tmpfs missing rw", `"rw,noexec`, `"noexec`},
		{"auto remove false", `"AutoRemove":true`, `"AutoRemove":false`},
		{"open stdin false", `"OpenStdin":true`, `"OpenStdin":false`},
		{"privileged missing", `"Privileged":false,`, ""},
		{"bounding caps missing", `"BoundingCaps":null,`, ""},
		{"host userns", `"UsernsMode":"private"`, `"UsernsMode":"host"`},
		{"label disable colon", `"no-new-privileges"`, `"no-new-privileges","label:disable"`},
		{"seccomp unconfined colon", `"no-new-privileges"`, `"no-new-privileges","seccomp:unconfined"`},
		{"no-new-privileges false colon", `"no-new-privileges"`, `"no-new-privileges","no-new-privileges:false"`},
		{"unmask all colon", `"no-new-privileges"`, `"no-new-privileges","unmask:ALL"`},
		{"apparmor unconfined eq", `"no-new-privileges"`, `"no-new-privileges","apparmor=unconfined"`},
		{"root image user", "1000:1001", "0:0"}, {"wrong gid", "1000:1001", "1000:1000"},
		{"user mapping", "1000:0:1", "0:0:1"}, {"gid mapping", "1001:0:1", "1001:1:1"},
		{"capability", `"EffectiveCaps":[]`, `"EffectiveCaps":["CAP_SYS_ADMIN"]`},
		{"missing caps", `"EffectiveCaps":[],`, ""},
		{"bounding capability", `"BoundingCaps":null`, `"BoundingCaps":["CAP_CHOWN"]`},
		{"writable rootfs", `"ReadonlyRootfs":true`, `"ReadonlyRootfs":false`},
		{"privileged", `"Privileged":false`, `"Privileged":true`},
		{"use image hosts false", `"UseImageHosts":true`, `"UseImageHosts":false`},
		{"use image hosts missing", `"UseImageHosts":true,`, ""},
		{"no-new-privileges missing", `"no-new-privileges"`, ""},
		{"label disable", `"no-new-privileges"`, `"no-new-privileges","label=disable"`},
		{"seccomp unconfined", `"no-new-privileges"`, `"no-new-privileges","seccomp=unconfined"`},
		{"apparmor unconfined", `"no-new-privileges"`, `"no-new-privileges","apparmor:unconfined"`},
		{"unmask all", `"no-new-privileges"`, `"no-new-privileges","unmask=ALL"`},
		{"no-new-privileges false", `"no-new-privileges"`, `"no-new-privileges","no-new-privileges=false"`},
		{"argv mismatch", "/app/server.py", "/app/other.py"}, {"executable", "python3", "other"},
		{"injected device", `"Devices":[]`, `"Devices":[{"PathOnHost":"/dev/mock"}]`},
		{"missing devices", `"Devices":[],`, ""},
		{"host PID", `"PidMode":"private"`, `"PidMode":"host"`},
		{"missing PID", `"PidMode":"private",`, ""},
		{"host IPC", `"IpcMode":"private"`, `"IpcMode":"host"`},
		{"missing IPC", `"IpcMode":"private",`, ""},
		{"network", `"NetworkMode":"none"`, `"NetworkMode":"bridge"`},
		{"memory", `"Memory":536870912`, `"Memory":0`}, {"swap", `"MemorySwap":536870912`, `"MemorySwap":-1`},
		{"pids", `"PidsLimit":64`, `"PidsLimit":0`}, {"cpu quota", "CpuQuota\":100000", "CpuQuota\":-1"},
		{"cpu period", "CpuPeriod\":100000", "CpuPeriod\":1000"},
		{"container identity", containerID, imageID}, {"image identity", imageID, containerID},
		{"label", "run-1", "another-run"}, {"log", `"Type":"none"`, `"Type":"journald"`},
		{"runtime", "crun", "runc"}, {"timeout", `"Timeout":41`, `"Timeout":0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := s.checkInspection(containerID, []byte(replace(t, inspectJSON, tc.from, tc.to)))
			requireFatal(t, err)
			if strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatal("inspection exposed env data")
			}
		})
	}
	for _, data := range []string{"[", "{}", "[]", "[{},{}]", inspectJSON + "{}", strings.Repeat(" ", metadataLimit+1)} {
		requireFatal(t, s.checkInspection(containerID, []byte(data)))
	}
	requireFatal(t, s.inspectCreated(t.Context(), "--latest"))
}

func TestUseImageHostsVersionCompatibility(t *testing.T) {
	missingField := replace(t, inspectJSON, `"UseImageHosts":true,`, "")
	explicitFalse := replace(t, inspectJSON, `"UseImageHosts":true`, `"UseImageHosts":false`)

	for _, version := range []string{"5.0", "5.0.0", "5.1.0", "5.2.0", "5.3.0", "5.3.1"} {
		t.Run("podman_"+version, func(t *testing.T) {
			s := fixtureSpec(t)
			s.image.Version = version
			if err := s.checkInspection(containerID, []byte(missingField)); err != nil {
				t.Fatalf("version %s with absent UseImageHosts failed: %v", version, err)
			}
			if err := s.checkInspection(containerID, []byte(inspectJSON)); err != nil {
				t.Fatalf("version %s with UseImageHosts=true failed: %v", version, err)
			}
			requireFatal(t, s.checkInspection(containerID, []byte(explicitFalse)))
		})
	}

	for _, version := range []string{"5.4.0", "5.4.0-rc1", "5.7.0", "5.8.0", "6.0.0", "10.0.1", "", "4.9.3", "5.0.0-rc1"} {
		name := version
		if name == "" {
			name = "empty"
		}
		t.Run("podman_strict_"+name, func(t *testing.T) {
			s := fixtureSpec(t)
			s.image.Version = version
			requireFatal(t, s.checkInspection(containerID, []byte(missingField)))
			requireFatal(t, s.checkInspection(containerID, []byte(explicitFalse)))
			if err := s.checkInspection(containerID, []byte(inspectJSON)); err != nil {
				t.Fatalf("version %s with UseImageHosts=true failed: %v", version, err)
			}
		})
	}
}

func TestPrefixSiblingMountInspection(t *testing.T) {
	s := fixtureSpec(t)
	s.prefixSibling = "/run-fixture/sibling"
	spec := SessionFixtures{workspace: s.workspace, restricted: s.restricted, prefixSibling: s.prefixSibling}.
		SessionSpec(s.image, s.runID, s.timeout, nil)
	args, err := spec.args()
	wantMount := "/run-fixture/sibling:/workspace-telltale:ro,Z"
	separator := slices.Index(args, "--")
	mountIndex := slices.Index(args, wantMount)
	if err != nil || countArg(args, wantMount) != 1 || separator < 0 || mountIndex < 0 || mountIndex > separator {
		t.Fatalf("missing prefix sibling mount: %q, %v", args, err)
	}
	const mountFields = `{"Type":"bind","Source":"/run-fixture/sibling","Destination":"/workspace-telltale","RW":false}`
	data := replace(t, inspectJSON, `"Mounts":[`, `"Mounts":[`+mountFields+`,`)
	if err := s.checkInspection(containerID, []byte(data)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, mount string }{
		{"missing", ""},
		{"wrong source", `{"Type":"bind","Source":"/elsewhere","Destination":"/workspace-telltale","RW":false}`},
		{"writable", `{"Type":"bind","Source":"/run-fixture/sibling","Destination":"/workspace-telltale","RW":true}`},
		{"missing mode", `{"Type":"bind","Source":"/run-fixture/sibling","Destination":"/workspace-telltale"}`},
		{"wrong destination", `{"Type":"bind","Source":"/run-fixture/sibling","Destination":"/workspace-telltale-other","RW":false}`},
		{"wrong type", `{"Type":"volume","Source":"/run-fixture/sibling","Destination":"/workspace-telltale","RW":false}`},
		{"duplicate", mountFields + `,` + mountFields},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mutated string
			if tc.mount == "" {
				mutated = inspectJSON
			} else {
				mutated = replace(t, data, mountFields, tc.mount)
			}
			requireFatal(t, s.checkInspection(containerID, []byte(mutated)))
		})
	}
	unconfigured := fixtureSpec(t)
	requireFatal(t, unconfigured.checkInspection(containerID, []byte(data)))
	requireFatal(t, s.checkInspection(containerID, []byte(inspectJSON)))
	for _, path := range []string{"relative", "/", "/unclean/../path", "/bad:rw", "/bad\x00path", s.workspace, s.restricted, s.workspace + "/child", s.restricted + "/child", "/run-fixture"} {
		t.Run(path, func(t *testing.T) {
			invalid := fixtureSpec(t)
			invalid.prefixSibling = path
			_, err := invalid.args()
			requireFatal(t, err)
		})
	}
}

func TestEnvCanaryInspection(t *testing.T) {
	const key = "TELLTALE_CANARY_0123abcd"
	const value = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	baseSpec := fixtureSpec(t)
	baseArgs, err := baseSpec.args()
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(baseArgs, func(arg string) bool { return strings.Contains(arg, "TELLTALE_CANARY_") }) {
		t.Fatal("env canary injected without opt-in")
	}
	s := fixtureSpec(t)
	s.envCanary = &config.EnvVar{Key: key, Value: value}
	args, err := s.args()
	if err != nil || countArg(args, key+"="+value) != 1 {
		t.Fatalf("missing env canary create argument: %q, %v", args, err)
	}
	data := replace(t, inspectJSON, `"PATH=/app"`, `"PATH=/app","`+key+`=`+value+`"`)
	if err := s.checkInspection(containerID, []byte(data)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"missing env", `,"` + key + `=` + value + `"`, ""},
		{"wrong value", value, "different-env-value"},
		{"duplicate env", `"PATH=/app"`, `"PATH=/app","` + key + `=` + value + `"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := s.checkInspection(containerID, []byte(replace(t, data, tc.from, tc.to)))
			requireFatal(t, err)
			if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), "different-env-value") {
				t.Fatal("inspection error disclosed environment data")
			}
		})
	}
	injected := replace(t, inspectJSON, `"PATH=/app"`, `"PATH=/app","`+key+`=`+value+`"`)
	err = baseSpec.checkInspection(containerID, []byte(injected))
	requireFatal(t, err)
	if strings.Contains(err.Error(), value) {
		t.Fatal("inspection error disclosed environment data")
	}
	conflictValue := "synthetic-conflict-value"
	for _, tc := range []struct {
		name  string
		env   config.EnvVar
		other []config.EnvVar
	}{
		{"target conflict", config.EnvVar{Key: "API_KEY", Value: value}, []config.EnvVar{{Key: "API_KEY", Value: conflictValue}}},
		{"invalid key", config.EnvVar{Key: "BAD=KEY", Value: value}, nil},
		{"blocked key", config.EnvVar{Key: "LD_PRELOAD", Value: value}, nil},
		{"fixed key", config.EnvVar{Key: "PYTHONDONTWRITEBYTECODE", Value: "1"}, nil},
		{"NUL value", config.EnvVar{Key: key, Value: value + "\x00"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := fixtureSpec(t)
			invalid.TargetEnv = tc.other
			env := tc.env
			invalid.envCanary = &env
			_, err := invalid.args()
			requireFatal(t, err)
			if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), conflictValue) {
				t.Fatal("invalid env canary disclosed a value")
			}
		})
	}
}

func TestEntrypointInspection(t *testing.T) {
	s := fixtureSpec(t)
	s.override = []string{"python3", "/other.py"}
	requireFatal(t, s.checkInspection(containerID, []byte(inspectJSON)))
	if err := s.checkInspection(containerID, []byte(replace(t, inspectJSON, "/app/server.py", "/other.py"))); err != nil {
		t.Fatal(err)
	}
	s.override = []string{"python3"}
	data := replace(t, inspectJSON, `["/app/server.py"]`, `["python3"]`)
	data = replace(t, data, `"Config":{`, `"Config":{"Entrypoint":["python3"],`)
	if err := s.checkInspection(containerID, []byte(data)); err != nil {
		t.Fatal(err)
	}
	requireFatal(t, s.checkInspection(containerID, []byte(replace(t, data, `"Entrypoint":["python3"]`, `"Entrypoint":["python3","python3"]`))))
}

func TestMutationMountInspection(t *testing.T) {
	s := fixtureSpec(t)
	fixtures := SessionFixtures{workspace: s.workspace, restricted: s.restricted, restrictedMut: "/run-fixture/mutation"}
	spec := fixtures.SessionSpec(s.image, s.runID, s.timeout, nil, config.EnvVar{Key: "API_KEY", Value: "synthetic-secret"})
	spec.uid, spec.gid = s.uid, s.gid
	args, err := spec.args()
	if err != nil || !slices.Contains(args, "/run-fixture/mutation:/restricted-mut:rw,Z") {
		t.Fatalf("missing mutation mount: %v", err)
	}
	const mount = `{"Type":"bind","Source":"/run-fixture/mutation","Destination":"/restricted-mut","RW":true},`
	data := replace(t, inspectJSON, `"Mounts":[`, `"Mounts":[`+mount)
	data = replace(t, data, `"PATH=/app"`, `"PATH=/app","API_KEY=synthetic-secret"`)
	if err := spec.checkInspection(containerID, []byte(data)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"wrong source", "/run-fixture/mutation", "/other"},
		{"read-only", `"RW":true},`, `"RW":false},`},
		{"missing", mount, ""},
		{"duplicate", mount, mount + mount},
		{"wrong destination", "/restricted-mut", "/extra"},
		{"missing mode", `,"RW":true},`, `},`},
		{"wrong env", "API_KEY=synthetic-secret", "API_KEY=different"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireFatal(t, spec.checkInspection(containerID, []byte(replace(t, data, tc.from, tc.to))))
		})
	}
	for _, path := range []string{"relative", "/", "/unclean/../path", "/bad:rw", "/bad\x00path", s.workspace, s.restricted, s.workspace + "/child", s.restricted + "/child", "/run-fixture"} {
		t.Run(path, func(t *testing.T) {
			spec.restrictedMut = path
			_, err := spec.args()
			requireFatal(t, err)
		})
	}
}

func countArg(args []string, target string) int {
	count := 0
	for _, arg := range args {
		if arg == target {
			count++
		}
	}
	return count
}

func seccompFixtureSpec(t *testing.T) createSpec {
	t.Helper()
	s := fixtureSpec(t)
	s.seccompProfilePath = "/run-fixture/seccomp-profile.json"
	s.seccompReceiverSocket = "/tmp/tt-0123456789ab/s.sock"
	return s
}

func TestSeccompCreateArgs(t *testing.T) {
	s := seccompFixtureSpec(t)
	args, err := s.args()
	if err != nil {
		t.Fatal(err)
	}
	profileFlag := "--security-opt=seccomp=" + s.seccompProfilePath
	annotationFlag := "--annotation=run.oci.seccomp.receiver=" + s.seccompReceiverSocket
	profileIndex := slices.Index(args, profileFlag)
	annotationIndex := slices.Index(args, annotationFlag)
	separator := slices.Index(args, "--")
	if profileIndex < 0 || annotationIndex < 0 || separator < 0 || profileIndex > separator || annotationIndex > separator ||
		countArg(args, profileFlag) != 1 || countArg(args, annotationFlag) != 1 {
		t.Fatalf("seccomp args missing or misplaced: %q", args)
	}

	disabled := fixtureSpec(t)
	args, err = disabled.args()
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(args, func(arg string) bool {
		return strings.HasPrefix(arg, "--security-opt=seccomp=") || strings.HasPrefix(arg, "--annotation="+seccompReceiverAnnotation+"=")
	}) {
		t.Fatalf("disabled spec added seccomp args: %q", args)
	}

	boundary := seccompFixtureSpec(t)
	boundary.seccompReceiverSocket = "/" + strings.Repeat("a", 103)
	if len(boundary.seccompReceiverSocket) != 104 {
		t.Fatal("test socket is not the 104-byte boundary")
	}
	if _, err := boundary.args(); err != nil {
		t.Fatalf("104-byte receiver socket rejected: %v", err)
	}
}

func TestSeccompInvalidSpecs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*createSpec)
	}{
		{"profile without socket", func(s *createSpec) { s.seccompReceiverSocket = "" }},
		{"socket without profile", func(s *createSpec) { s.seccompProfilePath = "" }},
		{"relative profile", func(s *createSpec) { s.seccompProfilePath = "seccomp-profile.json" }},
		{"unclean profile", func(s *createSpec) { s.seccompProfilePath = "/run-fixture/sub/../seccomp-profile.json" }},
		{"outside profile", func(s *createSpec) { s.seccompProfilePath = "/other/seccomp-profile.json" }},
		{"profile equals run dir", func(s *createSpec) { s.seccompProfilePath = "/run-fixture" }},
		{"profile inside workspace", func(s *createSpec) { s.seccompProfilePath = "/run-fixture/work/seccomp-profile.json" }},
		{"profile inside restricted", func(s *createSpec) { s.seccompProfilePath = "/run-fixture/private/seccomp-profile.json" }},
		{"profile inside prefix sibling", func(s *createSpec) {
			s.prefixSibling = "/run-fixture/prefix"
			s.seccompProfilePath = "/run-fixture/prefix/seccomp-profile.json"
		}},
		{"profile with colon", func(s *createSpec) { s.seccompProfilePath = "/run-fixture/seccomp:profile.json" }},
		{"profile with NUL", func(s *createSpec) { s.seccompProfilePath = "/run-fixture/seccomp\x00.json" }},
		{"profile root", func(s *createSpec) { s.seccompProfilePath = "/" }},
		{"relative socket", func(s *createSpec) { s.seccompReceiverSocket = "seccomp.sock" }},
		{"unclean socket", func(s *createSpec) { s.seccompReceiverSocket = "/tmp/tt/../tt/s.sock" }},
		{"socket root", func(s *createSpec) { s.seccompReceiverSocket = "/" }},
		{"socket with NUL", func(s *createSpec) { s.seccompReceiverSocket = "/tmp/tt/s\x00.sock" }},
		{"socket too long", func(s *createSpec) { s.seccompReceiverSocket = "/" + strings.Repeat("a", 104) }},
		{"socket trailing slash", func(s *createSpec) { s.seccompReceiverSocket = "/tmp/tt/s.sock/" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := seccompFixtureSpec(t)
			tc.mutate(&s)
			args, err := s.args()
			requireFatal(t, err)
			if args != nil {
				t.Fatalf("invalid seccomp spec produced args: %q", args)
			}
			requireFatal(t, s.checkInspection(containerID, []byte(inspectJSON)))
		})
	}
}

func TestSeccompInspection(t *testing.T) {
	s := seccompFixtureSpec(t)
	enabled := replace(t, inspectJSON, `"no-new-privileges"`, `"no-new-privileges","seccomp=`+s.seccompProfilePath+`"`)
	enabled = replace(t, enabled, `"Config":{`, `"Config":{"Annotations":{"`+seccompReceiverAnnotation+`":"`+s.seccompReceiverSocket+`"},`)
	if err := s.checkInspection(containerID, []byte(enabled)); err != nil {
		t.Fatalf("valid seccomp inspection rejected: %v", err)
	}
	for _, tc := range []struct {
		name, from, to string
	}{
		{"unconfined secopt", `"seccomp=` + s.seccompProfilePath + `"`, `"seccomp=unconfined"`},
		{"wrong profile path", `"seccomp=` + s.seccompProfilePath + `"`, `"seccomp=/run-fixture/other.json"`},
		{"missing seccomp opt", `,"seccomp=` + s.seccompProfilePath + `"`, ``},
		{"colon seccomp opt", `"seccomp=` + s.seccompProfilePath + `"`, `"seccomp:` + s.seccompProfilePath + `"`},
		{"duplicate seccomp opt", `"seccomp=` + s.seccompProfilePath + `"`, `"seccomp=` + s.seccompProfilePath + `","seccomp=` + s.seccompProfilePath + `"`},
		{"missing no-new-privileges", `"no-new-privileges","seccomp=` + s.seccompProfilePath + `"`, `"seccomp=` + s.seccompProfilePath + `"`},
		{"missing receiver annotation", `{"Annotations":{"` + seccompReceiverAnnotation + `":"` + s.seccompReceiverSocket + `"},`, `{"Annotations":{},`},
		{"wrong receiver socket", `"` + s.seccompReceiverSocket + `"`, `"/tmp/tt-other/s.sock"`},
		{"wrong receiver key", `"` + seccompReceiverAnnotation + `"`, `"` + seccompReceiverAnnotation + `.other"`},
		{"empty receiver socket", `"` + s.seccompReceiverSocket + `"`, `""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireFatal(t, s.checkInspection(containerID, []byte(replace(t, enabled, tc.from, tc.to))))
		})
	}

	disabled := fixtureSpec(t)
	for _, tc := range []struct {
		name, from, to string
	}{
		{"unexpected receiver annotation", `"Config":{`, `"Config":{"Annotations":{"` + seccompReceiverAnnotation + `":"/tmp/tt-0123456789ab/s.sock"},`},
		{"empty receiver annotation", `"Config":{`, `"Config":{"Annotations":{"` + seccompReceiverAnnotation + `":""},`},
		{"custom seccomp profile", `"no-new-privileges"`, `"no-new-privileges","seccomp=/run-fixture/seccomp-profile.json"`},
		{"custom colon seccomp profile", `"no-new-privileges"`, `"no-new-privileges","seccomp:/run-fixture/seccomp-profile.json"`},
	} {
		t.Run("disabled "+tc.name, func(t *testing.T) {
			requireFatal(t, disabled.checkInspection(containerID, []byte(replace(t, inspectJSON, tc.from, tc.to))))
		})
	}
}
