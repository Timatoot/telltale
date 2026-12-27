package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
)

func TestProbeSeccompCapability(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		osRelease   string
		ptraceScope string
		crunVersion string
		available   bool
		kernel      string
		scope       int
		reasonParts []string
	}{
		{
			name:        "supported current kernel and crun",
			osRelease:   "6.8.12-300.fc40.x86_64",
			ptraceScope: "0\n",
			crunVersion: "crun version 1.15",
			available:   true,
			kernel:      "6.8.12",
			scope:       0,
		},
		{
			name:        "exact minimum kernel boundary",
			osRelease:   "5.14.0",
			ptraceScope: "",
			crunVersion: "crun version 1.0",
			available:   true,
			kernel:      "5.14.0",
			scope:       0,
		},
		{
			name:        "crun plus seccomp marker",
			osRelease:   "6.1.0",
			ptraceScope: "0",
			crunVersion: "crun version 0.21\n+SECCOMP",
			available:   true,
			kernel:      "6.1.0",
			scope:       0,
		},
		{
			name:        "old kernel",
			osRelease:   "5.10.0-1-default",
			ptraceScope: "0",
			crunVersion: "crun version 1.15",
			available:   false,
			kernel:      "5.10.0",
			reasonParts: []string{"kernel 5.10.0 < 5.14"},
		},
		{
			name:        "restricted ptrace scope",
			osRelease:   "6.8.12",
			ptraceScope: "1",
			crunVersion: "crun version 1.15",
			available:   false,
			kernel:      "6.8.12",
			scope:       1,
			reasonParts: []string{"ptrace_scope=1 blocks process_vm_readv"},
		},
		{
			name:        "unreadable ptrace scope",
			osRelease:   "6.8.12",
			ptraceScope: "-1",
			crunVersion: "crun version 1.15",
			available:   false,
			kernel:      "6.8.12",
			scope:       -1,
			reasonParts: []string{"ptrace_scope unreadable"},
		},
		{
			name:        "invalid ptrace scope",
			osRelease:   "6.8.12",
			ptraceScope: "garbage",
			crunVersion: "crun version 1.15",
			available:   false,
			kernel:      "6.8.12",
			scope:       -1,
			reasonParts: []string{"ptrace_scope unreadable"},
		},
		{
			name:        "unsupported crun version",
			osRelease:   "6.8.12",
			ptraceScope: "0",
			crunVersion: "crun version 0.21",
			available:   false,
			kernel:      "6.8.12",
			reasonParts: []string{"crun 0.21 < 1.0"},
		},
		{
			name:        "other runtime rejected",
			osRelease:   "6.8.12",
			ptraceScope: "0",
			crunVersion: "runc version 1.2.0",
			available:   false,
			kernel:      "6.8.12",
			reasonParts: []string{"crun seccomp receiver unsupported"},
		},
		{
			name:        "other runtime with plus seccomp rejected",
			osRelease:   "6.8.12",
			ptraceScope: "0",
			crunVersion: "runc version 1.2.0\n+SECCOMP",
			available:   false,
			kernel:      "6.8.12",
			reasonParts: []string{"crun seccomp receiver unsupported"},
		},
		{
			name:        "missing crun version",
			osRelease:   "6.8.12",
			ptraceScope: "0",
			crunVersion: "",
			available:   false,
			kernel:      "6.8.12",
			reasonParts: []string{"crun version unavailable"},
		},
		{
			name:        "multiple deterministic reasons",
			osRelease:   "4.19.0",
			ptraceScope: "2",
			crunVersion: "crun version 0.21",
			available:   false,
			kernel:      "4.19.0",
			scope:       2,
			reasonParts: []string{"kernel 4.19.0 < 5.14", "ptrace_scope=2 blocks process_vm_readv", "crun 0.21 < 1.0"},
		},
		{
			name:        "invalid kernel release",
			osRelease:   "linux",
			ptraceScope: "0",
			crunVersion: "crun version 1.15",
			available:   false,
			reasonParts: []string{"invalid kernel version"},
		},
		{
			name:        "missing kernel release",
			osRelease:   "",
			ptraceScope: "0",
			crunVersion: "crun version 1.15",
			available:   false,
			reasonParts: []string{"kernel version unavailable"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capability := ProbeSeccompCapability(tc.osRelease, tc.ptraceScope, tc.crunVersion)
			if capability.Available != tc.available || capability.KernelVersion != tc.kernel || capability.PtraceScope != tc.scope {
				t.Fatalf("capability = %+v, want available=%v kernel=%q scope=%d", capability, tc.available, tc.kernel, tc.scope)
			}
			if tc.available && capability.Reason != "" {
				t.Fatalf("available capability has reason %q", capability.Reason)
			}
			for _, part := range tc.reasonParts {
				if !strings.Contains(capability.Reason, part) {
					t.Fatalf("reason %q missing %q", capability.Reason, part)
				}
			}
		})
	}
}

func TestReadPtraceScopeMissingAndUnreadable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if got := readPtraceScopeFile(filepath.Join(dir, "missing")); got != "0" {
		t.Fatalf("missing ptrace_scope = %q, want 0", got)
	}
	if got := readPtraceScopeFile(dir); got != "-1" {
		t.Fatalf("unreadable ptrace_scope = %q, want -1", got)
	}
	path := filepath.Join(dir, "scope")
	if err := os.WriteFile(path, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readPtraceScopeFile(path); got != "1" {
		t.Fatalf("ptrace_scope = %q, want 1", got)
	}
}

func TestPreflightSeccompModes(t *testing.T) {
	available := SeccompCapability{Available: true, KernelVersion: "6.8.12", PtraceScope: 0}
	unavailable := SeccompCapability{
		Available:     false,
		Reason:        "ptrace_scope=1 blocks process_vm_readv",
		KernelVersion: "6.8.12",
		PtraceScope:   1,
	}
	for _, tc := range []struct {
		name         string
		mode         string
		capability   SeccompCapability
		wantErr      bool
		wantWarnings int
		wantAvail    bool
	}{
		{"auto available", config.SeccompAuto, available, false, 0, true},
		{"auto degrades", config.SeccompAuto, unavailable, false, 1, false},
		{"require available", config.SeccompRequire, available, false, 0, true},
		{"require fails closed", config.SeccompRequire, unavailable, true, 0, false},
		{"off disables cleanly", config.SeccompOff, available, false, 0, false},
		{"off ignores unavailable", config.SeccompOff, unavailable, false, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info, err := fixturePreflightWithSeccomp(t, tc.mode, func(string) SeccompCapability { return tc.capability })
			if tc.wantErr {
				requireFatal(t, err)
				if !strings.Contains(err.Error(), tc.capability.Reason) {
					t.Fatalf("require error %q missing reason %q", err, tc.capability.Reason)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if info.Seccomp.Available != tc.wantAvail || len(info.EngineWarnings) != tc.wantWarnings {
				t.Fatalf("info.Seccomp=%+v warnings=%+v", info.Seccomp, info.EngineWarnings)
			}
			for _, warning := range info.EngineWarnings {
				want := model.EngineWarning{Engine: "sandbox", Kind: "seccomp_unavailable", Detail: tc.capability.Reason}
				if warning != want {
					t.Fatalf("warning = %+v, want %+v", warning, want)
				}
			}
		})
	}
	if _, err := fixturePreflightWithSeccomp(t, "bogus", func(string) SeccompCapability { return available }); err == nil {
		t.Fatal("invalid seccomp mode accepted")
	} else {
		requireFatal(t, err)
	}
}

func fixturePreflightWithSeccomp(t *testing.T, mode string, probe func(string) SeccompCapability) (RuntimeInfo, error) {
	t.Helper()
	commands := [][]string{{"info", "--format", "json"}, {"image", "exists", "--", "fixture"}, {"image", "inspect", "--", "fixture"}}
	step := 0
	runtime := ContainerRuntime{Image: "fixture", SeccompMode: mode, probeSeccomp: probe}
	return runtime.preflight(t.Context(), func(ctx context.Context, args ...string) ([]byte, error) {
		if step >= len(commands) || !slices.Equal(args, commands[step]) {
			t.Fatalf("unexpected preflight step %d: %v", step, args)
		}
		step++
		outputs := []string{hostJSON, "", imageJSON}
		return []byte(outputs[step-1]), nil
	})
}

func TestCheckHostInfoRuntimeVersion(t *testing.T) {
	t.Parallel()
	withVersion := `{"version":{"Version":"5.8.0"},"host":{"security":{"rootless":true},"serviceIsRemote":false,"cgroupVersion":"v2","cgroupControllers":["cpu","memory","pids"],"ociRuntime":{"name":"crun","package":"crun-1.15-1.fc40.x86_64","version":"crun version 1.15"}}}`
	info, err := checkHostInfo([]byte(withVersion))
	if err != nil || info.OCIRuntimeVersion != "crun version 1.15" {
		t.Fatalf("host info = %+v, %v", info, err)
	}
	withPackage := strings.Replace(withVersion, `,"version":"crun version 1.15"`, "", 1)
	info, err = checkHostInfo([]byte(withPackage))
	if err != nil || info.OCIRuntimeVersion != "crun-1.15-1.fc40.x86_64" {
		t.Fatalf("package fallback host info = %+v, %v", info, err)
	}
	if _, err := checkHostInfo([]byte(`{"version":{"Version":"5.8.0"},"host":{"security":{"rootless":true},"serviceIsRemote":false,"cgroupVersion":"v2","cgroupControllers":["cpu","memory","pids"],"ociRuntime":{"name":"runc","version":"crun version 1.15"}}}`)); err == nil {
		t.Fatal("non-crun runtime accepted")
	}
}
