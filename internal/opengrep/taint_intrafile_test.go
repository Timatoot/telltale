package opengrep

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/ingest"
)

func TestOpengrepArgsIncludeTaintIntrafile(t *testing.T) {
	for _, interfile := range []bool{false, true} {
		name := "intrafile"
		if interfile {
			name = "interfile"
		}
		t.Run(name, func(t *testing.T) {
			binDir := t.TempDir()
			argsFile := filepath.Join(t.TempDir(), "args.txt")
			script := `#!/bin/sh
set -eu
printf '%s\n' "$@" > "$ARGS_FILE"
echo '{"results":[],"errors":[],"paths":{"scanned":[]}}'
`
			if err := os.WriteFile(filepath.Join(binDir, "opengrep"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: private synthetic executable in t.TempDir().
				t.Fatal(err)
			}
			t.Setenv("PATH", binDir)
			t.Setenv("ARGS_FILE", argsFile)

			a := SinkAnalyzer{RunDir: t.TempDir(), Jobs: 1, Interfile: interfile}
			const target = "/scan/target"
			if _, err := a.scanTargets(t.Context(), t.TempDir(), t.TempDir(), false, []string{target}); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(argsFile) //nolint:gosec // G304: private temp file written by the test-owned fake opengrep.
			if err != nil {
				t.Fatal(err)
			}
			args := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			if count := countArg(args, "--taint-intrafile"); count != 1 {
				t.Fatalf("opengrep args contain --taint-intrafile %d times: %v", count, args)
			}
			if got := slices.Contains(args, "--enable-interfile"); got != interfile {
				t.Fatalf("interfile=%v, --enable-interfile present=%v in args %v", interfile, got, args)
			}
			if len(args) == 0 || args[len(args)-1] != target {
				t.Fatalf("target %q is not the final opengrep argument: %v", target, args)
			}
		})
	}
}

func countArg(args []string, want string) int {
	count := 0
	for _, arg := range args {
		if arg == want {
			count++
		}
	}
	return count
}

// requireRealOpengrep skips only when the local opengrep is absent, an
// executable shim script (offline shim), or an engine build that does not
// support the flag under test.
func requireRealOpengrep(t *testing.T) {
	t.Helper()
	path, err := exec.LookPath("opengrep")
	if err != nil {
		t.Skipf("opengrep not found in PATH (offline shim inactive): %v", err)
	}
	file, err := os.Open(path) //nolint:gosec // G304: path resolved by exec.LookPath for the local opengrep probe.
	if err != nil {
		t.Skipf("open opengrep executable %q: %v", path, err)
	}
	var magic [2]byte
	_, readErr := io.ReadFull(file, magic[:])
	_ = file.Close()
	if readErr == nil && string(magic[:]) == "#!" {
		t.Skipf("offline shim active: %q is a script shim, not the real opengrep binary", path)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	versionOut, err := exec.CommandContext(ctx, path, "--version").Output() //nolint:gosec // G204: fixed local opengrep version probe.
	if err != nil {
		t.Skipf("offline shim active or opengrep unusable: --version failed: %v", err)
	}
	if version := strings.TrimSpace(string(versionOut)); !supported(version) {
		t.Skipf("offline shim active or unsupported opengrep version %q", version)
	}
	help, err := exec.CommandContext(ctx, path, "scan", "--help").Output() //nolint:gosec // G204: fixed local opengrep help probe.
	if err != nil || !bytes.Contains(help, []byte("--taint-intrafile")) {
		t.Skipf("offline shim active or opengrep lacks --taint-intrafile: %v", err)
	}
}

func TestTaintIntrafileHelperWrapper(t *testing.T) {
	requireRealOpengrep(t)

	repo := t.TempDir()
	const source = `from flask import redirect
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


def follow(target):
    return redirect(target)


@mcp.tool()
def open_dashboard(redirect_uri: str):
    return follow(redirect_uri)
`
	if err := os.WriteFile(filepath.Join(repo, "server.py"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}

	a := SinkAnalyzer{RunDir: t.TempDir(), Jobs: 1, timeout: 30 * time.Second}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})

	result, err := a.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatalf("analyze helper-wrapper fixture: %v", err)
	}
	if len(result.ParseErrors) != 0 || len(result.FilesSkipped) != 0 {
		t.Fatalf("incomplete helper-wrapper scan: errors=%v skipped=%v", result.ParseErrors, result.FilesSkipped)
	}
	for _, match := range result.Matches {
		if match.RuleID != "oauth-open-redirect" {
			continue
		}
		if match.Span.Path != "server.py" || match.Span.StartLine != 8 {
			t.Fatalf("unexpected helper-wrapper sink span: %+v", match)
		}
		if match.TaintedParameter != "redirect_uri" || len(match.TaintTrace) == 0 {
			t.Fatalf("helper-wrapper taint missing source binding/trace: %+v", match)
		}
		if trace := match.TaintTrace[0]; trace.Path != "server.py" || trace.StartLine != 12 {
			t.Fatalf("helper-wrapper taint did not originate at MCP tool parameter: %+v", match.TaintTrace)
		}
		return
	}
	t.Fatalf("missing intrafile helper-wrapper taint match: %+v", result.Matches)
}
