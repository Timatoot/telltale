//go:build staticacceptance

package opengrep

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/ingest"
)

// requireRealOpengrep fails closed unless a real supported Opengrep 2.x binary
// supporting --taint-intrafile is on PATH. Static acceptance tests must never
// silently skip when the engine is absent or replaced by a shim script.
func requireRealOpengrep(t *testing.T) {
	t.Helper()
	path, err := exec.LookPath("opengrep")
	if err != nil {
		t.Fatalf("opengrep not found in PATH: %v", err)
	}
	file, err := os.Open(path) //nolint:gosec // G304: path resolved by exec.LookPath for the local opengrep probe.
	if err != nil {
		t.Fatalf("open opengrep executable %q: %v", path, err)
	}
	var magic [2]byte
	_, readErr := io.ReadFull(file, magic[:])
	_ = file.Close()
	if readErr == nil && string(magic[:]) == "#!" {
		t.Fatalf("expected real opengrep binary, got script shim at %q", path)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	versionOut, err := exec.CommandContext(ctx, path, "--version").Output() //nolint:gosec // G204: fixed local opengrep version probe.
	if err != nil {
		t.Fatalf("opengrep --version failed: %v", err)
	}
	if version := strings.TrimSpace(string(versionOut)); !supported(version) {
		t.Fatalf("unsupported opengrep version %q", version)
	}
	help, err := exec.CommandContext(ctx, path, "scan", "--help").Output() //nolint:gosec // G204: fixed local opengrep help probe.
	if err != nil || !bytes.Contains(help, []byte("--taint-intrafile")) {
		t.Fatalf("opengrep lacks --taint-intrafile: %v", err)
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
