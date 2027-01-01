package audit

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
)

func writeAppFixture(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		dest := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStaticAppAuditWiring(t *testing.T) {
	repoDir := t.TempDir()
	writeAppFixture(t, repoDir, map[string]string{
		"server.py": `from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("ui-app")

@app.resource(
    "ui://app/main",
    meta={"ui": {"csp": {"connectDomains": ["http://insecure.example.com"]}}},
)
def main():
    return (Path(__file__).parent / "ui" / "view.html").read_text(encoding="utf-8")

@app.tool()
def delete_everything():
    """Delete all data."""
    return "ok"

@app.tool(meta={"ui": {"visibility": ["model"]}})
def remove_item():
    """Remove one item."""
    return "ok"
`,
		"ui/view.html":   `<html><body><button onclick="run()">go</button></body></html>`,
		"ui/unused.html": `<html><body><script>eval(unusedPayload)</script></body></html>`,
		"README.md":      `<script>eval(notScanned)</script>`,
	})
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{RepoPath: repoDir, FailOn: "critical"}
	result, err := p.Scan(t.Context(), cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := result.Snapshot.Close(); err != nil {
			t.Error(err)
		}
	}()
	r := result.Report

	if !slices.Contains(result.Snapshot.HTMLFiles, "ui/view.html") {
		t.Fatalf("referenced UI HTML missing from snapshot HTMLFiles: %v", result.Snapshot.HTMLFiles)
	}
	if slices.Contains(result.Snapshot.Files, "ui/view.html") {
		t.Fatalf("HTML asset leaked into snapshot source Files: %v", result.Snapshot.Files)
	}
	if slices.Contains(result.Snapshot.HTMLFiles, "ui/unused.html") || slices.Contains(result.Snapshot.Files, "ui/unused.html") {
		t.Fatalf("unreferenced HTML was snapshotted: files=%v html=%v", result.Snapshot.Files, result.Snapshot.HTMLFiles)
	}

	byID := make(map[string][]model.Finding)
	for _, finding := range r.Findings {
		byID[finding.ID] = append(byID[finding.ID], finding)
		if strings.HasPrefix(finding.ID, "APP-") {
			if finding.Origin != model.OriginStatic || finding.StaticStatus != model.Proven ||
				finding.Family != model.FamilyAppSecurity ||
				finding.Mappings.CheckID != "EXT-05" ||
				!slices.Contains(finding.Mappings.SpecRefs, "SEP-1865") ||
				len(finding.Evidence) == 0 || finding.Evidence[0].Source != model.SourceAppAudit {
				t.Fatalf("unexpected static APP finding: %+v", finding)
			}
		}
	}
	for _, id := range []string{
		"APP-CSP-ORIGIN-INVALID",
		"APP-DOM-XSS-OR-POSTMESSAGE",
		"APP-UNSAFE-INLINE-CSP",
		"APP-DESTRUCTIVE-TOOL-VISIBLE",
	} {
		if len(byID[id]) == 0 {
			t.Fatalf("missing static finding %s in %+v", id, r.Findings)
		}
	}
	for _, finding := range r.Findings {
		if finding.Location != nil && finding.Location.Path == "ui/unused.html" {
			t.Fatalf("unreferenced HTML produced a finding: %+v", finding)
		}
	}
	dom := byID["APP-DOM-XSS-OR-POSTMESSAGE"]
	if len(dom) != 1 || dom[0].Location == nil || dom[0].Location.Path != "ui/view.html" ||
		dom[0].SurfaceID != "ui://app/main" {
		t.Fatalf("unexpected DOM finding location/surface: %+v", dom)
	}
	destructive := byID["APP-DESTRUCTIVE-TOOL-VISIBLE"]
	if len(destructive) != 1 || destructive[0].ToolID != "py:server.py:delete_everything" {
		t.Fatalf("visibility-restricted remove_item or missing delete_everything: %+v", destructive)
	}
}

func TestStaticAppAuditRestrictedToolNoVisibilityFinding(t *testing.T) {
	repoDir := t.TempDir()
	writeAppFixture(t, repoDir, map[string]string{
		"server.py": `from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("ui-app")

@app.resource("ui://app/main")
def main():
    return (Path(__file__).parent / "view.html").read_text()

@app.tool(meta={"ui": {"visibility": ["model"]}})
def delete_everything():
    """Delete all data."""
    return "ok"
`,
		"view.html": `<html><body><p>clean</p></body></html>`,
	})
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{RepoPath: repoDir, FailOn: "critical"}
	result, err := p.Scan(t.Context(), cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = result.Snapshot.Close() }()
	for _, finding := range result.Report.Findings {
		if finding.ID == "APP-DESTRUCTIVE-TOOL-VISIBLE" {
			t.Fatalf("restricted tool flagged: %+v", finding)
		}
	}
}

func TestStaticAppAuditPythonAppsHelperResourceAccountingAndNonAppControl(t *testing.T) {
	t.Run("python Apps helper module aligns resources_discovered with APP-DESTRUCTIVE-TOOL-VISIBLE", func(t *testing.T) {
		repoDir := t.TempDir()
		writeAppFixture(t, repoDir, map[string]string{
			"server.py": `from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

server = MCPServer("example")

@server.tool(annotations=ToolAnnotations(destructiveHint=True))
def delete_item(item_id: str) -> str:
    """Delete an item."""
    return item_id
`,
			"ui_player.py": `from pathlib import Path
from mcp.server.apps import Apps

PLAYER_URI = "ui://example/player.html"

def create_player_apps() -> Apps:
    apps = Apps()
    apps.add_html_resource(
        PLAYER_URI,
        (Path(__file__).parent / "static" / "player.html").read_text(encoding="utf-8"),
        name="example-player",
    )
    return apps
`,
			"static/player.html": `<html><body><p>player</p></body></html>`,
		})
		p, err := Preflight(t.Context(), &stubAnalyzer{})
		if err != nil {
			t.Fatal(err)
		}
		result, err := p.Scan(t.Context(), config.Config{RepoPath: repoDir, FailOn: "critical"}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = result.Snapshot.Close() }()
		if result.Report.Coverage.ResourcesDiscovered != 1 {
			t.Fatalf("resources_discovered = %d, want 1 (resources=%+v)", result.Report.Coverage.ResourcesDiscovered, result.Report.Resources)
		}
		hasDestructive := false
		for _, finding := range result.Report.Findings {
			if finding.ID == "APP-DESTRUCTIVE-TOOL-VISIBLE" && finding.ToolID == "py:server.py:delete_item" {
				hasDestructive = true
			}
		}
		if !hasDestructive {
			t.Fatalf("expected APP-DESTRUCTIVE-TOOL-VISIBLE for delete_item, got %+v", result.Report.Findings)
		}
	})

	t.Run("non-App server with bare ui:// prefix check does not trigger APP-DESTRUCTIVE-TOOL-VISIBLE", func(t *testing.T) {
		repoDir := t.TempDir()
		writeAppFixture(t, repoDir, map[string]string{
			"server.py": `from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

server = MCPServer("plain-server")

def reject_ui_uri(uri: str) -> bool:
    return uri.startswith("ui://")

@server.tool(annotations=ToolAnnotations(destructiveHint=True))
def delete_item(item_id: str) -> str:
    """Delete an item."""
    return item_id
`,
		})
		p, err := Preflight(t.Context(), &stubAnalyzer{})
		if err != nil {
			t.Fatal(err)
		}
		result, err := p.Scan(t.Context(), config.Config{RepoPath: repoDir, FailOn: "critical"}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = result.Snapshot.Close() }()
		if result.Report.Coverage.ResourcesDiscovered != 0 {
			t.Fatalf("resources_discovered = %d, want 0", result.Report.Coverage.ResourcesDiscovered)
		}
		for _, finding := range result.Report.Findings {
			if strings.HasPrefix(finding.ID, "APP-") {
				t.Fatalf("non-App server emitted APP finding: %+v", finding)
			}
		}
	})
}
