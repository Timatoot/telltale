package extract_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
)

func TestCrossFileUIAssetAssociationFixtures(t *testing.T) {
	snap, err := ingest.CreateSnapshot(t.Context(), filepath.Join("..", "..", "testdata", "fixtures", "mcp_apps_cross_file", "vuln"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	wantHTML := []string{"app/ui_assets/viewport.html", "src/ui/viewport.html"}
	if !slices.Equal(snap.HTMLFiles, wantHTML) {
		t.Fatalf("snapshot HTMLFiles = %v, want %v", snap.HTMLFiles, wantHTML)
	}
	result, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ParseErrors) != 0 || len(result.UnresolvedRegistrations) != 0 {
		t.Fatalf("unexpected extraction gaps: parse=%+v unresolved=%+v", result.ParseErrors, result.UnresolvedRegistrations)
	}
	want := map[string]string{
		"ui://app/python/main": "app/ui_assets/viewport.html",
		"ui://app/ts/main":     "src/ui/viewport.html",
	}
	for _, resource := range result.UIResources {
		htmlPath, ok := want[resource.URI]
		if !ok {
			t.Fatalf("unexpected UI resource %+v", resource)
		}
		if !slices.Equal(resource.HTMLPaths, []string{htmlPath}) {
			t.Fatalf("%s HTMLPaths = %v, want [%s]", resource.URI, resource.HTMLPaths, htmlPath)
		}
		delete(want, resource.URI)
	}
	if len(want) != 0 {
		t.Fatalf("missing UI resources %v in %+v", want, result.UIResources)
	}
}

func TestCrossFileUIHelperSuffixResolution(t *testing.T) {
	repo := t.TempDir()
	files := map[string]string{
		"server.py": `from mcp.server.fastmcp import FastMCP
from src.pkg.ui_helper import render

app = FastMCP("suffix")

@app.resource("ui://app/suffix")
def suffix():
    return render()
`,
		"src/pkg/ui_helper.py": `from importlib.resources import files

def render() -> str:
    return files("pkg.ui").joinpath("viewport.html").read_text(encoding="utf-8")
`,
		"src/pkg/ui/viewport.html": `<html><body><p>src package</p></body></html>`,
		"other/viewport.html":      `<html><body><p>decoy</p></body></html>`,
	}
	for name, content := range files {
		dest := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	result, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.UIResources) != 1 || !slices.Equal(result.UIResources[0].HTMLPaths, []string{"src/pkg/ui/viewport.html"}) {
		t.Fatalf("UI resources = %+v, HTMLFiles = %v", result.UIResources, snap.HTMLFiles)
	}
}

func TestCrossFileUIHelperChainAndImportlibResources(t *testing.T) {
	repo := t.TempDir()
	files := map[string]string{
		"server.py": `from mcp.server.fastmcp import FastMCP
from ui.helpers import render

app = FastMCP("deep-ui")

@app.resource("ui://app/deep")
def deep():
    return render()
`,
		"ui/__init__.py": "",
		"ui/helpers.py": `from .reader import read_view

def render() -> str:
    return read_view()
`,
		"ui/reader.py": `from importlib import resources

def read_view() -> str:
    return (resources.files(__package__) / "assets" / "deep.html").read_text(encoding="utf-8")
`,
		"ui/assets/deep.html":   `<html><body><p>deep</p></body></html>`,
		"ui/unused.py":          "UNUSED = \"ui/assets/unused.html\"\n",
		"ui/assets/unused.html": `<script>eval(unused)</script>`,
	}
	for name, content := range files {
		dest := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	if !slices.Equal(snap.HTMLFiles, []string{"ui/assets/deep.html"}) {
		t.Fatalf("snapshot HTMLFiles = %v, want [ui/assets/deep.html]", snap.HTMLFiles)
	}
	result, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.UIResources) != 1 || result.UIResources[0].URI != "ui://app/deep" ||
		!slices.Equal(result.UIResources[0].HTMLPaths, []string{"ui/assets/deep.html"}) {
		t.Fatalf("UI resources = %+v", result.UIResources)
	}
}

func TestUIAssetSameFileDistanceAndExportedHelper(t *testing.T) {
	repo := t.TempDir()
	pad := strings.Repeat("# padding\n", 75)
	files := map[string]string{
		"shared.py": `from mcp.server.fastmcp import FastMCP
app = FastMCP("shared")

@app.resource("ui://app/shared")
def shared_resource():
    return open("ui/shared.html").read()
` + pad + `
def unrelated_or_exported():
    return open("ui/exported.html").read()
`,
		"caller.py": `from mcp.server.fastmcp import FastMCP
from shared import unrelated_or_exported

app = FastMCP("caller")

@app.resource("ui://app/caller")
def caller_resource():
    return unrelated_or_exported()
`,
		"mix.py": `from mcp.server.fastmcp import FastMCP
app = FastMCP("mix")

@app.resource("ui://app/mix")
def mix_resource():
    return open("ui/mix.html").read()

def close_exported_helper():
    return open("ui/close_exported.html").read()
`,
		"remote.py": `from mcp.server.fastmcp import FastMCP
from mix import close_exported_helper

app = FastMCP("remote")

@app.resource("ui://app/remote")
def remote_resource():
    return close_exported_helper()
`,
		"ui/shared.html":         `<p>shared</p>`,
		"ui/exported.html":       `<p>exported</p>`,
		"ui/mix.html":            `<p>mix</p>`,
		"ui/close_exported.html": `<p>close exported</p>`,
	}
	for name, content := range files {
		dest := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	result, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	byURI := make(map[string]facts.UIResource, len(result.UIResources))
	for _, res := range result.UIResources {
		byURI[res.URI] = res
	}
	if got := byURI["ui://app/shared"].HTMLPaths; !slices.Equal(got, []string{"ui/shared.html"}) {
		t.Fatalf("ui://app/shared HTMLPaths = %v, want [ui/shared.html] (distant HTML must not attach)", got)
	}
	if got := byURI["ui://app/caller"].HTMLPaths; !slices.Contains(got, "ui/exported.html") {
		t.Fatalf("ui://app/caller HTMLPaths = %v, want ui/exported.html from module with its own ui://", got)
	}
	if got := byURI["ui://app/remote"].HTMLPaths; !slices.Contains(got, "ui/close_exported.html") {
		t.Fatalf("ui://app/remote HTMLPaths = %v, want ui/close_exported.html from close helper in module with ui://", got)
	}
}

func TestCrossFileUIConstantURI(t *testing.T) {
	repo := t.TempDir()
	files := map[string]string{
		"constants.py": "UI_URI = \"ui://app/const\"\n",
		"ui_helper.py": `def load_viewport():
    return open("app/ui/viewport.html").read()
`,
		"server.py": `from mcp.server.fastmcp import FastMCP
from constants import UI_URI
from ui_helper import load_viewport

app = FastMCP("const-ui")

@app.resource(UI_URI)
def main():
    return load_viewport()
`,
		"app/ui/viewport.html": `<html><body><p>const ui</p></body></html>`,
		"app/ui/unused.html":   `<script>eval(x)</script>`,
	}
	for name, content := range files {
		dest := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	if !slices.Equal(snap.HTMLFiles, []string{"app/ui/viewport.html"}) {
		t.Fatalf("snapshot HTMLFiles = %v, want [app/ui/viewport.html]", snap.HTMLFiles)
	}
	result, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.UIResources) != 1 || result.UIResources[0].URI != "ui://app/const" ||
		!slices.Equal(result.UIResources[0].HTMLPaths, []string{"app/ui/viewport.html"}) {
		t.Fatalf("UI resources = %+v", result.UIResources)
	}
}
