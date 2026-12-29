package extract_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
)

func TestCrossFileUIAssetAssociationFixtures(t *testing.T) {
	snap, err := ingest.CreateSnapshot(t.Context(), filepath.Join("..", "..", "testdata", "fixtures", "p1_apps_cross_file", "vuln"), t.TempDir())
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
