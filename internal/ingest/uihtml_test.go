package ingest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestSnapshotIncludesOnlyReferencedUIHTML(t *testing.T) {
	repo := tempRoot(t)
	source := `from mcp.server.fastmcp import FastMCP
app = FastMCP("ui")

@app.resource("ui://app/main")
def main():
    maybe_open("ui/big.html")
    maybe_open("ui/link.html")
    return open("ui/view.html").read_text()

UNUSED = "ui/unused.html"
`
	write(t, repo, "server.py", []byte(source))
	write(t, repo, "ui/view.html", []byte(`<html><body><button onclick="go()">x</button></body></html>`))
	write(t, repo, "ui/unused.html", []byte(`<script>eval(x)</script>`))
	write(t, repo, "ui/big.html", bytes.Repeat([]byte("a"), maxHTMLFileBytes+1))
	if err := repo.MkdirAll("ui", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := repo.Symlink("view.html", "ui/link.html"); err != nil {
		t.Fatal(err)
	}

	s := snapshot(t, repo)
	if !slices.Contains(s.HTMLFiles, "ui/view.html") {
		t.Fatalf("referenced HTML missing from HTMLFiles: %v", s.HTMLFiles)
	}
	if slices.Contains(s.Files, "ui/view.html") {
		t.Fatalf("HTML must not be added to source Files slice: %v", s.Files)
	}
	for _, excluded := range []string{"ui/unused.html", "ui/big.html", "ui/link.html"} {
		if slices.Contains(s.HTMLFiles, excluded) || slices.Contains(s.Files, excluded) {
			t.Fatalf("unexpected HTML %q in snapshot: files=%v html=%v", excluded, s.Files, s.HTMLFiles)
		}
		if _, err := s.Root().Lstat(excluded); err == nil {
			t.Fatalf("excluded HTML %q exists in snapshot root", excluded)
		}
	}
	wantSkips := []model.SkippedFile{
		{Path: "ui/big.html", Reason: model.SizeCap},
		{Path: "ui/link.html", Reason: model.Symlink},
	}
	if !slices.Equal(s.FilesSkipped, wantSkips) {
		t.Fatalf("skips = %v, want %v", s.FilesSkipped, wantSkips)
	}
	data, err := s.Root().ReadFile("ui/view.html")
	if err != nil || !strings.Contains(string(data), "onclick") {
		t.Fatalf("snapshot HTML = %q, %v", data, err)
	}
}

func TestScanUIHTMLPathRefsImportlibForms(t *testing.T) {
	cases := []struct {
		name    string
		srcRel  string
		lang    string
		source  string
		wantRef string
	}{
		{
			name:   "importlib_files_joinpath",
			srcRel: "app/ui_helper.py",
			lang:   model.LangPython,
			source: `from importlib import resources
def view():
    return resources.files("app.ui_assets").joinpath("viewport.html").read_text()
`,
			wantRef: "app/ui_assets/viewport.html",
		},
		{
			name:   "importlib_package_slash_join",
			srcRel: "src/pkg/ui/helper.py",
			lang:   model.LangPython,
			source: `import importlib.resources as resources
def view():
    return (resources.files(__package__) / "assets" / "viewport.html").read_text()
`,
			wantRef: "src/pkg/ui/assets/viewport.html",
		},
		{
			name:   "importlib_read_text",
			srcRel: "server.py",
			lang:   model.LangPython,
			source: `from importlib.resources import read_text
def view():
    return read_text("app.ui_assets", "viewport.html")
`,
			wantRef: "app/ui_assets/viewport.html",
		},
		{
			name:   "ts_path_join",
			srcRel: "src/ui-helper.ts",
			lang:   model.LangTypeScript,
			source: `import path from "node:path";
export function view() { return path.join(__dirname, "ui", "viewport.html"); }
`,
			wantRef: "src/ui/viewport.html",
		},
		{
			name:    "js_url_literal",
			srcRel:  "src/ui-helper.js",
			lang:    model.LangJavaScript,
			source:  `export const view = new URL("./ui/viewport.html", import.meta.url);`,
			wantRef: "src/ui/viewport.html",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			refs := ScanUIHTMLPathRefs(tc.srcRel, tc.lang, []byte(tc.source))
			found := false
			for _, ref := range refs {
				if ref.Path == tc.wantRef {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("refs for %s = %+v, want path %q", tc.name, refs, tc.wantRef)
			}
		})
	}
}

func TestSnapshotCrossFileUIHTMLHelpers(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "server.py", []byte(`from mcp.server.fastmcp import FastMCP
from ui_helper import render

app = FastMCP("cross-file")

@app.resource("ui://app/main")
def main():
    return render()
`))
	write(t, repo, "ui_helper.py", []byte(`from importlib import resources

def render():
    return resources.files("app.ui").joinpath("viewport.html").read_text()
`))
	write(t, repo, "app/ui/viewport.html", []byte(`<p>ok</p>`))
	write(t, repo, "unused_helper.py", []byte(`VIEW = "unused.html"`+"\n"))
	write(t, repo, "unused.html", []byte(`<script>eval(x)</script>`))

	s := snapshot(t, repo)
	if !slices.Equal(s.HTMLFiles, []string{"app/ui/viewport.html"}) {
		t.Fatalf("HTMLFiles = %v, want [app/ui/viewport.html]", s.HTMLFiles)
	}
	if slices.Contains(s.Files, "app/ui/viewport.html") {
		t.Fatalf("UI HTML leaked into source Files: %v", s.Files)
	}
}

func TestSnapshotCrossFileUIHTMLImportlibPackageSuffix(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "server.py", []byte(`from mcp.server.fastmcp import FastMCP
from src.pkg.ui_helper import render

app = FastMCP("cross-file-src")

@app.resource("ui://app/src")
def main():
    return render()
`))
	write(t, repo, "src/pkg/ui_helper.py", []byte(`from importlib.resources import files

def render():
    return files("pkg.ui").joinpath("viewport.html").read_text()
`))
	write(t, repo, "src/pkg/ui/viewport.html", []byte(`<p>src package</p>`))
	write(t, repo, "other/viewport.html", []byte(`<p>decoy</p>`))

	s := snapshot(t, repo)
	if !slices.Equal(s.HTMLFiles, []string{"src/pkg/ui/viewport.html"}) {
		t.Fatalf("HTMLFiles = %v, want [src/pkg/ui/viewport.html]", s.HTMLFiles)
	}
}

func TestAddHTMLFilesCrossFileAndCaps(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "server.py", []byte("from mcp.server.fastmcp import FastMCP\n"))
	for i := 0; i < maxHTMLFiles+2; i++ {
		write(t, repo, fmt.Sprintf("assets/page-%03d.html", i), []byte("<p>ok</p>"))
	}
	write(t, repo, "assets/outside.html", []byte("<p>outside</p>"))
	if err := repo.Symlink("../outside.html", "assets/link.html"); err != nil {
		t.Fatal(err)
	}
	s := snapshot(t, repo)
	if len(s.Files) != 1 || s.Files[0] != "server.py" || len(s.HTMLFiles) != 0 {
		t.Fatalf("unreferenced HTML snapshotted: files=%v html=%v", s.Files, s.HTMLFiles)
	}
	var refs []string
	for i := 0; i < maxHTMLFiles+2; i++ {
		refs = append(refs, fmt.Sprintf("assets/page-%03d.html", i))
	}
	refs = append(refs, "assets/link.html", "../outside.html", "assets/missing.html")
	added, err := s.addHTMLFiles(context.Background(), repo, refs)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != maxHTMLFiles {
		t.Fatalf("added = %d, want %d", len(added), maxHTMLFiles)
	}
	if len(s.Files) != 1 || s.Files[0] != "server.py" {
		t.Fatalf("addHTMLFiles mutated source Files slice: %v", s.Files)
	}
	if slices.Contains(s.HTMLFiles, "assets/link.html") || slices.Contains(s.HTMLFiles, "assets/outside.html") {
		t.Fatalf("symlink/traversal copied: %v", s.HTMLFiles)
	}
	hasCountCap := false
	for _, skip := range s.FilesSkipped {
		if skip.Reason == model.CountCap {
			hasCountCap = true
		}
		if skip.Reason == model.Symlink && skip.Path != "assets/link.html" {
			t.Fatalf("unexpected symlink skip: %+v", skip)
		}
	}
	if !hasCountCap {
		t.Fatalf("missing count cap skip: %v", s.FilesSkipped)
	}
	// Re-adding is idempotent and does not duplicate skip entries.
	before := len(s.FilesSkipped)
	if _, err := s.addHTMLFiles(context.Background(), repo, refs); err != nil {
		t.Fatal(err)
	}
	if len(s.FilesSkipped) != before {
		t.Fatalf("skip entries duplicated: before=%d after=%d", before, len(s.FilesSkipped))
	}
	for _, path := range added {
		if _, err := s.Root().ReadFile(path); err != nil {
			t.Fatalf("added HTML %q unreadable: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(repo.Name(), "assets/page-000.html")); err != nil {
		t.Fatal(err)
	}
}
