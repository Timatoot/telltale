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
			name:   "importlib_path_qualified",
			srcRel: "server.py",
			lang:   model.LangPython,
			source: `from importlib import resources
def view():
    with resources.path("app.ui_assets", "viewport.html") as p:
        return p.read_text()
`,
			wantRef: "app/ui_assets/viewport.html",
		},
		{
			name:   "importlib_path_imported",
			srcRel: "server.py",
			lang:   model.LangPython,
			source: `from importlib.resources import path
def view():
    with path("app.ui_assets", "viewport.html") as p:
        return p.read_text()
`,
			wantRef: "app/ui_assets/viewport.html",
		},
		{
			name:   "pathlib_literal_slash",
			srcRel: "src/server.py",
			lang:   model.LangPython,
			source: `from pathlib import Path
def view():
    return (Path("app/ui") / "viewport.html").read_text()
`,
			wantRef: "app/ui/viewport.html",
		},
		{
			name:   "pathlib_multi_arg_joinpath",
			srcRel: "server.py",
			lang:   model.LangPython,
			source: `from pathlib import Path
def view():
    return Path("app", "ui").joinpath("viewport.html").read_text()
`,
			wantRef: "app/ui/viewport.html",
		},
		{
			name:   "pathlib_file_parent",
			srcRel: "src/server.py",
			lang:   model.LangPython,
			source: `from pathlib import Path
def view():
    return (Path(__file__).resolve().parent / "ui" / "viewport.html").read_text()
`,
			wantRef: "src/ui/viewport.html",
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

func TestScanUIHTMLPathRefsRejectsBadForms(t *testing.T) {
	if refs := ScanUIHTMLPathRefs("src/server.py", model.LangPython, []byte(`
from pathlib import Path
a = (Path("/etc/ui") / "viewport.html").read_text()
b = (Path("app") / "/etc/viewport.html").read_text()
c = custom.path("app.ui_assets", "custom.html")
`)); len(refs) != 0 {
		for _, ref := range refs {
			if ref.Synthesized {
				t.Fatalf("unexpected synthesized ref from rejected form: %+v", refs)
			}
		}
	}
	refs := ScanUIHTMLPathRefs("src/server.py", model.LangPython, []byte(`
from pathlib import Path
def view():
    return (Path(__file__).parent / "ui" / "viewport.html").read_text()
`))
	if !slices.ContainsFunc(refs, func(r UIHTMLPathRef) bool { return r.Path == "src/ui/viewport.html" && r.Synthesized }) {
		t.Fatalf("missing src/ui/viewport.html: %+v", refs)
	}
	if slices.ContainsFunc(refs, func(r UIHTMLPathRef) bool { return r.Path == "ui/viewport.html" }) {
		t.Fatalf("Path(__file__).parent leaked root path: %+v", refs)
	}
}

func TestSnapshotPathlibAndImportlibPathUIHTML(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "src/server.py", []byte(`from importlib import resources
from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("path-forms")

@app.resource("ui://app/root-rel")
def root_rel():
    return (Path("app/ui") / "viewport.html").read_text()

@app.resource("ui://app/file-rel")
def file_rel():
    return (Path(__file__).parent / "ui" / "local.html").read_text()

@app.resource("ui://app/pkg-path")
def pkg_path():
    with resources.path("pkg.assets", "res.html") as p:
        return p.read_text()
`))
	write(t, repo, "app/ui/viewport.html", []byte("<p>root-rel</p>"))
	write(t, repo, "src/ui/local.html", []byte("<p>file-rel</p>"))
	write(t, repo, "pkg/assets/res.html", []byte("<p>pkg-path</p>"))

	s := snapshot(t, repo)
	want := []string{"app/ui/viewport.html", "pkg/assets/res.html", "src/ui/local.html"}
	if !slices.Equal(s.HTMLFiles, want) {
		t.Fatalf("HTMLFiles = %v, want %v", s.HTMLFiles, want)
	}
}

func TestSnapshotIgnoredDirsDoNotCollideWithUIHTML(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "src/server.py", []byte(`from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("ignore-dirs")

@app.resource("ui://app/main")
def main():
    return (Path("missing_dir") / "viewport.html").read_text()
`))
	write(t, repo, "src/ui/viewport.html", []byte("<p>real</p>"))
	for _, dir := range []string{"tests", "test", "__tests__", "vendor", "docs", "demos", "public", ".git"} {
		write(t, repo, dir+"/viewport.html", []byte("<p>ignored</p>"))
	}

	s := snapshot(t, repo)
	if !slices.Equal(s.HTMLFiles, []string{"src/ui/viewport.html"}) {
		t.Fatalf("HTMLFiles = %v, want [src/ui/viewport.html]", s.HTMLFiles)
	}
}

func TestSnapshotUnreadableDirDoesNotAbortHTMLIndex(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "server.py", []byte(`from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("unreadable-dir")

@app.resource("ui://app/main")
def main():
    return (Path("missing") / "viewport.html").read_text()
`))
	write(t, repo, "src/ui/viewport.html", []byte("<p>real</p>"))
	write(t, repo, "dist/locked/viewport.html", []byte("<p>locked</p>"))
	if err := repo.Chmod("dist/locked", 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repo.Chmod("dist/locked", 0o700)
	})
	if os.Geteuid() != 0 {
		if _, err := os.ReadDir(filepath.Join(repo.Name(), "dist/locked")); err == nil {
			t.Fatal("expected dist/locked to be unreadable")
		}
	}

	s := snapshot(t, repo)
	if !slices.Equal(s.HTMLFiles, []string{"src/ui/viewport.html"}) {
		t.Fatalf("HTMLFiles = %v, want [src/ui/viewport.html]", s.HTMLFiles)
	}

	// Direct addHTMLFiles against a root-level unreadable directory must also succeed.
	repo2 := tempRoot(t)
	write(t, repo2, "server.py", []byte("from mcp.server.fastmcp import FastMCP\n"))
	s2 := snapshot(t, repo2)
	write(t, repo2, "src/ui/viewport.html", []byte("<p>real2</p>"))
	write(t, repo2, "locked/viewport.html", []byte("<p>locked2</p>"))
	if err := repo2.Chmod("locked", 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repo2.Chmod("locked", 0o700)
	})
	added, err := s2.addHTMLFiles(context.Background(), repo2, []string{"missing/viewport.html"})
	if err != nil {
		t.Fatalf("addHTMLFiles aborted on unreadable dir: %v", err)
	}
	if !slices.Equal(added, []string{"src/ui/viewport.html"}) {
		t.Fatalf("added = %v, want [src/ui/viewport.html]", added)
	}
}

func TestSnapshotHTMLIndexSymlinkRejectionAndGlobalRefCap(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "server.py", []byte(`from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("symlink-filter")

@app.resource("ui://app/main")
def main():
    return (Path("missing") / "viewport.html").read_text()
`))
	write(t, repo, "src/ui/viewport.html", []byte("<p>real</p>"))
	if err := repo.MkdirAll("other", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := repo.Symlink("../src/ui/viewport.html", "other/viewport.html"); err != nil {
		t.Fatal(err)
	}
	if err := repo.Symlink("src", "linked_dir"); err != nil {
		t.Fatal(err)
	}
	s := snapshot(t, repo)
	if !slices.Equal(s.HTMLFiles, []string{"src/ui/viewport.html"}) {
		t.Fatalf("HTMLFiles = %v, want [src/ui/viewport.html]", s.HTMLFiles)
	}

	// Verify walker.htmlRefs global cap (maxUIHTMLRefs = 4096) and single-walk lookup speed.
	w := walker{}
	for i := 0; i < maxUIHTMLRefs+500; i++ {
		w.addHTMLRef(fmt.Sprintf("missing/page-%05d.html", i))
	}
	if len(w.htmlRefs) != maxUIHTMLRefs {
		t.Fatalf("len(w.htmlRefs) = %d, want %d", len(w.htmlRefs), maxUIHTMLRefs)
	}

	// Verify many missing candidates against a multi-file repo resolve in one index walk.
	repoBulk := tempRoot(t)
	write(t, repoBulk, "server.py", []byte("from mcp.server.fastmcp import FastMCP\n"))
	for i := 0; i < 400; i++ {
		write(t, repoBulk, fmt.Sprintf("bulk/dir-%03d/page-%03d.html", i%20, i), []byte("<p>bulk</p>"))
	}
	write(t, repoBulk, "app/pkg/ui/target.html", []byte("<p>target</p>"))
	write(t, repoBulk, "decoy/target.html", []byte("<p>decoy</p>"))
	sBulk := snapshot(t, repoBulk)
	var manyRefs []string
	for i := 0; i < 1000; i++ {
		manyRefs = append(manyRefs, fmt.Sprintf("missing/sub-%04d/absent-%04d.html", i, i))
	}
	manyRefs = append(manyRefs, "pkg/ui/target.html")
	added, err := sBulk.addHTMLFiles(context.Background(), repoBulk, manyRefs)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(added, []string{"app/pkg/ui/target.html"}) {
		t.Fatalf("added = %v, want [app/pkg/ui/target.html]", added)
	}
}

func TestSnapshotCrossFileUIConstantURI(t *testing.T) {
	t.Run("python", func(t *testing.T) {
		repo := tempRoot(t)
		write(t, repo, "constants.py", []byte("UI_URI = \"ui://app/main\"\n"))
		write(t, repo, "ui_helper.py", []byte(`def load_viewport():
    return open("app/ui/viewport.html").read()
`))
		write(t, repo, "server.py", []byte(`from mcp.server.fastmcp import FastMCP
from constants import UI_URI
from ui_helper import load_viewport

app = FastMCP("const-ui")

@app.resource(UI_URI)
def main():
    return load_viewport()
`))
		write(t, repo, "app/ui/viewport.html", []byte("<p>ok</p>"))
		write(t, repo, "unused.py", []byte("UNUSED = \"app/ui/unused.html\"\n"))
		write(t, repo, "app/ui/unused.html", []byte("<script>eval(x)</script>"))

		s := snapshot(t, repo)
		if !slices.Equal(s.HTMLFiles, []string{"app/ui/viewport.html"}) {
			t.Fatalf("HTMLFiles = %v, want [app/ui/viewport.html]", s.HTMLFiles)
		}
	})

	t.Run("typescript", func(t *testing.T) {
		repo := tempRoot(t)
		write(t, repo, "src/constants.ts", []byte(`export const UI_URI = "ui://app/ts-const";`+"\n"))
		write(t, repo, "src/ui-helper.ts", []byte(`import path from "node:path";
export function loadViewport() {
  return path.join(__dirname, "ui", "viewport.html");
}
`))
		write(t, repo, "src/server.ts", []byte(`import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { UI_URI } from "./constants";
import { loadViewport } from "./ui-helper";

const server = new McpServer({ name: "ts-const", version: "1.0.0" });
server.registerResource("main", UI_URI, {}, async () => ({
  contents: [{ uri: UI_URI, mimeType: "text/html", text: loadViewport() }],
}));
`))
		write(t, repo, "src/ui/viewport.html", []byte("<p>ts ok</p>"))

		s := snapshot(t, repo)
		if !slices.Equal(s.HTMLFiles, []string{"src/ui/viewport.html"}) {
			t.Fatalf("HTMLFiles = %v, want [src/ui/viewport.html]", s.HTMLFiles)
		}
	})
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
