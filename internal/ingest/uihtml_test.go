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
