package ingest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestSnapshotIncludesOnlyReferencedManifests(t *testing.T) {
	repo := tempRoot(t)
	source := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFileSync } from "node:fs";
const manifest = JSON.parse(readFileSync(new URL("../tools.json", import.meta.url), "utf8"));
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const link = JSON.parse(readFileSync(new URL("../contract/link.json", import.meta.url), "utf8"));
const big = JSON.parse(readFileSync(new URL("../contract/big.json", import.meta.url), "utf8"));
const server = new McpServer({});
`
	write(t, repo, "src/server.ts", []byte(source))
	write(t, repo, "tools.json", []byte(`[{"name":"echo","description":"Echo"}]`))
	write(t, repo, "package.json", []byte(`{"name":"app"}`))
	write(t, repo, "unused.json", []byte(`[{"name":"unused","description":"Unused"}]`))
	write(t, repo, "contract/target.json", []byte(`[{"name":"target","description":"Target"}]`))
	write(t, repo, "contract/big.json", bytes.Repeat([]byte("a"), maxManifestFileBytes+1))
	if err := repo.MkdirAll("contract", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := repo.Symlink("target.json", "contract/link.json"); err != nil {
		t.Fatal(err)
	}
	s := snapshot(t, repo)
	if !slices.Equal(s.ManifestFiles, []string{"tools.json"}) {
		t.Fatalf("ManifestFiles = %v, want [tools.json]; files=%v skipped=%v", s.ManifestFiles, s.Files, s.FilesSkipped)
	}
	if slices.Contains(s.Files, "tools.json") || slices.Contains(s.Files, "contract/target.json") {
		t.Fatalf("manifest leaked into source Files: %v", s.Files)
	}
	for _, excluded := range []string{"unused.json", "package.json", "contract/link.json", "contract/target.json", "contract/big.json"} {
		if slices.Contains(s.ManifestFiles, excluded) {
			t.Fatalf("unexpected manifest %q in %v", excluded, s.ManifestFiles)
		}
	}
	for _, excluded := range []string{"unused.json", "package.json", "contract/link.json", "contract/big.json"} {
		if _, err := s.Root().Lstat(excluded); err == nil {
			t.Fatalf("excluded manifest %q exists in snapshot root", excluded)
		}
	}
	if data, err := s.Root().ReadFile("tools.json"); err != nil || !bytes.Contains(data, []byte(`"echo"`)) {
		t.Fatalf("snapshot manifest = %q, %v", data, err)
	}
	wantSkips := []model.SkippedFile{
		{Path: "contract/big.json", Reason: model.SizeCap},
		{Path: "contract/link.json", Reason: model.Symlink},
	}
	if !slices.Equal(s.FilesSkipped, wantSkips) {
		t.Fatalf("skips = %v, want %v", s.FilesSkipped, wantSkips)
	}
}

func TestManifestReferenceForms(t *testing.T) {
	cases := []struct {
		name   string
		files  map[string]string
		want   []string
		absent []string
	}{
		{
			name: "ts_new_url",
			files: map[string]string{
				"src/server.ts":  `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js"; import fs from "fs"; const m = JSON.parse(fs.readFileSync(new URL("../tools.json", import.meta.url), "utf8")); new McpServer({});`,
				"tools.json":     `[{"name":"a","description":"A"}]`,
				"unused.json":    `[{"name":"u","description":"U"}]`,
				"src/other.json": `[{"name":"o","description":"O"}]`,
			},
			want:   []string{"tools.json"},
			absent: []string{"unused.json", "src/other.json"},
		},
		{
			name: "ts_path_join",
			files: map[string]string{
				"src/server.ts":           `import fs from "fs"; const p = require("path"); const server = new Server({}); JSON.parse(fs.readFileSync(p.join(__dirname, "contract", "tools.json"), "utf8"));`,
				"src/contract/tools.json": `[{"name":"a","description":"A"}]`,
				"contract/tools.json":     `[{"name":"root","description":"Root"}]`,
			},
			want:   []string{"src/contract/tools.json"},
			absent: []string{"contract/tools.json"},
		},
		{
			name: "ts_path_resolve_and_promises",
			files: map[string]string{
				"src/server.ts":  `import { Server } from "@modelcontextprotocol/sdk/server/index.js"; import { promises as fs } from "fs"; import path from "path"; async function load() { return JSON.parse(await fs.readFile(path.resolve(__dirname, "tools.json"), "utf8")); }`,
				"src/tools.json": `[{"name":"a","description":"A"}]`,
			},
			want: []string{"src/tools.json"},
		},
		{
			name: "ts_import_and_require",
			files: map[string]string{
				"src/server.mjs":   `import manifest from "../tools.json"; import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js"; const extra = require("./extra.json");`,
				"tools.json":       `[{"name":"a","description":"A"}]`,
				"src/extra.json":   `[{"name":"b","description":"B"}]`,
				"data/config.json": `{"name":"not-a-tool"}`,
			},
			want: []string{"src/extra.json", "tools.json"},
		},
		{
			name: "python_open_and_path",
			files: map[string]string{
				"pkg/server.py": `from mcp.server import Server
from pathlib import Path
import json
def tools():
    return json.loads(open("contract/tools.json").read())
def more():
    return json.loads((Path(__file__).parent / "local.json").read_text())
`,
				"pkg/contract/tools.json": `[{"name":"a","description":"A"}]`,
				"pkg/local.json":          `[{"name":"b","description":"B"}]`,
				"other/tools.json":        `[{"name":"c","description":"C"}]`,
			},
			want: []string{"pkg/contract/tools.json", "pkg/local.json"},
		},
		{
			name: "python_importlib_and_helper_depth",
			files: map[string]string{
				"pkg/server.py": `from pkg import helper
from mcp.server import Server
`,
				"pkg/helper.py": `from pathlib import Path
def load():
    return (Path(__file__).parent / "tools.json").read_text()
`,
				"pkg/tools.json": `[{"name":"a","description":"A"}]`,
			},
			want: []string{"pkg/tools.json"},
		},
		{
			name: "python_importlib_files",
			files: map[string]string{
				"app/server.py": `from mcp.server.lowlevel import Server
from importlib.resources import files
def load():
    return files("app.assets").joinpath("tools.json").read_text()
`,
				"app/assets/tools.json": `[{"name":"a","description":"A"}]`,
			},
			want: []string{"app/assets/tools.json"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := tempRoot(t)
			for name, data := range tc.files {
				write(t, repo, name, []byte(data))
			}
			s := snapshot(t, repo)
			if !slices.Equal(s.ManifestFiles, tc.want) {
				t.Fatalf("ManifestFiles = %v, want %v (files=%v skips=%v)", s.ManifestFiles, tc.want, s.Files, s.FilesSkipped)
			}
			for _, absent := range tc.absent {
				if slices.Contains(s.ManifestFiles, absent) {
					t.Fatalf("unexpected manifest %q in %v", absent, s.ManifestFiles)
				}
			}
		})
	}
}

func TestManifestIndicatorGatingAndCaps(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "plain/read.js", []byte(`const fs = require("fs"); fs.readFileSync("./tools.json");`))
	write(t, repo, "plain/read.py", []byte(`import json\njson.loads(open("tools.json").read())\n`))
	write(t, repo, "plain/tools.json", []byte(`[{"name":"a","description":"A"}]`))
	s := snapshot(t, repo)
	if len(s.ManifestFiles) != 0 {
		t.Fatalf("non-MCP file must not snapshot manifests: %v", s.ManifestFiles)
	}

	write(t, repo, "src/server.ts", []byte(`import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "fs";
for (const file of ["a", "b"]) { fs.readFileSync(path.join(__dirname, "contract", "tools.json")); }
const first = fs.readFileSync(new URL("../m0.json", import.meta.url));
const traversed = fs.readFileSync(new URL("../../outside.json", import.meta.url));
`))
	for i := 0; i < maxManifestFiles+2; i++ {
		write(t, repo, fmt.Sprintf("m%d.json", i), []byte(fmt.Sprintf(`[{"name":"t%d","description":"T"}]`, i)))
	}
	if err := repo.MkdirAll("src", 0o700); err != nil {
		t.Fatal(err)
	}
	var refs []string
	for i := 0; i < maxManifestFiles+2; i++ {
		refs = append(refs, fmt.Sprintf("m%d.json", i))
	}
	refs = append(refs, "src/link.json", "../outside.json", "package.json", "missing.json")
	s = snapshot(t, repo)
	// The first pass ignores traversal/symlink and accepts only existing manifests.
	if len(s.ManifestFiles) != 0 {
		// src/server.ts references m0 relative to src/, so only valid ones are considered.
		for _, m := range s.ManifestFiles {
			if m != "m0.json" && !slices.Contains(refs, m) {
				t.Fatalf("unexpected manifest %v", m)
			}
		}
	}
	// Direct addManifestFiles enforces the 32-file cap, traversal, symlinks and noise names.
	s2 := snapshot(t, tempRoot(t))
	repo2 := tempRoot(t)
	for i := 0; i < maxManifestFiles+2; i++ {
		write(t, repo2, fmt.Sprintf("m%d.json", i), []byte(fmt.Sprintf(`[{"name":"t%d","description":"T"}]`, i)))
	}
	if err := repo2.MkdirAll("contract", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := repo2.Symlink("m0.json", "contract/link.json"); err != nil {
		t.Fatal(err)
	}
	write(t, repo2, "package.json", []byte(`{"name":"app"}`))
	var many []string
	for i := 0; i < maxManifestFiles+2; i++ {
		many = append(many, fmt.Sprintf("m%d.json", i))
	}
	many = append(many, "contract/link.json", "../outside.json", "package.json", "missing.json")
	added, err := s2.addManifestFiles(context.Background(), repo2, many)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != maxManifestFiles || len(s2.ManifestFiles) != maxManifestFiles {
		t.Fatalf("added=%d manifests=%d, want %d", len(added), len(s2.ManifestFiles), maxManifestFiles)
	}
	if slices.Contains(s2.ManifestFiles, "contract/link.json") || slices.Contains(s2.ManifestFiles, "../outside.json") || slices.Contains(s2.ManifestFiles, "package.json") {
		t.Fatalf("unsafe manifest copied: %v", s2.ManifestFiles)
	}
	var hasSymlink, hasCountCap bool
	for _, skip := range s2.FilesSkipped {
		if skip.Path == "contract/link.json" && skip.Reason == model.Symlink {
			hasSymlink = true
		}
		if skip.Reason == model.CountCap {
			hasCountCap = true
		}
	}
	if !hasSymlink || !hasCountCap {
		t.Fatalf("expected symlink and count cap skips: %v", s2.FilesSkipped)
	}
	if slices.Contains(s2.Files, "m0.json") {
		t.Fatalf("manifest leaked into Files: %v", s2.Files)
	}
	// Idempotent re-add and direct read validation.
	before := len(s2.FilesSkipped)
	if _, err := s2.addManifestFiles(context.Background(), repo2, many); err != nil {
		t.Fatal(err)
	}
	if len(s2.FilesSkipped) != before {
		t.Fatalf("skip entries duplicated: %d -> %d", before, len(s2.FilesSkipped))
	}
	if _, err := os.Stat(filepath.Join(repo2.Name(), "m0.json")); err != nil {
		t.Fatal(err)
	}
}

func TestValidManifestRel(t *testing.T) {
	valid := []string{"tools.json", "contract/tools.json", "src/TOOLS.JSON"}
	for _, rel := range valid {
		if !validManifestRel(rel) {
			t.Errorf("validManifestRel(%q) = false", rel)
		}
	}
	invalid := []string{"", ".", "..", "../tools.json", "a/../b.json", "/tools.json", "a\\b.json", "tools.json\x00", "package.json", "node_modules/x/tools.json", "docs/tools.json", "tools.txt", "tools.json/"}
	for _, rel := range invalid {
		if validManifestRel(rel) {
			t.Errorf("validManifestRel(%q) = true", rel)
		}
	}
}
