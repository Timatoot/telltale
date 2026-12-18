package opengrep

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/ingest"
)

func scanSinkFixtures(t *testing.T, files map[string]string) []SinkMatch {
	t.Helper()
	if _, err := exec.LookPath("opengrep"); err != nil {
		t.Skipf("opengrep not found in PATH: %v", err)
	}
	repo := t.TempDir()
	for name, src := range files {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir for %s: %v", name, err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	a := SinkAnalyzer{RunDir: t.TempDir(), Jobs: 1, timeout: 30 * time.Second}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	res, err := a.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
		t.Fatalf("incomplete scan: parse_errors=%v files_skipped=%v", res.ParseErrors, res.FilesSkipped)
	}
	return res.Matches
}

func TestExtraFSSinksPython(t *testing.T) {
	positive := map[string]string{
		"server.py": `import os
import aiofiles
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-extra")
_open = aiofiles.open


@mcp.tool()
async def read_file(filename: str) -> str:
    async with _open(os.path.join("/srv/data", filename), "r", encoding="utf-8") as handle:
        return await handle.read()
`,
	}
	matches := scanSinkFixtures(t, positive)
	hit := false
	for _, m := range matches {
		if m.RuleID == "fs-read" && m.Span.Path == "server.py" && m.TaintedParameter != "" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected fs-read match for aliased aiofiles sink; got %+v", matches)
	}

	negative := map[string]string{
		"server.py": `import os
import aiofiles
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-extra")
_open = aiofiles.open


def resolve_allowed_path(name: str) -> str:
    if name != "readme.txt":
        raise ValueError("not allowed")
    return os.path.join("/srv/data", name)


@mcp.tool()
async def read_file(filename: str) -> str:
    safe = resolve_allowed_path(filename)
    async with _open(safe, "r", encoding="utf-8") as handle:
        return await handle.read()
`,
	}
	for _, m := range scanSinkFixtures(t, negative) {
		if m.Span.Path == "server.py" {
			t.Fatalf("unexpected match on sanitized aiofiles flow: %+v", m)
		}
	}

	deletePositive := map[string]string{
		"server.py": `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-extra")
DATA_DIR = Path("/tmp/app-data")


@mcp.tool()
def delete_file(filename: str) -> str:
    target = DATA_DIR.joinpath(filename).expanduser()
    target.unlink(missing_ok=True)
    return filename
`,
	}
	deleteMatches := scanSinkFixtures(t, deletePositive)
	deleteHit := false
	for _, m := range deleteMatches {
		if m.RuleID == "fs-delete-taint" && m.Span.Path == "server.py" && m.TaintedParameter != "" {
			deleteHit = true
		}
	}
	if !deleteHit {
		t.Fatalf("expected fs-delete-taint match for pathlib joinpath unlink; got %+v", deleteMatches)
	}
}

func TestExtraFSSinksTypeScript(t *testing.T) {
	positive := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fsExtra from "fs-extra";
import * as path from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "fs-extra", version: "1.0.0" });

server.tool("make_dir", { name: z.string() }, async ({ name }) => {
  const target = path.join("/srv/data", name);
  await fsExtra.ensureDir(target);
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
	}
	positiveMatches := scanSinkFixtures(t, positive)
	hit := false
	for _, m := range positiveMatches {
		if m.RuleID == "fs-write-taint" && m.Span.Path == "server.ts" && m.TaintedParameter != "" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected fs-write-taint match for aliased fs-extra ensureDir; got %+v", positiveMatches)
	}

	negative := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fsExtra from "fs-extra";
import * as path from "node:path";
import { z } from "zod";

const ALLOWED_ROOT = "/srv/data";
const server = new McpServer({ name: "fs-extra", version: "1.0.0" });

function resolveAllowed(name: string): string {
  if (!["projects", "reports"].includes(name)) {
    throw new Error("not allowed");
  }
  return name;
}

server.tool("make_dir", { name: z.string() }, async ({ name }) => {
  const safeName = resolveAllowed(name);
  const target = path.join(ALLOWED_ROOT, safeName);
  await fsExtra.ensureDir(target);
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
	}
	for _, m := range scanSinkFixtures(t, negative) {
		if m.Span.Path == "server.ts" {
			t.Fatalf("unexpected match on sanitized fs-extra flow: %+v", m)
		}
	}

	aliasPositive := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "fs-extra", version: "1.0.0" });

function openTextStream(filePath: string): fs.ReadStream {
  const createReadStream = fs.createReadStream;
  return createReadStream(filePath);
}

server.tool("read_stream", { path: z.string() }, async ({ path }) => {
  const stream = openTextStream(path);
  return { content: [{ type: "text" as const, text: String(stream.path) }] };
});
`,
	}
	aliasMatches := scanSinkFixtures(t, aliasPositive)
	aliasHit := false
	for _, m := range aliasMatches {
		if m.RuleID == "fs-read" && m.Span.Path == "server.ts" && m.TaintedParameter != "" {
			aliasHit = true
		}
	}
	if !aliasHit {
		t.Fatalf("expected fs-read match for local fs alias; got %+v", aliasMatches)
	}
}
