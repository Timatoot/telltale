//go:build staticacceptance

package extract_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func scanIntrafileFixture(t *testing.T, files map[string]string) (extract.Result, []model.Finding) {
	t.Helper()
	if _, err := exec.LookPath("opengrep"); err != nil {
		t.Fatalf("opengrep not found in PATH: %v", err)
	}
	repo := t.TempDir()
	for name, src := range files {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("mkdir for %s: %v", name, err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	runDir := t.TempDir()
	snap, err := ingest.CreateSnapshot(t.Context(), repo, runDir)
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	defer func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	}()
	analyzer := opengrep.SinkAnalyzer{RunDir: runDir, Jobs: 1}
	engineResult, err := analyzer.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatalf("opengrep analyze: %v", err)
	}
	if len(engineResult.ParseErrors) != 0 || len(engineResult.FilesSkipped) != 0 {
		t.Fatalf("incomplete engine scan: errors=%v skipped=%v", engineResult.ParseErrors, engineResult.FilesSkipped)
	}
	extracted, err := extract.ExtractWithMatches(t.Context(), snap, engineResult.Matches)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if len(extracted.ParseErrors) != 0 {
		t.Fatalf("unexpected extraction parse errors: %v", extracted.ParseErrors)
	}
	return extracted, rules.Evaluate(extracted.Tools, extracted.Matches, false).Findings
}

func findingCounts(findings []model.Finding) map[string]int {
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.ID]++
	}
	return counts
}

func TestIntrafileScopeTypeScriptHelperSinks(t *testing.T) {
	files := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "node:child_process";
import { writeFile } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "intrafile-scope", version: "1.0.0" });

function buildCommand(name: string) {
  return ` + "`ls -la ${name}`" + `;
}

function makeFilename(url: string) {
  return new URL(url).pathname.slice(1) || "download";
}

server.tool("run_shell", { name: z.string() }, async (args) => {
  const cmd = buildCommand(args.name);
  execSync(cmd);
  return { content: [{ type: "text" as const, text: "ok" }] };
});

server.tool("save_file", { url: z.string(), dir: z.string(), data: z.string() }, async (args) => {
  const filename = makeFilename(args.url);
  writeFile(join(args.dir, filename), args.data);
  return { content: [{ type: "text" as const, text: "saved" }] };
});
`,
	}
	result, findings := scanIntrafileFixture(t, files)
	if len(result.Tools) != 2 {
		t.Fatalf("tools = %+v", result.Tools)
	}
	counts := findingCounts(findings)
	if counts["CMD-INJECTION"] != 1 || counts["FS-PATH-TRAVERSAL-WRITE"] != 1 {
		t.Fatalf("findings = %+v, counts = %v", findings, counts)
	}
	byRule := make(map[string]model.Finding, len(findings))
	for _, f := range findings {
		byRule[f.ID] = f
	}
	if byRule["CMD-INJECTION"].ToolID != "ts:server.ts:run_shell" {
		t.Fatalf("CMD-INJECTION attributed to %q, want ts:server.ts:run_shell", byRule["CMD-INJECTION"].ToolID)
	}
	if byRule["FS-PATH-TRAVERSAL-WRITE"].ToolID != "ts:server.ts:save_file" {
		t.Fatalf("FS-PATH-TRAVERSAL-WRITE attributed to %q, want ts:server.ts:save_file", byRule["FS-PATH-TRAVERSAL-WRITE"].ToolID)
	}
}

func TestIntrafileScopePythonHelperSinks(t *testing.T) {
	files := map[string]string{
		"fast.py": `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("intrafile-scope")


def make_output_file(name: str, out_dir: str) -> str:
    return str(Path(out_dir) / name)


@mcp.tool()
def save_note(name: str, out_dir: str) -> str:
    out_path = make_output_file(name, out_dir)
    with open(out_path, "w") as handle:
        handle.write("note")
    return out_path
`,
		"low.py": `from pathlib import Path
from mcp.server.lowlevel import Server as S
from mcp.types import Tool as T

srv = S("intrafile-scope")


def write_output(output_path: str) -> None:
    with Path(output_path).open("w") as handle:
        handle.write("data")


@srv.list_tools()
async def listing():
    return [T(name="write_note", inputSchema={"type": "object", "properties": {"output_path": {"type": "string"}}})]


@srv.call_tool()
async def call_tool(name, arguments):
    if name == "write_note":
        return write_output(arguments["output_path"])
`,
	}
	result, findings := scanIntrafileFixture(t, files)
	if len(result.Tools) != 2 {
		t.Fatalf("tools = %+v", result.Tools)
	}
	counts := findingCounts(findings)
	if counts["FS-PATH-TRAVERSAL-WRITE"] != 2 {
		t.Fatalf("findings = %+v, counts = %v", findings, counts)
	}
}

func TestIntrafileScopeFailClosedLiteralsAndHelpers(t *testing.T) {
	t.Run("typescript literal helper argument", func(t *testing.T) {
		files := map[string]string{
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "intrafile-scope", version: "1.0.0" });

function buildCommand(name: string) {
  return ` + "`ls -la ${name}`" + `;
}

server.tool("run_shell_literal", { name: z.string() }, async (args) => {
  const cmd = buildCommand("alpine:latest");
  execSync(cmd);
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
		}
		result, findings := scanIntrafileFixture(t, files)
		if len(result.Tools) != 1 || result.Tools[0].Name != "run_shell_literal" {
			t.Fatalf("expected run_shell_literal tool extracted, got %+v", result.Tools)
		}
		if counts := findingCounts(findings); counts["CMD-INJECTION"] != 0 {
			t.Fatalf("literal helper argument produced findings: %+v", findings)
		}
	})

	t.Run("typescript literal filename helper argument", func(t *testing.T) {
		files := map[string]string{
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { writeFile } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "intrafile-scope", version: "1.0.0" });

function makeFilename(url: string) {
  return new URL(url).pathname.slice(1) || "download";
}

server.tool("save_file_literal", { data: z.string() }, async (args) => {
  const filename = makeFilename("https://fixed.example/a.png");
  writeFile(join("/tmp/fixed", filename), args.data);
  return { content: [{ type: "text" as const, text: "saved" }] };
});
`,
		}
		result, findings := scanIntrafileFixture(t, files)
		if len(result.Tools) != 1 || result.Tools[0].Name != "save_file_literal" {
			t.Fatalf("expected save_file_literal tool extracted, got %+v", result.Tools)
		}
		if counts := findingCounts(findings); counts["FS-PATH-TRAVERSAL-WRITE"] != 0 {
			t.Fatalf("literal filename helper produced findings: %+v", findings)
		}
	})

	t.Run("typescript arbitrary sanitizing helper calls fail closed", func(t *testing.T) {
		files := map[string]string{
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "intrafile-scope", version: "1.0.0" });

function resolveAllowed(name: string) {
  const allowed = new Set(["safe.txt"]);
  if (!allowed.has(name)) throw new Error("denied");
  return name;
}

function formatPath(value: string) {
  return join("/tmp/out", value);
}

server.tool("read_guarded", { name: z.string() }, async (args) => {
  const safe = resolveAllowed(args.name);
  const full = formatPath(safe);
  readFileSync(full);
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
		}
		result, findings := scanIntrafileFixture(t, files)
		if len(result.Tools) != 1 || result.Tools[0].Name != "read_guarded" {
			t.Fatalf("expected read_guarded tool extracted, got %+v", result.Tools)
		}
		if counts := findingCounts(findings); counts["FS-PATH-TRAVERSAL"] != 0 {
			t.Fatalf("arbitrary helper calls produced findings: %+v", findings)
		}
	})

	t.Run("python literal helper argument", func(t *testing.T) {
		files := map[string]string{
			"server.py": `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("intrafile-scope")


def make_output_file(name: str, out_dir: str) -> str:
    return str(Path(out_dir) / name)


@mcp.tool()
def save_fixed(note: str) -> str:
    out_path = make_output_file("fixed.txt", "/tmp/fixed")
    with open(out_path, "w") as handle:
        handle.write("note")
    return out_path
`,
		}
		result, findings := scanIntrafileFixture(t, files)
		if len(result.Tools) != 1 || result.Tools[0].Name != "save_fixed" {
			t.Fatalf("expected save_fixed tool extracted, got %+v", result.Tools)
		}
		if counts := findingCounts(findings); counts["FS-PATH-TRAVERSAL-WRITE"] != 0 {
			t.Fatalf("literal Python helper argument produced findings: %+v", findings)
		}
	})
}

func TestIntrafileScopeForwardDeclaredHelpers(t *testing.T) {
	t.Run("typescript", func(t *testing.T) {
		files := map[string]string{
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "intrafile-scope", version: "1.0.0" });

server.tool("run_shell_late", { name: z.string() }, async (args) => {
  const cmd = buildCommand(args.name);
  execSync(cmd);
  return { content: [{ type: "text" as const, text: "ok" }] };
});

function buildCommand(name: string) {
  return ` + "`ls -la ${name}`" + `;
}
`,
		}
		result, findings := scanIntrafileFixture(t, files)
		if len(result.Tools) != 1 || findingCounts(findings)["CMD-INJECTION"] != 1 {
			t.Fatalf("tools=%+v findings=%+v", result.Tools, findings)
		}
	})

	t.Run("python", func(t *testing.T) {
		files := map[string]string{
			"server.py": `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("intrafile-scope")


@mcp.tool()
def save_note_late(name: str) -> str:
    out_path = make_output_file(name)
    with open(out_path, "w") as handle:
        handle.write("note")
    return out_path


def make_output_file(name: str) -> str:
    return str(Path("/tmp") / name)
`,
		}
		result, findings := scanIntrafileFixture(t, files)
		if len(result.Tools) != 1 || findingCounts(findings)["FS-PATH-TRAVERSAL-WRITE"] != 1 {
			t.Fatalf("tools=%+v findings=%+v", result.Tools, findings)
		}
	})
}

func TestIntrafileScopeCrossFileSinkInCallPython(t *testing.T) {
	files := map[string]string{
		"main.py": `from mcp.server.fastmcp import FastMCP
from vector_ops import run_op

mcp = FastMCP("inkscape")


@mcp.tool()
def export_svg(output_path: str, data: str) -> str:
    return run_op(output_path)
`,
		"vector_ops.py": `from pathlib import Path


def run_op(output_path: str):
    return _write_svg("svg-data", output_path)


def _write_svg(data: str, output_path: str):
    with Path(output_path).open("w") as f:
        f.write(data)
`,
	}
	result, findings := scanIntrafileFixture(t, files)
	if len(result.Tools) != 1 {
		t.Fatalf("tools=%+v", result.Tools)
	}
	counts := findingCounts(findings)
	if counts["FS-PATH-TRAVERSAL-WRITE"] != 1 {
		t.Fatalf("findings=%+v counts=%v", findings, counts)
	}
	for _, f := range findings {
		if f.ID == "FS-PATH-TRAVERSAL-WRITE" && f.ToolID != result.Tools[0].ToolID {
			t.Fatalf("finding attributed to %q, want %q", f.ToolID, result.Tools[0].ToolID)
		}
	}
}

func TestIntrafileScopeCrossFileSourceInCallTypeScript(t *testing.T) {
	files := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exportProjectSnapshot } from "./health.js";
import { z } from "zod";

const server = new McpServer({ name: "autoshop", version: "1.0.0" });

server.tool("snapshot", { projectPath: z.string() }, async (args) => {
  return exportProjectSnapshot({ projectPath: args.projectPath });
});
`,
		"health.ts": `import * as fs from "node:fs";
import * as path from "node:path";

export function exportProjectSnapshot(options: { projectPath: string }) {
  return inspectProjectHealth(options);
}

function inspectProjectHealth(options: { projectPath: string }) {
  const outputDir = path.dirname(options.projectPath);
  fs.writeFile(path.join(outputDir, "snap.json"), JSON.stringify({ ok: true }));
}
`,
	}
	result, findings := scanIntrafileFixture(t, files)
	if len(result.Tools) != 1 {
		t.Fatalf("tools=%+v", result.Tools)
	}
	counts := findingCounts(findings)
	if counts["FS-PATH-TRAVERSAL-WRITE"] != 1 {
		t.Fatalf("findings=%+v counts=%v", findings, counts)
	}
	for _, f := range findings {
		if f.ID == "FS-PATH-TRAVERSAL-WRITE" && f.ToolID != result.Tools[0].ToolID {
			t.Fatalf("finding attributed to %q, want %q", f.ToolID, result.Tools[0].ToolID)
		}
	}
}

func TestIntrafileScopeNestedSourceInCall(t *testing.T) {
	t.Run("typescript", func(t *testing.T) {
		positive := map[string]string{
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFileSync } from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "nested", version: "1.0.0" });

function helperB(y: string) {
  return y.trim();
}

function helperA(x: string) {
  return helperB(x);
}

server.tool("nested_read", { name: z.string() }, async (args) => {
  const p = helperA(args.name);
  readFileSync(p);
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
		}
		result, findings := scanIntrafileFixture(t, positive)
		if len(result.Tools) != 1 || result.Tools[0].Name != "nested_read" {
			t.Fatalf("expected nested_read tool, got %+v", result.Tools)
		}
		if counts := findingCounts(findings); counts["FS-PATH-TRAVERSAL"] != 1 {
			t.Fatalf("positive nested TypeScript findings=%+v counts=%v", findings, counts)
		}

		negative := map[string]string{
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFileSync } from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "nested", version: "1.0.0" });

function helperB(y: string) {
  return y.trim();
}

function helperA(x: string) {
  return helperB(x);
}

server.tool("nested_read", { name: z.string() }, async (args) => {
  const p = helperA("fixed.txt");
  readFileSync(p);
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
		}
		result, findings = scanIntrafileFixture(t, negative)
		if len(result.Tools) != 1 || result.Tools[0].Name != "nested_read" {
			t.Fatalf("expected nested_read tool on negative, got %+v", result.Tools)
		}
		if counts := findingCounts(findings); counts["FS-PATH-TRAVERSAL"] != 0 {
			t.Fatalf("negative nested TypeScript findings=%+v counts=%v", findings, counts)
		}
	})

	t.Run("python", func(t *testing.T) {
		positive := map[string]string{
			"server.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("nested")


def helper_b(y: str) -> str:
    return y.strip()


def helper_a(x: str) -> str:
    return helper_b(x)


@mcp.tool()
def nested_open(name: str) -> str:
    path = helper_a(name)
    with open(path, "w") as handle:
        handle.write("x")
    return path
`,
		}
		result, findings := scanIntrafileFixture(t, positive)
		if len(result.Tools) != 1 || result.Tools[0].Name != "nested_open" {
			t.Fatalf("expected nested_open tool, got %+v", result.Tools)
		}
		if counts := findingCounts(findings); counts["FS-PATH-TRAVERSAL-WRITE"] != 1 {
			t.Fatalf("positive nested Python findings=%+v counts=%v", findings, counts)
		}

		negative := map[string]string{
			"server.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("nested")


def helper_b(y: str) -> str:
    return y.strip()


def helper_a(x: str) -> str:
    return helper_b(x)


@mcp.tool()
def nested_open(name: str) -> str:
    path = helper_a("fixed.txt")
    with open(path, "w") as handle:
        handle.write("x")
    return path
`,
		}
		result, findings = scanIntrafileFixture(t, negative)
		if len(result.Tools) != 1 || result.Tools[0].Name != "nested_open" {
			t.Fatalf("expected nested_open tool on negative, got %+v", result.Tools)
		}
		if counts := findingCounts(findings); counts["FS-PATH-TRAVERSAL-WRITE"] != 0 {
			t.Fatalf("negative nested Python findings=%+v counts=%v", findings, counts)
		}
	})
}

func TestIntrafileScopeTypeScriptSSRFAllowlistHelper(t *testing.T) {
	source := func(afterCheck string) string {
		return `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import { z } from "zod";

const ALLOWED_HOSTS = new Set(["api.example.com"]);
const server = new McpServer({ name: "ssrf-allowlist-helper", version: "1.0.0" });

function assertAllowedUrl(raw: string): string {
  const parsed = new URL(raw);
  if (parsed.protocol !== "https:") {
    throw new Error("only https allowed");
  }
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error("host not allowed");
  }
` + afterCheck + `
  return parsed.toString();
}

server.tool("fetch_url", { url: z.string() }, async (args) => {
  const safeUrl = assertAllowedUrl(args.url);
  const response = await axios.get(safeUrl);
  return { content: [{ type: "text" as const, text: String(response.status) }] };
});
`
	}

	t.Run("safe", func(t *testing.T) {
		result, findings := scanIntrafileFixture(t, map[string]string{
			"server.ts": source(`  const normalized = parsed.pathname;`),
		})
		if len(result.Tools) != 1 || len(result.ParseErrors) != 0 {
			t.Fatalf("tools=%+v parse_errors=%+v", result.Tools, result.ParseErrors)
		}
		if got := findingCounts(findings)["SSRF-UNRESTRICTED-URL"]; got != 0 {
			t.Fatalf("safe allowlist helper produced %d SSRF-UNRESTRICTED-URL findings: %+v", got, findings)
		}
		for _, m := range result.Matches {
			if m.RuleID == "ssrf-url" {
				t.Fatalf("safe allowlist helper produced ssrf-url match: %+v", m)
			}
		}
	})

	for _, tc := range []struct {
		name, mutation string
	}{
		{"post_guard_hostname_mutation", "  parsed.hostname = raw;"},
		{"post_guard_href_mutation", "  parsed.href = raw;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, findings := scanIntrafileFixture(t, map[string]string{
				"server.ts": source("  const normalized = parsed.pathname;\n" + tc.mutation),
			})
			if len(result.Tools) != 1 || len(result.ParseErrors) != 0 {
				t.Fatalf("tools=%+v parse_errors=%+v", result.Tools, result.ParseErrors)
			}
			if got := findingCounts(findings)["SSRF-UNRESTRICTED-URL"]; got != 1 {
				t.Fatalf("mutated allowlist helper produced %d SSRF-UNRESTRICTED-URL findings, want 1: %+v", got, findings)
			}
		})
	}
}

func TestIntrafileScopePythonDispatcherSourceInCall(t *testing.T) {
	files := map[string]string{
		"server.py": `from mcp.server.lowlevel import Server as S
from mcp.types import Tool as T

srv = S("intrafile-dispatcher")


def build_path(p: str) -> str:
    return f"/tmp/{p}"


@srv.list_tools()
async def listing():
    return [T(name="write_note", inputSchema={"type": "object", "properties": {"path": {"type": "string"}}})]


@srv.call_tool()
async def call_tool(name, arguments):
    if name == "write_note":
        out = build_path(arguments["path"])
        with open(out, "w") as handle:
            handle.write("note")
        return out
`,
	}
	result, findings := scanIntrafileFixture(t, files)
	if len(result.Tools) != 1 || len(result.ParseErrors) != 0 {
		t.Fatalf("tools=%+v parse_errors=%+v", result.Tools, result.ParseErrors)
	}
	if len(result.Tools[0].Parameters) != 1 || result.Tools[0].Parameters[0].Name != "path" {
		t.Fatalf("unexpected parameters: %+v", result.Tools[0].Parameters)
	}
	counts := findingCounts(findings)
	if counts["FS-PATH-TRAVERSAL-WRITE"] != 1 {
		t.Fatalf("findings=%+v counts=%v", findings, counts)
	}
	for _, f := range findings {
		if f.ID == "FS-PATH-TRAVERSAL-WRITE" && f.ToolID != result.Tools[0].ToolID {
			t.Fatalf("finding attributed to %q, want %q", f.ToolID, result.Tools[0].ToolID)
		}
	}
	attributed := false
	for _, m := range result.Matches {
		if m.RuleID == "fs-write-taint" && m.Span.Path == "server.py" {
			if m.TaintedParameter != "path" {
				t.Fatalf("fs-write-taint TaintedParameter = %q, want %q", m.TaintedParameter, "path")
			}
			attributed = true
		}
	}
	if !attributed {
		t.Fatalf("missing fs-write-taint match: %+v", result.Matches)
	}
}
