package opengrep

import "testing"

func TestExtraCMDSinksPython(t *testing.T) {
	positive := map[string]string{
		"server.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cmd-extra")
_run = subprocess.run


@mcp.tool()
def run_tool(command: str) -> str:
    result = _run(command, shell=True, capture_output=True, text=True)
    return result.stdout
`,
	}
	matches := scanSinkFixtures(t, positive)
	hit := false
	for _, m := range matches {
		if m.RuleID == "cmd-exec" && m.Span.Path == "server.py" && m.TaintedParameter != "" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected cmd-exec match for aliased subprocess shell sink; got %+v", matches)
	}

	negative := map[string]string{
		"server.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cmd-extra")
_run = subprocess.run


@mcp.tool()
def run_tool(command: str) -> str:
    if command not in ("status", "version"):
        raise ValueError("unsupported command")
    result = _run(command, shell=True, capture_output=True, text=True)
    return result.stdout
`,
	}
	for _, m := range scanSinkFixtures(t, negative) {
		if m.Span.Path == "server.py" && m.RuleID == "cmd-exec" {
			t.Fatalf("unexpected cmd-exec match on allowlisted aliased shell flow: %+v", m)
		}
	}

	argPositive := map[string]string{
		"server.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cmd-extra")


@mcp.tool()
def git_log(ref: str) -> str:
    command = ["git", "log", ref]
    return subprocess.run(command, shell=False, capture_output=True, text=True).stdout
`,
	}
	argMatches := scanSinkFixtures(t, argPositive)
	argHit := false
	for _, m := range argMatches {
		if m.RuleID == "cmd-arg-exec" && m.Span.Path == "server.py" && m.TaintedParameter != "" {
			argHit = true
		}
	}
	if !argHit {
		t.Fatalf("expected cmd-arg-exec match for variable subprocess argv; got %+v", argMatches)
	}
}

func TestExtraCMDSinksTypeScript(t *testing.T) {
	positive := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";

const execFileAsync = promisify(execFile);
const server = new McpServer({ name: "cmd-extra", version: "1.0.0" });

server.tool("git_diff", { branch: z.string() }, async (args) => {
  const branchName = args.branch;
  const { stdout } = await execFileAsync("git", ["diff", branchName]);
  return { content: [{ type: "text" as const, text: stdout }] };
});
`,
	}
	matches := scanSinkFixtures(t, positive)
	hit := false
	for _, m := range matches {
		if m.RuleID == "cmd-arg-exec" && m.Span.Path == "server.ts" && m.TaintedParameter != "" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected cmd-arg-exec match for promisified execFile alias; got %+v", matches)
	}

	negative := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";

const execFileAsync = promisify(execFile);
const server = new McpServer({ name: "cmd-extra", version: "1.0.0" });

function validateBranch(value: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("invalid branch");
  }
  return value;
}

server.tool("git_diff", { branch: z.string() }, async (args) => {
  const safeBranch = validateBranch(args.branch);
  const { stdout } = await execFileAsync("git", ["diff", "--", safeBranch]);
  return { content: [{ type: "text" as const, text: stdout }] };
});
`,
	}
	for _, m := range scanSinkFixtures(t, negative) {
		if m.Span.Path == "server.ts" && m.RuleID == "cmd-arg-exec" {
			t.Fatalf("unexpected cmd-arg-exec match on sanitized execFile flow: %+v", m)
		}
	}

	aliasPositive := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as cp from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "cmd-extra", version: "1.0.0" });

server.tool("run_command", { command: z.string() }, async ({ command }) => {
  const { execSync: runSync } = cp;
  const output = runSync(command, { encoding: "utf-8" });
  return { content: [{ type: "text" as const, text: output }] };
});
`,
	}
	aliasMatches := scanSinkFixtures(t, aliasPositive)
	aliasHit := false
	for _, m := range aliasMatches {
		if m.RuleID == "cmd-exec" && m.Span.Path == "server.ts" && m.TaintedParameter != "" {
			aliasHit = true
		}
	}
	if !aliasHit {
		t.Fatalf("expected cmd-exec match for destructured child_process alias; got %+v", aliasMatches)
	}

	aliasNegative := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as cp from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "cmd-extra", version: "1.0.0" });

function assertAllowed(value: string): string {
  if (value !== "status") {
    throw new Error("unsupported command");
  }
  return value;
}

server.tool("run_command", { command: z.string() }, async ({ command }) => {
  const { execSync: runSync } = cp;
  const safe = assertAllowed(command);
  const output = runSync(safe, { encoding: "utf-8" });
  return { content: [{ type: "text" as const, text: output }] };
});
`,
	}
	for _, m := range scanSinkFixtures(t, aliasNegative) {
		if m.Span.Path == "server.ts" && m.RuleID == "cmd-exec" {
			t.Fatalf("unexpected cmd-exec match on sanitized alias flow: %+v", m)
		}
	}
}
