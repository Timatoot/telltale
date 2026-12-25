package typescript_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func tsSpan(t *testing.T, path, src, anchor, needle string) model.Location {
	t.Helper()
	base := strings.Index(src, anchor)
	if base < 0 {
		t.Fatalf("anchor %q not found", anchor)
	}
	off := strings.Index(src[base:], needle)
	if off < 0 {
		t.Fatalf("needle %q not found after %q", needle, anchor)
	}
	start := base + off
	end := start + len(needle)
	loc := func(idx int) (int, int) {
		line := 1 + strings.Count(src[:idx], "\n")
		col := idx - strings.LastIndex(src[:idx], "\n")
		return line, col
	}
	sl, sc := loc(start)
	el, ec := loc(end)
	return model.Location{Path: path, StartLine: sl, StartColumn: sc, EndLine: el, EndColumn: ec}
}

func extractTSWithMatches(t *testing.T, files map[string]string, matches []opengrep.SinkMatch) extract.Result {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), dir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = snap.Close() })
	res, err := extract.ExtractWithMatches(t.Context(), snap, matches)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestSourceInCallHermeticTypeScriptRebasingAndFailClosed(t *testing.T) {
	t.Parallel()
	const path = "server.ts"
	const src = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFileSync } from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "sic", version: "1.0.0" });

function formatPath(raw: string) {
  return "/tmp/" + raw;
}

server.tool("read_user", { name: z.string() }, async ({ name }) => {
  const full = formatPath(name);
  return { content: [{ type: "text" as const, text: readFileSync(full, "utf8") }] };
});

server.tool("read_literal", { name: z.string() }, async ({ name }) => {
  const full2 = formatPath("fixed.txt");
  return { content: [{ type: "text" as const, text: readFileSync(full2, "utf8") }] };
});
`
	helperParam := tsSpan(t, path, src, "function formatPath", "raw")
	userCall := tsSpan(t, path, src, `"read_user"`, "formatPath")
	userSink := tsSpan(t, path, src, `readFileSync(full, "utf8")`, "full")
	litCall := tsSpan(t, path, src, `"read_literal"`, "formatPath")
	litSink := tsSpan(t, path, src, `readFileSync(full2, "utf8")`, "full2")

	res := extractTSWithMatches(t, map[string]string{path: src}, []opengrep.SinkMatch{
		{
			RuleID:           "fs-read",
			Span:             userSink,
			TaintedParameter: "raw",
			TaintTrace:       []model.Location{helperParam},
			SourceCalls:      []model.Location{userCall},
		},
		{
			RuleID:           "fs-read",
			Span:             litSink,
			TaintedParameter: "raw",
			TaintTrace:       []model.Location{helperParam},
			SourceCalls:      []model.Location{litCall},
		},
	})
	if len(res.Tools) != 2 || len(res.ParseErrors) != 0 {
		t.Fatalf("tools=%+v parseErrors=%+v", res.Tools, res.ParseErrors)
	}
	if len(res.Matches) != 1 {
		t.Fatalf("expected exactly 1 rebased match (literal arg must fail closed), got %+v", res.Matches)
	}
	if res.Matches[0].ToolID != "ts:server.ts:read_user" || res.Matches[0].TaintedParameter != "name" {
		t.Fatalf("unexpected rebased match: %+v", res.Matches[0])
	}
}

func TestSourceInCallHermeticTypeScriptDestructuredAndRestFailClosed(t *testing.T) {
	t.Parallel()
	const path = "server.ts"
	const src = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFileSync } from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "sic2", version: "1.0.0" });

function pickPath({ target }: { target: string }) {
  return "/tmp/" + target;
}

function takeOne(x: string) {
  return "/tmp/" + x;
}

server.tool("destructured", { file: z.string() }, async (args) => {
  const full1 = pickPath({ target: args.file });
  return { content: [{ type: "text" as const, text: readFileSync(full1, "utf8") }] };
});

server.tool("spread_call", { parts: z.array(z.string()) }, async (args) => {
  const full2 = takeOne(...args.parts);
  return { content: [{ type: "text" as const, text: readFileSync(full2, "utf8") }] };
});
`
	destructParam := tsSpan(t, path, src, "function pickPath", "target")
	destructCall := tsSpan(t, path, src, `"destructured"`, "pickPath")
	destructSink := tsSpan(t, path, src, `readFileSync(full1, "utf8")`, "full1")

	spreadParam := tsSpan(t, path, src, "function takeOne", "x")
	spreadCall := tsSpan(t, path, src, `"spread_call"`, "takeOne")
	spreadSink := tsSpan(t, path, src, `readFileSync(full2, "utf8")`, "full2")

	res := extractTSWithMatches(t, map[string]string{path: src}, []opengrep.SinkMatch{
		{
			RuleID:           "fs-read",
			Span:             destructSink,
			TaintedParameter: "target",
			TaintTrace:       []model.Location{destructParam},
			SourceCalls:      []model.Location{destructCall},
		},
		{
			RuleID:           "fs-read",
			Span:             spreadSink,
			TaintedParameter: "x",
			TaintTrace:       []model.Location{spreadParam},
			SourceCalls:      []model.Location{spreadCall},
		},
	})
	if len(res.Matches) != 1 {
		t.Fatalf("expected 1 match (destructured succeeds, spread call fails closed), got %+v", res.Matches)
	}
	if res.Matches[0].ToolID != "ts:server.ts:destructured" || res.Matches[0].TaintedParameter != "file" {
		t.Fatalf("unexpected destructured match: %+v", res.Matches[0])
	}
}
