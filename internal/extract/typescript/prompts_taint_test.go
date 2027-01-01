package typescript_test

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestTSPromptHandlerTaintAttribution(t *testing.T) {
	const file = "app.ts"
	src := setup + `import { z } from "zod";
import { readFileSync } from "node:fs";
s.registerPrompt("lookup", { argsSchema: { path: z.string() } }, async ({ path }) => {
  return helper(path);
});
s.prompt("direct", "desc", { path: z.string() }, async (args) => readFileSync(args.path));
s.registerPrompt(
  "filtered",
  { argsSchema: { path: z.string() } },
  async ({ other }) => {
    return readFileSync(other);
  },
);
function helper(value: string) {
  return readFileSync(value);
}
function unused(unusedOther: string) {
  return readFileSync(unusedOther);
}
`
	lookupSink := sourceSpan(t, file, src, "return readFileSync(value);", "value")
	lookupParam := sourceSpan(t, file, src, "function helper(value: string)", "value: string")
	directSink := sourceSpan(t, file, src, "readFileSync(args.path)", "args.path")
	directParam := sourceSpan(t, file, src, "async (args) => readFileSync", "args")
	filteredSink := sourceSpan(t, file, src, "return readFileSync(other);", "other")
	filteredParam := sourceSpan(t, file, src, "async ({ other })", "{ other }")
	unusedSink := sourceSpan(t, file, src, "return readFileSync(unusedOther);", "unusedOther")
	unusedParam := sourceSpan(t, file, src, "function unused(unusedOther: string)", "unusedOther: string")

	r := scan(t, map[string]string{file: src},
		opengrep.SinkMatch{RuleID: "fs-read", Span: lookupSink, TaintedParameter: "path", TaintTrace: []model.Location{lookupParam}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: directSink, TaintedParameter: "args", TaintTrace: []model.Location{directParam}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: filteredSink, TaintedParameter: "other", TaintTrace: []model.Location{filteredParam}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: unusedSink, TaintedParameter: "other", TaintTrace: []model.Location{unusedParam}},
	)
	clean(t, r)
	if len(r.Prompts) != 3 {
		t.Fatalf("prompts = %+v", r.Prompts)
	}
	byID := map[string]model.PromptFact{}
	for _, p := range r.Prompts {
		byID[p.PromptID] = p
	}
	if len(r.Matches) != 2 {
		t.Fatalf("matches = %+v", r.Matches)
	}
	for _, m := range r.Matches {
		p, ok := byID[m.SurfaceID]
		if !ok || m.ToolID != "" || m.HandlerSpan != *p.SourceLocation || m.RuleID != "fs-read" {
			t.Fatalf("unexpected match %+v", m)
		}
		switch m.SurfaceID {
		case "prompt:ts:app.ts:lookup":
			want := []string{"lookup(path)", "app.ts:helper(value)", "node:fs.readFileSync"}
			if m.Span != lookupSink || m.TaintedParameter != "path" || !slices.Equal(m.CallChain, want) {
				t.Fatalf("lookup match = %+v, want chain %v", m, want)
			}
		case "prompt:ts:app.ts:direct":
			if m.Span != directSink || m.TaintedParameter != "path" || len(m.CallChain) != 0 {
				t.Fatalf("direct match = %+v", m)
			}
		default:
			t.Fatalf("unexpected prompt match %+v", m)
		}
	}
}

func TestTSLowLevelPromptHandlerTaintValidation(t *testing.T) {
	const file = "low.ts"
	src := lowSetup + `s.setRequestHandler(types.ListPromptsRequestSchema, () => ({ prompts: [
  { name: "read", arguments: [{ name: "path", required: true }] },
  { name: "other", arguments: [{ name: "topic", required: true }] },
  { name: "filtered", arguments: [] },
] }));
s.setRequestHandler(types.GetPromptRequestSchema, req => {
  if (req.params.name === "read") return helper(req.params.arguments.path);
  if (req.params.name === "other") return helper(req.params.arguments.topic);
  if (req.params.name === "filtered") return helper(req.params.arguments.secret);
});
function helper(value: string) {
  return read(value);
}
`
	sink := sourceSpan(t, file, src, "return read(value);", "value")
	param := sourceSpan(t, file, src, "function helper(value: string)", "value: string")
	r := scan(t, map[string]string{file: src}, opengrep.SinkMatch{RuleID: "fs-read", Span: sink, TaintedParameter: "value", TaintTrace: []model.Location{param}})
	clean(t, r)
	if len(r.Prompts) != 3 {
		t.Fatalf("prompts = %+v", r.Prompts)
	}
	want := map[string]string{
		"prompt:ts:low.ts:read":  "path",
		"prompt:ts:low.ts:other": "topic",
	}
	if len(r.Matches) != len(want) {
		t.Fatalf("matches = %+v, want %v", r.Matches, want)
	}
	for _, m := range r.Matches {
		if m.ToolID != "" || want[m.SurfaceID] != m.TaintedParameter || m.Span != sink {
			t.Fatalf("unexpected match %+v", m)
		}
		delete(want, m.SurfaceID)
	}
	if len(want) != 0 {
		t.Fatalf("missing matches for %v", want)
	}
}

func TestNestJSPromptHandlerTaintAttribution(t *testing.T) {
	const file = "prompt.controller.ts"
	src := `import { McpController, Prompt, Payload } from "@rekog/mcp-nest";
import { readFileSync } from "node:fs";
@McpController()
export class PromptCtrl {
  @Prompt({ name: "summary", description: "Summary prompt" })
  async summary(@Payload() args: { path: string }) {
    return readFileSync(args.path);
  }
}
`
	sink := sourceSpan(t, file, src, "readFileSync(args.path)", "args.path")
	param := sourceSpan(t, file, src, "async summary(@Payload()", "args")
	r := scan(t, map[string]string{file: src}, opengrep.SinkMatch{RuleID: "fs-read", Span: sink, TaintedParameter: "args", TaintTrace: []model.Location{param}})
	clean(t, r)
	if len(r.Prompts) != 1 || len(r.Matches) != 1 {
		t.Fatalf("prompts=%+v matches=%+v", r.Prompts, r.Matches)
	}
	p := r.Prompts[0]
	m := r.Matches[0]
	if p.Name != "summary" || m.SurfaceID != p.PromptID || m.ToolID != "" || m.TaintedParameter != "path" ||
		m.Span != sink || m.HandlerSpan != *p.SourceLocation || m.RuleID != "fs-read" {
		t.Fatalf("prompt=%+v match=%+v", p, m)
	}
}
