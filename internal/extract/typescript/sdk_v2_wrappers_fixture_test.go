package typescript_test

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestSDKWrappersFixture(t *testing.T) {
	const root = "../../../testdata/fixtures/ts_sdk_v2_wrappers"
	snap, err := ingest.CreateSnapshot(t.Context(), root, t.TempDir())
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})

	source := func(name string) string {
		t.Helper()
		data, err := snap.Root().ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(data)
	}
	vendored := source("src/vendored-app.ts")
	matches := []opengrep.SinkMatch{
		{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "src/vendored-app.ts", vendored, "return execSync(command)", "command"),
			TaintedParameter: "command",
		},
	}

	result, err := extract.ExtractWithMatches(t.Context(), snap, matches)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if len(result.ParseErrors) != 0 || len(result.UnresolvedDescriptions) != 0 || len(result.UnresolvedRegistrations) != 0 {
		t.Fatalf("unexpected extraction gaps: parse=%+v reg=%+v desc=%+v",
			result.ParseErrors, result.UnresolvedRegistrations, result.UnresolvedDescriptions)
	}

	gotIDs := make([]string, 0, len(result.Tools))
	for _, tool := range result.Tools {
		gotIDs = append(gotIDs, tool.ToolID)
	}
	slices.Sort(gotIDs)
	wantIDs := []string{
		"ts:src/app.ts:handler_ping",
		"ts:src/app.ts:inline_status",
		"ts:src/app.ts:sdkwrap_guide",
		"ts:src/blog-tools.ts:account_get",
		"ts:src/blog-tools.ts:search_posts",
		"ts:src/integration-tools.ts:int_one",
		"ts:src/integration-tools.ts:int_three",
		"ts:src/integration-tools.ts:int_two",
		"ts:src/schema-tools.ts:agent_run",
		"ts:src/vendored-app.ts:vendored_echo",
		"ts:src/vendored-app.ts:vendored_exec",
		"ts:src/vendored-app.ts:vendored_registered",
		"ts:src/vendored-app.ts:vendored_simple",
		"ts:src/vendored-app.ts:vendored_write",
		"ts:src/web-tools.ts:crawling_sdk",
		"ts:src/web-tools.ts:web_fetch_sdk",
	}
	slices.Sort(wantIDs)
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("tools = %v, want %v", gotIDs, wantIDs)
	}

	byID := make(map[string]model.ToolFact, len(result.Tools))
	for _, tool := range result.Tools {
		byID[tool.ToolID] = tool
	}
	params := func(id string) map[string]model.Parameter {
		t.Helper()
		out := make(map[string]model.Parameter, len(byID[id].Parameters))
		for _, p := range byID[id].Parameters {
			if byID[id].ParametersIncomplete {
				t.Fatalf("%s parameters unexpectedly incomplete: %+v", id, byID[id])
			}
			out[p.Name] = p
		}
		return out
	}

	search := byID["ts:src/blog-tools.ts:search_posts"]
	if search.DeclaredDescription == nil || *search.DeclaredDescription != "Search posts" ||
		search.Annotations.Title == nil || *search.Annotations.Title != "Search" ||
		search.Annotations.ReadOnlyHint == nil || !*search.Annotations.ReadOnlyHint ||
		search.Annotations.IdempotentHint == nil || !*search.Annotations.IdempotentHint {
		t.Fatalf("search_posts metadata = %+v", search)
	}
	searchParams := params(search.ToolID)
	if len(searchParams) != 1 || searchParams["query"].DeclaredType != "string" ||
		searchParams["query"].Description == nil || *searchParams["query"].Description != "Lenient string" {
		t.Fatalf("search_posts params = %+v", search.Parameters)
	}

	accountParams := params("ts:src/blog-tools.ts:account_get")
	if len(accountParams) != 1 || accountParams["id"].DeclaredType != "string" ||
		accountParams["id"].Description == nil || *accountParams["id"].Description != "Account ID" {
		t.Fatalf("account_get params = %+v", byID["ts:src/blog-tools.ts:account_get"].Parameters)
	}

	agentParams := params("ts:src/schema-tools.ts:agent_run")
	if len(agentParams) != 3 ||
		agentParams["runId"].DeclaredType != "string" || agentParams["runId"].Description == nil || *agentParams["runId"].Description != "Run" ||
		agentParams["label"].DeclaredType != "string" || agentParams["label"].Description == nil || *agentParams["label"].Description != "Lenient string" ||
		agentParams["limit"].DeclaredType != "number" || agentParams["limit"].Description == nil || *agentParams["limit"].Description != "Limit" {
		t.Fatalf("agent_run params = %+v", byID["ts:src/schema-tools.ts:agent_run"].Parameters)
	}

	for _, id := range []string{"ts:src/web-tools.ts:web_fetch_sdk", "ts:src/web-tools.ts:crawling_sdk"} {
		toolParams := params(id)
		if len(toolParams) != 1 || toolParams["url"].DeclaredType != "string" ||
			toolParams["url"].Description == nil || *toolParams["url"].Description != "URL to inspect" {
			t.Fatalf("%s params = %+v", id, byID[id].Parameters)
		}
	}

	if inline := byID["ts:src/app.ts:inline_status"]; inline.DeclaredDescription == nil || *inline.DeclaredDescription != "Inline status" {
		t.Fatalf("inline_status metadata = %+v", inline)
	}
	if pingParams := params("ts:src/app.ts:handler_ping"); len(pingParams) != 1 || pingParams["value"].DeclaredType != "string" ||
		pingParams["value"].Description == nil || *pingParams["value"].Description != "Lenient string" {
		t.Fatalf("handler_ping params = %+v", byID["ts:src/app.ts:handler_ping"].Parameters)
	}

	guide := byID["ts:src/app.ts:sdkwrap_guide"]
	if guide.DeclaredDescription == nil || *guide.DeclaredDescription != "Guide for SDK wrappers" {
		t.Fatalf("sdkwrap_guide metadata = %+v", guide)
	}

	var uris []string
	for _, res := range result.Resources {
		uris = append(uris, res.URITemplate)
	}
	slices.Sort(uris)
	if !slices.Equal(uris, []string{"sdkwrap://direct", "sdkwrap://guide"}) {
		t.Fatalf("resource URIs = %v", uris)
	}

	for _, id := range []string{"ts:src/vendored-app.ts:vendored_echo", "ts:src/vendored-app.ts:vendored_registered"} {
		tool := byID[id]
		if tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint ||
			tool.Annotations.IdempotentHint == nil || !*tool.Annotations.IdempotentHint {
			t.Fatalf("%s annotations = %+v", id, tool.Annotations)
		}
	}
	for _, id := range []string{"ts:src/vendored-app.ts:vendored_write", "ts:src/vendored-app.ts:vendored_exec"} {
		tool := byID[id]
		if tool.Annotations.ReadOnlyHint == nil || *tool.Annotations.ReadOnlyHint ||
			tool.Annotations.DestructiveHint == nil || !*tool.Annotations.DestructiveHint ||
			tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint ||
			tool.Annotations.IdempotentHint == nil || *tool.Annotations.IdempotentHint {
			t.Fatalf("%s annotations = %+v", id, tool.Annotations)
		}
	}
	execParams := params("ts:src/vendored-app.ts:vendored_exec")
	if len(execParams) != 1 || execParams["command"].DeclaredType != "string" ||
		execParams["command"].Description == nil || *execParams["command"].Description != "Command to run" {
		t.Fatalf("vendored_exec params = %+v", byID["ts:src/vendored-app.ts:vendored_exec"].Parameters)
	}

	if len(result.Matches) != 1 {
		t.Fatalf("attributed matches = %+v", result.Matches)
	}
	match := result.Matches[0]
	if match.RuleID != "cmd-exec" || match.TaintedParameter != "command" ||
		match.ToolID != "ts:src/vendored-app.ts:vendored_exec" {
		t.Fatalf("unexpected match: %+v", match)
	}

	findings := rules.EvaluateSurfaces(result.Tools, result.Resources, result.Matches, false).Findings
	if len(findings) != 1 {
		t.Fatalf("static findings = %+v", findings)
	}
	finding := findings[0]
	if finding.ID != "CMD-INJECTION" || finding.ToolID != match.ToolID ||
		finding.Origin != model.OriginStatic || finding.StaticStatus != model.Suspected ||
		finding.Severity != model.High || finding.Location == nil || finding.Location.Path != "src/vendored-app.ts" {
		t.Fatalf("unexpected finding: %+v", finding)
	}

	for _, indicator := range result.MCPIndicators {
		if indicator.Registration.Reason == "manual_jsonrpc_mcp_dispatch" {
			t.Fatalf("vendored SDK fixture emitted manual_jsonrpc_mcp_dispatch: %+v", indicator)
		}
	}
}
