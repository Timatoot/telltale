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

func TestRoutersFixture(t *testing.T) {
	const root = "../../../testdata/fixtures/ts_routers_handlers"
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

	mapDispatch := source("src/map-dispatch.ts")
	factoryTools := source("src/factory-tools.ts")
	categoriesApp := source("src/categories-app.ts")
	handlerLoopTools := source("src/handler-loop-tools.ts")
	escrowTools := source("src/escrow-tools.ts")

	matches := []opengrep.SinkMatch{
		{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "src/map-dispatch.ts", mapDispatch, `case "map_read_file"`, "args.path"),
			TaintedParameter: "path",
		},
		{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "src/factory-tools.ts", factoryTools, "return execSync(cmd);", "cmd"),
			TaintedParameter: "cmd",
		},
		{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "src/categories-app.ts", categoriesApp, `if (name === "cat_search_docs")`, "args.path"),
			TaintedParameter: "path",
		},
		{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "src/handler-loop-tools.ts", handlerLoopTools, "loop_exec: async", "args.cmd"),
			TaintedParameter: "cmd",
		},
		{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "src/escrow-tools.ts", escrowTools, "return readFileSync(path);", "path"),
			TaintedParameter: "path",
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
		"ts:src/categories-app.ts:cat_ping",
		"ts:src/categories-app.ts:cat_search_docs",
		"ts:src/escrow-app.ts:describe_escrow",
		"ts:src/escrow-app.ts:list_escrows",
		"ts:src/factory-loop.ts:factory_exec",
		"ts:src/factory-loop.ts:factory_safe",
		"ts:src/handler-loop.ts:loop_echo",
		"ts:src/handler-loop.ts:loop_exec",
		"ts:src/map-dispatch.ts:map_read_file",
		"ts:src/map-dispatch.ts:map_safe_echo",
	}
	slices.Sort(wantIDs)
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("tools = %v, want %v", gotIDs, wantIDs)
	}

	byID := make(map[string]model.ToolFact, len(result.Tools))
	for _, tool := range result.Tools {
		byID[tool.ToolID] = tool
	}

	// Pattern 1: allTools.map(...) projection, guarded switch and delegated dispatch.
	mapRead := byID["ts:src/map-dispatch.ts:map_read_file"]
	if mapRead.DeclaredDescription == nil || *mapRead.DeclaredDescription != "Read a file" ||
		len(mapRead.Parameters) != 1 || mapRead.Parameters[0].Name != "path" ||
		mapRead.Parameters[0].Description == nil || *mapRead.Parameters[0].Description != "Path to read" {
		t.Fatalf("map_read_file = %+v", mapRead)
	}
	mapEcho := byID["ts:src/map-dispatch.ts:map_safe_echo"]
	if mapEcho.DeclaredDescription == nil || *mapEcho.DeclaredDescription != "Echo text" ||
		len(mapEcho.Parameters) != 1 || mapEcho.Parameters[0].Name != "text" {
		t.Fatalf("map_safe_echo = %+v", mapEcho)
	}

	// Pattern 2: buildTools(cat) factory array unrolled through wrap(t.run).
	factoryExec := byID["ts:src/factory-loop.ts:factory_exec"]
	if factoryExec.DeclaredDescription == nil || *factoryExec.DeclaredDescription != "Run a diagnostic command" ||
		factoryExec.DeclaredTitle == nil || *factoryExec.DeclaredTitle != "Factory Exec" ||
		len(factoryExec.Parameters) != 1 || factoryExec.Parameters[0].Name != "cmd" ||
		factoryExec.Parameters[0].Description == nil || *factoryExec.Parameters[0].Description != "Command" ||
		factoryExec.Annotations.Title == nil || *factoryExec.Annotations.Title != "Factory Exec" ||
		factoryExec.Annotations.ReadOnlyHint == nil || *factoryExec.Annotations.ReadOnlyHint ||
		factoryExec.Annotations.DestructiveHint == nil || !*factoryExec.Annotations.DestructiveHint ||
		factoryExec.SourceLocation == nil || factoryExec.SourceLocation.Path != "src/factory-tools.ts" {
		t.Fatalf("factory_exec = %+v", factoryExec)
	}
	factorySafe := byID["ts:src/factory-loop.ts:factory_safe"]
	if factorySafe.DeclaredDescription == nil || *factorySafe.DeclaredDescription != "Format a label" ||
		factorySafe.Annotations.ReadOnlyHint == nil || !*factorySafe.Annotations.ReadOnlyHint {
		t.Fatalf("factory_safe = %+v", factorySafe)
	}

	// Pattern 3: Object.freeze descriptors flattened from toolCategories via raw string handlers.
	docs := byID["ts:src/categories-app.ts:cat_search_docs"]
	if docs.DeclaredDescription == nil || *docs.DeclaredDescription != "Search documentation" ||
		len(docs.Parameters) != 1 || docs.Parameters[0].Name != "path" ||
		docs.SourceLocation == nil || docs.SourceLocation.Path != "src/categories-app.ts" {
		t.Fatalf("cat_search_docs = %+v", docs)
	}
	catPing := byID["ts:src/categories-app.ts:cat_ping"]
	if catPing.DeclaredDescription == nil || *catPing.DeclaredDescription != "Ping category" ||
		len(catPing.Parameters) != 1 || catPing.Parameters[0].Name != "note" {
		t.Fatalf("cat_ping = %+v", catPing)
	}

	// Pattern 4: HANDLERS[tool.name] indexed lookup tables and forwarding arrow loop.
	loopExec := byID["ts:src/handler-loop.ts:loop_exec"]
	if loopExec.DeclaredDescription == nil || *loopExec.DeclaredDescription != "Run shell command" ||
		loopExec.DeclaredTitle == nil || *loopExec.DeclaredTitle != "Loop Exec" ||
		len(loopExec.Parameters) != 1 || loopExec.Parameters[0].Name != "cmd" ||
		loopExec.Parameters[0].Description == nil || *loopExec.Parameters[0].Description != "Command" ||
		loopExec.SourceLocation == nil || loopExec.SourceLocation.Path != "src/handler-loop-tools.ts" {
		t.Fatalf("loop_exec = %+v", loopExec)
	}
	loopEcho := byID["ts:src/handler-loop.ts:loop_echo"]
	if loopEcho.DeclaredDescription == nil || *loopEcho.DeclaredDescription != "Echo text" ||
		len(loopEcho.Parameters) != 1 || loopEcho.Parameters[0].Name != "text" {
		t.Fatalf("loop_echo = %+v", loopEcho)
	}

	// Pattern 5: cross-file makeReadHandlers().foo return-object member resolution.
	listEscrows := byID["ts:src/escrow-app.ts:list_escrows"]
	if listEscrows.SourceLocation == nil || listEscrows.SourceLocation.Path != "src/escrow-tools.ts" ||
		listEscrows.SourceLocation.StartLine != lineOf(t, escrowTools, "list_escrows: async") {
		t.Fatalf("list_escrows = %+v", listEscrows)
	}
	describeEscrow := byID["ts:src/escrow-app.ts:describe_escrow"]
	if describeEscrow.SourceLocation == nil || describeEscrow.SourceLocation.Path != "src/escrow-tools.ts" ||
		describeEscrow.SourceLocation.StartLine != lineOf(t, escrowTools, "describe_escrow: async") {
		t.Fatalf("describe_escrow = %+v", describeEscrow)
	}

	wantMatches := map[string]struct {
		rule  string
		param string
	}{
		"ts:src/categories-app.ts:cat_search_docs": {rule: "fs-read", param: "path"},
		"ts:src/escrow-app.ts:list_escrows":        {rule: "fs-read", param: "path"},
		"ts:src/factory-loop.ts:factory_exec":      {rule: "cmd-exec", param: "cmd"},
		"ts:src/handler-loop.ts:loop_exec":         {rule: "cmd-exec", param: "cmd"},
		"ts:src/map-dispatch.ts:map_read_file":     {rule: "fs-read", param: "path"},
	}
	if len(result.Matches) != len(wantMatches) {
		t.Fatalf("matches = %+v", result.Matches)
	}
	seenTools := make(map[string]bool, len(result.Matches))
	for _, match := range result.Matches {
		want, ok := wantMatches[match.ToolID]
		if !ok || seenTools[match.ToolID] || match.RuleID != want.rule || match.TaintedParameter != want.param {
			t.Fatalf("unexpected match: %+v", match)
		}
		seenTools[match.ToolID] = true
		tool := byID[match.ToolID]
		if match.HandlerSpan != *tool.SourceLocation {
			t.Fatalf("match HandlerSpan = %+v, want %+v", match.HandlerSpan, *tool.SourceLocation)
		}
	}

	findings := rules.EvaluateSurfaces(result.Tools, result.Resources, result.Matches, false).Findings
	gotFindings := make(map[string]int, len(findings))
	for _, finding := range findings {
		gotFindings[finding.ID]++
		if finding.Origin != model.OriginStatic || finding.StaticStatus != model.Suspected {
			t.Fatalf("unexpected finding: %+v", finding)
		}
	}
	if gotFindings["FS-PATH-TRAVERSAL"] != 3 || gotFindings["CMD-INJECTION"] != 2 || len(findings) != 5 {
		t.Fatalf("findings = %+v", findings)
	}
}
