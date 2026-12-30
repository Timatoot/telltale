package python

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestPySDKv2DiscoveryFixture(t *testing.T) {
	const root = "../../../testdata/fixtures/py_sdk_v2_discovery"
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
	matches := []opengrep.SinkMatch{
		{RuleID: "fs-read", TaintedParameter: "path", Span: pySpan(t, "mainbook.py", source("mainbook.py"), "open(path).read()", "open(path)")},
		{RuleID: "fs-read", TaintedParameter: "key", Span: pySpan(t, "jira.py", source("jira.py"), "open(key).read()", "open(key)")},
		{RuleID: "fs-read", TaintedParameter: "action", Span: pySpan(t, "tools/app.py", source("tools/app.py"), "open(action).read()", "open(action)")},
		{RuleID: "fs-write-taint", TaintedParameter: "name", Span: pySpan(t, "easy_deploy.py", source("easy_deploy.py"), `open(name, "w")`, "name")},
		{RuleID: "fs-read", TaintedParameter: "path", Span: pySpan(t, "nauro.py", source("nauro.py"), "open(path).read()", "open(path)")},
		{RuleID: "fs-read", TaintedParameter: "path", Span: pySpan(t, "reads.py", source("reads.py"), "open(path).read()", "open(path)")},
	}

	result, err := ExtractWithMatches(t.Context(), snap, matches)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
		t.Fatalf("unexpected extraction gaps: parse=%+v reg=%+v desc=%+v",
			result.ParseErrors, result.UnresolvedRegistrations, result.UnresolvedDescriptions)
	}

	gotIDs := toolIDs(result.Tools)
	slices.Sort(gotIDs)
	wantIDs := []string{
		"py:confluence.py:confluence_create_page",
		"py:easy_deploy.py:create_project",
		"py:easy_deploy.py:list_projects",
		"py:jira.py:jira_get_issue",
		"py:mainbook.py:echo_note",
		"py:mainbook.py:ping_server",
		"py:mainbook.py:read_context",
		"py:mainbook.py:write_note",
		"py:nauro.py:get_context",
		"py:nauro.py:get_ping",
		"py:reads.py:get_context",
		"py:reads.py:get_decision",
		"py:tools/app.py:App",
		"py:tools/shell.py:Shell",
	}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("tools = %v, want %v", gotIDs, wantIDs)
	}

	byID := make(map[string]model.ToolFact, len(result.Tools))
	for _, tool := range result.Tools {
		byID[tool.ToolID] = tool
	}

	checkHints := func(id, title string, readOnly, destructive, openWorld bool) {
		t.Helper()
		tool := byID[id]
		if derefStr(tool.Annotations.Title) != title ||
			tool.DeclaredTitle == nil || *tool.DeclaredTitle != title ||
			tool.Annotations.ReadOnlyHint == nil || *tool.Annotations.ReadOnlyHint != readOnly ||
			tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint != destructive ||
			tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint != openWorld {
			t.Fatalf("%s annotations = %+v title=%v declared_title=%v", id, tool.Annotations, derefStr(tool.Annotations.Title), derefStr(tool.DeclaredTitle))
		}
	}
	for _, id := range []string{"py:mainbook.py:read_context", "py:mainbook.py:ping_server"} {
		tool := byID[id]
		if tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint ||
			tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint ||
			tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
			t.Fatalf("%s snake_case annotations = %+v", id, tool.Annotations)
		}
	}
	checkHints("py:easy_deploy.py:list_projects", "List projects", true, false, false)
	checkHints("py:easy_deploy.py:create_project", "Create", false, true, false)
	for _, id := range []string{"py:nauro.py:get_context", "py:nauro.py:get_ping"} {
		tool := byID[id]
		if derefStr(tool.DeclaredTitle) != "Local context" ||
			derefStr(tool.DeclaredDescription) != "Read local context data." ||
			tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint ||
			tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint ||
			tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
			t.Fatalf("%s kwargs helper metadata = %+v desc=%v title=%v", id, tool.Annotations, derefStr(tool.DeclaredDescription), derefStr(tool.DeclaredTitle))
		}
	}
	for id, wantPath := range map[string]string{
		"py:jira.py:jira_get_issue":               "jira.py",
		"py:confluence.py:confluence_create_page": "confluence.py",
		"py:tools/app.py:App":                     "tools/app.py",
		"py:tools/shell.py:Shell":                 "tools/shell.py",
	} {
		tool := byID[id]
		if tool.SourceLocation == nil || tool.SourceLocation.Path != wantPath {
			t.Fatalf("%s source location = %+v, want %s", id, tool.SourceLocation, wantPath)
		}
	}
	for _, id := range []string{"py:jira.py:jira_get_issue", "py:confluence.py:confluence_create_page"} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("mounted tool %s missing: %v", id, gotIDs)
		}
	}

	gotMatches := make(map[string]opengrep.SinkMatch, len(result.Matches))
	for _, match := range result.Matches {
		gotMatches[match.ToolID] = match
	}
	if len(gotMatches) != len(matches) {
		t.Fatalf("attributed matches = %+v", result.Matches)
	}
	for toolID, want := range map[string]struct{ rule, param string }{
		"py:mainbook.py:read_context":      {"fs-read", "path"},
		"py:jira.py:jira_get_issue":        {"fs-read", "key"},
		"py:tools/app.py:App":              {"fs-read", "action"},
		"py:easy_deploy.py:create_project": {"fs-write-taint", "name"},
		"py:nauro.py:get_context":          {"fs-read", "path"},
		"py:reads.py:get_context":          {"fs-read", "path"},
	} {
		match, ok := gotMatches[toolID]
		if !ok || match.RuleID != want.rule || match.TaintedParameter != want.param {
			t.Fatalf("match for %s = %+v, want %s %s", toolID, match, want.rule, want.param)
		}
	}
	for _, benign := range []string{
		"py:mainbook.py:ping_server",
		"py:mainbook.py:write_note",
		"py:mainbook.py:echo_note",
		"py:confluence.py:confluence_create_page",
		"py:tools/shell.py:Shell",
		"py:easy_deploy.py:list_projects",
		"py:nauro.py:get_ping",
		"py:reads.py:get_decision",
	} {
		if _, ok := gotMatches[benign]; ok {
			t.Fatalf("benign tool %s received sink match: %+v", benign, gotMatches[benign])
		}
	}
	for _, indicator := range result.MCPIndicators {
		if indicator.Registration.Path == "main.py" && indicator.Registration.Reason == facts.MCPNoTools {
			t.Fatalf("root composition triggered %s: %+v", facts.MCPNoTools, indicator)
		}
	}
}
