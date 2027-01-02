package facts

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestResourceIDsNewKeySelectionBoundaries(t *testing.T) {
	var ids ResourceIDs
	empty := ""
	validName := "docs"

	// Valid name with no URI uses the name as identity.
	r := ids.New(model.LangPython, "server.py", &validName, nil, nil, false)
	if r.ResourceID != "res:py:server.py:docs" || r.Name != "docs" || r.URITemplate != "" {
		t.Fatalf("name-keyed resource = %+v", r)
	}

	// A present but empty URI suppresses both name and URI identity.
	r = ids.New(model.LangPython, "server.py", &validName, &empty, nil, false)
	if r.ResourceID != "res:py:server.py:?1" {
		t.Fatalf("empty-uri resource = %+v", r)
	}
}

func TestResourceBranchesLookupBudgetBoundary(t *testing.T) {
	loc := &model.Location{Path: "a.py", StartLine: 1}
	var b ResourceBranches
	b.Add("db://", true, loc)
	remaining := 1 + len("db://") // max(1 + min(prefix, uri)) for uri "db://"
	if got := b.Lookup("db://", &remaining); got != loc || remaining != 0 {
		t.Fatalf("zero-boundary lookup = %+v remaining=%d", got, remaining)
	}
}

func TestResultMergeEdges(t *testing.T) {
	var scope Result
	scope.Merge(Result{OAuthScopeDetected: true})
	scope.Merge(Result{})
	if !scope.OAuthScopeDetected {
		t.Fatal("OAuthScopeDetected lost when later part is false")
	}
	var scope2 Result
	scope2.Merge(Result{})
	scope2.Merge(Result{OAuthScopeDetected: true})
	if !scope2.OAuthScopeDetected {
		t.Fatal("OAuthScopeDetected not merged from later part")
	}

	var empty Result
	empty.Merge(Result{})
	if empty.EnrichedCallees != nil {
		t.Fatalf("empty EnrichedCallees should stay nil: %#v", empty.EnrichedCallees)
	}
	key := SinkKey{RuleID: "fs-read"}
	key2 := SinkKey{RuleID: "cmd-exec"}
	empty.Merge(Result{EnrichedCallees: map[SinkKey]string{key: "open"}})
	if len(empty.EnrichedCallees) != 1 || empty.EnrichedCallees[key] != "open" {
		t.Fatalf("merged EnrichedCallees = %+v", empty.EnrichedCallees)
	}
	empty.Merge(Result{EnrichedCallees: map[SinkKey]string{key2: "exec"}})
	if len(empty.EnrichedCallees) != 2 || empty.EnrichedCallees[key2] != "exec" {
		t.Fatalf("appended EnrichedCallees = %+v", empty.EnrichedCallees)
	}
}

func TestSortChainFactsNilPointersAndUnsortedInputs(t *testing.T) {
	// Nil pointer arguments are valid no-ops.
	SortChainFacts(nil, nil, nil)

	writes := []StateWrite{
		{ToolID: "py:b.py:z", SymbolID: "b.py:STATE", SourceParam: "p"},
		{ToolID: "py:a.py:a", SymbolID: "a.py:STATE", SourceParam: "p"},
	}
	reads := []StateReadToSink{
		{ToolID: "py:b.py:z", SymbolID: "b.py:STATE", SinkRuleID: "fs-read"},
		{ToolID: "py:a.py:a", SymbolID: "a.py:STATE", SinkRuleID: "fs-read"},
	}
	caps := []ToolCapabilitySummary{
		{ToolID: "py:b.py:z", ReadsPrivateData: true},
		{ToolID: "py:a.py:a", WritesWorkspaceFile: true},
	}
	SortChainFacts(&writes, &reads, &caps)
	if !slices.Equal([]string{writes[0].ToolID, writes[1].ToolID}, []string{"py:a.py:a", "py:b.py:z"}) {
		t.Fatalf("sorted writes = %+v", writes)
	}
	if !slices.Equal([]string{reads[0].ToolID, reads[1].ToolID}, []string{"py:a.py:a", "py:b.py:z"}) {
		t.Fatalf("sorted reads = %+v", reads)
	}
	if !slices.Equal([]string{caps[0].ToolID, caps[1].ToolID}, []string{"py:a.py:a", "py:b.py:z"}) {
		t.Fatalf("sorted caps = %+v", caps)
	}
}
