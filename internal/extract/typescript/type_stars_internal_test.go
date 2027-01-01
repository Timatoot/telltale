package typescript

import (
	"testing"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestResolveTypeExportTypeStars(t *testing.T) {
	idx := moduleIndex{
		"types.ts": {
			typeExports: map[string]typeExport{"TypeStarServer": {ctor: constructor}},
		},
		"other.ts": {
			typeExports: map[string]typeExport{"TypeStarServer": {ctor: lowConstructor}},
		},
		"type_barrel.ts": {
			typeStars: []string{"types.ts"},
		},
		"dual_barrel.ts": {
			stars:     []string{"types.ts"},
			typeStars: []string{"types.ts"},
		},
		"ambig_barrel.ts": {
			typeStars: []string{"types.ts", "other.ts"},
		},
	}
	budget := 1000
	if got := resolveTypeExport(idx, importRef{file: "type_barrel.ts", name: "TypeStarServer"}, &budget); got != constructor {
		t.Fatalf("type_barrel.ts resolved %v, want %v", got, constructor)
	}
	if got := resolveTypeExport(idx, importRef{file: "dual_barrel.ts", name: "TypeStarServer"}, &budget); got != constructor {
		t.Fatalf("dual_barrel.ts resolved %v, want %v", got, constructor)
	}
	if got := resolveTypeExport(idx, importRef{file: "ambig_barrel.ts", name: "TypeStarServer"}, &budget); got != unknown {
		t.Fatalf("ambig_barrel.ts resolved %v, want unknown", got)
	}
}

func TestDeduplicateToolFactsCollapsedBeforeRep(t *testing.T) {
	decl := model.Location{Path: "app.ts", StartLine: 10, StartColumn: 1, EndLine: 10, EndColumn: 20}
	src := model.Location{Path: "app.ts", StartLine: 20, StartColumn: 1, EndLine: 25, EndColumn: 2}
	sink := model.Location{Path: "app.ts", StartLine: 22, StartColumn: 5, EndLine: 22, EndColumn: 18}

	res := facts.Result{
		Tools: []model.ToolFact{
			{
				ToolID:              "ts:app.ts:run#2",
				Name:                "run",
				DeclarationLocation: &decl,
				SourceLocation:      &src,
			},
			{
				ToolID:              "ts:app.ts:run",
				Name:                "run",
				DeclarationLocation: &decl,
				SourceLocation:      &src,
			},
		},
		Matches: []opengrep.SinkMatch{
			{
				RuleID:           "cmd-exec",
				Span:             sink,
				TaintedParameter: "cmd",
				ToolID:           "ts:app.ts:run#2",
				SurfaceID:        "ts:app.ts:run#2",
				HandlerSpan:      src,
			},
			{
				RuleID:           "cmd-exec",
				Span:             sink,
				TaintedParameter: "cmd",
				ToolID:           "ts:app.ts:run",
				SurfaceID:        "ts:app.ts:run",
				HandlerSpan:      src,
			},
		},
	}

	deduplicateToolFacts(&res)
	if len(res.Tools) != 1 || res.Tools[0].ToolID != "ts:app.ts:run" {
		t.Fatalf("expected single rep tool ts:app.ts:run, got %+v", res.Tools)
	}
	if len(res.Matches) != 1 || res.Matches[0].ToolID != "ts:app.ts:run" || res.Matches[0].SurfaceID != "ts:app.ts:run" {
		t.Fatalf("expected deduplicated single match on rep, got %+v", res.Matches)
	}
}
