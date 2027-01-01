package python

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestPromptHandlerTaintAttribution(t *testing.T) {
	src := server + `@app.prompt()
def direct(path: str):
    return open(path)

@app.prompt(name="relayed")
def prompt_helper(path: str):
    return render(path)

def render(value):
    return load(value)

def load(target):
    return open(target)

def unused(other):
    return open(other)
`
	directSpan := pySpan(t, "app.py", src, "return open(path)", "path")
	helperSpan := pySpan(t, "app.py", src, "return open(target)", "target")
	unusedSpan := pySpan(t, "app.py", src, "return open(other)", "other")
	snap, _ := snapshot(t, map[string]string{"app.py": src})
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
		{RuleID: "fs-read", TaintedParameter: "path", Span: directSpan},
		{RuleID: "fs-read", TaintedParameter: "target", Span: helperSpan},
		{RuleID: "fs-read", TaintedParameter: "other", Span: unusedSpan},
	})
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("result=%+v err=%v", r, err)
	}
	if len(r.Prompts) != 2 {
		t.Fatalf("prompts = %+v", r.Prompts)
	}
	bySurface := make(map[string]opengrep.SinkMatch, len(r.Matches))
	for _, m := range r.Matches {
		bySurface[m.SurfaceID] = m
	}
	if len(r.Matches) != 2 || len(bySurface) != 2 {
		t.Fatalf("matches = %+v", r.Matches)
	}
	for _, p := range r.Prompts {
		m, ok := bySurface[p.PromptID]
		if !ok || m.ToolID != "" || m.HandlerSpan != *p.SourceLocation || m.RuleID != "fs-read" {
			t.Fatalf("prompt %s match = %+v", p.PromptID, m)
		}
		switch p.PromptID {
		case "prompt:py:app.py:direct":
			if m.Span != directSpan || m.TaintedParameter != "path" || len(m.CallChain) != 0 {
				t.Fatalf("direct match = %+v", m)
			}
		case "prompt:py:app.py:relayed":
			want := []string{"prompt_helper(path)", "app.py:render(value)", "app.py:load(target)", "open"}
			if m.Span != helperSpan || m.TaintedParameter != "path" || !slices.Equal(m.CallChain, want) {
				t.Fatalf("relayed match = %+v, want chain %v", m, want)
			}
		default:
			t.Fatalf("unexpected prompt match: %+v", m)
		}
	}
}

func TestLowLevelPromptHandlerTaintValidation(t *testing.T) {
	src := lowServerImports + `from mcp.types import Prompt, PromptArgument

@srv.list_prompts()
def listing():
    return [
        Prompt(name="read", arguments=[PromptArgument(name="path", required=True)]),
        Prompt(name="other", arguments=[PromptArgument(name="topic", required=True)]),
        Prompt(name="inline", arguments=[PromptArgument(name="path", required=True)]),
        Prompt(name="filtered", arguments=[]),
    ]

@srv.get_prompt()
def get_prompt(name, arguments):
    if name == "read":
        return load(arguments["path"])
    elif name == "other":
        return load(arguments["topic"])
    elif name == "inline":
        return open(arguments["path"])
    elif name == "filtered":
        return load(arguments["secret"])

def load(value):
    return open(value)
`
	helperSink := pySpan(t, "app.py", src, "return open(value)", "value")
	inlineSink := pySpan(t, "app.py", src, `return open(arguments["path"])`, `arguments["path"]`)
	snap, _ := snapshot(t, map[string]string{"app.py": src})
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
		{RuleID: "fs-read", TaintedParameter: "value", Span: helperSink},
		{RuleID: "fs-read", TaintedParameter: "arguments", Span: inlineSink},
	})
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("result=%+v err=%v", r, err)
	}
	if len(r.Prompts) != 4 {
		t.Fatalf("prompts = %+v", r.Prompts)
	}
	want := map[string]struct {
		param string
		span  model.Location
	}{
		"prompt:py:app.py:read":   {"path", helperSink},
		"prompt:py:app.py:other":  {"topic", helperSink},
		"prompt:py:app.py:inline": {"path", inlineSink},
	}
	if len(r.Matches) != len(want) {
		t.Fatalf("matches = %+v, want %v", r.Matches, want)
	}
	for _, m := range r.Matches {
		w, ok := want[m.SurfaceID]
		if !ok || m.ToolID != "" || w.param != m.TaintedParameter || m.Span != w.span {
			t.Fatalf("unexpected match %+v", m)
		}
		delete(want, m.SurfaceID)
	}
	if len(want) != 0 {
		t.Fatalf("missing matches for %v", want)
	}
}
