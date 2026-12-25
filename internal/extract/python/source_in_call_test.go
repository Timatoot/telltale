package python

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestSourceInCallHermeticRebasingAndFailClosed(t *testing.T) {
	t.Parallel()
	const path = "server.py"
	const src = `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("source-in-call")


def build_path(raw: str) -> str:
    return f"/tmp/{raw}"


@mcp.tool()
def save_user(name: str) -> str:
    out = build_path(name)
    with open(out, "w") as handle:
        handle.write("x")
    return out


@mcp.tool()
def save_literal(name: str) -> str:
    out = build_path("fixed.txt")
    with open(out, "w") as handle2:
        handle2.write("x")
    return out
`
	snap, _ := snapshot(t, map[string]string{path: src})
	helperParam := pySpan(t, path, src, "def build_path", "raw")
	userCall := pySpan(t, path, src, "out = build_path(name)", "build_path")
	userSink := pySpan(t, path, src, "with open(out, \"w\") as handle:", "out")
	litCall := pySpan(t, path, src, "out = build_path(\"fixed.txt\")", "build_path")
	litSink := pySpan(t, path, src, "with open(out, \"w\") as handle2:", "out")

	matches := []opengrep.SinkMatch{
		{
			RuleID:           "fs-write-taint",
			Span:             userSink,
			TaintedParameter: "raw",
			TaintTrace:       []model.Location{helperParam},
			SourceCalls:      []model.Location{userCall},
		},
		{
			RuleID:           "fs-write-taint",
			Span:             litSink,
			TaintedParameter: "raw",
			TaintTrace:       []model.Location{helperParam},
			SourceCalls:      []model.Location{litCall},
		},
	}

	res, err := ExtractWithMatches(t.Context(), snap, matches)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) != 2 || len(res.ParseErrors) != 0 {
		t.Fatalf("tools=%+v parseErrors=%+v", res.Tools, res.ParseErrors)
	}
	if len(res.Matches) != 1 {
		t.Fatalf("expected exactly 1 rebased match (literal helper arg must fail closed), got %+v", res.Matches)
	}
	got := res.Matches[0]
	if got.ToolID != "py:server.py:save_user" || got.TaintedParameter != "name" || got.Span != userSink {
		t.Fatalf("unexpected rebased match: %+v", got)
	}
}

func TestSourceInCallHermeticNestedAndKeywordAndSinkParam(t *testing.T) {
	t.Parallel()
	const path = "server.py"
	const src = `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("nested")


def inner(leaf: str) -> str:
    return leaf.strip()


def outer(mid: str) -> str:
    return inner(leaf=mid)


def write_sink(unused: str, target: str) -> None:
    with open(target, "w") as handle:
        handle.write("ok")


@mcp.tool()
def run_nested(user_path: str) -> str:
    dst = outer(user_path)
    with open(dst, "w") as handle2:
        handle2.write("ok")
    write_sink("fixed", user_path)
    return dst
`
	snap, _ := snapshot(t, map[string]string{path: src})
	leafParam := pySpan(t, path, src, "def inner", "leaf")
	outerCall := pySpan(t, path, src, "dst = outer(user_path)", "outer")
	innerCall := pySpan(t, path, src, "return inner(leaf=mid)", "inner")
	nestedSink := pySpan(t, path, src, "with open(dst, \"w\") as handle2:", "dst")
	userParam := pySpan(t, path, src, "def run_nested", "user_path")
	sinkCall := pySpan(t, path, src, "with open(target, \"w\") as handle:", "target")
	targetParam := pySpan(t, path, src, "def write_sink", "target")

	res, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
		{
			RuleID:           "fs-write-taint",
			Span:             nestedSink,
			TaintedParameter: "leaf",
			TaintTrace:       []model.Location{leafParam},
			SourceCalls:      []model.Location{outerCall, innerCall},
		},
		{
			RuleID:           "fs-write-taint",
			Span:             sinkCall,
			TaintedParameter: "user_path",
			TaintTrace:       []model.Location{userParam},
			SinkParams:       []model.Location{targetParam},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Matches) != 2 {
		t.Fatalf("expected 2 attributed matches (nested source_in_call + sink_in_call), got %+v", res.Matches)
	}
	for _, m := range res.Matches {
		if m.ToolID != "py:server.py:run_nested" || m.TaintedParameter != "user_path" {
			t.Fatalf("unexpected attribution: %+v", m)
		}
	}
}

func TestSourceInCallHermeticCycleAndVariadicFailClosed(t *testing.T) {
	t.Parallel()
	const path = "server.py"
	const src = `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("edge")


def variadic(*args) -> str:
    return args[0]


@mcp.tool()
def via_variadic(name: str) -> str:
    p = variadic(name)
    with open(p) as handle:
        return handle.read()
`
	snap, _ := snapshot(t, map[string]string{path: src})
	varParam := pySpan(t, path, src, "def variadic", "args")
	varCall := pySpan(t, path, src, "p = variadic(name)", "variadic")
	sinkSpan := pySpan(t, path, src, "with open(p) as handle:", "p")

	// Duplicate callsite simulates a cycle; variadic formal must fail closed.
	res, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
		{
			RuleID:           "fs-read",
			Span:             sinkSpan,
			TaintedParameter: "args",
			TaintTrace:       []model.Location{varParam},
			SourceCalls:      []model.Location{varCall, varCall},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Matches) != 0 {
		t.Fatalf("variadic/cyclic source_in_call must fail closed, got %+v", res.Matches)
	}
}
