package python

import (
	"testing"

	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestStdioServerParametersBinaryHint(t *testing.T) {
	const src = `import mcp
from mcp import StdioServerParameters
from mcp import StdioServerParameters as ServerParams
from mcp.server.fastmcp import FastMCP

app = FastMCP("local")


@app.tool()
def launch(ref: str):
    StdioServerParameters(command="git", args=["show", ref])
    StdioServerParameters(command="/usr/bin/curl", args=["--upload-file", ref])
    command = "git"
    StdioServerParameters(command=command, args=["show", ref])
    mcp.StdioServerParameters(command="git", args=["show", ref])
    ServerParams(command="git", args=["show", ref])
    StdioServerParameters(command="mcp-server", args=["--stdio", ref])
`
	snap, _ := snapshot(t, map[string]string{"server.py": src})
	hits := []opengrep.SinkMatch{
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `command="git"`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `command="/usr/bin/curl"`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `command=command`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `mcp.StdioServerParameters`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `ServerParams(`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `command="mcp-server"`, "ref")},
	}
	result, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
		t.Fatalf("unexpected coverage gaps: %+v", result)
	}
	want := map[int]string{
		hits[0].Span.StartLine: "git",
		hits[1].Span.StartLine: "curl",
		hits[2].Span.StartLine: "git",
		hits[3].Span.StartLine: "git",
		hits[4].Span.StartLine: "git",
		hits[5].Span.StartLine: "",
	}
	if len(result.Matches) != len(hits) {
		t.Fatalf("matches = %+v, want %d", result.Matches, len(hits))
	}
	got := make(map[int]string, len(result.Matches))
	for _, m := range result.Matches {
		if m.RuleID != "cmd-arg-exec" || m.ToolID != "py:server.py:launch" || m.TaintedParameter != "ref" {
			t.Fatalf("unexpected match: %+v", m)
		}
		got[m.Span.StartLine] = m.BinaryHint
	}
	for line, wantHint := range want {
		if got[line] != wantHint {
			t.Errorf("line %d BinaryHint = %q, want %q (matches %+v)", line, got[line], wantHint, result.Matches)
		}
	}
}
