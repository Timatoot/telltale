package python

import (
	"testing"

	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestContainerCLIBinaryHint(t *testing.T) {
	const src = `import asyncio
import subprocess
from mcp.server.fastmcp import FastMCP

app = FastMCP("local")


@app.tool()
def containers(ref: str):
    subprocess.run(["docker", "logs", ref])
    subprocess.check_output(args=["/usr/bin/podman", "inspect", ref])
    asyncio.create_subprocess_exec("kubectl", "get", "pod", ref)
    binary = "docker"
    subprocess.run([binary, "ps", ref])
`
	snap, _ := snapshot(t, map[string]string{"server.py": src})
	hits := []opengrep.SinkMatch{
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `["docker", "logs", ref]`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `args=["/usr/bin/podman"`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `create_subprocess_exec("kubectl"`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "ref", Span: pySpan(t, "server.py", src, `[binary, "ps", ref]`, "ref")},
	}
	result, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
		t.Fatalf("unexpected coverage gaps: %+v", result)
	}
	want := map[int]string{
		hits[0].Span.StartLine: "docker",
		hits[1].Span.StartLine: "podman",
		hits[2].Span.StartLine: "kubectl",
		hits[3].Span.StartLine: "docker",
	}
	if len(result.Matches) != len(hits) {
		t.Fatalf("matches = %+v, want %d", result.Matches, len(hits))
	}
	for _, m := range result.Matches {
		if m.RuleID != "cmd-arg-exec" || m.ToolID != "py:server.py:containers" || m.TaintedParameter != "ref" {
			t.Fatalf("unexpected match: %+v", m)
		}
		if m.BinaryHint != want[m.Span.StartLine] {
			t.Errorf("line %d BinaryHint = %q, want %q", m.Span.StartLine, m.BinaryHint, want[m.Span.StartLine])
		}
	}
}
