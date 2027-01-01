package typescript_test

import (
	"testing"

	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestStdioClientTransportBinaryHint(t *testing.T) {
	const src = setup + `import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
s.tool("launch", { ref: z.string() }, ({ ref }) => {
  const command = "git";
  new StdioClientTransport({ command: "git", args: ["show", ref] });
  new StdioClientTransport({ command: command, args: ["show", ref] });
  new StdioClientTransport({ command: "mcp-server", args: ["--stdio", ref] });
});
`
	hits := []opengrep.SinkMatch{
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `command: "git"`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `command: command`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `command: "mcp-server"`, "ref")},
	}
	r := scan(t, map[string]string{"app.ts": src}, hits...)
	clean(t, r)
	want := map[int]string{
		hits[0].Span.StartLine: "git",
		hits[1].Span.StartLine: "git",
		hits[2].Span.StartLine: "",
	}
	if len(r.Matches) != len(hits) {
		t.Fatalf("matches = %+v, want %d", r.Matches, len(hits))
	}
	for _, m := range r.Matches {
		if m.RuleID != "cmd-arg-exec" || m.TaintedParameter != "ref" {
			t.Fatalf("unexpected match: %+v", m)
		}
		if m.BinaryHint != want[m.Span.StartLine] {
			t.Errorf("line %d BinaryHint = %q, want %q (matches %+v)", m.Span.StartLine, m.BinaryHint, want[m.Span.StartLine], r.Matches)
		}
	}
}

func TestStdioClientTransportImportAliasBinaryHint(t *testing.T) {
	const src = setup + `import { StdioClientTransport as Transport } from "@modelcontextprotocol/sdk/client/stdio.js";
s.tool("launch", { ref: z.string() }, ({ ref }) => {
  const command = "git";
  new Transport({ command: "git", args: ["show", ref] });
  new Transport({ command: command, args: ["show", ref] });
  new Transport({ command: "mcp-server", args: ["--stdio", ref] });
});
`
	hits := []opengrep.SinkMatch{
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `command: "git"`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `command: command`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `command: "mcp-server"`, "ref")},
	}
	r := scan(t, map[string]string{"app.ts": src}, hits...)
	clean(t, r)
	want := map[int]string{
		hits[0].Span.StartLine: "git",
		hits[1].Span.StartLine: "git",
		hits[2].Span.StartLine: "",
	}
	if len(r.Matches) != len(hits) {
		t.Fatalf("matches = %+v, want %d", r.Matches, len(hits))
	}
	for _, m := range r.Matches {
		if m.RuleID != "cmd-arg-exec" || m.TaintedParameter != "ref" {
			t.Fatalf("unexpected match: %+v", m)
		}
		if m.BinaryHint != want[m.Span.StartLine] {
			t.Errorf("line %d BinaryHint = %q, want %q (matches %+v)", m.Span.StartLine, m.BinaryHint, want[m.Span.StartLine], r.Matches)
		}
	}
}
