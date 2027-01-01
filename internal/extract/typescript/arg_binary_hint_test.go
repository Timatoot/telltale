package typescript_test

import (
	"testing"

	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestContainerCLIBinaryHint(t *testing.T) {
	const src = setup + `import { execFile, spawn, spawnSync } from "node:child_process";
s.tool("containers", { ref: z.string() }, ({ ref }) => {
  execFile("docker", ["logs", ref]);
  spawnSync("/usr/bin/podman", ["inspect", ref]);
  spawn("kubectl", ["get", "pod", ref]);
  const binary = "docker";
  execFile(binary, ["ps", ref]);
});
`
	hits := []opengrep.SinkMatch{
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `execFile("docker"`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `spawnSync("/usr/bin/podman"`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `spawn("kubectl"`, "ref")},
		{RuleID: "cmd-arg-exec", TaintedParameter: "{ ref }", Span: sourceSpan(t, "app.ts", src, `execFile(binary`, "ref")},
	}
	r := scan(t, map[string]string{"app.ts": src}, hits...)
	clean(t, r)
	want := map[int]string{
		hits[0].Span.StartLine: "docker",
		hits[1].Span.StartLine: "podman",
		hits[2].Span.StartLine: "kubectl",
		hits[3].Span.StartLine: "docker",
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
