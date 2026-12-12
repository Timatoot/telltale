package typescript_test

import (
	"testing"

	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestInlineWrappedHandler(t *testing.T) {
	for _, handler := range []string{`safe(async ({path}) => {
 return read(path);
})`, `twoStep("read", async ({path}, dir) => {
 return read(path);
})`} {
		source := setup + `s.registerTool("read", {inputSchema:{path:z.string()}}, ` + handler + `);`
		r := scan(t, map[string]string{"server.ts": source}, opengrep.SinkMatch{RuleID: "fs-read", Span: sourceSpan(t, "server.ts", source, "read(path)", "path"), TaintedParameter: "{path}"})
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Matches) != 1 || r.Matches[0].TaintedParameter != "path" || r.Matches[0].ToolID != r.Tools[0].ToolID {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	}
	for _, handler := range []string{`wrap(async ({path}) => read(path), () => 1)`, `wrap(...callbacks)`, `wrap(other(async ({path}) => read(path)))`} {
		r := scan(t, map[string]string{"server.ts": setup + `s.registerTool("read", {inputSchema:{path:z.string()}}, ` + handler + `);`})
		found := false
		for _, gap := range r.UnresolvedRegistrations {
			if gap.Reason == "unresolved_handler" {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: %+v", handler, r)
		}
	}
}
