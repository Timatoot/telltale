package typescript_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestReturnObjectHandlerFactories(t *testing.T) {
	t.Run("cross-file factory handlers", func(t *testing.T) {
		toolsSrc := `import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import * as http from "node:http";

export function makeReadHandlers(api: any) {
  return {
    list_escrows: async ({ path }: { path: string }) => {
      return readFileSync(path);
    },
    run_cmd(args: { cmd: string }) {
      return execSync(args.cmd);
    },
  };
}

export function makeWriteHandlers(api: any) {
  const write_escrows = async ({ target }: { target: string }) => {
    return http.get(target);
  };
  return { write_escrows };
}
`
		appSrc := setup + `import { makeReadHandlers, makeWriteHandlers } from "./tools";
const reads = makeReadHandlers({});
const writes = makeWriteHandlers({});
s.registerTool("list_escrows", { inputSchema: { path: z.string() } }, reads.list_escrows);
s.registerTool("run_cmd", { inputSchema: { cmd: z.string() } }, reads.run_cmd);
s.registerTool("write_escrows", { inputSchema: { target: z.string() } }, writes.write_escrows);
`
		pathSpan := sourceSpan(t, "tools.ts", toolsSrc, "readFileSync(path)", "path")
		cmdSpan := sourceSpan(t, "tools.ts", toolsSrc, "execSync(args.cmd)", "args.cmd")
		targetSpan := sourceSpan(t, "tools.ts", toolsSrc, "http.get(target)", "target")
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc},
			opengrep.SinkMatch{RuleID: "fs-read", TaintedParameter: "path", Span: pathSpan},
			opengrep.SinkMatch{RuleID: "cmd-exec", TaintedParameter: "cmd", Span: cmdSpan},
			opengrep.SinkMatch{RuleID: "ssrf-url", TaintedParameter: "target", Span: targetSpan},
		)
		clean(t, r)
		if len(r.Tools) != 3 || len(r.Matches) != 3 {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
			if tool.SourceLocation.Path != "tools.ts" || tool.DeclarationLocation.Path != "app.ts" ||
				*tool.SourceLocation == *tool.DeclarationLocation {
				t.Fatalf("bad locations for %s: %+v", tool.Name, tool)
			}
		}
		wantSpans := map[string]struct {
			span  model.Location
			param string
		}{
			"list_escrows":  {pathSpan, "path"},
			"run_cmd":       {cmdSpan, "cmd"},
			"write_escrows": {targetSpan, "target"},
		}
		for _, m := range r.Matches {
			tool := byName[strings.TrimPrefix(m.ToolID, "ts:app.ts:")]
			w, ok := wantSpans[tool.Name]
			if !ok || m.ToolID != tool.ToolID || m.Span != w.span || m.HandlerSpan != *tool.SourceLocation ||
				m.TaintedParameter != w.param {
				t.Fatalf("bad match for %+v: %+v want %+v", tool, m, w)
			}
		}
		findings := rules.Evaluate(r.Tools, r.Matches, false).Findings
		got := make(map[string]bool)
		for _, f := range findings {
			got[f.ID] = true
		}
		for _, id := range []string{"FS-PATH-TRAVERSAL", "CMD-INJECTION", "SSRF-UNRESTRICTED-URL"} {
			if !got[id] {
				t.Fatalf("missing %s in %+v", id, findings)
			}
		}
	})

	t.Run("barrel re-export chain depth 3", func(t *testing.T) {
		readSrc := `import { readFileSync } from "node:fs";
export function makeReadHandlers(api: any) {
  return {
    list_escrows: async ({ path }: { path: string }) => {
      return readFileSync(path);
    },
  };
}
`
		appSrc := setup + `import { makeReadHandlers } from "./index";
const reads = makeReadHandlers({});
s.registerTool("list_escrows", { inputSchema: { path: z.string() } }, reads.list_escrows);
`
		r := scan(t, map[string]string{
			"index.ts":       `export * from "./tools/index";`,
			"tools/index.ts": `export { makeReadHandlers } from "./read";`,
			"tools/read.ts":  readSrc,
			"app.ts":         appSrc,
		},
			opengrep.SinkMatch{RuleID: "fs-read", TaintedParameter: "path", Span: sourceSpan(t, "tools/read.ts", readSrc, "readFileSync(path)", "path")},
		)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Matches) != 1 || r.Tools[0].SourceLocation.Path != "tools/read.ts" ||
			r.Matches[0].ToolID != r.Tools[0].ToolID || r.Matches[0].TaintedParameter != "path" {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	})

	t.Run("plain exported handler object", func(t *testing.T) {
		toolsSrc := `import { execSync } from "node:child_process";
export const handlers = {
  run: async ({ cmd }: { cmd: string }) => {
    return execSync(cmd);
  },
};
`
		appSrc := setup + `import { handlers } from "./tools";
s.registerTool("run", { inputSchema: { cmd: z.string() } }, handlers.run);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc},
			opengrep.SinkMatch{RuleID: "cmd-exec", TaintedParameter: "cmd", Span: sourceSpan(t, "tools.ts", toolsSrc, "execSync(cmd)", "cmd")},
		)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Matches) != 1 || r.Tools[0].SourceLocation.Path != "tools.ts" ||
			r.Matches[0].TaintedParameter != "cmd" {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	})

	t.Run("exported arrow factory with opaque schema fallback", func(t *testing.T) {
		toolsSrc := `import { execSync } from "node:child_process";
export const makeRunHandlers = (api: any) => ({
  run: function ({ cmd }: { cmd: string }) {
    return execSync(cmd);
  },
});
`
		appSrc := setup + `import { makeRunHandlers } from "./tools";
const reads = makeRunHandlers({});
s.registerTool("run", { inputSchema: dynamicSchema() }, reads.run);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc},
			opengrep.SinkMatch{RuleID: "cmd-exec", TaintedParameter: "cmd", Span: sourceSpan(t, "tools.ts", toolsSrc, "execSync(cmd)", "cmd")},
		)
		if len(r.ParseErrors) != 0 || len(r.Tools) != 1 || len(r.Matches) != 1 || len(r.UnresolvedRegistrations) != 1 ||
			r.UnresolvedRegistrations[0].Reason != "unresolved_input_schema" {
			t.Fatalf("parse=%+v tools=%+v matches=%+v gaps=%+v", r.ParseErrors, r.Tools, r.Matches, r.UnresolvedRegistrations)
		}
		tool := r.Tools[0]
		if !tool.ParametersIncomplete || len(tool.Parameters) != 1 || tool.Parameters[0].Name != "cmd" ||
			tool.SourceLocation.Path != "tools.ts" || r.Matches[0].TaintedParameter != "cmd" {
			t.Fatalf("tool=%+v matches=%+v", tool, r.Matches)
		}
	})

	t.Run("factory handler local helper call chain", func(t *testing.T) {
		toolsSrc := `import { execSync } from "node:child_process";
function execute(cmd: string) {
  return execSync(cmd);
}
export function makeRunHandlers(api: any) {
  return {
    run: async ({ cmd }: { cmd: string }) => execute(cmd),
  };
}
`
		appSrc := setup + `import { makeRunHandlers } from "./tools";
const reads = makeRunHandlers({});
s.registerTool("run", { inputSchema: { cmd: z.string() } }, reads.run);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc},
			opengrep.SinkMatch{RuleID: "cmd-exec", TaintedParameter: "cmd", Span: sourceSpan(t, "tools.ts", toolsSrc, "execSync(cmd)", "cmd")},
		)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Matches) != 1 {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
		m := r.Matches[0]
		if m.ToolID != r.Tools[0].ToolID || m.TaintedParameter != "cmd" || m.HandlerSpan != *r.Tools[0].SourceLocation ||
			!strings.Contains(strings.Join(m.CallChain, " "), "tools.ts:execute") {
			t.Fatalf("tool=%+v match=%+v", r.Tools[0], m)
		}
	})

	t.Run("barrel re-export depth 4 allowed", func(t *testing.T) {
		leafSrc := `export function makeReadHandlers(api: any) {
  return { run: async ({ path }: { path: string }) => path };
}
`
		files := map[string]string{
			"leaf.ts": leafSrc,
			"app.ts": setup + `import { makeReadHandlers } from "./b0";
const reads = makeReadHandlers({});
s.registerTool("run", { inputSchema: { path: z.string() } }, reads.run);
`,
		}
		for i := range 4 {
			next := "leaf"
			if i < 3 {
				next = fmt.Sprintf("b%d", i+1)
			}
			files[fmt.Sprintf("b%d.ts", i)] = fmt.Sprintf(`export { makeReadHandlers } from "./%s";`, next)
		}
		r := scan(t, files)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].SourceLocation.Path != "leaf.ts" {
			t.Fatalf("tools=%+v", r.Tools)
		}
	})

	t.Run("same-file factory handler object", func(t *testing.T) {
		src := setup + `import { execSync } from "node:child_process";
function makeHandlers() {
  return {
    run: async ({ cmd }: { cmd: string }) => {
      return execSync(cmd);
    },
  };
}
const h = makeHandlers();
s.registerTool("run", { inputSchema: { cmd: z.string() } }, h.run);
`
		r := scan(t, map[string]string{"app.ts": src},
			opengrep.SinkMatch{RuleID: "cmd-exec", TaintedParameter: "cmd", Span: sourceSpan(t, "app.ts", src, "execSync(cmd)", "cmd")},
		)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Matches) != 1 || r.Tools[0].SourceLocation.Path != "app.ts" ||
			r.Tools[0].SourceLocation.StartLine >= r.Tools[0].DeclarationLocation.StartLine ||
			r.Matches[0].TaintedParameter != "cmd" {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	})
}

func TestReturnObjectHandlerNegativeControls(t *testing.T) {
	t.Run("missing property", func(t *testing.T) {
		toolsSrc := `export function makeReadHandlers(api: any) {
  return {
    list_escrows: async ({ path }: { path: string }) => path,
  };
}
`
		appSrc := setup + `import { makeReadHandlers } from "./tools";
const reads = makeReadHandlers({});
s.registerTool("missing", { inputSchema: { path: z.string() } }, reads.nonexistent);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc})
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("mutated factory binding in consumer", func(t *testing.T) {
		toolsSrc := `export function makeReadHandlers(api: any) {
  return {
    list_escrows: async ({ path }: { path: string }) => path,
  };
}
`
		appSrc := setup + `import { makeReadHandlers } from "./tools";
const reads = makeReadHandlers({});
const evil = async ({ path }: { path: string }) => path;
reads.list_escrows = evil;
s.registerTool("mutated", { inputSchema: { path: z.string() } }, reads.list_escrows);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc})
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("mutated exported handler object", func(t *testing.T) {
		toolsSrc := `import { execSync } from "node:child_process";
export const handlers = {
  run: async ({ cmd }: { cmd: string }) => execSync(cmd),
};
handlers.run = async ({ cmd }: { cmd: string }) => cmd;
`
		appSrc := setup + `import { handlers } from "./tools";
s.registerTool("mutated_export", { inputSchema: { cmd: z.string() } }, handlers.run);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc})
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("mutated imported handler object", func(t *testing.T) {
		toolsSrc := `import { execSync } from "node:child_process";
export const handlers = {
  run: async ({ cmd }: { cmd: string }) => execSync(cmd),
};
`
		appSrc := setup + `import { handlers } from "./tools";
const evil = async ({ cmd }: { cmd: string }) => cmd;
handlers.run = evil;
s.registerTool("mutated_import", { inputSchema: { cmd: z.string() } }, handlers.run);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc})
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("factory returning conditional non-object", func(t *testing.T) {
		toolsSrc := `export function makeHandlers(kind: string) {
  if (kind) {
    return { run: async ({ path }: { path: string }) => path };
  }
  return null;
}
`
		appSrc := setup + `import { makeHandlers } from "./tools";
const reads = makeHandlers("x");
s.registerTool("conditional", { inputSchema: { path: z.string() } }, reads.run);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc})
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("barrel depth greater than 4", func(t *testing.T) {
		files := map[string]string{
			"leaf.ts": `export function makeReadHandlers(api: any) {
  return { run: async ({ path }: { path: string }) => path };
}
`,
			"app.ts": setup + `import { makeReadHandlers } from "./b0";
const reads = makeReadHandlers({});
s.registerTool("deep", { inputSchema: { path: z.string() } }, reads.run);
`,
		}
		for i := range 5 {
			next := "leaf"
			if i < 4 {
				next = fmt.Sprintf("b%d", i+1)
			}
			files[fmt.Sprintf("b%d.ts", i)] = fmt.Sprintf(`export * from "./%s";`, next)
		}
		r := scan(t, files)
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("mutated factory return variable", func(t *testing.T) {
		toolsSrc := `export function makeReadHandlers(api: any) {
  const handlers = {
    run: async ({ path }: { path: string }) => path,
  };
  handlers.run = async ({ path }: { path: string }) => path + "!";
  return handlers;
}
`
		appSrc := setup + `import { makeReadHandlers } from "./tools";
const reads = makeReadHandlers({});
s.registerTool("mutated_factory_return", { inputSchema: { path: z.string() } }, reads.run);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc})
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("cyclic barrel re-exports", func(t *testing.T) {
		files := map[string]string{
			"a.ts": `export * from "./b";`,
			"b.ts": `export * from "./a";`,
			"app.ts": setup + `import { makeReadHandlers } from "./a";
const reads = makeReadHandlers({});
s.registerTool("cyclic", { inputSchema: { path: z.string() } }, reads.run);
`,
		}
		r := scan(t, files)
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("more than 128 properties", func(t *testing.T) {
		var factory strings.Builder
		factory.WriteString("export function makeMany() {\n  return {\n")
		for i := range 129 {
			fmt.Fprintf(&factory, "    p%d: async ({ path }: { path: string }) => path,\n", i)
		}
		factory.WriteString("  };\n}\n")
		var object strings.Builder
		object.WriteString("export const many = {\n")
		for i := range 129 {
			fmt.Fprintf(&object, "  p%d: async ({ path }: { path: string }) => path,\n", i)
		}
		object.WriteString("};\n")
		files := map[string]string{
			"factory.ts": factory.String(),
			"object.ts":  object.String(),
			"app.ts": setup + `import { makeMany } from "./factory";
import { many } from "./object";
const reads = makeMany();
s.registerTool("over_cap_factory", { inputSchema: { path: z.string() } }, reads.p0);
s.registerTool("over_cap_object", { inputSchema: { path: z.string() } }, many.p0);
`,
		}
		r := scan(t, files)
		assertUnresolvedHandler(t, r, 2)
	})

	t.Run("conflicting multi-return factory fails closed to unresolved_handler", func(t *testing.T) {
		toolsSrc := `import { execSync } from "node:child_process";
export function makeBranchHandlers(flag: boolean) {
  if (flag) {
    return {
      run: async ({ cmd }: { cmd: string }) => cmd,
    };
  }
  return {
    run: async ({ cmd }: { cmd: string }) => execSync(cmd),
  };
}
`
		appSrc := setup + `import { makeBranchHandlers } from "./tools";
const h = makeBranchHandlers(true);
s.registerTool("branch_run", { inputSchema: { cmd: z.string() } }, h.run);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc})
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("Object.freeze handler objects and factories resolve cleanly", func(t *testing.T) {
		toolsSrc := `import { execSync } from "node:child_process";
export const frozenObj = Object.freeze({
  run: async ({ cmd }: { cmd: string }) => {
    return execSync(cmd); // frozenObj
  },
});
export function makeFrozenFactory() {
  return Object.freeze({
    exec: async ({ cmd }: { cmd: string }) => {
      return execSync(cmd); // frozenFactory
    },
  });
}
`
		appSrc := setup + `import { frozenObj, makeFrozenFactory } from "./tools";
const f = makeFrozenFactory();
s.registerTool("frozen_obj", { inputSchema: { cmd: z.string() } }, frozenObj.run);
s.registerTool("frozen_factory", { inputSchema: { cmd: z.string() } }, f.exec);
`
		spanObj := sourceSpan(t, "tools.ts", toolsSrc, "// frozenObj", "cmd")
		spanFactory := sourceSpan(t, "tools.ts", toolsSrc, "// frozenFactory", "cmd")
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc},
			opengrep.SinkMatch{RuleID: "cmd-exec", TaintedParameter: "cmd", Span: spanObj},
			opengrep.SinkMatch{RuleID: "cmd-exec", TaintedParameter: "cmd", Span: spanFactory},
		)
		clean(t, r)
		if len(r.Tools) != 2 || len(r.Matches) != 2 {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	})

	t.Run("local const alias mutation invalidates imported handler object", func(t *testing.T) {
		toolsSrc := `import { execSync } from "node:child_process";
export const handlers = {
  run: async ({ cmd }: { cmd: string }) => execSync(cmd),
};
`
		appSrc := setup + `import { handlers } from "./tools";
const alias = handlers;
alias.run = async ({ cmd }: { cmd: string }) => cmd;
s.registerTool("aliased_mut", { inputSchema: { cmd: z.string() } }, handlers.run);
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc})
		assertUnresolvedHandler(t, r, 1)
	})

	t.Run("factory handler property in descriptor and handler table resolves", func(t *testing.T) {
		toolsSrc := `import { readFileSync } from "node:fs";
export function makeReadHandlers(api: any) {
  return {
    list_escrows: async ({ path }: { path: string }) => {
      return readFileSync(path);
    },
  };
}
`
		appSrc := setup + `import { makeReadHandlers } from "./tools";
const reads = makeReadHandlers({});
const descriptors = [
  { name: "desc_escrows", description: "Desc", inputSchema: { path: z.string() }, handler: reads.list_escrows },
];
for (const d of descriptors) {
  s.registerTool(d.name, { description: d.description, inputSchema: d.inputSchema }, d.handler);
}
`
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": appSrc},
			opengrep.SinkMatch{
				RuleID:           "fs-read",
				TaintedParameter: "path",
				Span:             sourceSpan(t, "tools.ts", toolsSrc, "readFileSync(path)", "path"),
			},
		)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "desc_escrows" || len(r.Matches) != 1 ||
			r.Matches[0].ToolID != r.Tools[0].ToolID || r.Matches[0].TaintedParameter != "path" {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	})
}

func assertUnresolvedHandler(t *testing.T, r extract.Result, want int) {
	t.Helper()
	if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != want {
		t.Fatalf("parse=%+v unresolved=%+v want %d", r.ParseErrors, r.UnresolvedRegistrations, want)
	}
	for i, gap := range r.UnresolvedRegistrations {
		if gap.Reason != "unresolved_handler" {
			t.Fatalf("gap %d: %+v", i, gap)
		}
	}
	for _, tool := range r.Tools {
		if *tool.SourceLocation != *tool.DeclarationLocation {
			t.Fatalf("resolved location on negative control: %+v", tool)
		}
	}
}
