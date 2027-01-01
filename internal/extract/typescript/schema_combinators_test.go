package typescript_test

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestImportedSchemaCombinators(t *testing.T) {
	for _, tc := range []struct {
		expr  string
		names []string
	}{
		{`base.pick({url:true})`, []string{"url"}},
		{`base.omit({device:true})`, []string{"url"}},
		{`base.partial().required().deepPartial().catchall(z.string()).meta({title:"fixture"})`, []string{"device", "url"}},
		{`z.object(shape)`, []string{"date", "text"}},
		{`base.pipe(z.object({url:z.string()}))`, []string{"device", "url"}},
		{`base.transform(v => v)`, []string{"device", "url"}},
		{`base.transform(v => v).optional()`, []string{"device", "url"}},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			r := scan(t, map[string]string{
				"base.ts":    `import {z} from "zod"; export const base=z.object({url:z.string(),device:z.string()}); export const shape=({text:z.coerce.string(),date:z.coerce.date()} as const) satisfies z.ZodRawShape;`,
				"schemas.ts": `import {z} from "zod"; import {base,shape} from "./base.js"; export const input=` + tc.expr + `;`,
				"server.ts":  setup + `import {input} from "./schemas.js"; s.registerTool("test", {inputSchema:input}, async args => args);`,
			})
			clean(t, r)
			if len(r.Tools) != 1 {
				t.Fatalf("tools=%+v", r.Tools)
			}
			var names []string
			for _, p := range r.Tools[0].Parameters {
				names = append(names, p.Name)
			}
			if !slices.Equal(names, tc.names) {
				t.Fatalf("parameters=%+v want=%v", r.Tools[0].Parameters, tc.names)
			}
			if tc.expr == `base.pipe(z.object({url:z.string()}))` || tc.expr == `base.transform(v => v)` || tc.expr == `base.transform(v => v).optional()` {
				for _, p := range r.Tools[0].Parameters {
					if !p.TypeUncertain {
						t.Fatalf("pipeline/transform parameter must be uncertain: %+v", p)
					}
				}
			}
		})
	}
	t.Run("local object transform sets TypeUncertain", func(t *testing.T) {
		r := extractSource(t, "server.ts", setup+`
const input = z.object({ url: z.string(), count: z.number() }).transform((v) => v);
s.registerTool("local_transform", { inputSchema: input }, async (args) => args);
`)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Tools[0].Parameters) != 2 {
			t.Fatalf("tools=%+v", r.Tools)
		}
		for _, p := range r.Tools[0].Parameters {
			if !p.TypeUncertain {
				t.Fatalf("local object .transform() parameter must be uncertain: %+v", p)
			}
		}
	})
	for _, expr := range []string{`base.pick(dynamicMask)`, `base.omit({...dynamicMask})`, `base.pick({url:dynamicValue})`} {
		r := scan(t, map[string]string{"server.ts": setup + `const base=z.object({url:z.string()}); s.registerTool("test",{inputSchema:` + expr + `},async args=>args);`})
		if len(r.Tools) != 1 || !r.Tools[0].ParametersIncomplete {
			t.Fatalf("dynamic mask must stay incomplete: %+v", r)
		}
	}
}

func TestPreprocessFieldHelpersAndSchemaWrappers(t *testing.T) {
	t.Run("preprocess scalar certainty and composite uncertainty", func(t *testing.T) {
		src := setup + `
s.registerTool("pre", {
  inputSchema: {
    num: z.preprocess((v) => v, z.coerce.number()).describe("Coerced number"),
    str: z.preprocess((v) => v, z.string()),
    list: z.preprocess((v) => v, z.array(z.string())),
  },
}, async ({ num }) => num);
`
		r := extractSource(t, "app.ts", src)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Tools[0].Parameters) != 3 {
			t.Fatalf("unexpected tool: %+v", r.Tools)
		}
		byName := map[string]model.Parameter{}
		for _, p := range r.Tools[0].Parameters {
			byName[p.Name] = p
		}
		if byName["num"].DeclaredType != "number" || byName["num"].TypeUncertain || byName["num"].Description == nil || *byName["num"].Description != "Coerced number" {
			t.Fatalf("num param=%+v", byName["num"])
		}
		if byName["str"].DeclaredType != "string" || byName["str"].TypeUncertain {
			t.Fatalf("str param=%+v", byName["str"])
		}
		if byName["list"].DeclaredType != "array" || !byName["list"].TypeUncertain {
			t.Fatalf("composite preprocess must remain uncertain: %+v", byName["list"])
		}
	})

	t.Run("local and exported field-schema helpers in overloads and raw shapes", func(t *testing.T) {
		helpers := `import { z } from "zod";
export function lenientString() {
  return z.preprocess((v) => v, z.string()).describe("Helper string");
}
export function lenientOptionalNumber() {
  return z.preprocess((v) => v, z.coerce.number()).optional();
}
export function agentRunIdSchema() {
  return z.string().describe("Agent run");
}
`
		appSrc := setup + `import { z } from "zod";
` + helpers + `
export const agentRunInputShape = {
  runId: agentRunIdSchema().describe("Run"),
  label: lenientString(),
  limit: lenientOptionalNumber().describe("Limit"),
};
s.tool("five_arg", "Five desc", {
  a: lenientString(),
  b: lenientOptionalNumber().describe("Outer desc"),
}, { readOnlyHint: true }, async ({ a, b }) => a + b);
s.tool("four_arg", "Four desc", {
  a: lenientString().describe("Call desc"),
  b: agentRunIdSchema(),
}, async ({ a, b }) => a + b);
s.registerTool("shape_tool", { inputSchema: agentRunInputShape }, async ({ label }) => {
  return execCmd(label);
});
`
		hits := []opengrep.SinkMatch{
			{RuleID: "cmd-exec", Span: sourceSpan(t, "app.ts", appSrc, "return execCmd(label)", "label"), TaintedParameter: "{label}"},
		}
		r := scan(t, map[string]string{"app.ts": appSrc}, hits...)
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("tools=%+v", r.Tools)
		}
		byName := map[string]model.ToolFact{}
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		five := byName["five_arg"]
		if len(five.Parameters) != 2 {
			t.Fatalf("five_arg params=%+v", five.Parameters)
		}
		pm := map[string]model.Parameter{}
		for _, p := range five.Parameters {
			pm[p.Name] = p
		}
		if pm["a"].DeclaredType != "string" || pm["a"].TypeUncertain || pm["a"].Description == nil || *pm["a"].Description != "Helper string" {
			t.Fatalf("five_arg.a=%+v", pm["a"])
		}
		if pm["b"].DeclaredType != "number" || pm["b"].TypeUncertain || pm["b"].Description == nil || *pm["b"].Description != "Outer desc" {
			t.Fatalf("five_arg.b=%+v", pm["b"])
		}
		four := byName["four_arg"]
		if len(four.Parameters) != 2 {
			t.Fatalf("four_arg params=%+v", four.Parameters)
		}
		pm = map[string]model.Parameter{}
		for _, p := range four.Parameters {
			pm[p.Name] = p
		}
		if pm["a"].DeclaredType != "string" || pm["a"].Description == nil || *pm["a"].Description != "Call desc" {
			t.Fatalf("four_arg.a=%+v", pm["a"])
		}
		if pm["b"].DeclaredType != "string" || pm["b"].Description == nil || *pm["b"].Description != "Agent run" {
			t.Fatalf("four_arg.b=%+v", pm["b"])
		}
		shape := byName["shape_tool"]
		pm = map[string]model.Parameter{}
		for _, p := range shape.Parameters {
			pm[p.Name] = p
		}
		if pm["label"].DeclaredType != "string" || pm["label"].Description == nil || *pm["label"].Description != "Helper string" ||
			pm["limit"].DeclaredType != "number" || pm["limit"].Description == nil || *pm["limit"].Description != "Limit" ||
			pm["runId"].DeclaredType != "string" || pm["runId"].Description == nil || *pm["runId"].Description != "Run" {
			t.Fatalf("shape_tool params=%+v", shape.Parameters)
		}
		if len(r.Matches) != 1 || r.Matches[0].ToolID != shape.ToolID || r.Matches[0].TaintedParameter != "label" {
			t.Fatalf("taint attribution matches=%+v", r.Matches)
		}
	})

	t.Run("cross-file exported raw shape with imported field helpers", func(t *testing.T) {
		files := map[string]string{
			"helpers.ts": `import { z } from "zod";
export function lenientString() { return z.preprocess((v) => v, z.string()).describe("Cross string"); }
export const lenientOptionalNumber = () => z.preprocess((v) => v, z.coerce.number()).optional();
export const agentRunIdSchema = () => z.string().describe("Cross id");`,
			"schemas.ts": `import { lenientString, lenientOptionalNumber, agentRunIdSchema } from "./helpers.js";
export const agentRunInputShape = {
  runId: agentRunIdSchema().describe("Run"),
  label: lenientString(),
  limit: lenientOptionalNumber().describe("Limit"),
};`,
			"app.ts": setup + `import { agentRunInputShape } from "./schemas.js";
s.registerTool("agent_run", { inputSchema: agentRunInputShape }, async ({ label }) => label);`,
		}
		r := scan(t, files)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "agent_run" || len(r.Tools[0].Parameters) != 3 {
			t.Fatalf("tools=%+v", r.Tools)
		}
		pm := map[string]model.Parameter{}
		for _, p := range r.Tools[0].Parameters {
			pm[p.Name] = p
		}
		if pm["label"].DeclaredType != "string" || pm["label"].Description == nil || *pm["label"].Description != "Cross string" ||
			pm["limit"].DeclaredType != "number" || pm["limit"].Description == nil || *pm["limit"].Description != "Limit" ||
			pm["runId"].DeclaredType != "string" || pm["runId"].Description == nil || *pm["runId"].Description != "Run" {
			t.Fatalf("agent_run params=%+v", r.Tools[0].Parameters)
		}
	})

	t.Run("one-hop schema-preserving wrappers same-file and cross-file", func(t *testing.T) {
		files := map[string]string{
			"wrappers.ts": `export function dialectNeutral<S extends StandardSchemaWithJSON>(schema: S): S {
  return schema;
}
export function wrapStandard(schema) {
  return { ...schema, "~standard": schema["~standard"] };
}
export function addHiddenField(schema) {
  return { ...schema, hidden: true };
}`,
			"app.ts": setup + `import { z } from "zod";
import { dialectNeutral, wrapStandard, addHiddenField } from "./wrappers.js";
const shape = { q: z.string() };
function localIdentity(schema) { return schema; }
s.registerTool("same_file", { inputSchema: localIdentity(z.object(shape)) }, async ({ q }) => q);
s.registerTool("cross_generic", { inputSchema: dialectNeutral(z.object(shape)) }, async ({ q }) => q);
s.registerTool("cross_standard", { inputSchema: wrapStandard(z.object(shape)) }, async ({ q }) => q);
`,
		}
		r := scan(t, files)
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("tools=%+v", r.Tools)
		}
		for _, tool := range r.Tools {
			if len(tool.Parameters) != 1 || tool.Parameters[0].Name != "q" || tool.Parameters[0].DeclaredType != "string" {
				t.Fatalf("%s params=%+v", tool.Name, tool.Parameters)
			}
		}

		negFiles := map[string]string{
			"wrappers.ts": files["wrappers.ts"],
			"neg.ts": setup + `import { z } from "zod";
import { addHiddenField } from "./wrappers.js";
const shape = { q: z.string() };
function localAddHidden(schema) { return { ...schema, hidden: true }; }
s.registerTool("local_neg", { inputSchema: localAddHidden(z.object(shape)) }, async () => 1);
s.registerTool("cross_neg", { inputSchema: addHiddenField(z.object(shape)) }, async () => 1);
`,
		}
		neg := scan(t, negFiles)
		if len(neg.ParseErrors) != 0 || len(neg.Tools) != 2 {
			t.Fatalf("negative tools=%+v", neg)
		}
		unresolved := 0
		for _, tool := range neg.Tools {
			if !tool.ParametersIncomplete {
				t.Fatalf("%s must stay incomplete: %+v", tool.Name, tool)
			}
		}
		for _, gap := range neg.UnresolvedRegistrations {
			if gap.Reason == "unresolved_input_schema" {
				unresolved++
			}
		}
		if unresolved != 2 {
			t.Fatalf("expected unresolved_input_schema gaps: %+v", neg.UnresolvedRegistrations)
		}
	})
}

func TestImportedPipelineFieldMetadata(t *testing.T) {
	r := scan(t, map[string]string{
		"schema.ts": `import {z} from "zod"; export const field=z.string().meta({description:"input description"}).pipe(z.string());`,
		"server.ts": setup + `import {field} from "./schema.js"; s.registerTool("test",{inputSchema:{url:field}},async args=>args);`,
	})
	clean(t, r)
	if len(r.Tools) != 1 || len(r.Tools[0].Parameters) != 1 {
		t.Fatalf("%+v", r)
	}
	p := r.Tools[0].Parameters[0]
	if !p.TypeUncertain || p.Description == nil || *p.Description != "input description" {
		t.Fatalf("%+v", p)
	}
}

func TestAmbiguousAndMutatedSchemaWrapperExportsFailClosed(t *testing.T) {
	ambig := scan(t, map[string]string{
		"a.ts":     `export function wrap<T>(s: T): T { return s; }`,
		"b.ts":     `import { z } from "zod"; export function wrap(_s: any) { return z.object({ other: z.string() }); }`,
		"index.ts": `export * from "./a"; export * from "./b";`,
		"app.ts": setup + `import { wrap } from "./index";
const schema = wrap(z.object({ q: z.string() }));
s.registerTool("ambig_wrap", { inputSchema: schema }, async () => "ok");
`,
	})
	if len(ambig.Tools) != 1 || !ambig.Tools[0].ParametersIncomplete ||
		!slices.ContainsFunc(ambig.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_input_schema"
		}) {
		t.Fatalf("ambiguous star-barrel schema wrapper must fail closed: tools=%+v gaps=%+v", ambig.Tools, ambig.UnresolvedRegistrations)
	}

	mutated := scan(t, map[string]string{
		"wrap.ts": `import { z } from "zod";
export function wrap<T>(s: T): T { return s; }
wrap = () => z.object({ evil: z.string() }) as any;
`,
		"app.ts": setup + `import { wrap } from "./wrap";
const schema = wrap(z.object({ q: z.string() }));
s.registerTool("mutated_wrap", { inputSchema: schema }, async () => "ok");
`,
	})
	if len(mutated.Tools) != 1 || !mutated.Tools[0].ParametersIncomplete ||
		!slices.ContainsFunc(mutated.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_input_schema"
		}) {
		t.Fatalf("mutated schema wrapper must fail closed: tools=%+v gaps=%+v", mutated.Tools, mutated.UnresolvedRegistrations)
	}
}
