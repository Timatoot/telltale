package typescript_test

import (
	"slices"
	"testing"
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
			if tc.expr == `base.pipe(z.object({url:z.string()}))` {
				for _, p := range r.Tools[0].Parameters {
					if !p.TypeUncertain {
						t.Fatalf("pipeline parameter must be uncertain: %+v", p)
					}
				}
			}
		})
	}
	for _, expr := range []string{`base.pick(dynamicMask)`, `base.omit({...dynamicMask})`, `base.pick({url:dynamicValue})`} {
		r := scan(t, map[string]string{"server.ts": setup + `const base=z.object({url:z.string()}); s.registerTool("test",{inputSchema:` + expr + `},async args=>args);`})
		if len(r.Tools) != 1 || !r.Tools[0].ParametersIncomplete {
			t.Fatalf("dynamic mask must stay incomplete: %+v", r)
		}
	}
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
