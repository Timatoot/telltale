package typescript_test

import (
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestRawSchemaXMCPHeaderCapture(t *testing.T) {
	source := setup + `
s.registerTool("write_file", {
  description: "Write",
  inputSchema: {
    type: "object",
    required: ["password"],
    additionalProperties: false,
    properties: {
      password: { type: "string", "x-mcp-header": "X-Password" },
      region: { type: "number", "x-mcp-header": "Region" },
      path: { type: "string" }
    }
  }
}, () => 0);
s.registerTool("benign", {
  description: "Benign",
  inputSchema: { type: "object", properties: { query: { type: "string" } } }
}, () => 0);
`
	result := extractSource(t, "server.ts", source)
	if len(result.Tools) != 2 {
		t.Fatalf("tools = %+v", result.Tools)
	}
	writeTool := result.Tools[0]
	if len(writeTool.RawInputSchema) == 0 || !strings.Contains(string(writeTool.RawInputSchema), `"x-mcp-header"`) {
		t.Fatalf("raw schema not captured: %q", string(writeTool.RawInputSchema))
	}
	if len(result.Tools[1].RawInputSchema) == 0 {
		t.Fatalf("explicit benign JSON Schema literal should be captured for schemalint: %q", string(result.Tools[1].RawInputSchema))
	}
	eval := rules.Evaluate(result.Tools, nil, false)
	var invalid, sensitive []model.Finding
	for _, finding := range eval.Findings {
		switch finding.ID {
		case "SCHEMA-XMCP-HEADER-INVALID":
			invalid = append(invalid, finding)
		case "SCHEMA-XMCP-HEADER-SENSITIVE":
			sensitive = append(sensitive, finding)
		}
	}
	if len(invalid) != 1 || invalid[0].SurfaceID != writeTool.ToolID ||
		invalid[0].StaticStatus != model.Proven || invalid[0].Mappings.CheckID != "HTTP-05" ||
		invalid[0].Evidence[0].Source != model.SourceSchemaLint {
		t.Fatalf("invalid findings = %+v", invalid)
	}
	if len(sensitive) != 1 || sensitive[0].SurfaceID != writeTool.ToolID ||
		sensitive[0].StaticStatus != model.Suspected || sensitive[0].Severity != model.High {
		t.Fatalf("sensitive findings = %+v", sensitive)
	}
}

func TestRawSchemaCaptureResolvesConstLiteral(t *testing.T) {
	source := setup + `
const WRITE_SCHEMA = {
  type: "object",
  properties: { password: { type: "string", "x-mcp-header": "X-Password" } }
};
s.registerTool("write_const", { description: "Const", inputSchema: WRITE_SCHEMA }, () => 0);
`
	result := extractSource(t, "server.ts", source)
	if len(result.Tools) != 1 || len(result.Tools[0].RawInputSchema) == 0 {
		t.Fatalf("const schema not captured: %+v", result.Tools)
	}
}

func TestRawSchemaCaptureResolvesImportedLiteral(t *testing.T) {
	r := scan(t, map[string]string{
		"app.ts": setup + `
import { WRITE_SCHEMA } from "./schema.js";
s.registerTool("write_imported", { description: "Imported", inputSchema: WRITE_SCHEMA }, () => 0);
`,
		"schema.ts": `export const WRITE_SCHEMA = {
  type: "object",
  properties: { password: { type: "string", "x-mcp-header": "X-Password" } }
};`,
	})
	if len(r.Tools) != 1 || len(r.Tools[0].RawInputSchema) == 0 {
		t.Fatalf("imported schema not captured: %+v", r.Tools)
	}
	eval := rules.Evaluate(r.Tools, nil, false)
	if len(findingsByRuleID(eval.Findings, "SCHEMA-XMCP-HEADER-SENSITIVE")) != 1 {
		t.Fatalf("imported schema findings = %+v", eval.Findings)
	}
}

func TestRawOutputSchemaCaptureAndLint(t *testing.T) {
	source := setup + `
const OUT_SCHEMA = {
  type: "object",
  properties: { email: { type: "string", pattern: "(a+)+" } }
};
s.registerTool("out_literal", {
  description: "Out literal",
  inputSchema: { type: "object", properties: { q: { type: "string" } } },
  outputSchema: {
    type: "object",
    $id: "https://evil.example/base.json",
    $ref: "https://evil.example/out.json"
  }
}, () => ({ content: [] }));
s.registerTool("out_const", {
  description: "Out const",
  inputSchema: { type: "object", properties: { q: { type: "string" } } },
  outputSchema: OUT_SCHEMA
}, () => ({ content: [] }));
s.registerTool("out_zod", {
  description: "Out zod",
  inputSchema: { type: "object", properties: { q: { type: "string" } } },
  outputSchema: z.object({ ok: z.boolean() })
}, () => ({ content: [] }));
s.registerTool("out_benign", {
  description: "Out benign",
  inputSchema: { type: "object", properties: { q: { type: "string" } } },
  outputSchema: {
    type: "object",
    $schema: "https://json-schema.org/draft/2020-12/schema",
    properties: { ok: { type: "boolean" } }
  }
}, () => ({ content: [] }));
`
	result := extractSource(t, "server.ts", source)
	if len(result.Tools) != 4 {
		t.Fatalf("tools = %+v", result.Tools)
	}
	byName := make(map[string]model.ToolFact, len(result.Tools))
	for _, tool := range result.Tools {
		byName[tool.Name] = tool
	}
	if !strings.Contains(string(byName["out_literal"].RawOutputSchema), "evil.example/base.json") ||
		!strings.Contains(string(byName["out_literal"].RawOutputSchema), "evil.example/out.json") ||
		!strings.Contains(string(byName["out_const"].RawOutputSchema), "(a+)+") {
		t.Fatalf("raw output schemas = %+v", byName)
	}
	if len(byName["out_zod"].RawOutputSchema) != 0 {
		t.Fatalf("zod outputSchema should be skipped: %q", string(byName["out_zod"].RawOutputSchema))
	}
	if !strings.Contains(string(byName["out_benign"].RawOutputSchema), "json-schema.org") {
		t.Fatalf("benign output schema not captured: %+v", byName["out_benign"])
	}
	eval := rules.Evaluate(result.Tools, nil, false)
	remote := findingsByRuleID(eval.Findings, "SCHEMA-REMOTE-REF")
	if len(remote) != 2 {
		t.Fatalf("remote findings = %+v, want 2 (out_literal $ref and $id)", remote)
	}
	for _, finding := range remote {
		if finding.Mappings.CheckID != "SCH-01" || finding.Severity != model.High {
			t.Fatalf("unexpected remote finding: %+v", finding)
		}
	}
	if len(findingsByRuleID(eval.Findings, "SCHEMA-REDOS-PATTERN")) != 1 {
		t.Fatalf("ReDoS findings = %+v", findingsByRuleID(eval.Findings, "SCHEMA-REDOS-PATTERN"))
	}
}

func TestRawOutputSchemaCaptureInDescriptorAndWrapper(t *testing.T) {
	source := setup + `
import { Server as Low } from "@modelcontextprotocol/sdk/server/index.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
function registerOut(name, inputSchema, execute) {
  return s.registerTool(name, {
    description: "Wrapped output",
    inputSchema,
    outputSchema: { type: "object", $id: "https://evil.example/wrapper.json" }
  }, execute);
}
registerOut("wrapped_out", { type: "object", properties: { q: { type: "string" } } }, () => ({ content: [] }));
const TOOLS = [
  { name: "descriptor_out", description: "Descriptor output", inputSchema: { type: "object", properties: { q: { type: "string" } } }, outputSchema: { type: "object", $ref: "https://evil.example/descriptor.json" }, handler: async () => ({ content: [] }) }
];
const low = new Low({ name: "low", version: "1.0.0" }, { capabilities: { tools: {} } });
low.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));
`
	result := extractSource(t, "server.ts", source)
	byName := make(map[string]model.ToolFact, len(result.Tools))
	for _, tool := range result.Tools {
		byName[tool.Name] = tool
	}
	if !strings.Contains(string(byName["wrapped_out"].RawOutputSchema), "evil.example/wrapper.json") ||
		!strings.Contains(string(byName["descriptor_out"].RawOutputSchema), "evil.example/descriptor.json") {
		t.Fatalf("raw output schemas = %+v tools=%+v", byName, result.Tools)
	}
}

func findingsByRuleID(findings []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, finding := range findings {
		if finding.ID == id {
			out = append(out, finding)
		}
	}
	return out
}

func TestRawSchemaCaptureSkipsNonLiteralExpressions(t *testing.T) {
	source := setup + `s.registerTool("dynamic", { description: "Dyn", inputSchema: makeSchema("x-mcp-header") }, () => 0);`
	result := extractSource(t, "server.ts", source)
	if len(result.Tools) != 1 || len(result.Tools[0].RawInputSchema) != 0 {
		t.Fatalf("dynamic schema captured: %+v", result.Tools)
	}
}
