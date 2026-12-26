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
