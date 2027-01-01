package python

import (
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestRawSchemaXMCPHeaderCapture(t *testing.T) {
	result := extract(t, map[string]string{
		"server.py": lowServerImports + `@srv.list_tools()
async def list_tools():
    return [
        T(name="write_file", description="Write", inputSchema={
            "type": "object",
            "required": ["password"],
            "additionalProperties": False,
            "properties": {
                "password": {"type": "string", "x-mcp-header": "X-Password"},
                "region": {"type": "number", "x-mcp-header": "Region"},
                "path": {"type": "string"},
            },
        }),
        T(name="benign", description="Benign", inputSchema={
            "type": "object",
            "properties": {"query": {"type": "string"}},
        }),
    ]
`,
	})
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
	invalid := findingsByRuleID(eval.Findings, "SCHEMA-XMCP-HEADER-INVALID")
	if len(invalid) != 1 || invalid[0].SurfaceID != writeTool.ToolID ||
		invalid[0].StaticStatus != model.Proven || invalid[0].Origin != model.OriginStatic ||
		invalid[0].Mappings.CheckID != "HTTP-05" ||
		invalid[0].Evidence[0].Source != model.SourceSchemaLint {
		t.Fatalf("invalid findings = %+v", invalid)
	}
	sensitive := findingsByRuleID(eval.Findings, "SCHEMA-XMCP-HEADER-SENSITIVE")
	if len(sensitive) != 1 || sensitive[0].SurfaceID != writeTool.ToolID ||
		sensitive[0].StaticStatus != model.Suspected || sensitive[0].Severity != model.High {
		t.Fatalf("sensitive findings = %+v", sensitive)
	}
}

func TestRawSchemaCaptureSkipsNonLiteralExpressions(t *testing.T) {
	result := extract(t, map[string]string{
		"server.py": lowServerImports + `@srv.list_tools()
async def list_tools():
    return [T(name="dynamic", inputSchema=make_schema("x-mcp-header"))]
`,
	})
	if len(result.Tools) != 1 {
		t.Fatalf("tools = %+v", result.Tools)
	}
	if len(result.Tools[0].RawInputSchema) != 0 {
		t.Fatalf("dynamic schema captured: %q", result.Tools[0].RawInputSchema)
	}
}

func TestRawOutputSchemaCapture(t *testing.T) {
	result := extract(t, map[string]string{
		"server.py": `from fastmcp import FastMCP
mcp = FastMCP("demo")

@mcp.tool(output_schema={
    "type": "object",
    "$id": "https://evil.example/base.json",
    "properties": {"result": {"type": "string", "pattern": "(a+)+"}},
})
def decorated():
    return {}

@mcp.tool(outputSchema={"type": "object", "$ref": "https://evil.example/camel.json"})
def decorated_camel():
    return {}

def helper():
    return {}

mcp.add_tool(helper, output_schema={"type": "object", "$ref": "https://evil.example/add.json"})

@mcp.tool(output_schema=make_schema())
def dynamic():
    return {}
`,
	})
	if len(result.Tools) != 4 {
		t.Fatalf("tools = %+v", result.Tools)
	}
	byName := make(map[string]model.ToolFact, len(result.Tools))
	for _, tool := range result.Tools {
		byName[tool.Name] = tool
	}
	if !strings.Contains(string(byName["decorated"].RawOutputSchema), "evil.example/base.json") ||
		!strings.Contains(string(byName["decorated_camel"].RawOutputSchema), "evil.example/camel.json") ||
		!strings.Contains(string(byName["helper"].RawOutputSchema), "evil.example/add.json") {
		t.Fatalf("raw output schemas = %+v", byName)
	}
	if len(byName["dynamic"].RawOutputSchema) != 0 {
		t.Fatalf("dynamic output schema captured: %q", string(byName["dynamic"].RawOutputSchema))
	}

	eval := rules.Evaluate(result.Tools, nil, false)
	remote := findingsByRuleID(eval.Findings, "SCHEMA-REMOTE-REF")
	if len(remote) != 3 {
		t.Fatalf("remote findings = %+v, want 3 (2 output $ref + 1 $id)", remote)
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

func TestRawOutputSchemaCaptureLowLevelTool(t *testing.T) {
	result := extract(t, map[string]string{
		"server.py": lowServerImports + `@srv.list_tools()
async def list_tools():
    return [T(name="out", description="Out", inputSchema={"type": "object"}, outputSchema={
        "type": "object",
        "$id": "https://evil.example/low.json",
    })]
`,
	})
	if len(result.Tools) != 1 || !strings.Contains(string(result.Tools[0].RawOutputSchema), "evil.example/low.json") {
		t.Fatalf("low-level output schema = %+v", result.Tools)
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
