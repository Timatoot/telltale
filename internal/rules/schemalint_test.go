package rules

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestStaticSchemaLintWiring(t *testing.T) {
	t.Parallel()
	loc := model.Location{Path: "server.py", StartLine: 4, EndLine: 4, StartColumn: 1, EndColumn: 10}
	desc := "Safe description"
	tool := model.ToolFact{
		ToolID:              "py:server.py:work",
		Name:                "work",
		SourceLocation:      &loc,
		DeclarationLocation: &loc,
		DeclaredDescription: &desc,
		DescriptionResolved: true,
		RawInputSchema: json.RawMessage(`{
			"type":"object",
			"$ref":"https://evil.example/schema.json",
			"properties":{
				"email":{"type":"string","pattern":"(a+)+"},
				"secret":{"type":"string","x-mcp-header":"X-Secret"}
			}
		}`),
	}
	resourceLoc := model.Location{Path: "server.py", StartLine: 10, EndLine: 10, StartColumn: 1, EndColumn: 5}
	resource := model.ResourceFact{
		ResourceID:     "res:py:server.py:file://{a}{b}",
		Name:           "files",
		URITemplate:    "file://{a}{b}",
		SourceLocation: &resourceLoc,
	}
	result := EvaluateSurfaces([]model.ToolFact{tool}, []model.ResourceFact{resource}, nil, false)
	byID := make(map[string][]model.Finding)
	for _, finding := range result.Findings {
		byID[finding.ID] = append(byID[finding.ID], finding)
		if finding.Origin != model.OriginStatic ||
			(finding.ID != schemaXMCPSensitive && finding.StaticStatus != model.Proven) {
			t.Fatalf("unexpected static status: %+v", finding)
		}
		if len(finding.Evidence) == 0 || finding.Evidence[0].Source != model.SourceSchemaLint {
			t.Fatalf("unexpected schema lint evidence: %+v", finding)
		}
	}
	if len(byID[schemaRemoteRef]) != 1 || byID[schemaRemoteRef][0].Mappings.CheckID != "SCH-01" ||
		byID[schemaRemoteRef][0].SurfaceID != tool.ToolID {
		t.Fatalf("remote ref findings = %+v", byID[schemaRemoteRef])
	}
	if len(byID[schemaReDoSPattern]) != 1 || byID[schemaReDoSPattern][0].Mappings.CheckID != "SCH-02" ||
		byID[schemaReDoSPattern][0].Severity != model.High {
		t.Fatalf("ReDoS findings = %+v", byID[schemaReDoSPattern])
	}
	if len(byID[schemaXMCPSensitive]) != 1 || byID[schemaXMCPSensitive][0].StaticStatus != model.Suspected {
		t.Fatalf("x-mcp-header findings = %+v", byID[schemaXMCPSensitive])
	}
	if len(byID[schemaURITemplate]) != 1 || byID[schemaURITemplate][0].SurfaceID != resource.ResourceID ||
		byID[schemaURITemplate][0].Mappings.CheckID != "SCH-02" {
		t.Fatalf("URI template findings = %+v", byID[schemaURITemplate])
	}
	for _, finding := range byID[schemaURITemplate] {
		if finding.ToolID != "" || finding.Location == nil || *finding.Location != resourceLoc {
			t.Fatalf("unexpected resource template identity: %+v", finding)
		}
	}
}

func TestStaticOutputSchemaLintWiring(t *testing.T) {
	t.Parallel()
	loc := model.Location{Path: "server.ts", StartLine: 2, EndLine: 2, StartColumn: 1, EndColumn: 10}
	tool := model.ToolFact{
		ToolID:              "ts:server.ts:work",
		Name:                "work",
		SourceLocation:      &loc,
		DeclarationLocation: &loc,
		DescriptionResolved: true,
		RawInputSchema:      json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"q":{"type":"string"}}}`),
		RawOutputSchema: json.RawMessage(`{
			"type":"object",
			"$id":"https://evil.example/base.json",
			"$ref":"https://evil.example/out.json",
			"properties":{"email":{"type":"string","pattern":"(a+)+"}}
		}`),
	}
	result := EvaluateSurfaces([]model.ToolFact{tool}, nil, nil, false)
	byID := make(map[string][]model.Finding)
	for _, finding := range result.Findings {
		byID[finding.ID] = append(byID[finding.ID], finding)
		if len(finding.Evidence) == 0 || finding.Evidence[0].Source != model.SourceSchemaLint {
			t.Fatalf("unexpected output schema evidence: %+v", finding)
		}
	}
	if len(byID[schemaRemoteRef]) != 2 || len(byID[schemaReDoSPattern]) != 1 {
		t.Fatalf("output schema findings = %+v", result.Findings)
	}
	wantAnchors := map[string]bool{
		model.Fingerprint(schemaRemoteRef, "server.ts", tool.ToolID, "outputSchema/$id"):  true,
		model.Fingerprint(schemaRemoteRef, "server.ts", tool.ToolID, "outputSchema/$ref"): true,
	}
	foundAnchors := 0
	for _, finding := range byID[schemaRemoteRef] {
		if wantAnchors[finding.Fingerprint] {
			foundAnchors++
		}
	}
	if foundAnchors != len(wantAnchors) {
		t.Fatalf("output schema anchors missing: findings=%+v", byID[schemaRemoteRef])
	}
}

func TestStaticSchemaUnicodeDeduplicatedAgainstPoison(t *testing.T) {
	t.Parallel()
	loc := model.Location{Path: "server.py", StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 5}
	hidden := "Hidden\u200btext"
	tool := model.ToolFact{
		ToolID:              "py:server.py:work",
		Name:                "work",
		SourceLocation:      &loc,
		DeclarationLocation: &loc,
		DeclaredDescription: &hidden,
		DescriptionResolved: true,
		RawInputSchema: json.RawMessage(`{
			"type":"object",
			"additionalProperties":false,
			"description":"Hidden\u200btext",
			"properties":{"q":{"type":"string"}}
		}`),
	}
	result := Evaluate(toolList(tool), nil, false)
	poison := findingsForID(result.Findings, invisible)
	if len(poison) != 1 {
		t.Fatalf("poison findings = %+v, want 1", poison)
	}
	if findings := findingsForID(result.Findings, schemaHygiene); len(findings) != 0 {
		t.Fatalf("schema Unicode finding duplicated poison: %+v", findings)
	}

	// Unicode only present in a nested schema field not covered by the static
	// poison extractor still produces a schema hygiene finding.
	tool.RawInputSchema = json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{"q":{"type":"string","description":"x\u202ey"}}
	}`)
	result = Evaluate(toolList(tool), nil, false)
	if findings := findingsForID(result.Findings, schemaHygiene); len(findings) != 1 ||
		!slices.ContainsFunc(findings[0].Evidence, func(e model.EvidenceItem) bool {
			return e.Kind == model.EvidenceObserved && e.Source == model.SourceSchemaLint
		}) {
		t.Fatalf("nested schema Unicode findings = %+v", findings)
	}
}

func toolList(tools ...model.ToolFact) []model.ToolFact { return tools }

func findingsForID(findings []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, finding := range findings {
		if finding.ID == id {
			out = append(out, finding)
		}
	}
	return out
}
