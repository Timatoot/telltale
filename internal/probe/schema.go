package probe

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/pkg/linttypes"
	"github.com/Timatoot/telltale/pkg/schemalint"
)

const (
	schemaProbeMaxResponseBytes = 1 << 20
	schemaProbeMaxPages         = 50
)

// CheckSchemaHygiene implements SCH-01–SCH-03 live schema hygiene checks. It
// walks tools/list and resources/templates/list with read-only JSON-RPC
// requests and passes every tool schema and URI template into pkg/schemalint.
// HTTP-05 x-mcp-header findings remain owned by CheckXMCPHeader and are
// filtered here to avoid duplicate report entries.
func CheckSchemaHygiene(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}

	var findings []model.Finding
	seenFindings := make(map[string]bool)
	addLintFinding := func(lintFinding linttypes.Finding, fallbackSurface string) {
		if lintFinding.RuleID == schemalint.RuleXMCPHeaderInvalid || lintFinding.RuleID == schemalint.RuleXMCPHeaderSensitive {
			return
		}
		surface := cmp.Or(lintFinding.Surface, fallbackSurface, "tools/list")
		anchor := cmp.Or(lintFinding.FieldPath, lintFinding.Detail, lintFinding.RuleID)
		key := lintFinding.RuleID + "\x00" + surface + "\x00" + anchor + "\x00" + lintFinding.Detail
		if seenFindings[key] {
			return
		}
		seenFindings[key] = true
		detail := lintFinding.Detail
		if lintFinding.FieldPath != "" && !strings.Contains(detail, lintFinding.FieldPath) {
			detail = fmt.Sprintf("%s at %s", detail, lintFinding.FieldPath)
		}
		finding := cc.probeFinding(lintFinding.RuleID, surface, anchor, detail)
		if len(finding.Evidence) > 0 {
			finding.Evidence[0].Source = model.SourceSchemaLint
		}
		findings = append(findings, finding)
	}

	if result, stop := schemaProbeTools(cc, addLintFinding); stop {
		sortProbeFindings(findings)
		result.Findings = findings
		if result.Status == "" {
			result.Status = StatusCompleted
		}
		return result
	}
	if result, stop := schemaProbeResourceTemplates(cc, addLintFinding); stop {
		sortProbeFindings(findings)
		result.Findings = findings
		if result.Status == "" {
			result.Status = StatusCompleted
		}
		return result
	}
	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

// CheckSchemaLint is an alias for CheckSchemaHygiene.
func CheckSchemaLint(cc *CheckContext) CheckResult {
	return CheckSchemaHygiene(cc)
}

func schemaProbeHeaders(cc *CheckContext) http.Header {
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json"},
	}
	if cc != nil && cc.TokenA != "" {
		headers.Set("Authorization", "Bearer "+cc.TokenA)
	}
	return headers
}

func schemaProbeRawHeaders(cc *CheckContext, method string) [][2]string {
	if cc != nil && cc.Era == model.Era20251125 {
		return nil
	}
	version := headerProbeProtocolVersion
	if cc != nil && cc.Era == model.Era2027Draft {
		version = string(cc.Era)
	}
	return [][2]string{
		{"MCP-Protocol-Version", version},
		{"Mcp-Method", method},
	}
}

func schemaProbePost(cc *CheckContext, method, cursor string) (*rawprobe.Response, error) {
	rpcReq := rawprobe.RPCRequest{JSONRPC: "2.0", ID: 1, Method: method}
	if cursor != "" {
		rpcReq.Params = map[string]any{"cursor": cursor}
	}
	body, err := json.Marshal(rpcReq)
	if err != nil {
		return nil, err
	}
	return cc.Client.Do(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		Headers:          schemaProbeHeaders(cc),
		RawHeaders:       schemaProbeRawHeaders(cc, method),
		Body:             body,
		MaxResponseBytes: schemaProbeMaxResponseBytes,
	})
}

func schemaProbeTools(cc *CheckContext, add func(linttypes.Finding, string)) (CheckResult, bool) {
	seenCursors := make(map[string]bool)
	cursor := ""
	for page := 0; page < schemaProbeMaxPages; page++ {
		resp, err := schemaProbePost(cc, "tools/list", cursor)
		if err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "schema hygiene tools/list probe failed"}, true
		}
		if resp.Truncated {
			return CheckResult{Status: StatusInconclusive, Detail: "truncated schema hygiene tools/list response"}, true
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return CheckResult{}, false
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "malformed schema hygiene tools/list response"}, true
		}
		if rpcResp.Error != nil {
			return CheckResult{}, false
		}
		var result struct {
			Tools []struct {
				Name         string          `json:"name"`
				Description  string          `json:"description"`
				InputSchema  json.RawMessage `json:"inputSchema"`
				OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "malformed schema hygiene tools/list result"}, true
		}
		for _, tool := range result.Tools {
			for _, lintFinding := range schemalint.LintToolWithOutputSchema(tool.Name, tool.Description, tool.InputSchema, tool.OutputSchema, schemalint.Options{}) {
				add(lintFinding, "tools/list")
			}
		}
		if result.NextCursor == "" || seenCursors[result.NextCursor] {
			return CheckResult{}, false
		}
		seenCursors[result.NextCursor] = true
		cursor = result.NextCursor
	}
	return CheckResult{}, false
}

func schemaProbeResourceTemplates(cc *CheckContext, add func(linttypes.Finding, string)) (CheckResult, bool) {
	seenCursors := make(map[string]bool)
	cursor := ""
	for page := 0; page < schemaProbeMaxPages; page++ {
		resp, err := schemaProbePost(cc, "resources/templates/list", cursor)
		if err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "schema hygiene resources/templates/list probe failed"}, true
		}
		if resp.Truncated {
			return CheckResult{Status: StatusInconclusive, Detail: "truncated schema hygiene resources/templates/list response"}, true
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return CheckResult{}, false
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "malformed schema hygiene resources/templates/list response"}, true
		}
		if rpcResp.Error != nil {
			return CheckResult{}, false
		}
		var result struct {
			ResourceTemplates []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				URITemplate string `json:"uriTemplate"`
			} `json:"resourceTemplates"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "malformed schema hygiene resources/templates/list result"}, true
		}
		for _, template := range result.ResourceTemplates {
			surface := cmp.Or(template.Name, template.URITemplate, "resources/templates/list")
			for _, lintFinding := range schemalint.LintURITemplate(surface, template.URITemplate) {
				add(lintFinding, surface)
			}
		}
		if result.NextCursor == "" || seenCursors[result.NextCursor] {
			return CheckResult{}, false
		}
		seenCursors[result.NextCursor] = true
		cursor = result.NextCursor
	}
	return CheckResult{}, false
}
