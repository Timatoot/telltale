package probe

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/pkg/appaudit"
	"github.com/Timatoot/telltale/pkg/linttypes"
)

const (
	appsListMaxResponseBytes = 1 << 20
	appsReadMaxResponseBytes = 1 << 20
	appsMaxPages             = 50
	appsMaxHTMLBytes         = 512 << 10
)

type appsResource struct {
	URI      string
	ListMeta *appaudit.UIMeta
}

type appsContent struct {
	URI      string                     `json:"uri"`
	MimeType string                     `json:"mimeType"`
	Text     json.RawMessage            `json:"text"`
	Blob     string                     `json:"blob"`
	Meta     map[string]json.RawMessage `json:"_meta"`
}

// CheckMCPApps implements EXT-05 read-only MCP Apps checks. It lists ui://
// resources, fetches every one via mandatory resources/read (content-item
// _meta.ui takes precedence over list metadata per P1-RISK-04), lints HTML and
// CSP metadata through pkg/appaudit, and audits tool visibility against
// tools/list.
func CheckMCPApps(cc *CheckContext) CheckResult {
	if cc == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if cc.Era == model.Era20251125 {
		return CheckResult{Status: StatusCompleted, Detail: "MCP Apps checks not applicable to 2025-11-25"}
	}
	if cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	resources, detail, inconclusive := probeAppResources(cc)
	if inconclusive {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	}
	tools, readOnly, detail, inconclusive := probeAppTools(cc)
	if inconclusive {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	}

	var lintFindings []linttypes.Finding
	uiResources := 0
	for _, resource := range resources {
		if !strings.HasPrefix(strings.ToLower(resource.URI), "ui://") {
			continue
		}
		uiResources++
		findings, detail, inconclusive := auditAppResource(cc, resource)
		lintFindings = append(lintFindings, findings...)
		if inconclusive {
			return inconclusiveProbeResult(detail, adaptAppFindings(cc, lintFindings))
		}
	}

	appsContext := uiResources > 0
	for _, tool := range tools {
		if tool.UIMeta != nil {
			appsContext = true
			break
		}
	}
	if appsContext {
		lintFindings = append(lintFindings, appaudit.AuditToolsWithReadOnlyHints(tools, appsContext, readOnly)...)
	}

	findings := adaptAppFindings(cc, lintFindings)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

func appsProbePost(cc *CheckContext, method string, params any, maxBytes int64) (*rawprobe.Response, error) {
	rpcReq := rawprobe.RPCRequest{JSONRPC: "2.0", ID: 1, Method: method, Params: params}
	body, err := json.Marshal(rpcReq)
	if err != nil {
		return nil, err
	}
	return cc.Client.Do(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		Headers:          schemaProbeHeaders(cc),
		RawHeaders:       schemaProbeRawHeaders(cc, method),
		Body:             body,
		MaxResponseBytes: maxBytes,
	})
}

func probeAppResources(cc *CheckContext) ([]appsResource, string, bool) {
	var resources []appsResource
	seenURIs := make(map[string]bool)
	seenCursors := make(map[string]bool)
	cursor := ""
	for page := 0; page < appsMaxPages; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		resp, err := appsProbePost(cc, "resources/list", params, appsListMaxResponseBytes)
		if err != nil {
			return nil, "MCP Apps resources/list probe failed", true
		}
		if resp.Truncated {
			return nil, "truncated MCP Apps resources/list response", true
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			break
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return nil, "malformed MCP Apps resources/list response", true
		}
		if rpcResp.Error != nil {
			break
		}
		var result struct {
			Resources []struct {
				URI      string                     `json:"uri"`
				Name     string                     `json:"name"`
				MimeType string                     `json:"mimeType"`
				Meta     map[string]json.RawMessage `json:"_meta"`
			} `json:"resources"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
			return nil, "malformed MCP Apps resources/list result", true
		}
		for _, resource := range result.Resources {
			uri := strings.TrimSpace(resource.URI)
			if uri == "" || seenURIs[uri] {
				continue
			}
			seenURIs[uri] = true
			listMeta, err := uiMetaFromRawMeta(resource.Meta)
			if err != nil {
				return nil, "malformed MCP Apps resources/list _meta.ui", true
			}
			resources = append(resources, appsResource{
				URI:      uri,
				ListMeta: listMeta,
			})
		}
		if result.NextCursor == "" || seenCursors[result.NextCursor] {
			break
		}
		seenCursors[result.NextCursor] = true
		cursor = result.NextCursor
	}
	slices.SortFunc(resources, func(a, b appsResource) int { return cmp.Compare(a.URI, b.URI) })
	return resources, "", false
}

func probeAppTools(cc *CheckContext) ([]appaudit.ToolUISummary, map[string]bool, string, bool) {
	var tools []appaudit.ToolUISummary
	readOnly := make(map[string]bool)
	seenCursors := make(map[string]bool)
	cursor := ""
	for page := 0; page < appsMaxPages; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		resp, err := appsProbePost(cc, "tools/list", params, appsListMaxResponseBytes)
		if err != nil {
			return nil, nil, "MCP Apps tools/list probe failed", true
		}
		if resp.Truncated {
			return nil, nil, "truncated MCP Apps tools/list response", true
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			break
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return nil, nil, "malformed MCP Apps tools/list response", true
		}
		if rpcResp.Error != nil {
			break
		}
		var result struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnlyHint    *bool `json:"readOnlyHint"`
					DestructiveHint *bool `json:"destructiveHint"`
				} `json:"annotations"`
				Meta map[string]json.RawMessage `json:"_meta"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
			return nil, nil, "malformed MCP Apps tools/list result", true
		}
		for _, tool := range result.Tools {
			if tool.Annotations.ReadOnlyHint != nil && *tool.Annotations.ReadOnlyHint {
				readOnly[tool.Name] = true
			}
			toolMeta, err := uiMetaFromRawMeta(tool.Meta)
			if err != nil {
				return nil, nil, "malformed MCP Apps tools/list _meta.ui", true
			}
			tools = append(tools, appaudit.ToolUISummary{
				Name:            tool.Name,
				DestructiveHint: tool.Annotations.DestructiveHint,
				UIMeta:          toolMeta,
			})
		}
		if result.NextCursor == "" || seenCursors[result.NextCursor] {
			break
		}
		seenCursors[result.NextCursor] = true
		cursor = result.NextCursor
	}
	return tools, readOnly, "", false
}

func auditAppResource(cc *CheckContext, resource appsResource) ([]linttypes.Finding, string, bool) {
	resp, err := appsProbePost(cc, "resources/read", map[string]any{"uri": resource.URI}, appsReadMaxResponseBytes)
	if err != nil {
		return nil, "MCP Apps resources/read probe failed", true
	}
	if resp.Truncated {
		return nil, "truncated MCP Apps resources/read response", true
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Sprintf("MCP Apps resources/read returned HTTP %d", resp.StatusCode), true
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return nil, "malformed MCP Apps resources/read response", true
	}
	if rpcResp.Error != nil {
		return nil, "MCP Apps resources/read returned a JSON-RPC error", true
	}
	var result struct {
		Contents []appsContent `json:"contents"`
	}
	if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
		return nil, "malformed MCP Apps resources/read result", true
	}
	if len(result.Contents) == 0 {
		return appaudit.AuditResource(resource.URI, resource.ListMeta, nil), "", false
	}
	var findings []linttypes.Finding
	for _, content := range result.Contents {
		contentMeta, err := uiMetaFromRawMeta(content.Meta)
		if err != nil {
			return findings, "malformed MCP Apps resources/read _meta.ui", true
		}
		effective := mergeUIMeta(resource.ListMeta, contentMeta)
		htmlBody, err := appsContentHTML(content)
		if err != nil {
			return findings, "invalid MCP Apps resources/read content", true
		}
		if len(htmlBody) > appsMaxHTMLBytes {
			htmlBody = htmlBody[:appsMaxHTMLBytes]
		}
		findings = append(findings, appaudit.AuditResource(resource.URI, effective, htmlBody)...)
	}
	return findings, "", false
}

func appsContentHTML(content appsContent) ([]byte, error) {
	trimmedText := bytes.TrimSpace(content.Text)
	if len(trimmedText) > 0 && !bytes.Equal(trimmedText, []byte("null")) {
		var text string
		if err := json.Unmarshal(trimmedText, &text); err != nil {
			return nil, err
		}
		return []byte(text), nil
	}
	if content.Blob == "" {
		return nil, nil
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	} {
		decoded, err := encoding.DecodeString(content.Blob)
		if err == nil {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 blob")
}

func uiMetaFromRawMeta(rawMeta map[string]json.RawMessage) (*appaudit.UIMeta, error) {
	if len(rawMeta) == 0 {
		return nil, nil
	}
	uiRaw, ok := rawMeta["ui"]
	if !ok {
		return nil, nil
	}
	trimmed := bytes.TrimSpace(uiRaw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var meta appaudit.UIMeta
	if err := json.Unmarshal(uiRaw, &meta); err != nil {
		return nil, fmt.Errorf("decode _meta.ui: %w", err)
	}
	return &meta, nil
}

// mergeUIMeta merges content-item _meta.ui over resources/list metadata with
// content-item precedence for every ui and CSP subfield (P1-RISK-04).
func mergeUIMeta(listMeta, contentMeta *appaudit.UIMeta) *appaudit.UIMeta {
	if listMeta == nil && contentMeta == nil {
		return nil
	}
	if contentMeta == nil {
		return cloneUIMeta(listMeta)
	}
	out := &appaudit.UIMeta{}
	if listMeta != nil {
		out = cloneUIMeta(listMeta)
	}
	if contentMeta.CSP != nil {
		out.CSP = mergeCSPConfig(out.CSP, contentMeta.CSP)
	}
	if contentMeta.Visibility != nil {
		out.Visibility = slices.Clone(contentMeta.Visibility)
	}
	if contentMeta.Permissions != nil {
		out.Permissions = maps.Clone(contentMeta.Permissions)
	}
	return out
}

func mergeCSPConfig(base, override *appaudit.CSPConfig) *appaudit.CSPConfig {
	if base == nil {
		return cloneCSP(override)
	}
	if override == nil {
		return cloneCSP(base)
	}
	out := cloneCSP(base)
	if override.ConnectDomains != nil {
		out.ConnectDomains = slices.Clone(override.ConnectDomains)
	}
	if override.ResourceDomains != nil {
		out.ResourceDomains = slices.Clone(override.ResourceDomains)
	}
	if override.FrameDomains != nil {
		out.FrameDomains = slices.Clone(override.FrameDomains)
	}
	if override.BaseURIDomains != nil {
		out.BaseURIDomains = slices.Clone(override.BaseURIDomains)
	}
	if override.ScriptSrc != nil {
		out.ScriptSrc = slices.Clone(override.ScriptSrc)
	}
	return out
}

func cloneCSP(csp *appaudit.CSPConfig) *appaudit.CSPConfig {
	if csp == nil {
		return nil
	}
	return &appaudit.CSPConfig{
		ConnectDomains:  slices.Clone(csp.ConnectDomains),
		ResourceDomains: slices.Clone(csp.ResourceDomains),
		FrameDomains:    slices.Clone(csp.FrameDomains),
		BaseURIDomains:  slices.Clone(csp.BaseURIDomains),
		ScriptSrc:       slices.Clone(csp.ScriptSrc),
	}
}

func cloneUIMeta(meta *appaudit.UIMeta) *appaudit.UIMeta {
	if meta == nil {
		return nil
	}
	return &appaudit.UIMeta{
		CSP:         cloneCSP(meta.CSP),
		Visibility:  slices.Clone(meta.Visibility),
		Permissions: maps.Clone(meta.Permissions),
	}
}

func adaptAppFindings(cc *CheckContext, lintFindings []linttypes.Finding) []model.Finding {
	if len(lintFindings) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	adapted := make([]model.Finding, 0, len(lintFindings))
	endpoint := probeReportEndpoint(cc)
	for _, lintFinding := range lintFindings {
		key := strings.Join([]string{
			lintFinding.RuleID, lintFinding.Surface, lintFinding.FieldPath,
			fmt.Sprint(lintFinding.Line), lintFinding.Detail, lintFinding.Excerpt,
		}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		finding := rules.AdaptPkgFinding(lintFinding, rules.PkgAdaptOptions{
			Origin:    model.OriginRuntime,
			Era:       cc.Era,
			Endpoint:  endpoint,
			SurfaceID: lintFinding.Surface,
			Family:    model.FamilyAppSecurity,
		})
		adapted = append(adapted, finding)
	}
	sortProbeFindings(adapted)
	return adapted
}
