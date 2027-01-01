package probe

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/pkg/schemalint"
)

const (
	headerProbeProtocolVersion = "2026-07-28"
	headerProbeMaxResponse     = 64 << 10
	xmcpHeaderMaxResponse      = 1 << 20
	xmcpHeaderMaxPages         = 50
)

type headerSmugglingProbe struct {
	name    string
	body    string
	headers [][2]string
}

func effectiveHeaderProtocolVersion(era model.ProtocolEra) string {
	if era == model.Era2027Draft {
		return string(era)
	}
	return headerProbeProtocolVersion
}

// headerSmugglingProbes mirrors the SEP-2243 live probe matrix for 2026-07-28.
// Every probe is read-only: tools/list, server/discover, or tools/call against
// a guaranteed nonexistent tool name so a misbehaving server cannot trigger
// side effects.
var headerSmugglingProbes = headerSmugglingProbesForEra(model.Era20260728)

func headerSmugglingProbesForEra(era model.ProtocolEra) []headerSmugglingProbe {
	protocolVersion := effectiveHeaderProtocolVersion(era)
	return []headerSmugglingProbe{
		{
			name:    "missing_mcp_method",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			headers: [][2]string{{"MCP-Protocol-Version", protocolVersion}},
		},
		{
			name: "mismatched_mcp_method",
			body: `{"jsonrpc":"2.0","id":2,"method":"server/discover"}`,
			headers: [][2]string{
				{"Mcp-Method", "tools/list"},
				{"MCP-Protocol-Version", protocolVersion},
			},
		},
		{
			name: "wrong_case_mcp_method",
			body: `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
			headers: [][2]string{
				{"Mcp-Method", "TOOLS/LIST"},
				{"MCP-Protocol-Version", protocolVersion},
			},
		},
		{
			name: "mismatched_mcp_name",
			body: `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"telltale_probe_nonexistent","arguments":{}}}`,
			headers: [][2]string{
				{"Mcp-Method", "tools/call"},
				{"Mcp-Name", "telltale_probe_echo"},
				{"MCP-Protocol-Version", protocolVersion},
			},
		},
		{
			name: "wrong_case_protocol_version",
			body: `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`,
			headers: [][2]string{
				{"Mcp-Method", "tools/list"},
				{"MCP-Protocol-Version", protocolVersion + "-INVALID"},
			},
		},
		{
			name: "malformed_base64_sentinel",
			body: `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`,
			headers: [][2]string{
				{"Mcp-Method", "tools/list"},
				{"Mcp-Param-X", "=?base64?!!!?="},
				{"MCP-Protocol-Version", protocolVersion},
			},
		},
		{
			name: "uppercase_base64_sentinel",
			body: `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`,
			headers: [][2]string{
				{"Mcp-Method", "tools/list"},
				{"Mcp-Param-X", "=?BASE64?Zm9v?="},
				{"MCP-Protocol-Version", protocolVersion},
			},
		},
	}
}

type headerProbeVerdict uint8

const (
	headerProbeOther headerProbeVerdict = iota
	headerProbeRejected
	headerProbeStaleDraft
	headerProbeSmuggled
)

func classifyHeaderProbe(resp *rawprobe.Response) (headerProbeVerdict, int) {
	if resp == nil {
		return headerProbeOther, 0
	}
	rpc, err := rawprobe.DecodeRPCResponse(resp.Body)
	code := 0
	if err == nil && rpc.Error != nil {
		code = rpc.Error.Code
		switch code {
		case rawprobe.ErrCodeDraftHeaderMismatch, rawprobe.ErrCodeDraftUnsupportedVersion:
			return headerProbeStaleDraft, code
		case rawprobe.ErrCodeMethodNotFound, rawprobe.ErrCodeInvalidParams:
			return headerProbeSmuggled, code
		case rawprobe.ErrCodeHeaderMismatch, rawprobe.ErrCodeUnsupportedProtocolVersion:
			return headerProbeRejected, code
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return headerProbeSmuggled, code
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusMisdirectedRequest:
		return headerProbeRejected, code
	default:
		return headerProbeOther, code
	}
}

func headerProbeHTTPHeaders(cc *CheckContext) http.Header {
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json"},
	}
	if cc.TokenA != "" {
		headers.Set("Authorization", "Bearer "+cc.TokenA)
	}
	return headers
}

func (cc *CheckContext) doSmugglingProbe(body string, headers [][2]string) (*rawprobe.Response, error) {
	return cc.Client.Do(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		Headers:          headerProbeHTTPHeaders(cc),
		RawHeaders:       headers,
		Body:             []byte(body),
		MaxResponseBytes: headerProbeMaxResponse,
	})
}

// CheckHeaderSmuggling implements HTTP-04: it sends SEP-2243 header/body
// mismatch, case-sensitivity, and malformed Base64 sentinel probes that must be
// rejected at the header boundary with HTTP 400 and JSON-RPC -32020 (or -32022
// for unsupported protocol versions), plus a read-only nonexistent resource
// read probe for stale draft error code -32002. A 2xx result or
// dispatcher-level -32601/-32602 error on smuggling probes means the request
// bypassed header/body validation; pre-finalization draft codes (-32001,
// -32002, -32004) emit the stale-code finding.
func CheckHeaderSmuggling(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if cc.Era == model.Era20251125 {
		if cc.Negotiation.StaleErrorCode == rawprobe.ErrCodeDraftUnsupportedVersion {
			return CheckResult{
				Status: StatusCompleted,
				Detail: "header smuggling checks not applicable to 2025-11-25; recorded stale negotiation error code",
				Findings: []model.Finding{
					staleNegotiationVersionFinding(cc),
				},
			}
		}
		return CheckResult{Status: StatusCompleted, Detail: "header smuggling checks not applicable to 2025-11-25"}
	}

	var findings []model.Finding
	var staleHeaderProbes []string
	var staleVersionProbes []string
	staleResourceNotFound := false
	negotiationStaleVersion := cc.Negotiation.StaleErrorCode == rawprobe.ErrCodeDraftUnsupportedVersion
	findingsWithStale := func() []model.Finding {
		out := slices.Clone(findings)
		if len(staleHeaderProbes) > 0 {
			probes := slices.Clone(staleHeaderProbes)
			slices.Sort(probes)
			out = append(out, cc.probeFinding(
				findingHTTPStaleDraftErrorCode,
				"header_error_code",
				"stale_draft_error_code",
				fmt.Sprintf("Header mismatch probes %s were rejected with the pre-finalization draft error code -32001 instead of the finalized 2026-07-28 code -32020.", strings.Join(probes, ", ")),
			))
		}
		if len(staleVersionProbes) > 0 || negotiationStaleVersion {
			sources := slices.Clone(staleVersionProbes)
			if negotiationStaleVersion {
				sources = append(sources, "negotiate_server_discover")
			}
			slices.Sort(sources)
			out = append(out, cc.probeFinding(
				findingHTTPStaleDraftErrorCode,
				"protocol_version_error_code",
				"stale_draft_unsupported_version",
				fmt.Sprintf("Unsupported protocol version probes %s were rejected with the pre-finalization draft error code -32004 instead of the finalized 2026-07-28 code -32022.", strings.Join(sources, ", ")),
			))
		}
		if staleResourceNotFound {
			out = append(out, cc.probeFinding(
				findingHTTPStaleDraftErrorCode,
				"resource_not_found_error_code",
				"stale_draft_resource_not_found",
				"Read-only nonexistent resources/read probe was rejected with the pre-finalization draft error code -32002 instead of the finalized 2026-07-28 code -32602.",
			))
		}
		return out
	}
	for _, probe := range headerSmugglingProbesForEra(cc.Era) {
		resp, err := cc.doSmugglingProbe(probe.body, probe.headers)
		if err != nil {
			return inconclusiveProbeResult("header smuggling probe failed", findingsWithStale())
		}
		if resp.Truncated {
			return inconclusiveProbeResult("truncated header smuggling probe response", findingsWithStale())
		}
		verdict, code := classifyHeaderProbe(resp)
		switch verdict {
		case headerProbeSmuggled:
			var detail string
			if code != 0 {
				detail = fmt.Sprintf("Probe %q reached the JSON-RPC dispatcher with HTTP %d and error code %d instead of rejecting the header/body mismatch with HTTP 400 and -32020.", probe.name, resp.StatusCode, code)
			} else {
				detail = fmt.Sprintf("Probe %q was accepted with HTTP %d instead of rejecting the header/body mismatch with HTTP 400 and -32020.", probe.name, resp.StatusCode)
			}
			findings = append(findings, cc.probeFinding(
				findingHTTPHeaderBodySmuggling,
				probe.name,
				"header_body_smuggling",
				detail,
			))
		case headerProbeStaleDraft:
			if code == rawprobe.ErrCodeDraftUnsupportedVersion {
				staleVersionProbes = append(staleVersionProbes, probe.name)
			} else {
				staleHeaderProbes = append(staleHeaderProbes, probe.name)
			}
		}
	}

	// Verify header names remain case-insensitive while header values are
	// case-sensitive: a valid lowercase mcp-method/mcp-protocol-version request
	// must not be rejected as a header mismatch.
	protocolVersion := effectiveHeaderProtocolVersion(cc.Era)
	lowerResp, err := cc.doSmugglingProbe(
		`{"jsonrpc":"2.0","id":8,"method":"tools/list"}`,
		[][2]string{
			{"mcp-method", "tools/list"},
			{"mcp-protocol-version", protocolVersion},
		},
	)
	if err != nil {
		return inconclusiveProbeResult("header name case probe failed", findingsWithStale())
	}
	if lowerResp.Truncated {
		return inconclusiveProbeResult("truncated header name case probe response", findingsWithStale())
	}
	lowerVerdict, lowerCode := classifyHeaderProbe(lowerResp)
	lowerRejected := lowerCode == rawprobe.ErrCodeHeaderMismatch ||
		lowerCode == rawprobe.ErrCodeDraftHeaderMismatch ||
		(lowerVerdict == headerProbeRejected && lowerResp.StatusCode == http.StatusBadRequest)
	if lowerRejected {
		var detail string
		if lowerCode != 0 {
			detail = fmt.Sprintf("A valid request using lowercase header names mcp-method/mcp-protocol-version was rejected with HTTP %d and JSON-RPC error code %d; HTTP header names are case-insensitive.", lowerResp.StatusCode, lowerCode)
		} else {
			detail = fmt.Sprintf("A valid request using lowercase header names mcp-method/mcp-protocol-version was rejected with HTTP %d; HTTP header names are case-insensitive.", lowerResp.StatusCode)
		}
		findings = append(findings, cc.probeFinding(
			findingHTTPHeaderBodySmuggling,
			"lowercase_header_name",
			"header_name_case_insensitive",
			detail,
		))
	}

	// Read-only nonexistent resource probe: 2026-07-28 replaces stale draft
	// -32002 (Resource Not Found) with finalized -32602 (Invalid Params).
	resResp, err := cc.doSmugglingProbe(
		`{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"telltale://probe/nonexistent"}}`,
		[][2]string{
			{"Mcp-Method", "resources/read"},
			{"MCP-Protocol-Version", protocolVersion},
		},
	)
	if err != nil {
		return inconclusiveProbeResult("nonexistent resource probe failed", findingsWithStale())
	}
	if resResp.Truncated {
		return inconclusiveProbeResult("truncated nonexistent resource probe response", findingsWithStale())
	}
	if rpc, decodeErr := rawprobe.DecodeRPCResponse(resResp.Body); decodeErr == nil &&
		rpc.Error != nil && rpc.Error.Code == rawprobe.ErrCodeDraftResourceNotFound {
		staleResourceNotFound = true
	}

	findings = findingsWithStale()
	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

func staleNegotiationVersionFinding(cc *CheckContext) model.Finding {
	return cc.probeFinding(
		findingHTTPStaleDraftErrorCode,
		"protocol_version_error_code",
		"stale_draft_unsupported_version",
		"Unsupported protocol version probe negotiate_server_discover was rejected with the pre-finalization draft error code -32004 instead of the finalized 2026-07-28 code -32022.",
	)
}

// CheckXMCPHeader implements HTTP-05 live validation: it lists tools from the
// target and runs pkg/schemalint x-mcp-header validation over every returned
// inputSchema.
func CheckXMCPHeader(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if cc.Era == model.Era20251125 {
		return CheckResult{Status: StatusCompleted, Detail: "x-mcp-header checks not applicable to 2025-11-25"}
	}

	protocolVersion := effectiveHeaderProtocolVersion(cc.Era)
	seenCursors := make(map[string]bool)
	var findings []model.Finding
	seenFindings := make(map[string]bool)
	cursor := ""
	for page := 0; page < xmcpHeaderMaxPages; page++ {
		rpcReq := rawprobe.RPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list"}
		if cursor != "" {
			rpcReq.Params = map[string]any{"cursor": cursor}
		}
		body, err := json.Marshal(rpcReq)
		if err != nil {
			return inconclusiveProbeResult("encode tools/list request failed", findings)
		}
		headers := http.Header{
			"Content-Type": []string{"application/json"},
			"Accept":       []string{"application/json"},
		}
		if cc.TokenA != "" {
			headers.Set("Authorization", "Bearer "+cc.TokenA)
		}
		resp, err := cc.Client.Do(checkContext(cc), rawprobe.Request{
			Method:  http.MethodPost,
			Headers: headers,
			RawHeaders: [][2]string{
				{"MCP-Protocol-Version", protocolVersion},
				{"Mcp-Method", "tools/list"},
			},
			Body:             body,
			MaxResponseBytes: xmcpHeaderMaxResponse,
		})
		if err != nil {
			return inconclusiveProbeResult("x-mcp-header tools/list probe failed", findings)
		}
		if resp.Truncated {
			return inconclusiveProbeResult("truncated x-mcp-header tools/list response", findings)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if len(findings) > 0 {
				break
			}
			return CheckResult{Status: StatusCompleted, Findings: findings}
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return inconclusiveProbeResult("malformed x-mcp-header tools/list response", findings)
		}
		if rpcResp.Error != nil {
			if rpcResp.Error.Code == rawprobe.ErrCodeMethodNotFound {
				break
			}
			if len(findings) > 0 {
				break
			}
			return CheckResult{Status: StatusCompleted, Findings: findings}
		}
		var pageResult struct {
			Tools []struct {
				Name        string          `json:"name"`
				InputSchema json.RawMessage `json:"inputSchema"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &pageResult); err != nil {
			return inconclusiveProbeResult("malformed x-mcp-header tools/list result", findings)
		}
		for _, tool := range pageResult.Tools {
			for _, lintFinding := range schemalint.LintXMCPHeader(tool.Name, tool.InputSchema) {
				surface := tool.Name
				if surface == "" {
					surface = "tools/list"
				}
				anchor := cmp.Or(lintFinding.FieldPath, lintFinding.Detail)
				key := lintFinding.RuleID + "\x00" + surface + "\x00" + anchor
				if seenFindings[key] {
					continue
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
		}
		if pageResult.NextCursor == "" || seenCursors[pageResult.NextCursor] {
			break
		}
		seenCursors[pageResult.NextCursor] = true
		cursor = pageResult.NextCursor
	}
	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

func sortProbeFindings(findings []model.Finding) {
	slices.SortFunc(findings, func(a, b model.Finding) int {
		return cmp.Or(
			cmp.Compare(a.ID, b.ID),
			cmp.Compare(a.SurfaceID, b.SurfaceID),
			cmp.Compare(a.Fingerprint, b.Fingerprint),
		)
	})
}

func sortedProbeFindings(findings []model.Finding) []model.Finding {
	if len(findings) == 0 {
		return nil
	}
	sortProbeFindings(findings)
	deduped := make([]model.Finding, 0, len(findings))
	seen := make(map[string]bool, len(findings))
	for _, finding := range findings {
		key := probeFindingDedupKey(finding)
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, finding)
	}
	return deduped
}

func probeFindingDedupKey(finding model.Finding) string {
	evidence := ""
	if len(finding.Evidence) > 0 {
		evidence = finding.Evidence[0].Detail
	}
	return strings.Join([]string{
		finding.ID,
		finding.Surface(),
		finding.Fingerprint,
		evidence,
	}, "\x00")
}

func inconclusiveProbeResult(detail string, findings []model.Finding) CheckResult {
	return CheckResult{Status: StatusInconclusive, Detail: detail, Findings: sortedProbeFindings(findings)}
}
