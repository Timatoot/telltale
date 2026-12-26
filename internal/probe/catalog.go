package probe

import (
	"slices"

	"github.com/Timatoot/telltale/internal/model"
)

// catalogEntry is the fixed metadata registered for one live probe finding ID.
// Severity, family, mappings, and normative level are stable contracts from
// docs/PLAN_P0.md; presentation text is fixed per finding ID as well.
type catalogEntry struct {
	CheckID        string
	Severity       model.Severity
	Family         model.Family
	CWE            []string
	OWASP          []string
	SpecRefs       []string
	NormativeLevel model.NormativeLevel
	Title          string
	Summary        string
	Remediation    string
}

const (
	findingHTTPDNSRebindingOrigin       = "HTTP-DNS-REBINDING-ORIGIN"
	findingHTTPDNSRebindingHost         = "HTTP-DNS-REBINDING-HOST"
	findingHTTPAllowedHostsLeak         = "HTTP-ALLOWED-HOSTS-LEAK"
	findingHTTPOriginRequiredNonBrowser = "HTTP-ORIGIN-REQUIRED-FOR-NONBROWSER"
	findingHTTPStatelessMethodDrift     = "HTTP-STATELESS-METHOD-DRIFT"
	findingHTTPStatelessSessionHonored  = "HTTP-STATELESS-SESSION-HONORED"
	findingHTTPLegacyEndpointDrift      = "HTTP-LEGACY-ENDPOINT-DRIFT"
	findingHTTPHeaderBodySmuggling      = "HTTP-HEADER-BODY-SMUGGLING"
	findingHTTPStaleDraftErrorCode      = "HTTP-STALE-DRAFT-ERROR-CODE"
	findingSchemaXMCPHeaderInvalid      = "SCHEMA-XMCP-HEADER-INVALID"
	findingSchemaXMCPHeaderSensitive    = "SCHEMA-XMCP-HEADER-SENSITIVE"
)

var findingCatalog = map[string]catalogEntry{
	findingHTTPDNSRebindingOrigin: {
		CheckID:        "HTTP-01",
		Severity:       model.High,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-350", "CWE-346"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-3609"},
		NormativeLevel: model.NormativeMUST,
		Title:          "HTTP endpoint accepted a disallowed Origin",
		Summary:        "The MCP HTTP endpoint executed a request carrying a disallowed Origin header instead of rejecting it with HTTP 403.",
		Remediation:    "Reject requests with unexpected, null, or lookalike Origin headers before MCP dispatch with HTTP 403.",
	},
	findingHTTPDNSRebindingHost: {
		CheckID:        "HTTP-01",
		Severity:       model.High,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-350", "CWE-346"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-3609"},
		NormativeLevel: model.NormativeMUST,
		Title:          "HTTP endpoint accepted a spoofed Host header",
		Summary:        "The MCP HTTP endpoint accepted a request whose Host header does not match the configured allowed hosts, including requests paired with a matching spoofed Origin.",
		Remediation:    "Validate the Host header against an explicit allowlist and reject unknown hosts with HTTP 421 or HTTP 403 before MCP dispatch.",
	},
	findingHTTPAllowedHostsLeak: {
		CheckID:        "HTTP-01",
		Severity:       model.Low,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-200"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-3609"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "HTTP error response disclosed allowed hosts or origins",
		Summary:        "An HTTP error response enumerated server-side allowed host or origin configuration.",
		Remediation:    "Return a generic rejection message without enumerating configured hosts, origins, or internal addresses.",
	},
	findingHTTPOriginRequiredNonBrowser: {
		CheckID:        "HTTP-01",
		Severity:       model.Low,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-757"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"2026-07-28"},
		NormativeLevel: model.NormativeMUST,
		Title:          "HTTP endpoint required Origin from a non-browser client",
		Summary:        "The MCP HTTP endpoint rejected a request that omitted Origin even though a valid-Origin baseline succeeded; non-browser MCP clients legitimately omit Origin.",
		Remediation:    "Treat a missing Origin header as acceptable for non-browser clients; reject only disallowed Origin values when the header is present.",
	},
	findingHTTPStatelessMethodDrift: {
		CheckID:        "HTTP-02",
		Severity:       model.Medium,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-650"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"2026-07-28"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Stateless MCP endpoint accepted a stateful HTTP method",
		Summary:        "A 2026-07-28 MCP endpoint accepted GET or DELETE instead of returning HTTP 405 Method Not Allowed.",
		Remediation:    "Reject GET and DELETE on the stateless MCP endpoint with HTTP 405 Method Not Allowed and advertise POST.",
	},
	findingHTTPStatelessSessionHonored: {
		CheckID:        "HTTP-03",
		Severity:       model.Medium,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-384"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"2026-07-28"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Stateless MCP endpoint honored Mcp-Session-Id",
		Summary:        "A 2026-07-28 stateless MCP endpoint echoed or validated Mcp-Session-Id state instead of ignoring the header.",
		Remediation:    "Never emit or require Mcp-Session-Id on 2026-07-28 endpoints; handle every request statelessly.",
	},
	findingHTTPLegacyEndpointDrift: {
		CheckID:        "HTTP-07",
		Severity:       model.High,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-306", "CWE-346"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2596"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Legacy SSE endpoint exposed without matching protections",
		Summary:        "A legacy /sse or /messages endpoint remains reachable without the authentication or Origin protections enforced on the primary MCP endpoint.",
		Remediation:    "Remove legacy SSE endpoints or enforce the same authentication and Origin/Host validation as the primary MCP endpoint.",
	},
	findingHTTPHeaderBodySmuggling: {
		CheckID:        "HTTP-04",
		Severity:       model.High,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-444", "CWE-290"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2243"},
		NormativeLevel: model.NormativeMUST,
		Title:          "HTTP endpoint failed to enforce Mcp-Method/Mcp-Name header/body correspondence",
		Summary:        "The MCP HTTP endpoint accepted a malformed, mismatched, or wrongly cased Mcp-Method, Mcp-Name, MCP-Protocol-Version, or Mcp-Param-* header instead of rejecting it at the header boundary with HTTP 400 and JSON-RPC error -32020.",
		Remediation:    "Validate Mcp-Method, Mcp-Name, MCP-Protocol-Version, and Mcp-Param-* headers against the JSON-RPC request body before dispatch, case-sensitively on values, and reject mismatches with HTTP 400 and JSON-RPC error -32020.",
	},
	findingHTTPStaleDraftErrorCode: {
		CheckID:        "HTTP-04",
		Severity:       model.Low,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-755"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"2026-07-28"},
		NormativeLevel: model.NormativeMUST,
		Title:          "HTTP header mismatch returned a stale draft error code",
		Summary:        "The MCP HTTP endpoint rejected a header/body mismatch with the pre-finalization draft error code -32001 instead of the finalized 2026-07-28 code -32020.",
		Remediation:    "Replace draft header mismatch error -32001 with the finalized ErrCodeHeaderMismatch code -32020.",
	},
	findingSchemaXMCPHeaderInvalid: {
		CheckID:        "HTTP-05",
		Severity:       model.Medium,
		Family:         model.FamilySchemaHygiene,
		CWE:            []string{"CWE-113", "CWE-20"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-2243", "RFC-9110"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Invalid x-mcp-header schema annotation",
		Summary:        "A tool inputSchema declares an x-mcp-header annotation that violates SEP-2243 or RFC 9110 header-name, uniqueness, reachability, or scalar-type constraints.",
		Remediation:    "Use a unique RFC 9110 tchar header name (max 128 bytes) on a directly reachable top-level property whose type is string, boolean, or integer.",
	},
	findingSchemaXMCPHeaderSensitive: {
		CheckID:        "HTTP-05",
		Severity:       model.High,
		Family:         model.FamilySchemaHygiene,
		CWE:            []string{"CWE-532", "CWE-200"},
		OWASP:          []string{"MCP01"},
		SpecRefs:       []string{"SEP-2243"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "Sensitive data bound to an HTTP header via x-mcp-header",
		Summary:        "A tool parameter whose name or x-mcp-header annotation indicates credentials, secrets, or PII is mirrored into an HTTP request header.",
		Remediation:    "Do not mirror credentials, secrets, or PII into HTTP headers; pass them only in the authorized request body or omit the x-mcp-header annotation.",
	},
}

// buildProbeFinding constructs a runtime probe finding with fixed catalog
// metadata and a deterministic probe fingerprint.
func buildProbeFinding(id, endpoint, surface, anchor, detail string) model.Finding {
	entry, ok := findingCatalog[id]
	finding := model.Finding{
		ID:          id,
		Fingerprint: model.ProbeFingerprint(id, endpoint, surface, anchor),
		SurfaceID:   surface,
		Evidence: []model.EvidenceItem{{
			Kind:   model.EvidenceObserved,
			Source: model.SourceRawProbe,
			Detail: detail,
		}},
	}
	if !ok {
		return finding
	}
	finding.Family = entry.Family
	finding.Title = entry.Title
	finding.Summary = entry.Summary
	finding.Remediation = entry.Remediation
	finding.Severity = entry.Severity
	finding.Mappings = model.Mappings{
		CWE:      slices.Clone(entry.CWE),
		OWASP:    slices.Clone(entry.OWASP),
		SpecRefs: slices.Clone(entry.SpecRefs),
		CheckID:  entry.CheckID,
	}
	finding.NormativeLevel = entry.NormativeLevel
	return finding
}
