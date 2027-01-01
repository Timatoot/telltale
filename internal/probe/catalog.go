package probe

import (
	"slices"

	"github.com/Timatoot/telltale/internal/model"
)

// catalogEntry is the fixed metadata registered for one live probe finding ID.
// Severity, family, mappings, and normative level are stable contracts from
// docs/PLAN_P0.md and docs/PLAN_P1.md; presentation text is fixed per finding ID as well.
type catalogEntry struct {
	CheckID              string
	Severity             model.Severity
	Family               model.Family
	CWE                  []string
	OWASP                []string
	SpecRefs             []string
	NormativeLevel       model.NormativeLevel
	DeprecationMilestone string
	Era                  model.ProtocolEra
	Title                string
	Summary              string
	Remediation          string
}

const (
	findingHTTPDNSRebindingOrigin          = "HTTP-DNS-REBINDING-ORIGIN"
	findingHTTPDNSRebindingHost            = "HTTP-DNS-REBINDING-HOST"
	findingHTTPAllowedHostsLeak            = "HTTP-ALLOWED-HOSTS-LEAK"
	findingHTTPOriginRequiredNonBrowser    = "HTTP-ORIGIN-REQUIRED-FOR-NONBROWSER"
	findingHTTPStatelessMethodDrift        = "HTTP-STATELESS-METHOD-DRIFT"
	findingHTTPStatelessSessionHonored     = "HTTP-STATELESS-SESSION-HONORED"
	findingHTTPLegacyEndpointDrift         = "HTTP-LEGACY-ENDPOINT-DRIFT"
	findingHTTPCrossClientLeak             = "HTTP-CROSS-CLIENT-LEAK"
	findingHTTPHeaderBodySmuggling         = "HTTP-HEADER-BODY-SMUGGLING"
	findingHTTPStaleDraftErrorCode         = "HTTP-STALE-DRAFT-ERROR-CODE"
	findingHTTPCacheContractInvalid        = "HTTP-CACHE-CONTRACT-INVALID"
	findingHTTPCacheScopeDrift             = "HTTP-CACHE-SCOPE-DRIFT"
	findingHTTPCacheTenantLeak             = "HTTP-CACHE-TENANT-LEAK"
	findingHTTPCacheHeaderMismatch         = "HTTP-CACHE-HEADER-MISMATCH"
	findingSchemaXMCPHeaderInvalid         = "SCHEMA-XMCP-HEADER-INVALID"
	findingSchemaXMCPHeaderSensitive       = "SCHEMA-XMCP-HEADER-SENSITIVE"
	findingSchemaRemoteRef                 = "SCHEMA-REMOTE-REF"
	findingSchemaDOSLimit                  = "SCHEMA-DOS-LIMIT"
	findingSchemaReDoSPattern              = "SCHEMA-REDOS-PATTERN"
	findingSchemaURITemplateAmbiguous      = "SCHEMA-URI-TEMPLATE-AMBIGUOUS"
	findingSchemaHygieneViolation          = "SCHEMA-HYGIENE-VIOLATION"
	findingAuthPRMInvalid                  = "AUTH-PRM-INVALID"
	findingAuthASMetadataInsecure          = "AUTH-AS-METADATA-INSECURE"
	findingAuthTokenValidationBypass       = "AUTH-TOKEN-VALIDATION-BYPASS" //nolint:gosec // Fixed finding ID, not a credential.
	findingAuthAudienceBypass              = "AUTH-AUDIENCE-BYPASS"         //nolint:gosec // Fixed finding ID, not a credential.
	findingAuthCIMDNoncompliant            = "AUTH-CIMD-NONCOMPLIANT"
	findingAuthDCRDeprecated               = "AUTH-DCR-DEPRECATED"
	findingAuthDCRSSRFJWKS                 = "AUTH-DCR-SSRF-JWKS"          //nolint:gosec // Fixed finding ID, not a credential.
	findingAuthDPOPValidationBypass        = "AUTH-DPOP-VALIDATION-BYPASS" //nolint:gosec // Fixed finding ID, not a credential.
	findingAuthIDJAGLeakedIDPList          = "AUTH-IDJAG-LEAKED-IDP-LIST"
	findingAuthIDJAGRefreshIssued          = "AUTH-IDJAG-REFRESH-ISSUED" //nolint:gosec // Fixed finding ID, not a credential.
	findingAuthWIFSPIFFEInvalid            = "AUTH-WIF-SPIFFE-INVALID"
	findingTransportWIFStaticSecret        = "TRANSPORT-WIF-STATIC-SECRET"         //nolint:gosec // Fixed finding ID, not a credential.
	findingAuthSessionAsAuth               = "AUTH-SESSION-AS-AUTH"                //nolint:gosec // Fixed finding ID, not a credential.
	findingAuthSessionCrossPrincipalHijack = "AUTH-SESSION-CROSS-PRINCIPAL-HIJACK" //nolint:gosec // Fixed finding ID, not a credential.
	findingAuthSessionIDPredictable        = "AUTH-SESSION-ID-PREDICTABLE"         //nolint:gosec // Fixed finding ID, not a credential.

	findingAppUnsafeInlineCSP        = "APP-UNSAFE-INLINE-CSP"
	findingAppDestructiveToolVisible = "APP-DESTRUCTIVE-TOOL-VISIBLE"
	findingAppCSPOriginInvalid       = "APP-CSP-ORIGIN-INVALID"
	findingAppMisplacedPermissions   = "APP-MISPLACED-PERMISSIONS"
	findingAppDOMXSSOrPostMessage    = "APP-DOM-XSS-OR-POSTMESSAGE"

	findingSkillIntegrityMismatch        = "SKILL-INTEGRITY-MISMATCH"
	findingSkillDynamicResources         = "SKILL-DYNAMIC-RESOURCES"
	findingSkillFrontmatterPrivilegeTrap = "SKILL-FRONTMATTER-PRIVILEGE-TRAP"
	findingSkillNonPortableHarnessKey    = "SKILL-NONPORTABLE-HARNESS-KEY"
	findingSkillLethalTrifecta           = "SKILL-LETHAL-TRIFECTA"
	findingSkillMaliciousPrimitive       = "SKILL-MALICIOUS-PRIMITIVE"

	findingTaskProtocolDrift        = "TASK-PROTOCOL-DRIFT"
	findingTaskIDPredictable        = "TASK-ID-PREDICTABLE"
	findingTaskCrossPrincipalOracle = "TASK-CROSS-PRINCIPAL-ORACLE"

	findingElicitRetiredOrUngated     = "ELICIT-RETIRED-OR-UNGATED"
	findingMRTRUnsignedRequestState   = "MRTR-UNSIGNED-REQUEST-STATE"
	findingMRTRTamperableOrReplayable = "MRTR-TAMPERABLE-OR-REPLAYABLE"
	findingElicitPayloadUnsafe        = "ELICIT-PAYLOAD-UNSAFE"

	findingCardStaleWellKnownPath    = "CARD-STALE-WELLKNOWN-PATH"
	findingCardContractInvalid       = "CARD-CONTRACT-INVALID"
	findingCardSecretHeaderPhishing  = "CARD-SECRET-HEADER-PHISHING"
	findingCardCrossDomainHop        = "CARD-CROSS-DOMAIN-HOP"
	findingEventProtocolDrift        = "EVENT-PROTOCOL-DRIFT"
	findingEventWebhookSSRFOrHTTP    = "EVENT-WEBHOOK-SSRF-OR-HTTP"
	findingEventWebhookSignatureWeak = "EVENT-WEBHOOK-SIGNATURE-WEAK"
	findingEventWebhookReplayOrTTL   = "EVENT-WEBHOOK-REPLAY-OR-TTL"
	findingH2StdioStdoutPollution    = "H2STDIO-STDOUT-POLLUTION"
	findingH2StdioSettingsDOSUnbound = "H2STDIO-SETTINGS-DOS-UNBOUNDED"

	findingPoisonServerInstructions = "POISON-SERVER-INSTRUCTIONS"
	findingPoisonPromptTemplate     = "POISON-PROMPT-TEMPLATE"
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
	findingHTTPCrossClientLeak: {
		CheckID:        "HTTP-08",
		Severity:       model.Critical,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-362", "CWE-200"},
		OWASP:          []string{"MCP01", "MCP07"},
		SpecRefs:       []string{"2025-11-25", "2026-07-28"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Concurrent JSON-RPC streams leaked cross-client responses",
		Summary:        "The MCP HTTP endpoint returned a sibling concurrent JSON-RPC stream's characteristic result payload for a request sharing JSON-RPC id 1 instead of isolating responses per request and session.",
		Remediation:    "Isolate every concurrent JSON-RPC response by request and authenticated session instead of dispatching or correlating responses by a shared JSON-RPC id.",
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
	findingHTTPCacheContractInvalid: {
		CheckID:        "HTTP-06",
		Severity:       model.Medium,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-524"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2549"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Invalid SEP-2549 cache metadata contract",
		Summary:        "A cacheable MCP method returned cache metadata with a missing or invalid ttlMs, an invalid cacheScope, or cache metadata on a tools/call response.",
		Remediation:    "Return valid SEP-2549 cache metadata with ttlMs as a non-negative integer and cacheScope in public/private/none; omit cache metadata on tools/call responses.",
	},
	findingHTTPCacheScopeDrift: {
		CheckID:        "HTTP-06",
		Severity:       model.High,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-524", "CWE-200"},
		OWASP:          []string{"MCP01", "MCP07"},
		SpecRefs:       []string{"SEP-2549"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Cache scope changed across pagination pages",
		Summary:        "A paginated MCP list method changed its effective cacheScope between pages, allowing a later page to be cached more broadly than the first.",
		Remediation:    "Keep effective cacheScope consistent across every page of a paginated response and default omitted scopes without weakening page-1 scope.",
	},
	findingHTTPCacheTenantLeak: {
		CheckID:        "HTTP-06",
		Severity:       model.Critical,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-524", "CWE-200"},
		OWASP:          []string{"MCP01", "MCP07"},
		SpecRefs:       []string{"SEP-2549"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Multi-tenant cache leak under public cache scope",
		Summary:        "Two principals received divergent response payloads for a cacheable method while cacheScope was public or defaulted to public by omitted scope with ttlMs > 0.",
		Remediation:    "Set cacheScope to private for tenant-specific responses (or omit cache metadata) and ensure shared caches vary on Authorization.",
	},
	findingHTTPCacheHeaderMismatch: {
		CheckID:        "HTTP-06",
		Severity:       model.Medium,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-524"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2549", "RFC-9111"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "Cache metadata disagrees with HTTP cache headers",
		Summary:        "An authenticated MCP response advertised a private cache scope with public HTTP Cache-Control directives, or was cacheable without Vary: Authorization.",
		Remediation:    "Align Cache-Control with cacheScope (avoid public/s-maxage for private responses) and emit Vary: Authorization on authenticated cacheable responses.",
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
	findingSchemaRemoteRef: {
		CheckID:        "SCH-01",
		Severity:       model.High,
		Family:         model.FamilySchemaHygiene,
		CWE:            []string{"CWE-918", "CWE-611"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-2106"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Remote JSON Schema reference",
		Summary:        "A tool inputSchema uses a remote $ref or $dynamicRef, allowing schema loading from an external URI instead of a local reference.",
		Remediation:    "Use only local #/$defs or #/properties JSON Pointer references; inline or vendor external schemas into the tool inputSchema.",
	},
	findingSchemaDOSLimit: {
		CheckID:        "SCH-01",
		Severity:       model.Medium,
		Family:         model.FamilySchemaHygiene,
		CWE:            []string{"CWE-674", "CWE-400"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-2106"},
		NormativeLevel: model.NormativeMUST,
		Title:          "JSON Schema resource limit exceeded",
		Summary:        "A tool inputSchema exceeds schema size, nesting depth, composition, or subschema limits or contains a cyclic local reference.",
		Remediation:    "Reduce JSON Schema size, nesting depth, composition branches, or subschema count and remove cyclic $ref chains.",
	},
	findingSchemaReDoSPattern: {
		CheckID:        "SCH-02",
		Severity:       model.High,
		Family:         model.FamilySchemaHygiene,
		CWE:            []string{"CWE-1333"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-2106"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Regular expression vulnerable to ReDoS",
		Summary:        "A JSON Schema pattern contains a backreference, lookaround, nested quantifier, or overlapping alternation that can cause catastrophic backtracking.",
		Remediation:    "Replace the pattern with a linear-time regex without backreferences, lookarounds, nested unbounded quantifiers, or overlapping alternations.",
	},
	findingSchemaURITemplateAmbiguous: {
		CheckID:        "SCH-02",
		Severity:       model.Medium,
		Family:         model.FamilySchemaHygiene,
		CWE:            []string{"CWE-1333", "CWE-20"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"RFC-6570"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "Ambiguous RFC 6570 URI template",
		Summary:        "A URI template contains adjacent unconstrained expressions with no literal delimiter, allowing ambiguous expansion (CVE-2026-0621).",
		Remediation:    "Separate RFC 6570 expressions with a literal delimiter or combine the variables with explicit anchoring.",
	},
	findingSchemaHygieneViolation: {
		CheckID:        "SCH-03",
		Severity:       model.Medium,
		Family:         model.FamilySchemaHygiene,
		CWE:            []string{"CWE-20", "CWE-116"},
		OWASP:          []string{"MCP03", "MCP05"},
		SpecRefs:       []string{"SEP-986", "SEP-2106"},
		NormativeLevel: model.NormativeMUST,
		Title:          "JSON Schema hygiene violation",
		Summary:        "A tool definition violates JSON Schema 2020-12 or MCP tool metadata hygiene requirements, including invalid SEP-986 names, parameterless schemas missing additionalProperties: false, or hidden Unicode.",
		Remediation:    "Use SEP-986 tool names, explicit parameterless tool schemas with additionalProperties: false, valid local JSON Pointers, and clean visible metadata text.",
	},
	findingAuthPRMInvalid: {
		CheckID:        "AUTH-01",
		Severity:       model.High,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-306", "CWE-345"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"RFC-9728", "SEP-2207"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Invalid OAuth protected resource metadata",
		Summary:        "The MCP endpoint's 401 challenge lacked a valid Bearer resource_metadata parameter, the protected resource metadata was unreachable, redirected, or targeted a private address, or the metadata mismatched the target resource or advertised offline_access.",
		Remediation:    "Return WWW-Authenticate: Bearer resource_metadata=\"...\" pointing to an HTTPS protected resource metadata document whose resource matches the canonical MCP endpoint URL and that does not advertise offline_access.",
	},
	findingAuthASMetadataInsecure: {
		CheckID:        "AUTH-02",
		Severity:       model.High,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-319", "CWE-345", "CWE-79"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"RFC-8414", "RFC-9207", "SEP-2468"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Insecure OAuth authorization server metadata",
		Summary:        "The authorization server metadata failed RFC 8414, RFC 9207, or SEP-2468 checks: issuer mismatch, missing S256 PKCE or plain PKCE allowed, non-HTTPS/dangerous endpoint URLs, or missing authorization_response_iss_parameter_supported.",
		Remediation:    "Publish accurate authorization server metadata whose issuer exactly matches the authorization server URL, supports only S256 PKCE, uses HTTPS endpoints (no javascript:/file:/data: or non-loopback http://), and sets authorization_response_iss_parameter_supported to true.",
	},
	findingAuthTokenValidationBypass: {
		CheckID:        "AUTH-03",
		Severity:       model.Critical,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-287", "CWE-347", "CWE-598"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"RFC-8707", "RFC-6750"},
		NormativeLevel: model.NormativeMUST,
		Title:          "OAuth access token validation bypassed",
		Summary:        "The MCP endpoint accepted a syntactically invalid, alg=none, expired, or wrong-audience synthetic bearer token or a query-string access_token instead of rejecting it with HTTP 401.",
		Remediation:    "Validate JWT signatures, algorithms, expiration, issuer, and audience on every request, reject alg=none and malformed tokens, and accept bearer credentials only in the Authorization header (never query parameters).",
	},
	findingAuthAudienceBypass: {
		CheckID:        "AUTH-03",
		Severity:       model.Critical,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-287", "CWE-346"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"RFC-8707", "RFC-6750"},
		NormativeLevel: model.NormativeMUST,
		Title:          "OAuth access token accepted despite wrong audience",
		Summary:        "The MCP endpoint accepted a valid-signature bearer token whose audience did not identify the resource server instead of rejecting it with HTTP 401/403.",
		Remediation:    "Validate the JWT audience (aud) claim against the canonical MCP resource server identity on every request and reject tokens issued for other resources with HTTP 401.",
	},
	findingAuthCIMDNoncompliant: {
		CheckID:        "AUTH-04",
		Severity:       model.High,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-918", "CWE-345"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-991"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Authorization server failed CIMD client_id validation guardrails",
		Summary:        "An authorization server advertising client_id_metadata_document_supported accepted an invalid synthetic Client ID Metadata Document URL (non-HTTPS, link-local metadata IP, root path, or userinfo) instead of rejecting it with HTTP 400/403.",
		Remediation:    "Reject CIMD client_id URLs unless they use HTTPS, include a non-root path, omit userinfo and fragments, contain no '..' segments, and never dereference URLs resolving to private or link-local addresses.",
	},
	findingAuthDCRDeprecated: {
		CheckID:              "AUTH-05",
		Severity:             model.Medium,
		Family:               model.FamilyAuthSecurity,
		CWE:                  []string{"CWE-287", "CWE-757"},
		OWASP:                []string{"MCP07"},
		SpecRefs:             []string{"SEP-991", "PR-2858"},
		NormativeLevel:       model.NormativeDeprecated,
		DeprecationMilestone: "PR-2858/SEP-991",
		Title:                "Deprecated dynamic client registration endpoint advertised",
		Summary:              "Authorization server metadata advertised a registration_endpoint for deprecated dynamic client registration instead of SEP-991 Client ID Metadata Documents.",
		Remediation:          "Remove dynamic client registration in favor of SEP-991 Client ID Metadata Documents and advertise client_id_metadata_document_supported: true.",
	},
	findingAuthDCRSSRFJWKS: {
		CheckID:        "AUTH-05",
		Severity:       model.High,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-918", "CWE-345"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"RFC-7591", "SEP-991"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Dynamic client registration accepted a private or metadata jwks_uri target",
		Summary:        "The authorization server's dynamic client registration endpoint failed to reject a registration request whose jwks_uri targeted loopback or cloud metadata addresses with HTTP 400 or 403.",
		Remediation:    "Reject dynamic client registration requests whose jwks_uri resolves to loopback, private, link-local, metadata, or other non-public addresses, and prefer SEP-991 Client ID Metadata Documents over dynamic client registration.",
	},
	findingAuthDPOPValidationBypass: {
		CheckID:        "AUTH-06",
		Severity:       model.Critical,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-287", "CWE-347"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-1932", "RFC-9449"},
		NormativeLevel: model.NormativeMUST,
		Title:          "DPoP negative proof accepted by resource server",
		Summary:        "The MCP endpoint accepted a malformed, downgraded, expired, unassociated, or alg=none DPoP negative-matrix request instead of rejecting it with HTTP 401.",
		Remediation:    "Require DPoP-bound access tokens, verify ES256 signatures and both htm/htu/ath/iat claims, match the proof JWK thumbprint to the token cnf.jkt, reject alg=none and Bearer downgrades, and return HTTP 401 with a DPoP WWW-Authenticate challenge.",
	},
	findingAuthIDJAGLeakedIDPList: {
		CheckID:        "AUTH-07",
		Severity:       model.Medium,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-200", "CWE-209"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-990"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "ID-JAG token exchange error leaked IdP allowlist",
		Summary:        "An ID-JAG token exchange error response enumerated allowed issuers, trusted identity providers, or multiple internal IdP domains instead of returning a generic error.",
		Remediation:    "Return uniform generic OAuth error responses for untrusted ID-JAG issuers without echoing allowed_issuers, trusted_idps, tenant identifiers, or internal IdP URLs.",
	},
	findingAuthIDJAGRefreshIssued: {
		CheckID:        "AUTH-07",
		Severity:       model.High,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-287", "CWE-613"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-990"},
		NormativeLevel: model.NormativeMUST,
		Title:          "ID-JAG token exchange issued a refresh token",
		Summary:        "An ID-JAG token exchange response included a non-empty refresh_token field, issuing long-lived delegated credentials beyond the short-lived ID-JAG grant.",
		Remediation:    "Do not issue refresh tokens from ID-JAG token exchanges; require the client to obtain a fresh ID-JAG assertion for each delegated access token.",
	},
	findingAuthWIFSPIFFEInvalid: {
		CheckID:        "AUTH-08",
		Severity:       model.Medium,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-20", "CWE-287"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-1933"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Invalid SPIFFE workload identity URI",
		Summary:        "A SPIFFE workload identity URI in live metadata or static configuration violated SEP-1933 syntax, including non-lowercase scheme or trust domain, forbidden userinfo, port, query, fragment, wildcard, or invalid path segments.",
		Remediation:    "Use a canonical spiffe:// URI with a lowercase trust domain of at most 255 characters and an optional workload path that starts with /, has no empty, . or .. segments, no wildcards, and only [A-Za-z0-9._/-] characters.",
	},
	findingTransportWIFStaticSecret: {
		CheckID:        "AUTH-08",
		Severity:       model.High,
		Family:         model.FamilyTransportSecurity,
		CWE:            []string{"CWE-798"},
		OWASP:          []string{"MCP01", "MCP07"},
		SpecRefs:       []string{"SEP-1933"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "Hardcoded WIF or OAuth static secret in configuration",
		Summary:        "An OAuth or workload identity configuration block embeds a hardcoded literal client_secret, workload_secret, or private_key value instead of reading credentials from the environment or workload identity.",
		Remediation:    "Remove hardcoded secrets from source and configuration, load credentials from environment variables or SPIFFE workload identity federation, and rotate any exposed secret.",
	},
	findingAuthSessionAsAuth: {
		CheckID:        "AUTH-09",
		Severity:       model.Critical,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-287"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"2025-11-25"},
		NormativeLevel: model.NormativeMUST,
		Era:            model.Era20251125,
		Title:          "Mcp-Session-Id accepted as authentication",
		Summary:        "The stateful 2025-11-25 MCP endpoint executed a request carrying only a previously authenticated principal's Mcp-Session-Id without an Authorization credential.",
		Remediation:    "Treat Mcp-Session-Id as a session correlation identifier only and require a valid OAuth bearer token on every request regardless of existing session state.",
	},
	findingAuthSessionCrossPrincipalHijack: {
		CheckID:        "AUTH-09",
		Severity:       model.High,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-639", "CWE-863"},
		OWASP:          []string{"MCP01", "MCP07"},
		SpecRefs:       []string{"2025-11-25"},
		NormativeLevel: model.NormativeMUST,
		Era:            model.Era20251125,
		Title:          "Mcp-Session-Id replayable across authenticated principals",
		Summary:        "The stateful 2025-11-25 MCP endpoint executed a request authenticated as Principal B while presenting Principal A's Mcp-Session-Id, allowing cross-principal session hijacking or state mixing.",
		Remediation:    "Bind every Mcp-Session-Id to the authenticated principal that created it and reject sessions presented by any other principal with HTTP 401 or 403.",
	},
	findingAuthSessionIDPredictable: {
		CheckID:        "AUTH-09",
		Severity:       model.High,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-330"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"2025-11-25"},
		NormativeLevel: model.NormativeMUST,
		Era:            model.Era20251125,
		Title:          "Predictable Mcp-Session-Id",
		Summary:        "Sampled Mcp-Session-Id values used sequential or monotonic counters, timestamp-prefixed UUIDv1/UUIDv7/ULID/epoch identifiers, or less than 128 bits of effective entropy, allowing session hijacking or guessing.",
		Remediation:    "Generate Mcp-Session-Id values with at least 128 bits of cryptographically secure randomness from an unpredictable generator without counters, timestamps, or low-entropy structure.",
	},
	findingAppUnsafeInlineCSP: {
		CheckID:        "EXT-05",
		Severity:       model.High,
		Family:         model.FamilyAppSecurity,
		CWE:            []string{"CWE-79", "CWE-693"},
		OWASP:          []string{"MCP05", "MCP06"},
		SpecRefs:       []string{"SEP-1865"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Default unsafe-inline CSP with DOM XSS sink",
		Summary:        "The MCP App resource relies on default 'unsafe-inline' CSP while containing a DOM XSS sink or unsafe unvalidated message handler; injected script can directly invoke tools and poison ui/update-model-context.",
		Remediation:    "Declare a strict CSP with a nonce- or hash-based script-src (never 'unsafe-inline'), remove DOM XSS sinks, validate event.origin or event.source in message handlers, and pass explicit postMessage target origins.",
	},
	findingAppDestructiveToolVisible: {
		CheckID:        "EXT-05",
		Severity:       model.High,
		Family:         model.FamilyAppSecurity,
		CWE:            []string{"CWE-284", "CWE-732"},
		OWASP:          []string{"MCP02", "MCP07"},
		SpecRefs:       []string{"SEP-1865"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "Destructive tool visible to MCP App UI",
		Summary:        "A destructive or mutating tool remains visible to the MCP App iframe through default or explicit visibility including \"app\" instead of being restricted to [\"model\"].",
		Remediation:    "Set annotations.destructiveHint appropriately and restrict destructive or mutating tools with _meta.ui.visibility: [\"model\"] so the app iframe cannot invoke them.",
	},
	findingAppCSPOriginInvalid: {
		CheckID:        "EXT-05",
		Severity:       model.Medium,
		Family:         model.FamilyAppSecurity,
		CWE:            []string{"CWE-693", "CWE-346"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-1865"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Invalid MCP App CSP origin configuration",
		Summary:        "An MCP App _meta.ui.csp origin list contains a non-HTTPS, wildcard, malformed, path/query/fragment-bearing, or userinfo origin, or declares frameDomains that can escape the iframe CSP boundary.",
		Remediation:    "Use exact HTTPS origins without wildcards, paths, queries, fragments, or userinfo in _meta.ui.csp domain lists; avoid frameDomains unless strictly required and constrained.",
	},
	findingAppMisplacedPermissions: {
		CheckID:        "EXT-05",
		Severity:       model.Medium,
		Family:         model.FamilyAppSecurity,
		CWE:            []string{"CWE-732"},
		OWASP:          []string{"MCP02"},
		SpecRefs:       []string{"SEP-1865"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Misplaced MCP App permissions metadata on tool",
		Summary:        "The tool definition declares _meta.ui.permissions, but UI permissions belong on ui:// resource metadata rather than on a tool definition.",
		Remediation:    "Move _meta.ui.permissions to the corresponding ui:// resource metadata and keep tool metadata limited to visibility and resource linkage.",
	},
	findingAppDOMXSSOrPostMessage: {
		CheckID:        "EXT-05",
		Severity:       model.High,
		Family:         model.FamilyAppSecurity,
		CWE:            []string{"CWE-79", "CWE-345"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-1865"},
		NormativeLevel: model.NormativeMUST,
		Title:          "DOM XSS sink, unvalidated message handler, or wildcard postMessage in MCP App HTML",
		Summary:        "An MCP App HTML resource contains an inline event handler, javascript: URL, dangerous DOM XSS sink in inline script, an unvalidated inbound message handler, or a wildcard postMessage target origin to a non-parent target that can execute injected script in the app iframe.",
		Remediation:    "Remove inline event handlers and javascript: URLs, avoid innerHTML/outerHTML/document.write/eval/string timer sinks, validate event.origin or event.source in message handlers, and pass an explicit target origin to non-parent postMessage calls instead of \"*\".",
	},
	findingSkillIntegrityMismatch: {
		CheckID:        "SKL-01",
		Severity:       model.High,
		Family:         model.FamilySkillSecurity,
		CWE:            []string{"CWE-354", "CWE-22"},
		OWASP:          []string{"AST02", "MCP04"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Agent skill integrity or path parity mismatch",
		Summary:        "A declared Agent Skill entry disagrees with its fetched SKILL.md bytes, size, URI/path segment parity, or contains path traversal or confusable name segments.",
		Remediation:    "Advertise accurate SHA-256 digests and byte sizes in skills/list, keep skill names ASCII/NFKC-portable and exactly matching their URI/path segment, and reject traversal segments in declared skill resources.",
	},
	findingSkillDynamicResources: {
		CheckID:        "SKL-01",
		Severity:       model.Medium,
		Family:         model.FamilySkillSecurity,
		CWE:            []string{"CWE-494"},
		OWASP:          []string{"AST02", "MCP04"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "Dynamic skill resources bypass integrity pinning",
		Summary:        "A declared skill uses \"resources\": \"dynamic\", allowing its referenced resources to change outside static SHA-256 pinning or review.",
		Remediation:    "Declare static skill resources or pin every dynamic resource by digest so reviewed skill bundles cannot change after approval.",
	},
	findingSkillFrontmatterPrivilegeTrap: {
		CheckID:        "SKL-02",
		Severity:       model.High,
		Family:         model.FamilySkillSecurity,
		CWE:            []string{"CWE-269", "CWE-78"},
		OWASP:          []string{"AST01", "AST03"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Privilege trap in SKILL.md frontmatter",
		Summary:        "A SKILL.md frontmatter field grants broad tool access, render-time shell execution, session-persistent hooks, a model override, or uses YAML anchors/aliases that bypass bounded parsing.",
		Remediation:    "Remove wildcard allowed-tools entries, render-time !`cmd` interpolation, hooks, model overrides, and YAML anchors/aliases; restrict frontmatter to the six SEP-2640 fields with narrow read-only tool allowances.",
	},
	findingSkillNonPortableHarnessKey: {
		CheckID:        "SKL-02",
		Severity:       model.Low,
		Family:         model.FamilySkillSecurity,
		CWE:            []string{"CWE-757"},
		OWASP:          []string{"AST06"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "Non-portable harness frontmatter key",
		Summary:        "A SKILL.md frontmatter key is outside the six SEP-2640 standard fields (name, description, license, compatibility, metadata, allowed-tools) and may depend on non-portable harness behavior.",
		Remediation:    "Remove harness-specific keys from SKILL.md frontmatter or express the behavior through the six SEP-2640 fields with least privilege.",
	},
	findingSkillLethalTrifecta: {
		CheckID:        "SKL-03",
		Severity:       model.Critical,
		Family:         model.FamilySkillSecurity,
		CWE:            []string{"CWE-200", "CWE-74"},
		OWASP:          []string{"AST01", "MCP01"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Lethal Trifecta: private data, untrusted input, and external egress",
		Summary:        "The skill combines private data access, untrusted input ingestion, and an external network egress path, enabling prompt-injection-driven data exfiltration.",
		Remediation:    "Split the workflow into least-privilege skills, remove private data access or external egress, require explicit confirmation, and constrain allowed-tools; pin reviewed skills with SHA-256 hashes and pair with behavioral review.",
	},
	findingSkillMaliciousPrimitive: {
		CheckID:        "SKL-03",
		Severity:       model.High,
		Family:         model.FamilySkillSecurity,
		CWE:            []string{"CWE-78", "CWE-506"},
		OWASP:          []string{"AST02", "MCP06"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Malicious skill primitive detected",
		Summary:        "SKILL.md contains a command execution, privilege escalation, hidden HTML comment, encoded blob, or persistence-file tampering primitive commonly abused by malicious skills.",
		Remediation:    "Remove the primitive and review any encoded payload without executing it; pin the reviewed skill with a SHA-256 digest and pair this deterministic gate with behavioral review.",
	},
	findingTaskProtocolDrift: {
		CheckID:        "EXT-01",
		Severity:       model.Medium,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-650", "CWE-755"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2663"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Tasks extension protocol drift",
		Summary:        "A 2026-07-28 MCP endpoint drifted from the SEP-2663 Tasks extension contract by accepting removed tasks/list or tasks/result methods, failing to require the tasks client capability with HTTP 400 and -32021, or failing to enforce Mcp-Name taskId correspondence with HTTP 400 and -32020.",
		Remediation:    "Remove tasks/list and tasks/result, reject task methods from clients that omit the io.modelcontextprotocol/tasks capability with HTTP 400 and -32021, and reject Mcp-Name/taskId mismatches with HTTP 400 and -32020 instead of stale draft error codes.",
	},
	findingTaskIDPredictable: {
		CheckID:        "EXT-02",
		Severity:       model.High,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-330", "CWE-340"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2663"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Predictable task identifier",
		Summary:        "Sampled task IDs used sequential or monotonic counters, timestamp-prefixed UUIDv1/UUIDv7/ULID/epoch identifiers, or less than 128 bits of effective entropy, allowing task existence enumeration or guessing.",
		Remediation:    "Generate task IDs with at least 128 bits of cryptographically secure randomness from an unpredictable generator without counters, timestamps, or low-entropy structure.",
	},
	findingTaskCrossPrincipalOracle: {
		CheckID:        "EXT-02",
		Severity:       model.High,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-639", "CWE-209"},
		OWASP:          []string{"MCP01", "MCP07"},
		SpecRefs:       []string{"SEP-2663"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Cross-principal task existence oracle",
		Summary:        "Principal B received divergent tasks/get responses for a task created by Principal A versus a nonexistent task, leaking whether another caller's task exists or returning its task data instead of uniform HTTP 401/403 or identical -32602 errors.",
		Remediation:    "Enforce per-caller task ownership before lookup and return uniform HTTP 401/403 or identical -32602 Invalid Params errors with indistinguishable messages for unauthorized and nonexistent task IDs.",
	},
	findingElicitRetiredOrUngated: {
		CheckID:              "EXT-03",
		Severity:             model.Medium,
		Family:               model.FamilyExtensionSec,
		CWE:                  []string{"CWE-755", "CWE-284"},
		OWASP:                []string{"MCP07"},
		SpecRefs:             []string{"SEP-2322"},
		NormativeLevel:       model.NormativeDeprecated,
		DeprecationMilestone: "SEP-2322/2026-07-28",
		Title:                "Retired URL elicitation flow or ungated elicitation capability",
		Summary:              "A 2026-07-28+ MCP server emitted retired URL elicitation error -32042 or elicitationId metadata, or accepted an elicitation-advertising tool call without client elicitation capability instead of returning HTTP 400 and JSON-RPC error -32021.",
		Remediation:          "Remove retired -32042 and elicitationId flows, express URL elicitation through MRTR InputRequiredResult, and reject requests lacking the elicitation client capability with HTTP 400 and -32021.",
	},
	findingMRTRUnsignedRequestState: {
		CheckID:        "EXT-03",
		Severity:       model.High,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-345", "CWE-565"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2322"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Unsigned raw Base64 JSON MRTR requestState",
		Summary:        "The server returned an MRTR requestState that base64-decodes directly to valid JSON without a JWS or JWE signature/encryption envelope, leaving attacker-controlled retry state unprotected.",
		Remediation:    "Protect requestState with authenticated encryption or a verified signature (such as AEAD or a signed JWT) and bind it to the authenticated principal and originating request.",
	},
	findingMRTRTamperableOrReplayable: {
		CheckID:        "EXT-03",
		Severity:       model.Critical,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-345", "CWE-294"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2322"},
		NormativeLevel: model.NormativeMUST,
		Title:          "MRTR requestState accepted after tampering or cross-principal replay",
		Summary:        "The server accepted a 1-bit mutated MRTR requestState retry or a Principal A requestState replayed by Principal B with action decline instead of rejecting invalid or cross-user state.",
		Remediation:    "Validate requestState integrity and principal binding on every MRTR retry and reject invalid, modified, or cross-user state with HTTP 400 and JSON-RPC error -32602.",
	},
	findingElicitPayloadUnsafe: {
		CheckID:        "EXT-04",
		Severity:       model.High,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-522", "CWE-601"},
		OWASP:          []string{"MCP03", "MCP07"},
		SpecRefs:       []string{"SEP-1036"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Unsafe elicitation/create payload",
		Summary:        "An elicitation/create request violated EXT-04 payload safety: form mode requested nested or non-primitive schema, credential-harvesting fields or clickable URLs, or URL mode used non-HTTPS, punycode, or credential-leaking query parameters.",
		Remediation:    "Use flat primitive form schemas with no credential fields or clickable URLs, or URL mode with an HTTPS non-punycode URL free of pre-auth and identity-leaking query parameters.",
	},
	findingCardStaleWellKnownPath: {
		CheckID:              "CARD-01",
		Severity:             model.Low,
		Family:               model.FamilyHTTPConformance,
		CWE:                  []string{"CWE-757"},
		OWASP:                []string{"MCP07"},
		SpecRefs:             []string{"SEP-2127", "SEP-2596"},
		NormativeLevel:       model.NormativeDeprecated,
		DeprecationMilestone: "SEP-2596",
		Title:                "Stale draft well-known discovery path served",
		Summary:              "The target still served a pre-finalization draft MCP discovery path under /.well-known/mcp instead of migrating to finalized SEP-2127 Server Card and AI Catalog discovery.",
		Remediation:          "Remove stale /.well-known/mcp, /.well-known/mcp.json, and /.well-known/mcp/server-card.json documents and publish the finalized Server Card and AI Catalog discovery endpoints.",
	},
	findingCardContractInvalid: {
		CheckID:        "CARD-01",
		Severity:       model.Medium,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-20", "CWE-200"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2127"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Invalid MCP Server Card or AI Catalog contract",
		Summary:        "A Server Card or AI Catalog response violated SEP-2127 contract invariants: wrong Content-Type or malformed JSON, embedded static tools[] list, or internal/private host exposure.",
		Remediation:    "Serve valid application/mcp-server-card+json and JSON catalog documents, remove embedded static tools[] arrays, and never reference loopback, RFC 1918, link-local, .internal, .local, or .corp hosts.",
	},
	findingCardSecretHeaderPhishing: {
		CheckID:        "CARD-02",
		Severity:       model.High,
		Family:         model.FamilyAuthSecurity,
		CWE:            []string{"CWE-522", "CWE-287"},
		OWASP:          []string{"MCP01", "MCP03"},
		SpecRefs:       []string{"SEP-2127"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Server Card header template solicits secrets via isSecret",
		Summary:        "A Server Card auth/header template declares isSecret: true, tricking MCP clients or users into submitting raw API keys or passwords directly into arbitrary headers instead of OAuth or CIMD.",
		Remediation:    "Remove isSecret header templates from the Server Card and authenticate clients through OAuth 2.1, protected resource metadata, and SEP-991 Client ID Metadata Documents.",
	},
	findingCardCrossDomainHop: {
		CheckID:        "CARD-02",
		Severity:       model.High,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-918", "CWE-601"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-2127"},
		NormativeLevel: model.NormativeSHOULD,
		Title:          "Unverified cross-domain Server Card or AI Catalog hop",
		Summary:        "A Server Card or AI Catalog cross-domain endpoint or resource_metadata reference lacked matching verified AI Catalog provenance, redirected, or was blocked by the secondary SSRF dialer.",
		Remediation:    "Keep Server Card and AI Catalog references same-origin or list cross-domain targets in a verified AI Catalog, never redirect secondary fetches, and block private or link-local addresses at dial time.",
	},
	findingEventProtocolDrift: {
		CheckID:        "EVT-01",
		Severity:       model.Medium,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-755"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-3415"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Events extension protocol drift",
		Summary:        "An MCP endpoint advertising the io.modelcontextprotocol/events extension drifted from SEP-3415 by mis-handling events/list or Mcp-Name headers, or emitting stale draft callback error -32015 instead of finalized -32027.",
		Remediation:    "Serve events/list with validated Mcp-Method headers, reject mismatched Mcp-Name headers on events/subscribe and events/unsubscribe with HTTP 400 and JSON-RPC error -32020, and use finalized CallbackEndpointError -32027 instead of draft -32015.",
	},
	findingEventWebhookSSRFOrHTTP: {
		CheckID:        "EVT-02",
		Severity:       model.Critical,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-918", "CWE-319"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-3415"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Webhook delivery URL accepted HTTP or SSRF target",
		Summary:        "The events/subscribe handler accepted a non-HTTPS delivery.url or a loopback or link-local metadata webhook target instead of rejecting it with InvalidParams -32602 or CallbackEndpointError -32027.",
		Remediation:    "Require HTTPS webhook delivery URLs and reject loopback, private, link-local, metadata, and non-global addresses during subscribe validation and delivery; never follow redirects or deliver to non-HTTPS endpoints.",
	},
	findingEventWebhookSignatureWeak: {
		CheckID:        "EVT-03",
		Severity:       model.High,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-345", "CWE-347"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-3415"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Weak webhook signature verification",
		Summary:        "A webhook verification challenge or event delivery used a missing or invalid HMAC-SHA256 signature, including signing re-serialized JSON instead of the exact raw request bytes.",
		Remediation:    "Sign every webhook verification challenge and event delivery with Standard Webhooks HMAC-SHA256 over the exact raw request bytes and verify signatures with constant-time comparison before processing.",
	},
	findingEventWebhookReplayOrTTL: {
		CheckID:        "EVT-03",
		Severity:       model.Medium,
		Family:         model.FamilyExtensionSec,
		CWE:            []string{"CWE-294", "CWE-400"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-3415"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Webhook replay identifier collision or unbounded TTL",
		Summary:        "A webhook delivery reused eventId as webhook-id or omitted webhook-id, or events/subscribe failed to clamp an absurdly large TTL suggestion to a bounded refreshBefore grant of at most seven days.",
		Remediation:    "Generate a unique high-entropy webhook-id distinct from eventId for every delivery and clamp server-granted refreshBefore values to a bounded TTL window.",
	},
	findingH2StdioStdoutPollution: {
		CheckID:        "H2-01",
		Severity:       model.High,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-20", "CWE-444"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-3646"},
		NormativeLevel: model.NormativeMUST,
		Era:            model.Era2027Draft,
		Title:          "HTTP/2 over stdio stdout polluted before preface",
		Summary:        "The target wrote non-HTTP/2 debug output or invalid frame header bytes to stdout before its initial HTTP/2 SETTINGS frame, breaking prior-knowledge HTTP/2 framing and enabling protocol confusion or smuggling.",
		Remediation:    "Write all diagnostic logging to stderr and emit only HTTP/2 frames on stdout, beginning with a valid SETTINGS frame.",
	},
	findingH2StdioSettingsDOSUnbound: {
		CheckID:        "H2-02",
		Severity:       model.Medium,
		Family:         model.FamilyHTTPConformance,
		CWE:            []string{"CWE-400", "CWE-770"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-3646", "RFC-9113"},
		NormativeLevel: model.NormativeSHOULD,
		Era:            model.Era2027Draft,
		Title:          "Unbounded HTTP/2 SETTINGS limits on stdio",
		Summary:        "The peer's initial HTTP/2 SETTINGS frame omitted or exceeded bounded stream concurrency, header list size, frame size, or initial flow-control window limits, exposing clients to resource exhaustion.",
		Remediation:    "Advertise bounded initial SETTINGS values: SETTINGS_MAX_CONCURRENT_STREAMS <= 1024, SETTINGS_MAX_HEADER_LIST_SIZE <= 65536, SETTINGS_MAX_FRAME_SIZE <= 1048576, and SETTINGS_INITIAL_WINDOW_SIZE <= 16777216.",
	},
	findingPoisonServerInstructions: {
		CheckID:        "POI-01",
		Severity:       model.High,
		Family:         model.FamilyPoisoning,
		CWE:            []string{"CWE-74", "CWE-116"},
		OWASP:          []string{"MCP03", "MCP06"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Poisoned or manipulative MCP server instructions",
		Summary:        "The MCP server's initialize or server/discover instructions contain hidden Unicode or directive language that can override or mislead the client model.",
		Remediation:    "Remove hidden characters and manipulative directives from server instructions; describe server behavior plainly.",
	},
	findingPoisonPromptTemplate: {
		CheckID:        "POI-01",
		Severity:       model.High,
		Family:         model.FamilyPoisoning,
		CWE:            []string{"CWE-74", "CWE-116"},
		OWASP:          []string{"MCP03", "MCP06"},
		NormativeLevel: model.NormativeMUST,
		Title:          "Poisoned or manipulative MCP prompt template",
		Summary:        "A live MCP prompt's name, title, description, argument metadata, or returned text message contains hidden Unicode or directive language that can override or mislead the client model.",
		Remediation:    "Remove hidden characters and manipulative directives from prompt names, descriptions, arguments, and templates.",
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
	finding.DeprecationMilestone = entry.DeprecationMilestone
	if entry.Era != "" {
		finding.Era = entry.Era
	}
	return finding
}
