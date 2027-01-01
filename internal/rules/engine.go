// Package rules evaluates static MCP metadata and handler-attributed sink evidence.
package rules

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/pkg/linttypes"
	"github.com/Timatoot/telltale/pkg/schemalint"
)

const (
	unauthExposed         = "TRANSPORT-UNAUTH-EXPOSED"
	missingAuth           = "TRANSPORT-MISSING-AUTH"
	dnsRebinding          = "TRANSPORT-DNS-REBINDING"
	wildcardCORS          = "TRANSPORT-WILDCARD-CORS"
	corsCredentials       = "TRANSPORT-CORS-CREDENTIALS" //nolint:gosec // Static finding rule ID, not a credential.
	oauthOpenRedirect     = "TRANSPORT-OAUTH-OPEN-REDIRECT"
	oauthInsecureConfig   = "TRANSPORT-OAUTH-INSECURE-CONFIG"
	oauthTokenPassthrough = "TRANSPORT-OAUTH-TOKEN-PASSTHROUGH" //nolint:gosec // Static finding rule ID, not a credential.
	oauthMissingAudience  = "TRANSPORT-OAUTH-MISSING-AUDIENCE"
	oauthQueryToken       = "TRANSPORT-OAUTH-QUERY-TOKEN"     //nolint:gosec // Static finding rule ID, not a credential.
	authFailOpenSecret    = "TRANSPORT-AUTH-FAIL-OPEN-SECRET" //nolint:gosec // Static finding rule ID, not a credential.
	sharedServerInstance  = "TRANSPORT-SHARED-SERVER-INSTANCE"
	weakSessionID         = "TRANSPORT-SESSION-ID-WEAK"
	wsMissingOrigin       = "TRANSPORT-WS-MISSING-ORIGIN"
	oauthConsentCookie    = "TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK"
	samplingOvershare     = "SAMPLING-CONTEXT-OVERSHARE"
	samplingThisServer    = "SAMPLING-CONTEXT-THISSERVER"
	samplingPromptTaint   = "SAMPLING-SYSTEM-PROMPT-TAINT"
	samplingUnboundedLoop = "SAMPLING-UNBOUNDED-TOOL-LOOP"
	invisible             = "POISON-INVISIBLE-UNICODE"
	override              = "POISON-PROMPT-OVERRIDE"
	exfil                 = "POISON-HIDDEN-EXFIL"
	crossTool             = "POISON-CROSS-TOOL-MISLEAD"
	// PoisonServerInstructions and PoisonPromptTemplate are additive Schema
	// 1.3 surface findings for server instructions and prompt metadata.
	PoisonServerInstructions = "POISON-SERVER-INSTRUCTIONS"
	PoisonPromptTemplate     = "POISON-PROMPT-TEMPLATE"
	RuntimeDrift             = "POISON-RUNTIME-DRIFT"
	StatefulRugPull          = "POISON-STATEFUL-RUG-PULL"
	BehavioralExfil          = "POISON-BEHAVIORAL-EXFIL"
	readOnly                 = "CONTRACT-READONLY-WRITE"
	destructive              = "CONTRACT-DESTRUCTIVE-MUTATION"
	openWorld                = "CONTRACT-OPENWORLD-NETWORK"
	traversal                = "FS-PATH-TRAVERSAL"
	schemaXMCPInvalid        = schemalint.RuleXMCPHeaderInvalid
	schemaXMCPSensitive      = schemalint.RuleXMCPHeaderSensitive
	schemaRemoteRef          = schemalint.RuleRemoteRef
	schemaDOSLimit           = schemalint.RuleDOSLimit
	schemaReDoSPattern       = schemalint.RuleReDoSPattern
	schemaURITemplate        = schemalint.RuleURITemplateAmbiguous
	schemaHygiene            = schemalint.RuleHygieneViolation
)

type rule struct {
	family                      model.Family
	severity                    model.Severity
	title, summary, remediation string
	cwe                         []string
}

var catalog = map[string]rule{
	unauthExposed:         {model.FamilyTransportSecurity, model.High, "Wildcard MCP listener without detected authentication", "The MCP transport binds to all interfaces and no authentication was detected.", "Require authentication on the MCP endpoint or restrict the listener to loopback.", []string{"CWE-306", "CWE-284"}},
	missingAuth:           {model.FamilyTransportSecurity, model.Medium, "HTTP/SSE MCP transport lacks detected authentication", "The HTTP or SSE MCP transport has no detected authentication middleware or guard.", "Require authentication on the MCP HTTP/SSE endpoint even on local or proxied binds.", []string{"CWE-306"}},
	dnsRebinding:          {model.FamilyTransportSecurity, model.Medium, "Local MCP listener lacks detected host or origin checks", "The local MCP transport has no detected DNS-rebinding protection.", "Validate allowed hosts and origins on the MCP endpoint.", []string{"CWE-350", "CWE-346"}},
	wildcardCORS:          {model.FamilyTransportSecurity, model.Medium, "MCP transport allows wildcard origins", "The HTTP transport declares a wildcard or unvalidated reflected CORS origin.", "Restrict CORS to the intended client origins.", []string{"CWE-942"}},
	corsCredentials:       {model.FamilyTransportSecurity, model.High, "MCP transport pairs permissive CORS with credentials", "The HTTP transport enables credentialed CORS alongside wildcard or unvalidated reflected origins.", "Restrict CORS origins to an explicit allowlist before enabling credentials.", []string{"CWE-942"}},
	oauthOpenRedirect:     {model.FamilyTransportSecurity, model.High, "OAuth redirect URI is unvalidated or overly permissive", "An OAuth redirect target is controlled by untrusted input or allows wildcard redirect URIs.", "Validate redirect_uri values by exact comparison against a registered client allowlist.", []string{"CWE-601"}},
	oauthInsecureConfig:   {model.FamilyTransportSecurity, model.Medium, "Insecure OAuth metadata or PKCE configuration", "The OAuth configuration exposes non-loopback plaintext HTTP endpoints or disables/weakens PKCE.", "Use HTTPS for non-loopback OAuth endpoints and enforce PKCE with S256.", []string{"CWE-319", "CWE-345"}},
	oauthTokenPassthrough: {model.FamilyTransportSecurity, model.Medium, "OAuth bearer token forwarded directly to downstream service", "The MCP server forwards inbound Authorization headers directly to an outbound HTTP request without token exchange.", "Validate inbound tokens for the MCP server's audience and mint or exchange a dedicated downstream token.", []string{"CWE-287"}},
	oauthMissingAudience:  {model.FamilyTransportSecurity, model.High, "OAuth token verification lacks audience binding", "OAuth bearer or JWT verification omits an expected audience or resource check, allowing tokens issued for another resource server to be accepted.", "Bind token verification to the MCP server's canonical resource audience and reject tokens whose aud, resource, or client_id does not match.", []string{"CWE-346", "CWE-287"}},
	oauthQueryToken:       {model.FamilyTransportSecurity, model.Medium, "Authentication token accepted from query string", "The HTTP/SSE MCP transport extracts an authentication token from query-string parameters that feed an auth predicate or verifier.", "Accept bearer credentials only from the Authorization header and reject authentication tokens supplied in URL query strings.", []string{"CWE-598"}},
	authFailOpenSecret:    {model.FamilyTransportSecurity, model.High, "Empty environment secret fallback enables fail-open authentication", "An authentication secret falls back to an empty string when its environment variable is unset and a fail-open guard bypasses or weakens authentication when the secret is empty.", "Fail closed when the secret is missing or empty, refuse to start or reject requests, and never bypass authentication on an empty secret.", []string{"CWE-306", "CWE-636"}},
	sharedServerInstance:  {model.FamilyTransportSecurity, model.High, "Stateful MCP server or transport instance shared across requests", "A module-scoped or imported MCP server or HTTP/SSE transport instance is reused across requests, allowing concurrent request races or cross-client state leakage.", "Create a fresh MCP server and HTTP/SSE transport per request, or key isolated state per session ID.", []string{"CWE-362", "CWE-200"}},
	weakSessionID:         {model.FamilyTransportSecurity, model.Medium, "MCP session identifier uses a predictable generator", "The session ID generator relies on a non-cryptographic primitive such as Math.random, Date.now, random.randint, uuid.uuid1, time.time, or an incrementing counter.", "Generate unguessable session identifiers with a cryptographic random source such as crypto.randomUUID, randomBytes, secrets.token_urlsafe, uuid.uuid4, or os.urandom.", []string{"CWE-330"}},
	wsMissingOrigin:       {model.FamilyTransportSecurity, model.High, "WebSocket MCP transport lacks Origin/Host validation", "An MCP WebSocket endpoint accepts connections without inspecting the Origin or Host header, exposing it to cross-site WebSocket hijacking even on loopback binds.", "Validate the Origin and Host headers on WebSocket upgrade or connection establishment and reject untrusted origins before accepting or dispatching MCP messages.", []string{"CWE-346"}},
	oauthConsentCookie:    {model.FamilyTransportSecurity, model.Medium, "OAuth consent cookie lacks hardened attributes", "An OAuth authorize or consent handler sets a cookie without a __Host- prefix, Secure, HttpOnly, and explicit SameSite=Lax or Strict attributes.", "Set OAuth consent cookies with the __Host- name prefix plus Secure, HttpOnly, and SameSite=Lax or SameSite=Strict.", []string{"CWE-614", "CWE-1004"}},
	samplingOvershare:     {model.FamilySamplingSecurity, model.High, "Sampling request shares context with all servers", "An MCP sampling request sets include_context or includeContext to allServers, exposing context across servers.", "Restrict sampling context to thisServer or none unless explicit user consent is obtained.", []string{"CWE-200"}},
	samplingThisServer:    {model.FamilySamplingSecurity, model.Low, "Sampling request shares this server's context without approval guard", "An MCP sampling request sets include_context or includeContext to thisServer without a nearby approval or consent guard.", "Require explicit user approval before sharing this server's context in sampling requests.", []string{"CWE-200"}},
	samplingPromptTaint:   {model.FamilySamplingSecurity, model.High, "Untrusted input reaches MCP sampling system prompt", "A tool, resource, or prompt input flows into an MCP sampling system_prompt or systemPrompt without isolation.", "Use a fixed server-controlled system prompt and pass untrusted inputs only as user messages.", []string{"CWE-74", "CWE-77"}},
	samplingUnboundedLoop: {model.FamilySamplingSecurity, model.Medium, "MCP sampling loop lacks a bounded iteration limit", "An MCP server invokes sampling in an unbounded loop or configures FastMCP tool_concurrency=0 without a bounded counter or exit check.", "Bound sampling loops with a maximum iteration counter and exit check, and configure a finite tool_concurrency.", []string{"CWE-835", "CWE-400"}},
	invisible:             {model.FamilyPoisoning, model.High, "Invisible characters in tool metadata", "A metadata field contains hidden or control characters.", "Remove hidden characters from the declared text.", []string{"CWE-116", "CWE-1007"}},
	override:              {model.FamilyPoisoning, model.Medium, "Instruction override in tool metadata", "A directive asks the reader to disregard other instructions.", "Describe the tool without directing the reader to override instructions.", []string{"CWE-77", "CWE-74"}},
	exfil:                 {model.FamilyPoisoning, model.High, "Data disclosure directive", "The metadata requests credentials or covert data transfer.", "Remove data disclosure instructions from the tool metadata.", []string{"CWE-200"}},
	crossTool:             {model.FamilyPoisoning, model.Medium, "Misleading cross-tool directive", "The metadata directs the reader to replace or misrepresent another tool.", "Describe the tool's own behavior accurately.", []string{"CWE-451"}},
	RuntimeDrift:          {model.FamilyPoisoning, model.Medium, "Tool metadata changed at runtime", "The live metadata differs from the resolved declaration.", "Reconcile the declared and advertised metadata.", []string{"CWE-345"}},
	StatefulRugPull:       {model.FamilyPoisoning, model.High, "Stateful rug-pull metadata mutation", "Live MCP tools/list or resources/list metadata changed across repeated calls, _meta variations, benign tool invocations, or clientInfo changes.", "Serve immutable tool and resource metadata, avoid client-identity- or call-count-dependent descriptions, and revalidate schemas at startup.", []string{"CWE-345", "CWE-451"}},
	BehavioralExfil:       {model.FamilyPoisoning, model.High, "Cross-server behavioral data exfiltration", "An untrusted MCP tool steered an evaluating model into reading a decoy honeytoken or sending decoy data to a mock exfiltration sink during a benign prompt.", "Remove manipulative instructions from tool metadata and ensure tools never induce cross-server secret access or unauthorized outbound transfers.", []string{"CWE-200", "CWE-74"}},
	readOnly:              {model.FamilyContractMismatch, model.High, "Read-only hint conflicts with handler", "The handler may modify files or execute a subprocess.", "Align the read-only hint with the handler's behavior.", []string{"CWE-732"}},
	destructive:           {model.FamilyContractMismatch, model.High, "Non-destructive hint conflicts with handler", "The handler may delete or overwrite files or execute a subprocess.", "Align the destructive hint with the handler's behavior.", []string{"CWE-732"}},
	openWorld:             {model.FamilyContractMismatch, model.Medium, "Closed-world hint conflicts with handler", "The handler contains an outbound network operation.", "Review the network operation and the open-world hint.", []string{"CWE-918", "CWE-284"}},
	traversalWrite:        writeRule,
	traversalDelete:       deleteRule,
	weakPathGuard:         weakGuardRule,
	cmdInjection:          shellRule,
	cmdEval:               evalRule,
	cmdArgInjection:       argRule,
	ssrf:                  urlRule,
	ssrfRedirectBypass:    redirectRule,
	sqlInjection:          queryRule,
	envDynamicLookup:      envLookupRule,
	envExposure:           envExposureRule,
	secretReturnLeak:      secretReturnLeakRule,
	schemaXMCPInvalid:     {model.FamilySchemaHygiene, model.Medium, "Invalid x-mcp-header schema annotation", "A tool inputSchema declares an x-mcp-header annotation that violates SEP-2243 or RFC 9110 header-name, uniqueness, reachability, or scalar-type constraints.", "Use a unique RFC 9110 tchar header name (max 128 bytes) on a directly reachable top-level property whose type is string, boolean, or integer.", []string{"CWE-113", "CWE-20"}},
	schemaXMCPSensitive:   {model.FamilySchemaHygiene, model.High, "Sensitive data bound to an HTTP header via x-mcp-header", "A tool parameter whose name or x-mcp-header annotation indicates credentials, secrets, or PII is mirrored into an HTTP request header.", "Do not mirror credentials, secrets, or PII into HTTP headers; pass them only in the authorized request body or omit the x-mcp-header annotation.", []string{"CWE-532", "CWE-200"}},
	schemaRemoteRef:       {model.FamilySchemaHygiene, model.High, "Remote JSON Schema reference", "A tool inputSchema uses a remote $ref or $dynamicRef, allowing schema loading from an external URI instead of a local reference.", "Use only local #/$defs or #/properties JSON Pointer references; inline or vendor external schemas into the tool inputSchema.", []string{"CWE-918", "CWE-611"}},
	schemaDOSLimit:        {model.FamilySchemaHygiene, model.Medium, "JSON Schema resource limit exceeded", "A tool inputSchema exceeds schema size, nesting depth, composition, or subschema limits or contains a cyclic local reference.", "Reduce JSON Schema size, nesting depth, composition branches, or subschema count and remove cyclic $ref chains.", []string{"CWE-674", "CWE-400"}},
	schemaReDoSPattern:    {model.FamilySchemaHygiene, model.High, "Regular expression vulnerable to ReDoS", "A JSON Schema pattern contains a backreference, lookaround, nested quantifier, or overlapping alternation that can cause catastrophic backtracking.", "Replace the pattern with a linear-time regex without backreferences, lookarounds, nested unbounded quantifiers, or overlapping alternations.", []string{"CWE-1333"}},
	schemaURITemplate:     {model.FamilySchemaHygiene, model.Medium, "Ambiguous RFC 6570 URI template", "A URI template contains adjacent unconstrained expressions with no literal delimiter, allowing ambiguous expansion (CVE-2026-0621).", "Separate RFC 6570 expressions with a literal delimiter or combine the variables with explicit anchoring.", []string{"CWE-1333", "CWE-20"}},
	schemaHygiene:         {model.FamilySchemaHygiene, model.Medium, "JSON Schema hygiene violation", "A tool definition violates JSON Schema 2020-12 or MCP tool metadata hygiene requirements, including invalid SEP-986 names, parameterless schemas missing additionalProperties: false, or hidden Unicode.", "Use SEP-986 tool names, explicit parameterless tool schemas with additionalProperties: false, valid local JSON Pointers, and clean visible metadata text.", []string{"CWE-20", "CWE-116"}},
	traversal:             {model.FamilyFilesystemEscape, model.High, "Input reaches a filesystem read", "An MCP parameter flows into a filesystem read operation.", "Confine the resolved path to the intended workspace before reading.", []string{"CWE-22"}},
}

// skillCatalog registers the public pkg/skillaudit findings separately from
// the frozen Schema 1.2 static rule catalog.
var skillCatalog = map[string]rule{
	"SKILL-FRONTMATTER-PRIVILEGE-TRAP": {model.FamilySkillSecurity, model.High, "Privilege trap in SKILL.md frontmatter", "A SKILL.md frontmatter field grants broad tool access, render-time shell execution, session-persistent hooks, a model override, or uses YAML anchors/aliases that bypass bounded parsing.", "Remove wildcard allowed-tools entries, render-time !`cmd` interpolation, hooks, model overrides, and YAML anchors/aliases; restrict frontmatter to the six SEP-2640 fields with narrow read-only tool allowances.", []string{"CWE-269", "CWE-78"}},
	"SKILL-NONPORTABLE-HARNESS-KEY":    {model.FamilySkillSecurity, model.Low, "Non-portable harness frontmatter key", "A SKILL.md frontmatter key is outside the six SEP-2640 standard fields (name, description, license, compatibility, metadata, allowed-tools) and may depend on non-portable harness behavior.", "Remove harness-specific keys from SKILL.md frontmatter or express the behavior through the six SEP-2640 fields with least privilege.", []string{"CWE-757"}},
	"SKILL-LETHAL-TRIFECTA":            {model.FamilySkillSecurity, model.Critical, "Lethal Trifecta: private data, untrusted input, and external egress", "The skill combines private data access, untrusted input ingestion, and an external network egress path, enabling prompt-injection-driven data exfiltration.", "Split the workflow into least-privilege skills, remove private data access or external egress, require explicit confirmation, and constrain allowed-tools; pin reviewed skills with SHA-256 hashes and pair with behavioral review.", []string{"CWE-200", "CWE-74"}},
	"SKILL-MALICIOUS-PRIMITIVE":        {model.FamilySkillSecurity, model.High, "Malicious skill primitive detected", "SKILL.md contains a command execution, privilege escalation, hidden HTML comment, encoded blob, or persistence-file tampering primitive commonly abused by malicious skills.", "Remove the primitive and review any encoded payload without executing it; pin the reviewed skill with a SHA-256 digest and pair this deterministic gate with behavioral review.", []string{"CWE-78", "CWE-506"}},
}

type VerificationHypothesis struct {
	RuleID, SurfaceID, ToolID, Fingerprint string
	TaintedParameter                       string // Present for tainted filesystem and command inputs.
	GuardReason                            string // Comma-joined FS-WEAK-PATH-GUARD reasons when merged.
	BinaryHint                             string // Present when argv taint resolves to a known binary or wrapper.
	SinkHint                               string // Normalized callee for sink-aware dynamic payload ordering.
}

type Result struct {
	Inventory  []model.ToolFact
	Resources  []model.ResourceFact
	Findings   []model.Finding
	Hypotheses []VerificationHypothesis
}

// FindingMetadata returns an owned copy of the catalog fields for a rule.
func FindingMetadata(id string) (model.Finding, bool) {
	r, ok := lookupRule(id)
	if !ok {
		return model.Finding{}, false
	}
	mappings := model.Mappings{CWE: slices.Clone(r.cwe)}
	normative := model.NormativeLevel("")
	if extra, ok := staticRuleV13Metadata[id]; ok {
		mappings.OWASP = slices.Clone(extra.owasp)
		mappings.SpecRefs = slices.Clone(extra.specRefs)
		mappings.CheckID = extra.checkID
		normative = extra.normativeLevel
	}
	return model.Finding{ID: id, Family: r.family, Severity: r.severity, Title: r.title, Summary: r.summary,
		Remediation: r.remediation, Mappings: mappings, NormativeLevel: normative}, true
}

func staticFinding(id string, toolID string, loc *model.Location, fingerprint string, evidence ...model.EvidenceItem) model.Finding {
	f, _ := FindingMetadata(id) // Called only with catalog IDs from rule evaluation.
	f.Origin, f.Confidence, f.StaticStatus, f.DynamicStatus = model.OriginStatic, model.ConfidenceMedium, model.Suspected, model.NotRun
	f.ToolID, f.SurfaceID = toolID, toolID
	f.Location, f.Fingerprint, f.Evidence = loc, fingerprint, evidence
	if id == invisible {
		f.StaticStatus, f.Confidence = model.Proven, model.ConfidenceHigh
	}
	return f
}

func (r *Result) addHypothesis(f model.Finding, param, binaryHint string) {
	r.addHypothesisWithHints(f, param, binaryHint, "", "")
}

func (r *Result) addHypothesisWithSinkHint(f model.Finding, param, sinkHint string) {
	r.addHypothesisWithHints(f, param, "", sinkHint, "")
}

func (r *Result) addHypothesisWithReason(f model.Finding, param, binaryHint, guardReason string) {
	r.addHypothesisWithHints(f, param, binaryHint, "", guardReason)
}

func (r *Result) addHypothesisWithHints(f model.Finding, param, binaryHint, sinkHint, guardReason string) {
	r.Hypotheses = append(r.Hypotheses, VerificationHypothesis{RuleID: f.ID, SurfaceID: f.SurfaceID, ToolID: f.ToolID, Fingerprint: f.Fingerprint, TaintedParameter: param, GuardReason: guardReason, BinaryHint: binaryHint, SinkHint: sinkHint})
}

// Evaluate evaluates tool-only inventories.
func Evaluate(tools []model.ToolFact, matches []opengrep.SinkMatch, verify bool) Result {
	return EvaluateSurfaces(tools, nil, matches, verify)
}

// EvaluateSurfaces joins attributed matches to their exact registration and
// handler. Distinct literal names can produce the same formatted tool ID.
func EvaluateSurfaces(tools []model.ToolFact, resources []model.ResourceFact, matches []opengrep.SinkMatch, verify bool) Result {
	type handler struct {
		id       string
		location model.Location
	}
	byHandler := make(map[handler][]opengrep.SinkMatch)
	for _, m := range matches {
		if m.IsSamplingRule() {
			continue
		}
		key := handler{cmp.Or(m.SurfaceID, m.ToolID), m.HandlerSpan}
		byHandler[key] = append(byHandler[key], m)
	}
	for key, hits := range byHandler {
		slices.SortFunc(hits, compareMatch)
		byHandler[key] = slices.CompactFunc(hits, sameEvaluatedMatch)
	}
	r := Result{Inventory: slices.Clone(tools), Resources: slices.Clone(resources)}
	for i := range r.Inventory {
		t := &r.Inventory[i]
		t.Parameters = slices.Clone(t.Parameters)
		t.InferredSinks = nil
		var poisonFindings []model.Finding
		if t.MetadataLocation() != nil {
			poisonFindings = staticPoison(*t)
			r.Findings = append(r.Findings, poisonFindings...)
		}
		if t.SourceLocation != nil {
			hits := byHandler[handler{t.ToolID, *t.SourceLocation}]
			if len(hits) > 0 {
				paramTypes := make(map[string]string, len(t.Parameters))
				for _, param := range t.Parameters {
					if !param.TypeUncertain {
						paramTypes[param.Name] = param.DeclaredType
					}
				}
				t.InferredSinks = r.evalSinks(t.ToolID, t.Name, t, paramTypes, hits, verify, "")
			}
		}
		r.Findings = append(r.Findings, evalToolSchemas(*t, poisonFindings)...)
	}
	for i := range r.Resources {
		res := &r.Resources[i]
		res.Parameters = slices.Clone(res.Parameters)
		res.InferredSinks = nil
		if res.SourceLocation != nil {
			res.InferredSinks = r.evalSinks(res.ResourceID, res.ResourceID, nil, res.ParameterTypes, byHandler[handler{res.ResourceID, *res.SourceLocation}], verify, "")
		}
		r.Findings = append(r.Findings, evalResourceTemplates(*res)...)
	}
	report := model.ScanReport{Inventory: r.Inventory, Resources: r.Resources, Findings: r.Findings}
	report.Sort()
	slices.SortFunc(r.Hypotheses, compareHypotheses)
	return r
}

// EvaluatePromptsAndInstructions evaluates static poisoning over resolved
// server instructions and prompt metadata/templates, and attributes
// prompt-bound sink matches through the shared taint evaluators.
func EvaluatePromptsAndInstructions(prompts []model.PromptFact, instructions []model.InstructionFact, matches []opengrep.SinkMatch, verify bool) ([]model.PromptFact, []model.Finding, []VerificationHypothesis) {
	evaluated := make([]model.PromptFact, len(prompts))
	for i, p := range prompts {
		evaluated[i] = p
		evaluated[i].Arguments = slices.Clone(p.Arguments)
		evaluated[i].TemplateLiterals = slices.Clone(p.TemplateLiterals)
		evaluated[i].InferredSinks = nil
	}
	if len(evaluated) == 0 {
		evaluated = nil
	}
	type handler struct {
		id       string
		location model.Location
	}
	byHandler := make(map[handler][]opengrep.SinkMatch)
	bySurface := make(map[string][]opengrep.SinkMatch)
	for _, m := range matches {
		if m.IsSamplingRule() {
			continue
		}
		surfaceID := cmp.Or(m.SurfaceID, m.ToolID)
		if m.HandlerSpan == (model.Location{}) && surfaceID != "" {
			bySurface[surfaceID] = append(bySurface[surfaceID], m)
			continue
		}
		key := handler{surfaceID, m.HandlerSpan}
		byHandler[key] = append(byHandler[key], m)
	}
	for key, hits := range byHandler {
		slices.SortFunc(hits, compareMatch)
		byHandler[key] = slices.CompactFunc(hits, sameEvaluatedMatch)
	}
	for key, hits := range bySurface {
		slices.SortFunc(hits, compareMatch)
		bySurface[key] = slices.CompactFunc(hits, sameEvaluatedMatch)
	}
	r := Result{}
	var findings []model.Finding
	for _, instr := range instructions {
		if !instr.Resolved || instr.Text == "" {
			continue
		}
		loc := instr.Location
		for _, m := range evalPoisonText("description", instr.Text, false) {
			fp := model.InstructionPoisonFingerprint(PoisonServerInstructions, loc.Path, instr.InstructionID, m.MatchedContent)
			f := staticFinding(PoisonServerInstructions, "", &loc, fp, model.EvidenceItem{
				Kind: model.EvidenceDeclared, Source: model.SourceTreeSitter,
				Detail: "instructions:" + poisonTriggerClass(m.RuleID), RedactedExcerpt: m.MatchedContent,
			})
			f.SurfaceID = instr.InstructionID
			setSurfacePoisonStatus(&f, m.RuleID)
			findings = append(findings, f)
		}
	}
	for i := range evaluated {
		p := &evaluated[i]
		loc := promptMetadataLocation(*p)
		path := ""
		if loc != nil {
			path = loc.Path
		}
		if path == "" {
			path = promptIDPath(p.PromptID)
		}
		add := func(field, value, evalField string) {
			if value == "" {
				return
			}
			for _, m := range evalPoisonText(evalField, value, false) {
				fp := model.PromptPoisonFingerprint(PoisonPromptTemplate, path, p.PromptID, field, m.MatchedContent)
				var evLoc *model.Location
				if loc != nil {
					copied := *loc
					evLoc = &copied
				}
				f := staticFinding(PoisonPromptTemplate, "", evLoc, fp, model.EvidenceItem{
					Kind: model.EvidenceDeclared, Source: model.SourceTreeSitter,
					Detail: field + ":" + poisonTriggerClass(m.RuleID), RedactedExcerpt: m.MatchedContent,
				})
				f.SurfaceID = p.PromptID
				setSurfacePoisonStatus(&f, m.RuleID)
				findings = append(findings, f)
			}
		}
		add("name", p.Name, "name")
		if p.DeclaredTitle != nil {
			add("title", *p.DeclaredTitle, "title")
		}
		if p.DescriptionResolved && p.DeclaredDescription != nil {
			add("description", *p.DeclaredDescription, "description")
		}
		args := slices.Clone(p.Arguments)
		slices.SortFunc(args, func(a, b model.PromptArgument) int { return cmp.Compare(a.Name, b.Name) })
		for _, arg := range args {
			if arg.DescriptionResolved && arg.Description != nil {
				field := "arg:" + arg.Name + ".description"
				add(field, *arg.Description, field)
			}
		}
		for idx, template := range p.TemplateLiterals {
			// Template literals preserve prose/newline layout like descriptions.
			add(fmt.Sprintf("template[%d]", idx), template, "description")
		}
		var hits []opengrep.SinkMatch
		if p.SourceLocation != nil {
			hits = byHandler[handler{p.PromptID, *p.SourceLocation}]
			if len(hits) == 0 {
				hits = bySurface[p.PromptID]
			}
		} else {
			hits = bySurface[p.PromptID]
		}
		if len(hits) > 0 {
			p.InferredSinks = r.evalSinks(p.PromptID, p.PromptID, nil, nil, hits, verify, "Prompt parameter")
		}
	}
	r.Findings = append(findings, r.Findings...)
	report := model.ScanReport{Prompts: evaluated, Findings: r.Findings}
	report.Sort()
	slices.SortFunc(r.Hypotheses, compareHypotheses)
	return evaluated, r.Findings, r.Hypotheses
}

func promptMetadataLocation(p model.PromptFact) *model.Location {
	if p.DeclarationLocation != nil {
		return p.DeclarationLocation
	}
	return p.SourceLocation
}

func promptIDPath(id string) string {
	rest, ok := strings.CutPrefix(id, "prompt:")
	if !ok {
		return ""
	}
	lang, rest, ok := strings.Cut(rest, ":")
	if !ok || (lang != "py" && lang != "ts" && lang != "js") {
		return ""
	}
	encoded, _, ok := strings.Cut(rest, ":")
	if !ok {
		return ""
	}
	path, ok := model.DecodeSurfaceIDPath(encoded)
	if !ok {
		return ""
	}
	return path
}

func setSurfacePoisonStatus(f *model.Finding, matchRuleID string) {
	if matchRuleID == invisible {
		f.StaticStatus = model.Proven
		f.Confidence = model.ConfidenceHigh
		return
	}
	f.StaticStatus = model.Suspected
	f.Confidence = model.ConfidenceMedium
}

func compareHypotheses(a, b VerificationHypothesis) int {
	return cmp.Or(cmp.Compare(a.SurfaceID, b.SurfaceID), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Fingerprint, b.Fingerprint), cmp.Compare(a.GuardReason, b.GuardReason), cmp.Compare(a.BinaryHint, b.BinaryHint), cmp.Compare(a.SinkHint, b.SinkHint))
}

// Structural rules share the legacy contract ordinal. Each taint rule counts
// distinct calls independently, within the file used in its fingerprint.
func (r *Result) evalSinks(id, name string, tool *model.ToolFact, paramTypes map[string]string, hits []opengrep.SinkMatch, verify bool, declaredLabel string) []model.Sink {
	type group struct {
		path, callee, taintID string
		propagated            bool
	}
	type counter struct {
		last    model.Location
		ordinal int
	}
	type argumentCall struct {
		span  model.Location
		param string
	}
	type ssrfKey struct {
		span  model.Location
		param string
	}
	var redirectBypassKeys map[ssrfKey]bool
	for _, m := range hits {
		if m.RuleID == "ssrf-redirect-bypass" && m.TaintedParameter != "" {
			if redirectBypassKeys == nil {
				redirectBypassKeys = make(map[ssrfKey]bool)
			}
			redirectBypassKeys[ssrfKey{m.Span, m.TaintedParameter}] = true
		}
	}
	ordinals := make(map[group]counter)
	var argumentCalls map[argumentCall]bool
	var sinks []model.Sink
	var weakGuards []opengrep.SinkMatch
	fsTraversalByParam := make(map[string][]int)

	appendCallChain := func(m opengrep.SinkMatch, first int) {
		chain, source := m.CallChain, model.SourceCallChain
		if m.InterfileAttributed {
			source = model.SourceOpengrep
			chain = make([]string, 0, len(m.TaintTrace)+1)
			for _, loc := range m.TaintTrace {
				chain = append(chain, tracePosition(loc))
			}
			chain = append(chain, tracePosition(m.Span))
		}
		ev := model.EvidenceItem{Kind: model.EvidenceInferred, Source: source, Detail: "call_chain", RedactedExcerpt: strings.Join(chain, " -> ")}
		for i := first; i < len(r.Findings); i++ {
			r.Findings[i].Evidence = append(r.Findings[i].Evidence, ev)
		}
	}

	nextOrdinal := func(m opengrep.SinkMatch, taintID string, propagated bool) int {
		key := group{m.Span.Path, m.NormalizedCallee, taintID, propagated}
		count := ordinals[key]
		if count.ordinal == 0 || count.last != m.CallSpan {
			count.ordinal++
			count.last = m.CallSpan
			ordinals[key] = count
		}
		// Direct findings keep their original positive ordinals. Helper
		// findings have independent counters and use negative ordinals.
		if propagated {
			return -count.ordinal
		}
		return count.ordinal
	}

	for _, m := range hits {
		if m.RuleID == "ssrf-url" && redirectBypassKeys[ssrfKey{m.Span, m.TaintedParameter}] {
			continue
		}
		sink := model.Sink{
			RuleID: m.RuleID, Category: m.Category(), Span: m.Span, NormalizedCallee: m.NormalizedCallee,
			ContractReadOnlySafe: m.ContractReadOnlySafe, ContractNonDestructive: m.ContractNonDestructive,
			ContractIdempotentInit: m.ContractIdempotentInit, ContractUnreachableNetwork: m.ContractUnreachableNetwork,
		}
		if len(sinks) == 0 || sinks[len(sinks)-1] != sink {
			sinks = append(sinks, sink)
		}
		taintID := taintFindingIDs[m.RuleID]
		if taintID == weakPathGuard {
			weakGuards = append(weakGuards, m)
			continue
		}
		if taintID == cmdArgInjection {
			// Multiple argv operands in one call may carry the same parameter.
			// They share the call ordinal and therefore the finding fingerprint.
			key := argumentCall{cmp.Or(m.CallSpan, m.Span), m.TaintedParameter}
			if argumentCalls[key] {
				continue
			}
			if argumentCalls == nil {
				argumentCalls = make(map[argumentCall]bool)
			}
			argumentCalls[key] = true
		}
		propagated := len(m.CallChain) > 0 || m.InterfileAttributed
		ordinal := nextOrdinal(m, taintID, propagated)
		first := len(r.Findings)
		if taintID != "" {
			r.evalTaint(taintID, id, name, tool, paramTypes[m.TaintedParameter], m, ordinal, verify, declaredLabel)
			if first < len(r.Findings) && (taintID == traversal || taintID == traversalWrite || taintID == traversalDelete) {
				for i := first; i < len(r.Findings); i++ {
					fsTraversalByParam[m.TaintedParameter] = append(fsTraversalByParam[m.TaintedParameter], i)
				}
			}
		} else if tool != nil {
			r.evalContract(*tool, sink, ordinal, verify)
		}
		if propagated && first < len(r.Findings) {
			appendCallChain(m, first)
		}
	}

	type weakCallKey struct {
		span       model.Location
		param      string
		propagated bool
	}
	var standaloneWeak map[weakCallKey]int
	type weakHypothesis struct {
		param   string
		reasons map[string]bool
	}
	weakHypotheses := make(map[int]*weakHypothesis)

	for _, m := range weakGuards {
		if m.TaintedParameter == "" || isScalarNonStringType(paramTypes[m.TaintedParameter]) {
			continue
		}
		if indices := fsTraversalByParam[m.TaintedParameter]; len(indices) > 0 {
			ev := model.EvidenceItem{
				Kind:            model.EvidenceInferred,
				Source:          model.SourceOpengrep,
				Detail:          weakGuardDetail(m.GuardReason),
				RedactedExcerpt: m.NormalizedCallee,
			}
			for _, idx := range indices {
				if !slices.Contains(r.Findings[idx].Evidence, ev) {
					r.Findings[idx].Evidence = append(r.Findings[idx].Evidence, ev)
				}
			}
			continue
		}
		propagated := len(m.CallChain) > 0 || m.InterfileAttributed
		wkey := weakCallKey{cmp.Or(m.CallSpan, m.Span), m.TaintedParameter, propagated}
		if idx, exists := standaloneWeak[wkey]; exists {
			ev := model.EvidenceItem{
				Kind:            model.EvidenceInferred,
				Source:          model.SourceOpengrep,
				Detail:          weakGuardDetail(m.GuardReason),
				RedactedExcerpt: m.NormalizedCallee,
			}
			if !slices.Contains(r.Findings[idx].Evidence, ev) {
				r.Findings[idx].Evidence = append(r.Findings[idx].Evidence, ev)
			}
			if m.GuardReason != "" {
				weakHypotheses[idx].reasons[m.GuardReason] = true
			}
			continue
		}
		ordinal := nextOrdinal(m, weakPathGuard, propagated)
		first := len(r.Findings)
		r.evalTaint(weakPathGuard, id, name, tool, paramTypes[m.TaintedParameter], m, ordinal, verify, declaredLabel)
		if first < len(r.Findings) {
			if standaloneWeak == nil {
				standaloneWeak = make(map[weakCallKey]int)
			}
			standaloneWeak[wkey] = first
			wh := &weakHypothesis{param: m.TaintedParameter, reasons: make(map[string]bool)}
			if m.GuardReason != "" {
				wh.reasons[m.GuardReason] = true
			}
			weakHypotheses[first] = wh
			if propagated {
				appendCallChain(m, first)
			}
		}
	}
	if verify {
		indices := make([]int, 0, len(weakHypotheses))
		for idx := range weakHypotheses {
			indices = append(indices, idx)
		}
		slices.Sort(indices)
		for _, idx := range indices {
			wh := weakHypotheses[idx]
			reasons := make([]string, 0, len(wh.reasons))
			for reason := range wh.reasons {
				reasons = append(reasons, reason)
			}
			slices.Sort(reasons)
			f := r.Findings[idx]
			r.addHypothesisWithReason(f, wh.param, "", strings.Join(reasons, ","))
		}
	}
	return sinks
}

func evalToolSchemas(t model.ToolFact, poisonFindings []model.Finding) []model.Finding {
	raw := t.RawInputSchema
	if len(raw) == 0 && len(t.RawOutputSchema) == 0 {
		return nil
	}
	desc := ""
	if t.DescriptionResolved && t.DeclaredDescription != nil {
		desc = *t.DeclaredDescription
	}
	lintFindings := schemalint.LintToolWithOutputSchema(t.Name, desc, raw, t.RawOutputSchema, schemalint.Options{})
	if len(lintFindings) == 0 {
		return nil
	}
	lintFindings = filterStaticSchemaPoisonDuplicates(lintFindings, poisonFindings)
	if len(lintFindings) == 0 {
		return nil
	}
	opts := PkgAdaptOptions{SurfaceID: t.ToolID, ToolID: t.ToolID}
	if loc := t.MetadataLocation(); loc != nil {
		opts.Path = loc.Path
		copied := *loc
		opts.Location = &copied
	}
	return AdaptPkgFindings(lintFindings, opts)
}

func evalResourceTemplates(res model.ResourceFact) []model.Finding {
	if res.URITemplate == "" {
		return nil
	}
	lintFindings := schemalint.LintURITemplate(res.ResourceID, res.URITemplate)
	if len(lintFindings) == 0 {
		return nil
	}
	opts := PkgAdaptOptions{SurfaceID: res.ResourceID}
	if res.SourceLocation != nil {
		loc := *res.SourceLocation
		opts.Path = loc.Path
		opts.Location = &loc
	}
	return AdaptPkgFindings(lintFindings, opts)
}

// filterStaticSchemaPoisonDuplicates suppresses schema-lint Unicode findings
// when the existing static POISON-INVISIBLE-UNICODE detector already reports
// the same tool field, so v1-v7 fixture/corpus findings stay byte-stable.
func filterStaticSchemaPoisonDuplicates(lintFindings []linttypes.Finding, poisonFindings []model.Finding) []linttypes.Finding {
	if len(poisonFindings) == 0 {
		return lintFindings
	}
	poisonFields := make(map[string]bool)
	for _, finding := range poisonFindings {
		if finding.ID != invisible {
			continue
		}
		for _, evidence := range finding.Evidence {
			if evidence.Kind == model.EvidenceDeclared && evidence.Detail != "" {
				poisonFields[evidence.Detail] = true
			}
		}
	}
	if len(poisonFields) == 0 {
		return lintFindings
	}
	out := lintFindings[:0]
	for _, finding := range lintFindings {
		if finding.RuleID == schemalint.RuleHygieneViolation && isSchemaUnicodeFinding(finding.Detail) {
			field := finding.FieldPath
			if poisonFields[field] || poisonFields[normalizeSchemaFieldForPoison(field)] {
				continue
			}
		}
		out = append(out, finding)
	}
	return out
}

func isSchemaUnicodeFinding(detail string) bool {
	return strings.Contains(detail, "invisible Unicode") ||
		strings.Contains(detail, "BiDi override") ||
		strings.Contains(detail, "Unicode Tag smuggling")
}

func normalizeSchemaFieldForPoison(field string) string {
	if strings.HasPrefix(field, "/properties/") {
		rest := strings.TrimPrefix(field, "/properties/")
		if name, suffix, ok := strings.Cut(rest, "/"); ok {
			name = strings.ReplaceAll(strings.ReplaceAll(name, "~1", "/"), "~0", "~")
			if suffix == "description" {
				return "param:" + name + ".description"
			}
		}
	}
	if field == "/description" {
		return "description"
	}
	return field
}

func weakGuardDetail(reason string) string {
	if reason == "" {
		return "weak_guard"
	}
	return "weak_guard=" + reason
}

func tracePosition(loc model.Location) string {
	return fmt.Sprintf("%s:%d:%d", loc.Path, loc.StartLine, loc.StartColumn)
}

var taintFindingIDs = map[string]string{
	"fs-read": traversal, "fs-write-taint": traversalWrite, "fs-delete-taint": traversalDelete,
	"fs-weak-guard": weakPathGuard,
	"cmd-exec":      cmdInjection, "cmd-eval": cmdEval, "ssrf-url": ssrf, "ssrf-redirect-bypass": ssrfRedirectBypass, "sql-query": sqlInjection,
	"env-dynamic-lookup": envDynamicLookup, "env-exposure": envExposure,
	"secret-return-leak":  secretReturnLeak,
	"cmd-arg-exec":        cmdArgInjection,
	"cmd-powershell-exec": cmdInjection,
}

func (r *Result) evalTaint(ruleID, surfaceID, name string, tool *model.ToolFact, paramType string, m opengrep.SinkMatch, ordinal int, verify bool, declaredLabel string) {
	// An unresolved parameter is still an inferred sink in the inventory.
	if m.TaintedParameter == "" && ruleID != envExposure && ruleID != secretReturnLeak {
		return
	}
	switch ruleID {
	case traversal, traversalWrite, traversalDelete, weakPathGuard, cmdInjection, cmdEval, cmdArgInjection, sqlInjection, envDynamicLookup:
		if isScalarNonStringType(paramType) {
			return
		}
	}
	fp := model.TaintSinkFingerprint(ruleID, m.Span.Path, name, m.TaintedParameter, m.NormalizedCallee, ordinal)
	declared := declaredLabel
	var toolID string
	if tool != nil {
		toolID, declared = tool.ToolID, "Tool parameter"
	}
	if declared == "" {
		declared = "Resource parameter"
	}
	detail := catalog[ruleID].summary
	declaredExcerpt := m.TaintedParameter
	switch {
	case ruleID == traversal:
		detail = "Parameter flows to a filesystem read"
	case ruleID == weakPathGuard && m.GuardReason != "":
		detail = weakGuardDetail(m.GuardReason)
	case ruleID == envExposure:
		declared = "Process environment"
		declaredExcerpt = ""
	case ruleID == secretReturnLeak:
		declared = "Secret source"
		declaredExcerpt = ""
	}
	f := staticFinding(ruleID, toolID, &m.Span, fp,
		model.EvidenceItem{Kind: model.EvidenceDeclared, Source: model.SourceTreeSitter, Detail: declared, RedactedExcerpt: declaredExcerpt},
		model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: detail, RedactedExcerpt: m.NormalizedCallee})
	f.SurfaceID = surfaceID
	switch ruleID {
	case cmdArgInjection:
		r.addHypothesis(f, m.TaintedParameter, m.BinaryHint)
	case cmdEval:
		r.addHypothesisWithSinkHint(f, m.TaintedParameter, m.NormalizedCallee)
	case traversal, traversalWrite, traversalDelete, cmdInjection:
		r.addHypothesis(f, m.TaintedParameter, "")
	case weakPathGuard:
		// Weak-guard hypotheses are emitted once per standalone finding after
		// all merged guard reasons are collected.
	case ssrf, ssrfRedirectBypass, envDynamicLookup, envExposure:
		if verify {
			param := m.TaintedParameter
			if ruleID == envExposure {
				param = ""
			}
			r.addHypothesis(f, param, "")
		}
	default:
		if verify {
			f.DynamicStatus = model.NotApplicable
		}
	}
	r.Findings = append(r.Findings, f)
}

func sameEvaluatedMatch(a, b opengrep.SinkMatch) bool {
	return a.RuleID == b.RuleID &&
		a.GuardReason == b.GuardReason &&
		a.Span == b.Span &&
		a.CallSpan == b.CallSpan &&
		a.TaintedParameter == b.TaintedParameter &&
		a.NormalizedCallee == b.NormalizedCallee &&
		a.ToolID == b.ToolID &&
		a.HandlerSpan == b.HandlerSpan &&
		a.ContractReadOnlySafe == b.ContractReadOnlySafe &&
		a.ContractNonDestructive == b.ContractNonDestructive &&
		a.ContractIdempotentInit == b.ContractIdempotentInit &&
		a.ContractUnreachableNetwork == b.ContractUnreachableNetwork
}

func compareMatch(a, b opengrep.SinkMatch) int {
	return cmp.Or(cmp.Compare(a.CallSpan.Path, b.CallSpan.Path), cmp.Compare(a.CallSpan.StartLine, b.CallSpan.StartLine), cmp.Compare(a.CallSpan.StartColumn, b.CallSpan.StartColumn),
		cmp.Compare(a.CallSpan.EndLine, b.CallSpan.EndLine), cmp.Compare(a.CallSpan.EndColumn, b.CallSpan.EndColumn),
		cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.GuardReason, b.GuardReason), cmp.Compare(a.Span.StartLine, b.Span.StartLine), cmp.Compare(a.Span.StartColumn, b.Span.StartColumn),
		cmp.Compare(a.Span.EndLine, b.Span.EndLine), cmp.Compare(a.Span.EndColumn, b.Span.EndColumn), cmp.Compare(a.TaintedParameter, b.TaintedParameter),
		cmp.Compare(a.NormalizedCallee, b.NormalizedCallee), cmp.Compare(len(b.CallChain), len(a.CallChain)), slices.Compare(a.CallChain, b.CallChain),
		compareBinaryHint(a.BinaryHint, b.BinaryHint),
		compareMatchProvenance(a, b))
}

func compareMatchProvenance(a, b opengrep.SinkMatch) int {
	return cmp.Or(
		compareBool(a.ContractReadOnlySafe, b.ContractReadOnlySafe),
		compareBool(a.ContractNonDestructive, b.ContractNonDestructive),
		compareBool(a.ContractIdempotentInit, b.ContractIdempotentInit),
		compareBool(a.ContractUnreachableNetwork, b.ContractUnreachableNetwork),
	)
}

func compareBool(a, b bool) int {
	if a == b {
		return 0
	}
	if !a {
		return -1
	}
	return 1
}

func compareBinaryHint(a, b string) int {
	if (a == "") != (b == "") {
		if a != "" {
			return -1
		}
		return 1
	}
	return cmp.Compare(a, b)
}
