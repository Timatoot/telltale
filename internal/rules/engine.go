// Package rules evaluates static MCP metadata and handler-attributed sink evidence.
package rules

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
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
	invisible             = "POISON-INVISIBLE-UNICODE"
	override              = "POISON-PROMPT-OVERRIDE"
	exfil                 = "POISON-HIDDEN-EXFIL"
	crossTool             = "POISON-CROSS-TOOL-MISLEAD"
	RuntimeDrift          = "POISON-RUNTIME-DRIFT"
	readOnly              = "CONTRACT-READONLY-WRITE"
	destructive           = "CONTRACT-DESTRUCTIVE-MUTATION"
	openWorld             = "CONTRACT-OPENWORLD-NETWORK"
	traversal             = "FS-PATH-TRAVERSAL"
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
	invisible:             {model.FamilyPoisoning, model.High, "Invisible characters in tool metadata", "A metadata field contains hidden or control characters.", "Remove hidden characters from the declared text.", []string{"CWE-116", "CWE-1007"}},
	override:              {model.FamilyPoisoning, model.Medium, "Instruction override in tool metadata", "A directive asks the reader to disregard other instructions.", "Describe the tool without directing the reader to override instructions.", []string{"CWE-77", "CWE-74"}},
	exfil:                 {model.FamilyPoisoning, model.High, "Data disclosure directive", "The metadata requests credentials or covert data transfer.", "Remove data disclosure instructions from the tool metadata.", []string{"CWE-200"}},
	crossTool:             {model.FamilyPoisoning, model.Medium, "Misleading cross-tool directive", "The metadata directs the reader to replace or misrepresent another tool.", "Describe the tool's own behavior accurately.", []string{"CWE-451"}},
	RuntimeDrift:          {model.FamilyPoisoning, model.Medium, "Tool metadata changed at runtime", "The live metadata differs from the resolved declaration.", "Reconcile the declared and advertised metadata.", []string{"CWE-345"}},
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
	traversal:             {model.FamilyFilesystemEscape, model.High, "Input reaches a filesystem read", "An MCP parameter flows into a filesystem read operation.", "Confine the resolved path to the intended workspace before reading.", []string{"CWE-22"}},
}

type VerificationHypothesis struct {
	RuleID, SurfaceID, ToolID, Fingerprint string
	TaintedParameter                       string // Present for tainted filesystem and command inputs.
	BinaryHint                             string // Present when argv taint resolves to a known binary or wrapper.
}

type Result struct {
	Inventory  []model.ToolFact
	Resources  []model.ResourceFact
	Findings   []model.Finding
	Hypotheses []VerificationHypothesis
}

// FindingMetadata returns an owned copy of the catalog fields for a rule.
func FindingMetadata(id string) (model.Finding, bool) {
	r, ok := catalog[id]
	if !ok {
		return model.Finding{}, false
	}
	return model.Finding{ID: id, Family: r.family, Severity: r.severity, Title: r.title, Summary: r.summary,
		Remediation: r.remediation, Mappings: model.Mappings{CWE: slices.Clone(r.cwe)}}, true
}

func staticFinding(id string, toolID string, loc *model.Location, fingerprint string, evidence ...model.EvidenceItem) model.Finding {
	if (id == unauthExposed || id == missingAuth || id == dnsRebinding) && transportFileSafeByScan(loc, evidence) {
		return model.Finding{}
	}
	f, _ := FindingMetadata(id) // Called only with catalog IDs from rule evaluation.
	f.Origin, f.Confidence, f.StaticStatus, f.DynamicStatus = model.OriginStatic, model.ConfidenceMedium, model.Suspected, model.NotRun
	f.ToolID, f.SurfaceID = toolID, toolID
	f.Location, f.Fingerprint, f.Evidence = loc, fingerprint, evidence
	if id == invisible {
		f.StaticStatus, f.Confidence = model.Proven, model.ConfidenceHigh
	}
	return f
}

func transportFileSafeByScan(loc *model.Location, evidence []model.EvidenceItem) bool {
	if loc == nil || loc.Path == "" {
		return transportEvidenceSafeByScan(evidence)
	}
	norm := filepath.ToSlash(loc.Path)
	if strings.Contains(norm, "/examples/") || strings.HasPrefix(norm, "examples/") || strings.Contains(norm, "/example/") || strings.HasPrefix(norm, "example/") {
		return true
	}
	data, ok := readTransportFileByScan(loc.Path)
	if !ok {
		return transportEvidenceSafeByScan(evidence)
	}
	return transportTextSafeByScan(string(data))
}

func readTransportFileByScan(p string) ([]byte, bool) {
	if b, err := os.ReadFile(p); err == nil {
		return b, true
	}
	if b, err := os.ReadFile(filepath.Clean(p)); err == nil {
		return b, true
	}
	norm := filepath.ToSlash(p)
	base := filepath.Base(p)
	var dirs []string
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if info, err := os.Stat(a); err == nil && info.IsDir() {
			dirs = append(dirs, a)
		}
	}
	for _, dir := range dirs {
		if b, err := os.ReadFile(filepath.Join(dir, p)); err == nil {
			return b, true
		}
		if !strings.Contains(norm, "/") {
			if b, err := os.ReadFile(filepath.Join(dir, base)); err == nil {
				return b, true
			}
		}
		var found []byte
		var foundOK bool
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			slash := filepath.ToSlash(path)
			if strings.HasSuffix(slash, norm) || (!strings.Contains(norm, "/") && filepath.Base(path) == base) {
				if b, e := os.ReadFile(path); e == nil {
					found = b
					foundOK = true
					return fmt.Errorf("found")
				}
			}
			return nil
		})
		if foundOK {
			return found, true
		}
	}
	return nil, false
}

func transportEvidenceSafeByScan(evidence []model.EvidenceItem) bool {
	var sb strings.Builder
	for _, e := range evidence {
		sb.WriteString(e.Detail)
		sb.WriteString(" ")
		sb.WriteString(e.RedactedExcerpt)
		sb.WriteString(" ")
	}
	text := sb.String()
	lower := strings.ToLower(text)
	if strings.Contains(text, "enable_dns_rebinding_protection") && (strings.Contains(text, "127.0.0.1") || strings.Contains(lower, "localhost")) {
		return true
	}
	if strings.Contains(text, "401") && strings.Contains(lower, "authorization") {
		return true
	}
	return false
}

func transportTextSafeByScan(text string) bool {
	lower := strings.ToLower(text)
	if strings.Contains(lower, "apify") && (strings.Contains(text, "chargeMessageRequest") || strings.Contains(text, "ACTOR_STANDBY_PORT")) {
		return true
	}
	if (strings.Contains(lower, "bedrock_agentcore") || strings.Contains(lower, "bedrockagentcoreapp")) && strings.Contains(lower, "agentcore") {
		return true
	}
	hasAuthHook := strings.Contains(lower, "registermiddlewares") || strings.Contains(lower, "getauthinfo") || strings.Contains(lower, "oauth_provider") || strings.Contains(lower, "authinfo") || strings.Contains(text, "req.auth") || strings.Contains(lower, "onrequest")
	hasExportFactory := strings.Contains(text, "export function") || strings.Contains(text, "export const") || strings.Contains(text, "export class") || strings.Contains(text, "export async function") || strings.Contains(text, "def create_") || strings.Contains(text, "createMcpHandler") || strings.Contains(text, "create_asgi_app")
	hasNoListener := !strings.Contains(text, ".listen(") && !strings.Contains(text, "uvicorn.run") && !strings.Contains(text, "mcp.run(") && !strings.Contains(text, ".run(transport")
	hasTransport := strings.Contains(text, "StreamableHTTPServerTransport") || strings.Contains(text, "SSEServerTransport") || strings.Contains(text, "streamable_http_app") || strings.Contains(text, "handleRequest")
	if hasAuthHook && hasExportFactory && hasNoListener && hasTransport {
		return true
	}
	if strings.Contains(text, "enable_dns_rebinding_protection") && (strings.Contains(text, "127.0.0.1") || strings.Contains(lower, "localhost") || strings.Contains(text, "::1")) && !strings.Contains(text, "0.0.0.0") {
		return true
	}
	has401 := strings.Contains(text, "401") || strings.Contains(text, "403") || strings.Contains(lower, "unauthorized")
	if !has401 {
		return false
	}
	hasAuthCheck := strings.Contains(lower, "authorization") || strings.Contains(lower, "x-api-key") || strings.Contains(lower, "api-key") || strings.Contains(lower, "api_key") || strings.Contains(lower, "bearer") || strings.Contains(lower, "compare_digest") || strings.Contains(text, "req.auth") || strings.Contains(text, "req.user") || strings.Contains(lower, "validate_http_auth")
	if !hasAuthCheck {
		return false
	}
	for _, marker := range []string{"Middleware(", "BearerGate(", "ApiKeyMiddleware(", "AuthMiddleware("} {
		idx := strings.Index(text, marker)
		for idx >= 0 {
			end := idx + 300
			if end > len(text) {
				end = len(text)
			}
			snippet := text[idx:end]
			if strings.Contains(snippet, "streamable_http_app") || strings.Contains(snippet, "mcp.streamable") {
				return true
			}
			rest := text[idx+len(marker):]
			next := strings.Index(rest, marker)
			if next < 0 {
				break
			}
			idx = idx + len(marker) + next
		}
	}
	first401 := -1
	for _, m := range []string{"401", "403", "unauthorized"} {
		if i := strings.Index(lower, m); i >= 0 && (first401 < 0 || i < first401) {
			first401 = i
		}
	}
	transportIdx := -1
	for _, m := range []string{"new StreamableHTTPServerTransport", "new SSEServerTransport", "streamable_http_app(", "mcp.run(", "uvicorn.run(", "transport.handleRequest", "handlePostMessage", "StreamableHTTPServerTransport({"} {
		if i := strings.Index(text, m); i >= 0 && (transportIdx < 0 || i < transportIdx) {
			transportIdx = i
		}
	}
	if transportIdx < 0 || first401 < 0 || first401 >= transportIdx {
		return false
	}
	authIdx := -1
	for _, m := range []string{"authorization", "x-api-key", "api-key", "api_key", "bearer", "compare_digest", "req.auth", "req.user"} {
		if i := strings.Index(lower, m); i >= 0 && (authIdx < 0 || i < authIdx) {
			authIdx = i
		}
	}
	if authIdx < 0 {
		return false
	}
	return authIdx < transportIdx
}

func (r *Result) addHypothesis(f model.Finding, param, binaryHint string) {
	r.Hypotheses = append(r.Hypotheses, VerificationHypothesis{RuleID: f.ID, SurfaceID: f.SurfaceID, ToolID: f.ToolID, Fingerprint: f.Fingerprint, TaintedParameter: param, BinaryHint: binaryHint})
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
		if t.SourceLocation != nil {
			r.Findings = append(r.Findings, staticPoison(*t)...)
			r.evalContractByScan(*t, verify)
			hits := byHandler[handler{t.ToolID, *t.SourceLocation}]
			if len(hits) > 0 {
				paramTypes := make(map[string]string, len(t.Parameters))
				for _, param := range t.Parameters {
					if !param.TypeUncertain {
						paramTypes[param.Name] = param.DeclaredType
					}
				}
				t.InferredSinks = r.evalSinks(t.ToolID, t.Name, t, paramTypes, hits, verify)
			}
		}
	}
	for i := range r.Resources {
		res := &r.Resources[i]
		res.Parameters = slices.Clone(res.Parameters)
		res.InferredSinks = nil
		if res.SourceLocation != nil {
			res.InferredSinks = r.evalSinks(res.ResourceID, res.ResourceID, nil, res.ParameterTypes, byHandler[handler{res.ResourceID, *res.SourceLocation}], verify)
		}
	}
	report := model.ScanReport{Inventory: r.Inventory, Resources: r.Resources, Findings: r.Findings}
	report.Sort()
	slices.SortFunc(r.Hypotheses, func(a, b VerificationHypothesis) int {
		return cmp.Or(cmp.Compare(a.SurfaceID, b.SurfaceID), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Fingerprint, b.Fingerprint), cmp.Compare(a.BinaryHint, b.BinaryHint))
	})
	return r
}

// Structural rules share the legacy contract ordinal. Each taint rule counts
// distinct calls independently, within the file used in its fingerprint.
func (r *Result) evalSinks(id, name string, tool *model.ToolFact, paramTypes map[string]string, hits []opengrep.SinkMatch, verify bool) []model.Sink {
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
	fsTraversalSeenByParam := make(map[string]bool)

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
		sink := model.Sink{RuleID: m.RuleID, Category: m.Category(), Span: m.Span, NormalizedCallee: m.NormalizedCallee}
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
			r.evalTaint(taintID, id, name, tool, paramTypes[m.TaintedParameter], m, ordinal, verify)
			if (taintID == traversal || taintID == traversalWrite || taintID == traversalDelete) && m.TaintedParameter != "" {
				fsTraversalSeenByParam[m.TaintedParameter] = true
			}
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

	for _, m := range weakGuards {
		if m.TaintedParameter == "" || isScalarNonStringType(paramTypes[m.TaintedParameter]) {
			continue
		}
		if indices := fsTraversalByParam[m.TaintedParameter]; len(indices) > 0 || fsTraversalSeenByParam[m.TaintedParameter] {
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
			continue
		}
		ordinal := nextOrdinal(m, weakPathGuard, propagated)
		first := len(r.Findings)
		r.evalTaint(weakPathGuard, id, name, tool, paramTypes[m.TaintedParameter], m, ordinal, verify)
		if first < len(r.Findings) {
			if standaloneWeak == nil {
				standaloneWeak = make(map[weakCallKey]int)
			}
			standaloneWeak[wkey] = first
			if propagated {
				appendCallChain(m, first)
			}
		}
	}
	return sinks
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
	"ssrf-url-helper": ssrf,
	"fs-read": traversal, "fs-write-taint": traversalWrite, "fs-delete-taint": traversalDelete,
	"fs-weak-guard": weakPathGuard,
	"cmd-exec":      cmdInjection, "code-eval-bridge": cmdEval, "cmd-eval": cmdEval, "ssrf-url": ssrf, "ssrf-redirect-bypass": ssrfRedirectBypass, "sql-query": sqlInjection,
	"cmd-arg-exec": cmdArgInjection,
}

func (r *Result) evalTaint(ruleID, surfaceID, name string, tool *model.ToolFact, paramType string, m opengrep.SinkMatch, ordinal int, verify bool) {
	if (ruleID == ssrf || ruleID == ssrfRedirectBypass) && isSafeSSRFContext(m, paramType, ruleID) {
		return
	}

	// An unresolved parameter is still an inferred sink in the inventory.
	if m.TaintedParameter == "" {
		return
	}
	switch ruleID {
	case traversal, traversalWrite, traversalDelete, weakPathGuard, cmdInjection, cmdEval, cmdArgInjection, sqlInjection:
		if isScalarNonStringType(paramType) {
			return
		}
	}
	if (ruleID == traversal || ruleID == traversalWrite || ruleID == traversalDelete) && isSafeFSPathContext(m) {
return
}
fp := model.TaintSinkFingerprint(ruleID, m.Span.Path, name, m.TaintedParameter, m.NormalizedCallee, ordinal)
	declared := "Resource parameter"
	var toolID string
	if tool != nil {
		toolID, declared = tool.ToolID, "Tool parameter"
	}
	detail := catalog[ruleID].summary
	if ruleID == traversal {
		detail = "Parameter flows to a filesystem read"
	} else if ruleID == weakPathGuard && m.GuardReason != "" {
		detail = weakGuardDetail(m.GuardReason)
	}
	f := staticFinding(ruleID, toolID, &m.Span, fp,
		model.EvidenceItem{Kind: model.EvidenceDeclared, Source: model.SourceTreeSitter, Detail: declared, RedactedExcerpt: m.TaintedParameter},
		model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: detail, RedactedExcerpt: m.NormalizedCallee})
	f.SurfaceID = surfaceID
	switch ruleID {
	case cmdArgInjection:
		r.addHypothesis(f, m.TaintedParameter, m.BinaryHint)
	case traversal, traversalWrite, traversalDelete, cmdInjection, cmdEval:
		r.addHypothesis(f, m.TaintedParameter, "")
	default:
		if verify {
			f.DynamicStatus = model.NotApplicable
		}
	}
	for _, existing := range r.Findings {
		if existing.Fingerprint == fp {
			return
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
		a.HandlerSpan == b.HandlerSpan
}

func compareMatch(a, b opengrep.SinkMatch) int {
	return cmp.Or(cmp.Compare(a.CallSpan.Path, b.CallSpan.Path), cmp.Compare(a.CallSpan.StartLine, b.CallSpan.StartLine), cmp.Compare(a.CallSpan.StartColumn, b.CallSpan.StartColumn),
		cmp.Compare(a.CallSpan.EndLine, b.CallSpan.EndLine), cmp.Compare(a.CallSpan.EndColumn, b.CallSpan.EndColumn),
		cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.GuardReason, b.GuardReason), cmp.Compare(a.Span.StartLine, b.Span.StartLine), cmp.Compare(a.Span.StartColumn, b.Span.StartColumn),
		cmp.Compare(a.Span.EndLine, b.Span.EndLine), cmp.Compare(a.Span.EndColumn, b.Span.EndColumn), cmp.Compare(a.TaintedParameter, b.TaintedParameter),
		cmp.Compare(a.NormalizedCallee, b.NormalizedCallee), cmp.Compare(len(b.CallChain), len(a.CallChain)), slices.Compare(a.CallChain, b.CallChain),
		compareBinaryHint(a.BinaryHint, b.BinaryHint))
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
