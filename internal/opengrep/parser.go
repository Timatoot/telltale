package opengrep

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

// SinkMatch identifies an embedded rule and its 1-based, end-exclusive span.
type SinkMatch struct {
	RuleID           string
	Span             model.Location
	TaintedParameter string
	PathValueSpan    model.Location   // Optional propagated value of the focused $PATH or $INPUT.
	TaintTrace       []model.Location // Ordered source/through spans in the snapshot.
	SourceCalls      []model.Location // Ordered outermost-to-innermost source_in_call callsite spans.
	SinkParams       []model.Location // Formal parameter spans inside sink_in_call nodes.

	// Filled from the language CST after joining this span to an MCP handler.
	ToolID              string
	SurfaceID           string
	CallChain           []string
	InterfileAttributed bool // Attribution relied on the engine trace.
	HandlerSpan         model.Location
	NormalizedCallee    string
	BinaryHint          string // Curated executable basename or wrapper name for argv taint.
	GuardReason         string // Closed-enum weak path-guard reason for fs-weak-guard.
	CallSpan            model.Location

	// Structural AST provenance for contract hints. All flags are closed
	// proofs computed from Tree-sitter syntax/dataflow, never name heuristics.
	ContractReadOnlySafe       bool
	ContractNonDestructive     bool
	ContractIdempotentInit     bool
	ContractUnreachableNetwork bool
}

func (m SinkMatch) Category() string {
	return strings.ReplaceAll(m.RuleID, "-", "_")
}

// ArgBinaryHint drops the source path and retains only recognized executable names.
func ArgBinaryHint(executable string) string {
	basename := executable[strings.LastIndexAny(executable, "/\\")+1:]
	switch basename {
	case "git", "curl", "wget", "tar", "ssh", "scp", "sftp", "rsync", "find", "rg", "grep",
		"docker", "podman", "kubectl",
		"chrome", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable":
		return basename
	default:
		return ""
	}
}

type Result struct {
	Matches        []SinkMatch
	FilesSkipped   []model.SkippedFile
	ParseErrors    []model.ParseError
	EngineWarnings []model.EngineWarning
}

type position struct{ Line, Col int }

// Cap decoded records as well as wire bytes. A compact array of nulls
// otherwise expands many times over when decoded into Go structs.
type records[T any] []T

func (r *records[T]) UnmarshalJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('[') {
		return errors.New("expected an engine record array")
	}
	items := make(records[T], 0)
	for d.More() {
		if len(items) >= 1<<20 {
			return errors.New("engine record limit exceeded")
		}
		var item T
		if err := d.Decode(&item); err != nil {
			return err
		}
		items = append(items, item)
	}
	*r = items
	return nil
}

const (
	maxTraceDepth = 32
	maxTraceSpans = 64
)

type traceNode struct {
	Kind     string `json:"kind"`
	Location struct {
		Path  string   `json:"path"`
		Start position `json:"start"`
		End   position `json:"end"`
	} `json:"location"`
	Children traceNodes `json:"children"`
}

type traceNodes []traceNode

func (t *traceNodes) UnmarshalJSON(data []byte) error {
	remaining := maxTraceSpans
	nodes, err := decodeTrace(json.NewDecoder(bytes.NewReader(data)), 0, &remaining)
	if err != nil {
		return err
	}
	*t = nodes
	return nil
}

// Consume the entire tree with one decoder and one node budget per match.
func decodeTrace(d *json.Decoder, depth int, remaining *int) (traceNodes, error) {
	open, err := d.Token()
	if err != nil {
		return nil, err
	}
	if open == nil {
		return nil, nil
	}
	if open != json.Delim('[') {
		return nil, errors.New("expected a trace node array")
	}
	var nodes traceNodes
	for d.More() {
		if depth > maxTraceDepth {
			return nil, errors.New("trace depth limit exceeded")
		}
		if *remaining == 0 {
			return nil, errors.New("trace node limit exceeded")
		}
		*remaining -= 1
		open, err = d.Token()
		if err != nil {
			return nil, err
		}
		if open != json.Delim('{') {
			return nil, errors.New("expected a trace node object")
		}
		var node traceNode
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch key {
			case "kind":
				err = d.Decode(&node.Kind)
			case "location":
				err = d.Decode(&node.Location)
			case "children":
				node.Children, err = decodeTrace(d, depth+1, remaining)
			default:
				var unused json.RawMessage
				err = d.Decode(&unused)
			}
			if err != nil {
				return nil, err
			}
		}
		if _, err := d.Token(); err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	return nodes, nil
}

type focusedInput struct {
	Value struct {
		Start position `json:"svalue_start"`
		End   position `json:"svalue_end"`
	} `json:"propagated_value"`
}

type scanOutput struct {
	Results records[struct {
		CheckID    string `json:"check_id"`
		Path       string
		Start, End position
		Extra      struct {
			Metavars struct {
				Parameter struct {
					Content string `json:"abstract_content"`
				} `json:"$PARAM"`
				Path  focusedInput `json:"$PATH"`
				Input focusedInput `json:"$INPUT"`
			}
			Metadata struct {
				GuardReason string `json:"guard_reason"`
			} `json:"metadata"`
			DataflowTrace traceNodes `json:"dataflow_trace"`
		}
	}]
	Errors records[struct {
		Path    string
		Type    json.RawMessage
		Level   string
		Message string
	}]
	Paths struct {
		Scanned records[string]
		Skipped records[struct{}]
	}
	SkippedRules records[struct{}] `json:"skipped_rules"`
}

// errorKind extracts the diagnostic class. Opengrep encodes it either as a
// string or as [class, detail]. The detail and message can contain source text.
func errorKind(raw json.RawMessage) string {
	var name string
	if len(raw) > 0 && raw[0] == '[' {
		d := json.NewDecoder(bytes.NewReader(raw))
		_, _ = d.Token()
		_ = d.Decode(&name)
	} else {
		_ = json.Unmarshal(raw, &name)
	}
	if name == "" {
		return "engine diagnostic"
	}
	return name
}

// EnvSourceLabel is the fixed source marker for wholesale environment exposure
// matches, which are not driven by a declared tool parameter.
const EnvSourceLabel = "environment"

// Values distinguish taint rules from structural sink rules.
var knownRuleIDs = map[string]bool{
	"fs-write":                false,
	"fs-delete":               false,
	"fs-overwrite":            false,
	"exec":                    false,
	"network-mutating":        false,
	"db-mutating":             false,
	"network":                 false,
	"fs-read":                 true,
	"cmd-exec":                true,
	"cmd-arg-exec":            true,
	"cmd-powershell-exec":     true,
	"cmd-eval":                true,
	"fs-write-taint":          true,
	"fs-delete-taint":         true,
	"fs-weak-guard":           true,
	"ssrf-url":                true,
	"ssrf-redirect-bypass":    true,
	"sql-query":               true,
	"oauth-open-redirect":     true,
	"oauth-token-passthrough": true,
	"env-dynamic-lookup":      true,
	"env-exposure":            true,
	"sampling-system-prompt":  true,
	"secret-return-leak":      true,
}

var envExposureRuleIDs = map[string]bool{
	"env-exposure": true,
}

var secretReturnRuleIDs = map[string]bool{
	"secret-return-leak": true,
}

var oauthRuleIDs = map[string]bool{
	"oauth-open-redirect":     true,
	"oauth-token-passthrough": true,
}

var samplingRuleIDs = map[string]bool{
	"sampling-system-prompt": true,
}

var weakGuardSubRuleIDs = map[string]string{
	"fs-weak-guard-lexical-only":         "lexical_only_no_realpath",
	"fs-weak-guard-prefix-collision":     "prefix_collision_no_sep",
	"fs-weak-guard-uncanonicalized-join": "uncanonicalized_join",
	"fs-weak-guard-naive-dotdot":         "naive_dotdot_strip",
}

// subRuleAliases maps prefilter-split YAML rule IDs back to their canonical rule ID.
var subRuleAliases = map[string]string{ //nolint:gosec // G101: static Opengrep rule ID alias, not a credential.
	"ssrf-redirect-bypass-clients": "ssrf-redirect-bypass",
	"ssrf-url-sinks-extra":         "ssrf-url",
	"ssrf-url-sinks-aiohttp":       "ssrf-url",
	"ssrf-url-sinks-sessions":      "ssrf-url",
	"ssrf-url-sinks-urllib":        "ssrf-url",
	"ssrf-url-sinks-media":         "ssrf-url",
	"fs-read-sinks-extra":          "fs-read",
	"fs-write-sinks-extra":         "fs-write-taint",
	"fs-delete-sinks-extra":        "fs-delete-taint",
	"cmd-exec-sinks-extra":         "cmd-exec",
	"cmd-arg-sinks-extra":          "cmd-arg-exec",
	"code-eval-bridge":             "cmd-eval",
}

func validGuardReason(reason string) bool {
	switch reason {
	case "lexical_only_no_realpath", "prefix_collision_no_sep", "uncanonicalized_join", "naive_dotdot_strip":
		return true
	default:
		return false
	}
}

func (m SinkMatch) IsTaintRule() bool { return knownRuleIDs[m.RuleID] }

// IsOAuthRule reports whether the match comes from a transport-scoped static OAuth rule.
func (m SinkMatch) IsOAuthRule() bool { return oauthRuleIDs[m.RuleID] }

// IsSamplingRule reports whether the match comes from a static sampling rule.
func (m SinkMatch) IsSamplingRule() bool { return samplingRuleIDs[m.RuleID] }

// IsEnvRule reports whether the match comes from the environment-leak rule family.
func (m SinkMatch) IsEnvRule() bool {
	return m.RuleID == "env-dynamic-lookup" || m.IsEnvExposureRule()
}

// IsEnvExposureRule reports whether the match is wholesale environment exposure.
func (m SinkMatch) IsEnvExposureRule() bool { return envExposureRuleIDs[m.RuleID] }

// IsSecretReturnRule reports whether the match is a return-side secret leak.
func (m SinkMatch) IsSecretReturnRule() bool { return secretReturnRuleIDs[m.RuleID] }

// IsParameterlessEnvRule reports whether the match is an environment-family
// rule whose source is not a declared tool/resource parameter.
func (m SinkMatch) IsParameterlessEnvRule() bool {
	return m.IsEnvExposureRule() || m.IsSecretReturnRule()
}

func ruleSuffix(id string) string {
	for _, prefix := range []string{"rules.python.", "rules.typescript.", "rules."} {
		if suffix, ok := strings.CutPrefix(id, prefix); ok {
			id = suffix
			break
		}
	}
	return id
}

func normalizeRuleID(id string) (string, bool) {
	id = ruleSuffix(id)
	if weakGuardSubRuleIDs[id] != "" {
		return "fs-weak-guard", true
	}
	if canonical, ok := subRuleAliases[id]; ok {
		return canonical, true
	}
	if _, known := knownRuleIDs[id]; !known {
		return "", false
	}
	return id, true
}

const (
	warningNumber   = `(0|[1-9][0-9]{0,9})`
	warningLanguage = `([A-Za-z]+)`
)

var (
	depthWarning = regexp.MustCompile(`^rule ([A-Za-z0-9_.-]+): (?:the )?interfile search stopped at depth ` + warningNumber + `(?: |$)`)
	graphWarning = regexp.MustCompile(`^(?:interfile preprocess: )?` + warningNumber +
		` (?:scan target\(s\) absent from the interfile graph for ` + warningLanguage + `\b|` +
		warningLanguage + ` target(?:s|\(s\))? (?:under [^\r\n]+? )?absent from (?:the )?interfile graph\b)`)
)

var warningLanguages = map[string]string{
	model.LangPython:     "Python",
	model.LangTypeScript: "TypeScript",
	model.LangJavaScript: "JavaScript",
}

// Rebuild warning details from bounded numbers and known IDs and languages.
// The message and diagnostic path can contain snapshot paths or source text.
func classifyWarning(message string) model.EngineWarning {
	const engine = string(model.SourceOpengrep)
	message = strings.TrimSpace(strings.TrimPrefix(message, "SemgrepWarning:"))
	if m := depthWarning.FindStringSubmatch(message); m != nil {
		rule, _ := normalizeRuleID(m[1])
		return model.EngineWarning{Engine: engine, Kind: "interfile_depth_limit", RuleID: rule,
			Detail: "interfile search stopped at depth " + m[2]}
	}
	if m := graphWarning.FindStringSubmatch(message); m != nil {
		if lang, known := warningLanguages[strings.ToLower(cmp.Or(m[2], m[3]))]; known {
			return model.EngineWarning{Engine: engine, Kind: "interfile_graph_excluded",
				Detail: m[1] + " " + lang + " target(s) absent from interfile graph"}
		}
	}
	return model.EngineWarning{Engine: engine, Kind: "semgrep_warning", Detail: "engine warning"}
}

func validSpan(start, end position) bool {
	return start.Line >= 1 && start.Col >= 1 && end.Col >= 1 &&
		(end.Line > start.Line || (end.Line == start.Line && end.Col >= start.Col))
}

type traceCollection struct {
	trace       []model.Location
	sourceCalls []model.Location
	sinkParams  []model.Location
	visited     int
}

func appendBoundedLocation(out *[]model.Location, loc model.Location) {
	if len(*out) >= maxTraceSpans {
		return
	}
	if len(*out) == 0 || (*out)[len(*out)-1] != loc {
		*out = append(*out, loc)
	}
}

func traceNodeLocation(node traceNode, repoRel func(string) (string, bool)) (model.Location, bool) {
	rel, ok := repoRel(node.Location.Path)
	if !ok || !validSpan(node.Location.Start, node.Location.End) {
		return model.Location{}, false
	}
	return model.Location{
		Path:        rel,
		StartLine:   node.Location.Start.Line,
		StartColumn: node.Location.Start.Col,
		EndLine:     node.Location.End.Line,
		EndColumn:   node.Location.End.Col,
	}, true
}

func collectTraceDetails(nodes []traceNode, repoRel func(string) (string, bool), depth int, inSinkCall bool, c *traceCollection) {
	if depth > maxTraceDepth || c.visited >= maxTraceSpans {
		return
	}
	for _, node := range nodes {
		if c.visited >= maxTraceSpans {
			return
		}
		c.visited++
		loc, ok := traceNodeLocation(node, repoRel)
		if ok {
			switch node.Kind {
			case "source", "through", "sink_in_call":
				appendBoundedLocation(&c.trace, loc)
			case "source_in_call":
				appendBoundedLocation(&c.sourceCalls, loc)
			case "parameter":
				if inSinkCall {
					appendBoundedLocation(&c.sinkParams, loc)
				}
			}
		}
		collectTraceDetails(node.Children, repoRel, depth+1, inSinkCall || node.Kind == "sink_in_call", c)
	}
}

func collectTrace(nodes []traceNode, repoRel func(string) (string, bool), depth int, out *[]model.Location) {
	var c traceCollection
	collectTraceDetails(nodes, repoRel, depth, false, &c)
	*out = c.trace
}

func compareLocation(a, b model.Location) int {
	return cmp.Or(
		cmp.Compare(a.Path, b.Path),
		cmp.Compare(a.StartLine, b.StartLine),
		cmp.Compare(a.StartColumn, b.StartColumn),
		cmp.Compare(a.EndLine, b.EndLine),
		cmp.Compare(a.EndColumn, b.EndColumn),
	)
}

func compareLocations(a, b []model.Location) int {
	for i := range min(len(a), len(b)) {
		if d := compareLocation(a[i], b[i]); d != 0 {
			return d
		}
	}
	return cmp.Compare(len(a), len(b))
}

func decodeScan(data []byte) (scanOutput, error) {
	var out scanOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return scanOutput{}, fmt.Errorf("decode scan output: %w", err)
	}
	if out.Results == nil || out.Errors == nil || out.Paths.Scanned == nil {
		return scanOutput{}, errors.New("missing results, errors or paths.scanned array")
	}
	return out, nil
}

func (out *scanOutput) result(files []string, repoRel func(string) (string, bool)) (Result, error) {
	var result Result
	if len(out.SkippedRules) != 0 {
		result.ParseErrors = append(result.ParseErrors, model.ParseError{Engine: "opengrep", Reason: "skipped_rules"})
	}
	seen := make(map[string]bool, len(files))
	for _, path := range out.Paths.Scanned {
		rel, ok := repoRel(path)
		if !ok {
			return Result{}, errors.New("scanned path outside target manifest")
		}
		seen[rel] = true
	}
	for _, path := range files {
		if !seen[path] {
			result.FilesSkipped = append(result.FilesSkipped, model.SkippedFile{Path: path, Reason: model.EngineSkipped})
		}
	}
	for _, diag := range out.Errors {
		kind := errorKind(diag.Type)
		if diag.Level == "warn" && kind == "SemgrepWarning" {
			result.EngineWarnings = append(result.EngineWarnings, classifyWarning(diag.Message))
			continue
		}
		// Process-wide errors can have no file.
		rel, _ := repoRel(diag.Path)
		result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: rel, Engine: "opengrep", Reason: kind})
	}
	for _, hit := range out.Results {
		if strings.HasPrefix(ruleSuffix(hit.CheckID), "telltale-coverage-probe-") {
			continue
		}
		rel, ok := repoRel(hit.Path)
		if !ok {
			return Result{}, errors.New("match outside target manifest")
		}
		id, known := normalizeRuleID(hit.CheckID)
		if !known {
			return Result{}, fmt.Errorf("unexpected rule ID %q", hit.CheckID)
		}
		if !validSpan(hit.Start, hit.End) {
			return Result{}, errors.New("invalid match ID or span")
		}
		tainted := hit.Extra.Metavars.Parameter.Content
		if tainted == "" && envExposureRuleIDs[id] {
			tainted = EnvSourceLabel
		}
		m := SinkMatch{RuleID: id, Span: model.Location{Path: rel, StartLine: hit.Start.Line, StartColumn: hit.Start.Col, EndLine: hit.End.Line, EndColumn: hit.End.Col},
			TaintedParameter: tainted}
		if reason := hit.Extra.Metadata.GuardReason; reason != "" {
			if id != "fs-weak-guard" || !validGuardReason(reason) {
				return Result{}, fmt.Errorf("unexpected guard_reason %q for rule %q", reason, hit.CheckID)
			}
			if expected := weakGuardSubRuleIDs[ruleSuffix(hit.CheckID)]; expected != "" && reason != expected {
				return Result{}, fmt.Errorf("guard_reason %q does not match rule %q", reason, hit.CheckID)
			}
			m.GuardReason = reason
		} else if id == "fs-weak-guard" {
			return Result{}, fmt.Errorf("missing guard_reason for rule %q", hit.CheckID)
		}
		v := hit.Extra.Metavars.Input.Value
		if !validSpan(v.Start, v.End) {
			v = hit.Extra.Metavars.Path.Value
		}
		if validSpan(v.Start, v.End) {
			m.PathValueSpan = model.Location{Path: rel, StartLine: v.Start.Line, StartColumn: v.Start.Col, EndLine: v.End.Line, EndColumn: v.End.Col}
		}
		var trace traceCollection
		collectTraceDetails(hit.Extra.DataflowTrace, repoRel, 0, false, &trace)
		if len(trace.trace) > 0 {
			m.TaintTrace = trace.trace
		}
		if len(trace.sourceCalls) > 0 {
			m.SourceCalls = trace.sourceCalls
		}
		if len(trace.sinkParams) > 0 {
			m.SinkParams = trace.sinkParams
		}
		result.Matches = append(result.Matches, m)
	}
	sortMatches(result.Matches)
	result.Matches = slices.CompactFunc(result.Matches, equalSinkMatch)
	result.ParseErrors = model.SortParseErrors(result.ParseErrors)
	result.EngineWarnings = model.SortEngineWarnings(result.EngineWarnings)
	return result, nil
}

func sortMatches(matches []SinkMatch) {
	slices.SortFunc(matches, func(a, b SinkMatch) int {
		return cmp.Or(
			compareLocation(a.Span, b.Span),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.GuardReason, b.GuardReason),
			cmp.Compare(a.TaintedParameter, b.TaintedParameter),
			compareLocation(a.PathValueSpan, b.PathValueSpan),
			compareLocations(a.TaintTrace, b.TaintTrace),
			compareLocations(a.SourceCalls, b.SourceCalls),
			compareLocations(a.SinkParams, b.SinkParams),
			compareProvenance(a, b),
		)
	})
}

func compareProvenance(a, b SinkMatch) int {
	return cmp.Or(
		boolCompare(a.ContractReadOnlySafe, b.ContractReadOnlySafe),
		boolCompare(a.ContractNonDestructive, b.ContractNonDestructive),
		boolCompare(a.ContractIdempotentInit, b.ContractIdempotentInit),
		boolCompare(a.ContractUnreachableNetwork, b.ContractUnreachableNetwork),
	)
}

func boolCompare(a, b bool) int {
	if a == b {
		return 0
	}
	if !a {
		return -1
	}
	return 1
}

func equalSinkMatch(a, b SinkMatch) bool {
	return a.RuleID == b.RuleID &&
		a.Span == b.Span &&
		a.TaintedParameter == b.TaintedParameter &&
		a.PathValueSpan == b.PathValueSpan &&
		slices.Equal(a.TaintTrace, b.TaintTrace) &&
		slices.Equal(a.SourceCalls, b.SourceCalls) &&
		slices.Equal(a.SinkParams, b.SinkParams) &&
		a.ToolID == b.ToolID &&
		a.SurfaceID == b.SurfaceID &&
		slices.Equal(a.CallChain, b.CallChain) &&
		a.InterfileAttributed == b.InterfileAttributed &&
		a.HandlerSpan == b.HandlerSpan &&
		a.NormalizedCallee == b.NormalizedCallee &&
		a.BinaryHint == b.BinaryHint &&
		a.GuardReason == b.GuardReason &&
		a.CallSpan == b.CallSpan &&
		a.ContractReadOnlySafe == b.ContractReadOnlySafe &&
		a.ContractNonDestructive == b.ContractNonDestructive &&
		a.ContractIdempotentInit == b.ContractIdempotentInit &&
		a.ContractUnreachableNetwork == b.ContractUnreachableNetwork
}

// canonicalRepoRel maps engine paths onto the canonical path selected for each
// content-hash deduplication group before results are expanded back out.
func (plan *snapshotScanPlan) canonicalRepoRel(repoRel func(string) (string, bool)) func(string) (string, bool) {
	if plan == nil {
		return repoRel
	}
	return func(path string) (string, bool) {
		rel, ok := repoRel(path)
		if !ok {
			return "", false
		}
		return plan.dedup.canonicalPath(rel), true
	}
}

// expandResult fans canonical per-file matches, diagnostics, and skips out to
// every duplicate path in the same content-hash group deterministically.
func (plan *snapshotScanPlan) expandResult(result Result) Result {
	if plan == nil || len(plan.dedup.groups) == 0 {
		return result
	}
	var expanded Result
	expanded.EngineWarnings = append(expanded.EngineWarnings, result.EngineWarnings...)
	for _, m := range result.Matches {
		canonical := plan.dedup.canonicalPath(m.Span.Path)
		for _, path := range plan.dedup.group(canonical) {
			expanded.Matches = append(expanded.Matches, rewriteMatchPath(m, plan.dedup, path))
		}
	}
	for _, pe := range result.ParseErrors {
		if pe.Path == "" {
			expanded.ParseErrors = append(expanded.ParseErrors, pe)
			continue
		}
		canonical := plan.dedup.canonicalPath(pe.Path)
		for _, path := range plan.dedup.group(canonical) {
			item := pe
			item.Path = path
			expanded.ParseErrors = append(expanded.ParseErrors, item)
		}
	}
	for _, sf := range result.FilesSkipped {
		canonical := plan.dedup.canonicalPath(sf.Path)
		for _, path := range plan.dedup.group(canonical) {
			item := sf
			item.Path = path
			expanded.FilesSkipped = append(expanded.FilesSkipped, item)
		}
	}
	return mergeResults([]Result{expanded})
}

func rewriteMatchPath(m SinkMatch, dedup pathDedup, target string) SinkMatch {
	canonical := dedup.canonicalPath(m.Span.Path)
	rewriteLocation := func(loc model.Location) model.Location {
		if loc.Path == "" {
			return loc
		}
		if dedup.canonicalPath(loc.Path) == canonical {
			loc.Path = target
		} else {
			loc.Path = dedup.canonicalPath(loc.Path)
		}
		return loc
	}
	rewriteLocations := func(locs []model.Location) []model.Location {
		if locs == nil {
			return nil
		}
		out := make([]model.Location, len(locs))
		for i, loc := range locs {
			out[i] = rewriteLocation(loc)
		}
		return out
	}
	m.Span = rewriteLocation(m.Span)
	m.PathValueSpan = rewriteLocation(m.PathValueSpan)
	m.TaintTrace = rewriteLocations(m.TaintTrace)
	m.SourceCalls = rewriteLocations(m.SourceCalls)
	m.SinkParams = rewriteLocations(m.SinkParams)
	m.HandlerSpan = rewriteLocation(m.HandlerSpan)
	m.CallSpan = rewriteLocation(m.CallSpan)
	return m
}

func mergeResults(shards []Result) Result {
	var merged Result
	seenSkipped := make(map[model.SkippedFile]bool)
	seenErrs := make(map[model.ParseError]bool)
	seenWarns := make(map[model.EngineWarning]bool)
	for _, r := range shards {
		merged.Matches = append(merged.Matches, r.Matches...)
		for _, sf := range r.FilesSkipped {
			if !seenSkipped[sf] {
				seenSkipped[sf] = true
				merged.FilesSkipped = append(merged.FilesSkipped, sf)
			}
		}
		for _, pe := range r.ParseErrors {
			if !seenErrs[pe] {
				seenErrs[pe] = true
				merged.ParseErrors = append(merged.ParseErrors, pe)
			}
		}
		for _, ew := range r.EngineWarnings {
			if !seenWarns[ew] {
				seenWarns[ew] = true
				merged.EngineWarnings = append(merged.EngineWarnings, ew)
			}
		}
	}
	sortMatches(merged.Matches)
	merged.Matches = slices.CompactFunc(merged.Matches, equalSinkMatch)
	slices.SortFunc(merged.FilesSkipped, func(a, b model.SkippedFile) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Reason, b.Reason))
	})
	merged.ParseErrors = model.SortParseErrors(merged.ParseErrors)
	merged.EngineWarnings = model.SortEngineWarnings(merged.EngineWarnings)
	return merged
}
