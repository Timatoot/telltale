package verify

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
)

const (
	// maxErrorFeedbackRetries bounds extra RPC calls per hypothesis.
	maxErrorFeedbackRetries = 2
	maxErrorFeedbackBytes   = 4 << 10
	maxRetryKeyBytes        = 64
	maxRetryExtensionBytes  = 64
	maxRetryEnumValueBytes  = 32
)

// RetryHint describes a deterministic structural constraint discovered in a
// tool rejection message.
type RetryHint struct {
	Reason string // missing_field, required_extension, required_scheme, allowed_enum
	Hints  SynthHints
}

var (
	retryMissingFieldPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)missing required (?:field|parameter|property|argument) ['"\x60]?([A-Za-z_][A-Za-z0-9_-]*)['"\x60]?`),
		regexp.MustCompile(`(?i)field ['"\x60]?([A-Za-z_][A-Za-z0-9_-]*)['"\x60]? is required`),
	}
	retryExtensionPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)must end with ['"\x60]?(\.[A-Za-z0-9]+)['"\x60]?`),
		regexp.MustCompile(`(?i)only (\.[A-Za-z0-9]+) files (?:are )?supported`),
	}
	retrySchemePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)must start with ['"\x60]?((?:https?|file)://)['"\x60]?`),
		regexp.MustCompile(`(?i)invalid (?:url )?scheme.*((?:https?|file)://)`),
	}
	retryEnumPattern = regexp.MustCompile(`(?i)['"\x60]?([A-Za-z_][A-Za-z0-9_-]*)['"\x60]? must be one of:? \[?['"\x60]?([A-Za-z0-9_.-]+)['"\x60]?`)
)

// ParseErrorFeedback extracts at most one bounded structural retry hint from
// the first 4 KiB of a JSON-RPC -32602 or tool rejection message. Untrusted
// keys and values are length-capped and restricted to a strict allowlist.
func ParseErrorFeedback(errText string, existingArgs map[string]any, taintedParam string) (RetryHint, bool) {
	if len(errText) > maxErrorFeedbackBytes {
		errText = errText[:maxErrorFeedbackBytes]
	}
	errText = strings.TrimSpace(errText)
	if errText == "" {
		return RetryHint{}, false
	}

	for _, pattern := range retryMissingFieldPatterns {
		for _, match := range pattern.FindAllStringSubmatchIndex(errText, -1) {
			key, ok := retrySubmatch(errText, match, 1)
			if !ok || !retryQuotedSpanValid(errText, match[2], match[3]) || !validRetryKey(key) || retryTargetsTainted(key, taintedParam, existingArgs) {
				continue
			}
			if _, exists := existingArgs[key]; exists {
				continue
			}
			value := "telltale"
			if pathLikeRetryKey(key) {
				value = "/workspace/seed/notes.txt"
			}
			return RetryHint{
				Reason: "missing_field",
				Hints:  SynthHints{ExtraFields: map[string]any{key: value}},
			}, true
		}
	}

	for _, pattern := range retryExtensionPatterns {
		match := pattern.FindStringSubmatchIndex(errText)
		if match == nil {
			continue
		}
		ext, ok := retrySubmatch(errText, match, 1)
		if !ok || !retryQuotedSpanValid(errText, match[2], match[3]) || !validRetryExtension(ext) {
			continue
		}
		suffix := "%00" + ext
		if strings.Contains(currentTaintedText(existingArgs, taintedParam), "://") {
			suffix = ext
		}
		return RetryHint{
			Reason: "required_extension",
			Hints:  SynthHints{TaintedSuffix: suffix},
		}, true
	}

	for _, pattern := range retrySchemePatterns {
		match := pattern.FindStringSubmatchIndex(errText)
		if match == nil {
			continue
		}
		raw, ok := retrySubmatch(errText, match, 1)
		if !ok {
			continue
		}
		scheme := strings.ToLower(raw)
		if scheme != "http://" && scheme != "https://" && scheme != "file://" {
			continue
		}
		return RetryHint{
			Reason: "required_scheme",
			Hints:  SynthHints{TaintedPrefix: scheme},
		}, true
	}

	for _, match := range retryEnumPattern.FindAllStringSubmatchIndex(errText, -1) {
		key, keyOK := retrySubmatch(errText, match, 1)
		value, valueOK := retrySubmatch(errText, match, 2)
		if !keyOK || !valueOK || !retryQuotedSpanValid(errText, match[2], match[3]) || !retryQuotedSpanValid(errText, match[4], match[5]) {
			continue
		}
		if validRetryKey(key) && validRetryToken(value, maxRetryEnumValueBytes) && !retryTargetsTainted(key, taintedParam, existingArgs) {
			return RetryHint{
				Reason: "allowed_enum",
				Hints:  SynthHints{ExtraFields: map[string]any{key: value}},
			}, true
		}
	}

	return RetryHint{}, false
}

func retrySubmatch(text string, match []int, group int) (string, bool) {
	index := 2 * group
	if index+1 >= len(match) || match[index] < 0 || match[index+1] < 0 {
		return "", false
	}
	return text[match[index]:match[index+1]], true
}

func retryQuotedSpanValid(text string, start, end int) bool {
	if start < 0 || start > len(text) || end < start || end > len(text) {
		return false
	}
	if start == 0 {
		return true
	}
	switch before := text[start-1]; before {
	case '\'', '"', '`':
		return end < len(text) && text[end] == before
	default:
		return true
	}
}

func validRetryKey(key string) bool {
	if key == "" || len(key) > maxRetryKeyBytes || !validRetryToken(key, maxRetryKeyBytes) {
		return false
	}
	c := key[0]
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func validRetryToken(value string, maxBytes int) bool {
	if value == "" || len(value) > maxBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case isASCIIAlnum(c):
		case c == '_' || c == '-' || c == '.':
		default:
			return false
		}
	}
	return true
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func validRetryExtension(ext string) bool {
	if len(ext) < 2 || len(ext) > maxRetryExtensionBytes || len(ext) > 11 || ext[0] != '.' {
		return false
	}
	for i := 1; i < len(ext); i++ {
		if !isASCIIAlnum(ext[i]) {
			return false
		}
	}
	return true
}

func retryTargetsTainted(key, taintedParam string, existingArgs map[string]any) bool {
	if taintedParam == "" {
		return false
	}
	if key == taintedParam {
		return true
	}
	if parent, _, ok := strings.Cut(taintedParam, "."); ok {
		return key == parent
	}
	if existingArgs != nil {
		if nested, ok := existingArgs[key].(map[string]any); ok {
			if _, exists := nested[taintedParam]; exists {
				return true
			}
		}
	}
	return false
}

func pathLikeRetryKey(key string) bool {
	lower := strings.ToLower(key)
	return strings.Contains(lower, "path") || strings.Contains(lower, "file") ||
		strings.Contains(lower, "dir") || strings.HasSuffix(lower, "name")
}

func currentTaintedText(args map[string]any, taintedParam string) string {
	if args == nil {
		return ""
	}
	if value, ok := taintedArgValue(args, taintedParam); ok {
		return value
	}
	if uri, ok := args["uri"].(string); ok {
		return uri
	}
	return ""
}

func taintedArgValue(args map[string]any, param string) (string, bool) {
	if args == nil || param == "" {
		return "", false
	}
	if raw, ok := args[param]; ok {
		value, ok := raw.(string)
		return value, ok
	}
	if strings.Contains(param, ".") {
		var current any = args
		for part := range strings.SplitSeq(param, ".") {
			node, ok := current.(map[string]any)
			if !ok {
				return "", false
			}
			current, ok = node[part]
			if !ok {
				return "", false
			}
		}
		value, ok := current.(string)
		return value, ok
	}
	// Match resolveRootTarget's deterministic one-level nested object lookup.
	parents := make([]string, 0, len(args))
	for key := range args {
		parents = append(parents, key)
	}
	slices.Sort(parents)
	for _, parent := range parents {
		nested, ok := args[parent].(map[string]any)
		if !ok {
			continue
		}
		if raw, exists := nested[param]; exists {
			value, ok := raw.(string)
			return value, ok
		}
	}
	return "", false
}

// callPlan is a synthesized tool or resource invocation plus the effective
// tainted payload used for evidence.
type callPlan struct {
	Args    map[string]any
	Payload string
}

// planToolCall synthesizes a tool call with optional accumulated retry hints.
func planToolCall(schema json.RawMessage, taintedParam, payload string, hints SynthHints, toolName string, screen canaryMatcher) (callPlan, error) {
	adapted := applyRetryPayload(payload, hints)
	args, err := SynthesizeArgsWithHints(schema, taintedParam, adapted, SynthHints{
		ExtraFields: cloneExtraFields(hints.ExtraFields),
	})
	if err != nil {
		return callPlan{}, err
	}
	if taintedParam != "" {
		got, ok := taintedArgValue(args, taintedParam)
		if !ok || got != adapted {
			return callPlan{}, ErrUnsupportedSchema
		}
	}
	if !screen.safeArguments(toolName, args) {
		return callPlan{}, ErrUnsupportedSchema
	}
	return callPlan{Args: args, Payload: adapted}, nil
}

// planResourceCall expands a resource URI template with retry hints applied to
// the tainted payload.
func planResourceCall(uriTemplate, taintedParam, payload string, hints SynthHints, screen canaryMatcher) (callPlan, error) {
	adapted := applyRetryPayload(payload, hints)
	uri, err := SynthesizeResourceURI(uriTemplate, taintedParam, adapted)
	if err != nil {
		return callPlan{}, err
	}
	args := map[string]any{"uri": uri}
	if !screen.safeArguments("", args) {
		return callPlan{}, ErrUnsupportedSchema
	}
	return callPlan{Args: args, Payload: adapted}, nil
}

// applyRetryPayload adapts a tainted payload for a scheme or extension retry.
// A scheme prefix replaces an existing http(s) or file scheme so the target
// host or fixture path is preserved; an explicit file:// probe is never
// rewritten into an http(s) URL by a scheme-mismatch hint (SRK-RISK-05). An
// extension suffix is inserted before any query or fragment.
func applyRetryPayload(payload string, hints SynthHints) string {
	adapted := payload
	if hints.TaintedPrefix != "" {
		if !strings.HasPrefix(adapted, "file://") || hints.TaintedPrefix == "file://" {
			for _, scheme := range []string{"http://", "https://", "file://"} {
				if rest, ok := strings.CutPrefix(adapted, scheme); ok {
					adapted = rest
					break
				}
			}
			adapted = hints.TaintedPrefix + adapted
		}
	}
	if hints.TaintedSuffix != "" {
		if i := strings.IndexAny(adapted, "?#"); i >= 0 {
			adapted = adapted[:i] + hints.TaintedSuffix + adapted[i:]
		} else {
			adapted += hints.TaintedSuffix
		}
	}
	return adapted
}

// retryState enforces the per-hypothesis retry cap, deduplicates identical
// outgoing argument sets across the whole hypothesis, and carries forward only
// hints that resolved an error on an earlier payload.
type retryState struct {
	remaining int
	seen      map[[sha256.Size]byte]struct{}
	hints     SynthHints
	adopted   SynthHints
}

func newRetryState() *retryState {
	return &retryState{remaining: maxErrorFeedbackRetries, seen: make(map[[sha256.Size]byte]struct{})}
}

func hasSynthHints(h SynthHints) bool {
	return len(h.ExtraFields) > 0 || h.TaintedPrefix != "" || h.TaintedSuffix != ""
}

func (r *retryState) startPayload() (SynthHints, bool) {
	if r == nil {
		return SynthHints{}, false
	}
	r.hints = mergeSynthHints(SynthHints{}, r.adopted)
	return r.hints, hasSynthHints(r.hints)
}

func (r *retryState) accept() {
	if r == nil {
		return
	}
	r.adopted = mergeSynthHints(r.adopted, r.hints)
}

func (r *retryState) initialPlan(build func(SynthHints) (callPlan, error)) (plan callPlan, retried bool, err error) {
	hints, adopted := r.startPayload()
	plan, err = build(hints)
	if err != nil && adopted {
		adopted = false
		if r != nil {
			r.hints = SynthHints{}
		}
		plan, err = build(SynthHints{})
	}
	if err != nil {
		return callPlan{}, false, err
	}
	r.remember(plan.Args)
	return plan, adopted, nil
}

func (r *retryState) remember(args map[string]any) {
	if r == nil {
		return
	}
	if key, ok := argsRetryHash(args); ok {
		r.seen[key] = struct{}{}
	}
}

func (r *retryState) plan(errText string, existingArgs map[string]any, taintedParam string, build func(SynthHints) (callPlan, error)) (callPlan, string, bool) {
	if r == nil || r.remaining <= 0 {
		return callPlan{}, "", false
	}
	hint, ok := ParseErrorFeedback(errText, existingArgs, taintedParam)
	if !ok {
		return callPlan{}, "", false
	}
	candidate := mergeSynthHints(r.hints, hint.Hints)
	plan, err := build(candidate)
	if err != nil {
		return callPlan{}, "", false
	}
	key, ok := argsRetryHash(plan.Args)
	if !ok {
		return callPlan{}, "", false
	}
	if _, duplicate := r.seen[key]; duplicate {
		return callPlan{}, "", false
	}
	r.seen[key] = struct{}{}
	r.remaining--
	r.hints = candidate
	return plan, hint.Reason, true
}

func argsRetryHash(args map[string]any) ([sha256.Size]byte, bool) {
	raw, err := json.Marshal(args)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(raw), true
}

func mergeSynthHints(base, add SynthHints) SynthHints {
	out := SynthHints{
		ExtraFields:   cloneExtraFields(base.ExtraFields),
		TaintedPrefix: base.TaintedPrefix,
		TaintedSuffix: base.TaintedSuffix,
	}
	for key, value := range add.ExtraFields {
		if out.ExtraFields == nil {
			out.ExtraFields = map[string]any{}
		}
		out.ExtraFields[key] = value
	}
	if add.TaintedPrefix != "" {
		out.TaintedPrefix = add.TaintedPrefix
	}
	if add.TaintedSuffix != "" {
		out.TaintedSuffix = add.TaintedSuffix
	}
	return out
}

func cloneExtraFields(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

// callErrorText collects bounded rejection text from a JSON-RPC error or a
// CallToolResult error response.
func callErrorText(response mcpclient.CallResult, rpcErr *mcpclient.RPCError) string {
	var out strings.Builder
	appendText := func(text string) {
		if text == "" || out.Len() >= maxErrorFeedbackBytes {
			return
		}
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		remaining := maxErrorFeedbackBytes - out.Len()
		if len(text) > remaining {
			text = text[:remaining]
		}
		out.WriteString(text)
	}
	if rpcErr != nil {
		appendText(rpcErr.Message)
		if len(rpcErr.Data) > 0 {
			var dataText string
			if json.Unmarshal(rpcErr.Data, &dataText) == nil {
				appendText(dataText)
			} else {
				appendText(string(rpcErr.Data))
			}
		}
	}
	for _, raw := range response.Content {
		if out.Len() >= maxErrorFeedbackBytes {
			break
		}
		var item struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(raw, &item) == nil && item.Text != "" {
			appendText(item.Text)
		}
	}
	return out.String()
}

// withRetryApplied records on confirmed evidence that a bounded error-feedback
// retry produced the oracle hit.
func withRetryApplied(result VerificationResult) VerificationResult {
	if result.Status != model.Confirmed || len(result.Evidence) == 0 {
		return result
	}
	evidence := make([]model.EvidenceItem, len(result.Evidence))
	copy(evidence, result.Evidence)
	for i := range evidence {
		if evidence[i].Kind != model.EvidenceObserved ||
			strings.Contains(evidence[i].Detail, "error_feedback_retry=applied") {
			continue
		}
		if evidence[i].Detail == "" {
			evidence[i].Detail = "error_feedback_retry=applied"
		} else {
			evidence[i].Detail += " error_feedback_retry=applied"
		}
	}
	result.Evidence = evidence
	return result
}
