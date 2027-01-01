package typescript

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

// CST pointers are used only by the current file's span index.
type indexedHit struct {
	match opengrep.SinkMatch
	expr  *sitter.Node
	trace []*sitter.Node
}

func unwrapExpr(n *sitter.Node) *sitter.Node {
	for depth := 0; depth < maxDepth && n != nil; depth++ {
		switch n.Kind() {
		case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression":
			n = first(n)
		case "type_assertion":
			var expr *sitter.Node
			for child := range children(n) {
				if child.Kind() != "type_arguments" {
					expr = child
				}
			}
			n = expr
		default:
			return n
		}
	}
	return n
}

type astParamAccess struct {
	name     string
	paramPos int
	span     model.Location
}

type tsParamType struct {
	declaredType string
	certain      bool
}

type handlerBody struct {
	graph            facts.FunctionSummary
	location         *model.Location
	templateLiterals []promptTemplateFragment
	branches         map[string]*model.Location
	branchReqPos     map[string]int
	pendingBranches  []pendingBranch
	paramDispatches  []paramBranches
	tableDispatches  []tableDispatch
	delegates        []routerDelegate
	resourceBranches facts.ResourceBranches
	calls            []callEvidence // in source order, excluding nested functions
	interfile        []interfileHit
	astParams        []model.Parameter
	astAccesses      map[string]bool
	reqAstAccesses   []astParamAccess
	paramAstAccesses []astParamAccess
	chainWrites      []facts.StateWrite
	chainReads       []facts.StateReadToSink
	chainCapEvents   []tsChainCapEvent
}

type interfileHit struct {
	match    opengrep.SinkMatch
	slot     facts.Slot
	isURI    bool
	urlGuard facts.URLGuard
	callSpan model.Location
}

type callEvidence struct {
	span model.Location

	hits []boundHit
}

type boundHit struct {
	match         opengrep.SinkMatch
	dispatchParam string
	slot          facts.Slot
}

func exactNode(root *sitter.Node, loc model.Location) *sitter.Node {
	if loc.StartLine < 1 || loc.StartColumn < 1 || loc.EndLine < loc.StartLine || loc.EndColumn < 1 {
		return nil
	}
	start := sitter.NewPoint(uint(loc.StartLine-1), uint(loc.StartColumn-1))
	end := sitter.NewPoint(uint(loc.EndLine-1), uint(loc.EndColumn-1))
	n := root.NamedDescendantForPointRange(start, end)
	if n == nil || n.StartPosition() != start || n.EndPosition() != end {
		return nil
	}
	return n
}

func (f *sourceFile) indexHits(root *sitter.Node) {
	f.hits = make(map[uintptr][]indexedHit)
	f.exprHits = make(map[uintptr][]indexedHit)
	badSpan := false
	for _, m := range f.raw {
		f.remaining -= 64
		if f.remaining < 0 {
			return
		}
		operand := exactNode(root, m.Span)
		if operand == nil {
			badSpan = true
			continue
		}
		var trace []*sitter.Node
		if m.IsTaintRule() && len(m.TaintTrace) > 1 {
			for _, loc := range m.TaintTrace[1:] {
				f.remaining -= 16
				if f.remaining < 0 {
					return
				}
				if loc.Path == f.path {
					if tn := exactNode(root, loc); tn != nil {
						trace = append(trace, tn)
					}
				}
			}
		}
		call := operand
		expr := operand
		envRule := m.IsEnvRule() || m.IsSecretReturnRule()
		envCall := envRule && (kind(call) == "call_expression" || kind(call) == "new_expression")
		if m.IsTaintRule() && call != nil && !envCall {
			// Taint rules focus an input operand, which can be a call itself
			// or sit inside an array/object argument. Walk up to the enclosing call.
			var enclosing *sitter.Node
			for cur, depth := call.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
				if kind(cur) == "arguments" {
					if parent := cur.Parent(); kind(parent) == "call_expression" || kind(parent) == "new_expression" {
						enclosing = parent
						break
					}
				}
				if (m.RuleID == "fs-weak-guard" || m.RuleID == "cmd-eval") && kind(cur) == "member_expression" {
					if parent := cur.Parent(); kind(parent) == "call_expression" &&
						parent.ChildByFieldName("function") != nil &&
						parent.ChildByFieldName("function").Id() == cur.Id() {
						enclosing = parent
						break
					}
				}
				if isFunction(cur) {
					break
				}
			}
			call = enclosing
		}
		if m.IsTaintRule() && m.PathValueSpan.Path == f.path {
			if value := exactNode(root, m.PathValueSpan); value != nil {
				expr = value
			}
		}
		if kind(call) != "call_expression" && kind(call) != "new_expression" {
			if envRule {
				f.exprHits[operand.Id()] = append(f.exprHits[operand.Id()], indexedHit{m, operand, trace})
				continue
			}
			badSpan = true
			continue
		}
		f.hits[call.Id()] = append(f.hits[call.Id()], indexedHit{m, expr, trace})
	}
	if badSpan {
		f.result.ParseErrors = append(f.result.ParseErrors, model.ParseError{Path: f.path, Engine: "opengrep", Reason: "unresolved_sink_span"})
	}
	f.indexInterfileHits(root)
}

func (f *sourceFile) indexInterfileHits(root *sitter.Node) {
	if len(f.rawBySource) == 0 {
		return
	}
	f.interfileCallHits = make(map[uintptr][]indexedHit)
	for _, m := range f.rawBySource {
		if len(m.SourceCalls) > 0 {
			continue
		}
		f.remaining -= 64
		if f.remaining < 0 {
			return
		}
		srcNode := exactNode(root, m.TaintTrace[0])
		if srcNode == nil {
			continue
		}
		var fn *sitter.Node
		for cur, depth := srcNode.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
			if isFunction(cur) {
				fn = cur
				break
			}
		}
		if fn == nil {
			continue
		}
		fnLoc := *f.location(fn)
		if m.Span.Path == f.path && facts.Encloses(fnLoc, m.Span) {
			continue
		}
		var trace []*sitter.Node
		var call *sitter.Node
		for _, loc := range m.TaintTrace[1:] {
			f.remaining -= 16
			if f.remaining < 0 {
				return
			}
			if loc.Path != f.path || !facts.Encloses(fnLoc, loc) {
				continue
			}
			tn := exactNode(root, loc)
			if tn == nil {
				continue
			}
			trace = append(trace, tn)
			for cur, depth := tn, 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
				if cur.Id() == fn.Id() || isFunction(cur) {
					break
				}
				if kind(cur) == "call_expression" || kind(cur) == "new_expression" {
					call = cur
					break
				}
			}
		}
		if call == nil {
			continue
		}
		expr := call.ChildByFieldName("arguments")
		if expr == nil {
			expr = call
		}
		f.interfileCallHits[call.Id()] = append(f.interfileCallHits[call.Id()], indexedHit{match: m, expr: expr, trace: trace})
	}
}

func (f *sourceFile) observeCall(n *sitter.Node, env *scope, owner *sitter.Node) {
	if owner == nil {
		return
	}
	fn := n.ChildByFieldName("function")
	if kind(n) == "new_expression" {
		fn = n.ChildByFieldName("constructor")
	}
	hits := f.hits[n.Id()]
	if bodyNode := owner.ChildByFieldName("body"); bodyNode == nil || n.StartByte() < bodyNode.StartByte() {
		return
	}
	guard := f.helperURLGuard(n, env)
	f.observeEdge(n, fn, env, owner, guard)
	if ihits := f.interfileCallHits[n.Id()]; len(ihits) > 0 {
		body := f.body(owner)
		callSpan := *f.location(n)
		for _, hit := range ihits {
			slot, isURI := f.resolveTaintSlot(hit, owner, env)
			if slot.Position != 0 {
				f.remaining -= 64
				if f.remaining < 0 {
					return
				}
				i := len(body.interfile)
				body.interfile = append(body.interfile, interfileHit{match: hit.match, slot: slot, isURI: isURI, callSpan: callSpan})
				// Check all positional and object-property arguments matching slot;
				// apply the guard only when at least one matches and every matching
				// argument satisfies the guard without sibling-arg mutation.
				if hit.match.RuleID == "ssrf-url" || hit.match.RuleID == "ssrf-redirect-bypass" {
					if guard.kind != facts.URLGuardNone && f.interfileCallGuarded(n, env, owner, slot, guard) {
						f.remaining -= 32
						guardKind := guard.kind
						f.urlGuardChecks = append(f.urlGuardChecks, func() {
							if guard.proven(f) {
								body.interfile[i].urlGuard = guardKind
							}
						})
					}
				}
			}
		}
	}
	if len(hits) == 0 {
		return
	}
	span := *f.location(n)
	event := callEvidence{span: span}
	body := f.body(owner)
	proof, contractRequirements := f.contractProofFor(n)
	for _, hit := range hits {
		m := hit.match
		m.CallSpan = span
		m.NormalizedCallee = f.calleeName(fn, env, 0)
		applyTSContractProofToHit(&m, proof)
		if m.RuleID == "fs-weak-guard" {
			m.NormalizedCallee = f.weakGuardCallee(fn, env, m.NormalizedCallee)
		}
		if m.RuleID == "cmd-arg-exec" {
			m.BinaryHint = f.argBinaryHint(n, m.NormalizedCallee, env)
		}
		var followsRedirect bool
		var redirectOptionRefs []*sitter.Node
		if m.RuleID == "ssrf-url" {
			followsRedirect, redirectOptionRefs = f.ssrfFollowsRedirects(n, fn, m.NormalizedCallee, env)
		}
		if m.IsTaintRule() {
			if f.enrichedSinks == nil {
				f.enrichedSinks = make(map[sinkKey]enrichedSink)
			}
			f.enrichedSinks[sinkKey{m.RuleID, m.Span}] = enrichedSink{
				callee: m.NormalizedCallee, callSpan: span, binaryHint: m.BinaryHint, followsRedirect: followsRedirect,
			}
		}
		sourceCalls := m.IsTaintRule() && !m.IsParameterlessEnvRule() && len(m.TaintTrace) > 0 && len(m.SourceCalls) > 0 &&
			!f.tsTraceEnclosedByOwnerParam(m.TaintTrace[0], body.graph.Params) && f.tsSourceInCallLocal(m)
		rebased := false
		sourceCallsRejected := false
		var slot facts.Slot
		var isURI bool
		if sourceCalls {
			if rb, s, uri, ok := f.rebaseSourceInCall(m, owner, env); ok {
				m = rb
				slot, isURI = s, uri
				rebased = true
			} else {
				sourceCallsRejected = true
			}
		}
		bound := boundHit{match: m}
		if m.IsTaintRule() && !m.IsParameterlessEnvRule() {
			if !rebased && !sourceCallsRejected {
				slot, isURI = f.resolveTaintSlot(hit, owner, env)
			}
			bound.slot = slot
			if slot.Request {
				if !isURI && slot.Field != "" {
					bound.dispatchParam = slot.Field
				}
			} else if slot.Position == 1 && slot.Field != "" {
				bound.match.TaintedParameter = slot.Field
			}
		}
		sinkIdx := len(body.graph.Sinks)
		body.graph.Sinks = append(body.graph.Sinks, facts.FunctionSink{Match: m, Input: slot, FollowsRedirect: followsRedirect, Contract: contractRequirements})
		if m.RuleID == "ssrf-url" && !followsRedirect && len(redirectOptionRefs) > 0 {
			sKey := sinkKey{m.RuleID, m.Span}
			refs := redirectOptionRefs
			f.remaining -= 32
			f.urlGuardChecks = append(f.urlGuardChecks, func() {
				for _, ref := range refs {
					resolved := f.constantValue(ref)
					if resolved == nil || resolved.Id() == ref.Id() || f.mutated[resolved.Id()] {
						body.graph.Sinks[sinkIdx].FollowsRedirect = true
						if e, ok := f.enrichedSinks[sKey]; ok {
							e.followsRedirect = true
							f.enrichedSinks[sKey] = e
						}
						return
					}
				}
			})
		}
		// A helper may itself be registered as a tool. Only its own
		// sources belong to the existing direct-handler join.
		if !sourceCallsRejected && (len(m.TaintTrace) == 0 || facts.Encloses(*body.location, m.TaintTrace[0])) {
			event.hits = append(event.hits, bound)
		}
		f.remaining -= 128 + len(m.NormalizedCallee)
		if f.remaining < 0 {
			return
		}
	}
	f.remaining -= 96
	body.calls = append(body.calls, event)
}

// observeExprHits records environment-rule matches that focus an expression
// outside any enclosing call, such as a returned environment object or a
// subscript lookup key.
func (f *sourceFile) observeExprHits(n *sitter.Node, env *scope, owner *sitter.Node, hits []indexedHit) {
	if owner == nil {
		return
	}
	body := f.body(owner)
	span := *f.location(n)
	event := callEvidence{span: span}
	for _, hit := range hits {
		m := hit.match
		m.CallSpan = span
		m.NormalizedCallee = f.envExprCallee(n, env)
		if m.IsTaintRule() {
			if f.enrichedSinks == nil {
				f.enrichedSinks = make(map[sinkKey]enrichedSink)
			}
			f.enrichedSinks[sinkKey{m.RuleID, m.Span}] = enrichedSink{callee: m.NormalizedCallee, callSpan: span}
		}
		sourceCalls := m.IsTaintRule() && !m.IsParameterlessEnvRule() && len(m.TaintTrace) > 0 && len(m.SourceCalls) > 0 &&
			!f.tsTraceEnclosedByOwnerParam(m.TaintTrace[0], body.graph.Params) && f.tsSourceInCallLocal(m)
		rebased := false
		sourceCallsRejected := false
		var slot facts.Slot
		if sourceCalls {
			if rb, s, _, ok := f.rebaseSourceInCall(m, owner, env); ok {
				m = rb
				slot = s
				rebased = true
			} else {
				sourceCallsRejected = true
			}
		}
		bound := boundHit{match: m}
		if m.IsTaintRule() && !m.IsParameterlessEnvRule() {
			if !rebased && !sourceCallsRejected {
				slot, _ = f.resolveTaintSlot(hit, owner, env)
			}
			bound.slot = slot
			if rebased && slot.Position == 1 && slot.Field != "" {
				bound.match.TaintedParameter = slot.Field
			}
		}
		body.graph.Sinks = append(body.graph.Sinks, facts.FunctionSink{Match: m, Input: slot})
		// Wholesale environment exposure is identified by the focused output
		// expression, including zero-arg/helper-return flows whose trace starts
		// in a local helper outside the handler body.
		if !sourceCallsRejected && (m.IsParameterlessEnvRule() || len(m.TaintTrace) == 0 || facts.Encloses(*body.location, m.TaintTrace[0])) {
			event.hits = append(event.hits, bound)
		}
		f.remaining -= 128 + len(m.NormalizedCallee)
		if f.remaining < 0 {
			return
		}
	}
	if len(event.hits) > 0 {
		f.remaining -= 96
		body.calls = append(body.calls, event)
	}
}

func (f *sourceFile) envExprCallee(n *sitter.Node, env *scope) string {
	if parent := n.Parent(); parent != nil {
		if parent.Kind() == "subscript_expression" && parent.ChildByFieldName("index") != nil &&
			parent.ChildByFieldName("index").Id() == n.Id() {
			return f.calleeName(parent.ChildByFieldName("object"), env, 0)
		}
		if parent.Kind() == "return_statement" {
			return "return"
		}
	}
	return f.calleeName(n, env, 0)
}

func (f *sourceFile) argBinaryHint(call *sitter.Node, callee string, env *scope) string {
	if f.stdioClientCallee(call, callee, env) {
		return f.stdioClientCommandHint(call, env)
	}
	if _, method, ok := strings.Cut(callee, "."); ok {
		switch method[strings.LastIndexByte(method, '.')+1:] {
		case "launch", "launchPersistentContext":
			if strings.HasPrefix(callee, "puppeteer.") || strings.HasPrefix(callee, "puppeteer-core.") {
				return "puppeteer"
			}
			return "playwright"
		case "raw", "diff", "log", "show", "clone", "fetch", "archive":
			return "simple-git"
		}
	}
	executable := unwrapExpr(first(call.ChildByFieldName("arguments")))
	if kind(executable) == "identifier" {
		if b, ok := env.lookup(f.text(executable)); ok && !b.mutable {
			executable = b.constant
		}
	}
	if literal := f.literal(f.constantValue(executable)); literal != nil {
		return opengrep.ArgBinaryHint(*literal)
	}
	return ""
}

func (f *sourceFile) stdioClientCallee(call *sitter.Node, callee string, env *scope) bool {
	if callee == "StdioClientTransport" || strings.HasSuffix(callee, ".StdioClientTransport") {
		return true
	}
	fn := call.ChildByFieldName("function")
	if kind(call) == "new_expression" {
		fn = call.ChildByFieldName("constructor")
	}
	fn = unwrapExpr(fn)
	if kind(fn) != "identifier" {
		return false
	}
	b, ok := env.lookup(f.text(fn))
	return ok && b.importedName == "StdioClientTransport"
}

func (f *sourceFile) stdioClientCommandHint(call *sitter.Node, env *scope) string {
	opts := unwrapExpr(first(call.ChildByFieldName("arguments")))
	if kind(opts) == "identifier" {
		if b, ok := env.lookup(f.text(opts)); ok && !b.mutable {
			opts = unwrapExpr(b.constant)
		}
	}
	opts = f.constantValue(opts)
	if kind(opts) != "object" {
		return ""
	}
	for field := range children(opts) {
		var key string
		valueNode := field
		switch kind(field) {
		case "shorthand_property_identifier":
			key = f.text(field)
		case "pair":
			k := field.ChildByFieldName("key")
			if kind(k) == "property_identifier" {
				key = f.text(k)
			} else if lit := f.literal(k); lit != nil {
				key = *lit
			}
			valueNode = field.ChildByFieldName("value")
		default:
			continue
		}
		if key != "command" {
			continue
		}
		value := unwrapExpr(valueNode)
		if kind(value) == "identifier" || kind(value) == "shorthand_property_identifier" {
			if b, ok := env.lookup(f.text(value)); ok && !b.mutable {
				value = unwrapExpr(b.constant)
			}
		}
		if literal := f.literal(f.constantValue(value)); literal != nil {
			return opengrep.ArgBinaryHint(*literal)
		}
		return ""
	}
	return ""
}

func (f *sourceFile) weakGuardCallee(fn *sitter.Node, env *scope, callee string) string {
	if kind(fn) == "member_expression" && f.reference(fn.ChildByFieldName("object"), env).qualified == "" {
		switch prop := f.text(fn.ChildByFieldName("property")); prop {
		case "startsWith", "includes", "replace", "replaceAll":
			return "string." + prop
		}
	}
	return callee
}

func (f *sourceFile) helperModule(n *sitter.Node, env *scope) string {
	cur := unwrapExpr(n)
	for depth := 0; depth < maxDepth && kind(cur) == "member_expression"; depth++ {
		cur = unwrapExpr(cur.ChildByFieldName("object"))
	}
	return f.base(cur, env).ref.file
}

func (f *sourceFile) calleeName(n *sitter.Node, env *scope, depth int) string {
	if n == nil || depth > maxDepth {
		return ""
	}
	if b := f.reference(n, env); b.qualified != "" {
		return b.qualified
	}
	switch kind(n) {
	case "call_expression":
		return f.calleeName(n.ChildByFieldName("function"), env, depth+1)
	case "new_expression":
		return f.calleeName(n.ChildByFieldName("constructor"), env, depth+1)
	case "parenthesized_expression":
		return f.calleeName(first(n), env, depth+1)
	case "identifier":
		return f.text(n)
	case "member_expression":
		name := f.text(n.ChildByFieldName("property"))
		if base := f.calleeName(n.ChildByFieldName("object"), env, depth+1); base != "" {
			f.remaining -= len(base) + len(name)
			if f.remaining >= 0 {
				return base + "." + name
			}
		}
		return name
	}
	return ""
}

func compareStart(a, b model.Location) int {
	return cmp.Or(cmp.Compare(a.StartLine, b.StartLine), cmp.Compare(a.StartColumn, b.StartColumn))
}

// Opengrep represents a destructured $PARAM as an abstract object pattern.
// Recover its formal position and public key from the CST, never by parsing
// that display string. Returns (slot, isURI).
func (f *sourceFile) resolveTaintSlot(hit indexedHit, owner *sitter.Node, env *scope) (facts.Slot, bool) {
	params := f.body(owner).graph.Params
	if len(params) == 0 {
		return facts.Slot{}, false
	}
	source := hit.match.TaintedParameter
	targetPos := 0
	forcedKey := ""
	if len(hit.match.TaintTrace) > 0 {
		for i, p := range params {
			f.remaining--
			if f.remaining < 0 {
				return facts.Slot{}, false
			}
			if facts.Encloses(p.Span, hit.match.TaintTrace[0]) {
				targetPos = i + 1
				break
			}
		}
		if targetPos == 0 {
			if hit.match.IsTaintRule() && !hit.match.IsParameterlessEnvRule() {
				if idx, paramLoc, ok := tsSinkParamFormals(params, hit.match.SinkParams); ok {
					targetPos = idx + 1
					if key, ok := f.tsFormalPropertyKeyForLoc(owner, params, idx, paramLoc); ok {
						forcedKey = key
					}
				}
			}
			if targetPos == 0 {
				// Upstream source (e.g. interfile or outer scope): bind direct operand if local.
				input, isURI := f.inputSlotDetail(hit.expr, env, owner)
				return input, isURI
			}
		}
	} else {
		if input, isURI := f.inputSlotDetail(hit.expr, env, owner); input.Position != 0 {
			formal := params[input.Position-1]
			if (formal.Name != "" && source == formal.Name) ||
				(input.Field != "" && (source == input.Field || source == f.text(hit.expr) || strings.HasPrefix(source, "{"))) {
				return input, isURI
			}
		}
		for i, p := range params {
			if p.Name != "" && source == p.Name {
				targetPos = i + 1
				break
			}
		}
		if targetPos == 0 && source != "" {
			for i, p := range params {
				if p.Name == "" {
					targetPos = i + 1
					break
				}
			}
		}
		if targetPos == 0 {
			return facts.Slot{}, false
		}
	}
	expr := hit.expr
	if expr == nil || !facts.Encloses(*f.location(owner.ChildByFieldName("body")), *f.location(expr)) {
		return facts.Slot{}, false
	}
	var found facts.Slot
	var foundURI bool
	// Multiple distinct source keys in a single focused argument are ambiguous.
	ambiguous := false
	recordSlot := func(candidate facts.Slot, isURI bool) {
		if candidate.Position == 0 {
			return
		}
		if found.Position != 0 && (found != candidate || foundURI != isURI) {
			ambiguous = true
		}
		found, foundURI = candidate, isURI
	}
	isObjectPattern := params[targetPos-1].Name == ""
	checkBase := func(base *sitter.Node, key string) bool {
		base = unwrapExpr(base)
		v := f.value(base, env)
		if v.reqArgsOwner == owner.Id() && bindingReqPos(v) == targetPos {
			if key == "" {
				return false
			}
			recordSlot(facts.Slot{Position: 1, Field: key, Request: true}, false)
			return true
		}
		if v.reqURIOwner == owner.Id() && bindingReqPos(v) == targetPos {
			recordSlot(facts.Slot{Position: 1, Field: "uri", Request: true}, true)
			return true
		}
		if v.graphOwner != owner.Id() {
			return false
		}
		if v.graphSlot.Request {
			if bindingReqPos(v) != targetPos {
				return false
			}
			field := v.graphSlot.Field
			if field == "" {
				field = key
			}
			if field == "" {
				return false
			}
			recordSlot(facts.Slot{Position: 1, Field: field, Request: true}, false)
			return true
		}
		if v.graphSlot.Position != targetPos {
			return false
		}
		if isObjectPattern && len(hit.match.TaintTrace) == 0 && !strings.HasPrefix(source, "{") && source != f.text(base) && source != v.graphSlot.Field {
			return false
		}
		field := v.graphSlot.Field
		if field == "" {
			field = key
		}
		recordSlot(facts.Slot{Position: targetPos, Field: field}, false)
		return true
	}
	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || depth > maxDepth || ambiguous || isFunction(n) || f.remaining < 0 {
			return
		}
		f.remaining--
		switch n.Kind() {
		case "member_expression":
			if v := f.value(n, env); v.reqURIOwner == owner.Id() && bindingReqPos(v) == targetPos {
				recordSlot(facts.Slot{Position: 1, Field: "uri", Request: true}, true)
				return
			}
			obj := n.ChildByFieldName("object")
			// Calling a method on a parameter (e.g. file.trim(), uri.slice(6))
			// uses the receiver value rather than reading a field named after the method.
			isCallee := kind(n.Parent()) == "call_expression" &&
				n.Parent().ChildByFieldName("function") != nil &&
				n.Parent().ChildByFieldName("function").Id() == n.Id()
			if !isCallee && checkBase(obj, f.text(n.ChildByFieldName("property"))) {
				return
			}
			visit(obj, depth+1)
		case "subscript_expression":
			obj := n.ChildByFieldName("object")
			idx := n.ChildByFieldName("index")
			if k := f.literal(idx); k != nil && checkBase(obj, *k) {
				return
			}
			visit(obj, depth+1)
			visit(idx, depth+1)
		case "identifier":
			checkBase(n, "")
		default:
			for child := range children(n) {
				visit(child, depth+1)
			}
		}
	}
	visit(expr, 0)
	if found.Position == 0 && !ambiguous && len(hit.trace) > 0 {
		bodyLoc := *f.location(owner.ChildByFieldName("body"))
		for _, tn := range hit.trace {
			if ambiguous || f.remaining < 0 {
				break
			}
			if !facts.Encloses(bodyLoc, *f.location(tn)) {
				continue
			}
			if key, declVal, ok := f.destructuredDeclaratorKey(tn); ok {
				checkBase(declVal, key)
				continue
			}
			switch {
			case kind(tn.Parent()) == "variable_declarator" && tn.Parent().ChildByFieldName("name") != nil && tn.Parent().ChildByFieldName("name").Id() == tn.Id():
				visit(tn.Parent().ChildByFieldName("value"), 0)
			case kind(tn.Parent()) == "assignment_expression" && tn.Parent().ChildByFieldName("left") != nil && tn.Parent().ChildByFieldName("left").Id() == tn.Id():
				visit(tn.Parent().ChildByFieldName("right"), 0)
			default:
				visit(tn, 0)
			}
		}
	}
	if ambiguous {
		return facts.Slot{}, false
	}
	if found.Position == 0 && isObjectPattern && forcedKey != "" {
		return facts.Slot{Position: targetPos, Field: forcedKey}, false
	}
	if found.Position == 0 && !isObjectPattern && len(hit.match.TaintTrace) > 0 {
		return facts.Slot{Position: targetPos}, false
	}
	return found, foundURI
}

func (f *sourceFile) pairPatternKey(cur *sitter.Node) string {
	switch cur.Kind() {
	case "shorthand_property_identifier_pattern":
		return f.text(cur)
	case "object_assignment_pattern":
		return f.text(cur.ChildByFieldName("left"))
	case "pair_pattern":
		k := cur.ChildByFieldName("key")
		switch kind(k) {
		case "property_identifier", "shorthand_property_identifier_pattern":
			return f.text(k)
		case "string":
			if lit := f.literal(k); lit != nil {
				return *lit
			}
		}
	}
	return ""
}

func (f *sourceFile) destructuredDeclaratorKey(n *sitter.Node) (string, *sitter.Node, bool) {
	cur := n
	for depth := 0; depth < maxDepth && cur != nil; depth++ {
		parent := cur.Parent()
		if parent == nil {
			return "", nil, false
		}
		if parent.Kind() == "object_pattern" && kind(parent.Parent()) == "variable_declarator" &&
			parent.Parent().ChildByFieldName("name") != nil && parent.Parent().ChildByFieldName("name").Id() == parent.Id() {
			key := f.pairPatternKey(cur)
			if key == "" {
				return "", nil, false
			}
			return key, parent.Parent().ChildByFieldName("value"), true
		}
		if parent.Kind() == "variable_declarator" || isFunction(parent) {
			return "", nil, false
		}
		cur = parent
	}
	return "", nil, false
}

func (m *moduleSummary) joinBodyPos(t *model.ToolFact, body *handlerBody, branch *model.Location, params map[string]bool, position int) {
	t.SourceLocation = body.location
	calls := body.calls
	if branch != nil {
		t.SourceLocation = branch
		start, _ := slices.BinarySearchFunc(calls, *branch, func(c callEvidence, l model.Location) int { return compareStart(c.span, l) })
		calls = calls[start:]
	}

	for _, call := range calls {
		m.remaining -= 8 // Repeated helper calls still cost work for each registration.
		if branch != nil && !facts.Encloses(*branch, call.span) {
			break
		}
		for _, hit := range call.hits {
			match := hit.match
			if match.IsTaintRule() && !match.IsParameterlessEnvRule() {
				if position < 0 {
					continue
				}
				switch {
				case position == 0:
					match.TaintedParameter = hit.dispatchParam
				case position == 1:
					if match.TaintedParameter == "" && !hit.slot.Request && hit.slot.Position == 1 {
						match.TaintedParameter = hit.slot.Field
					}
				case position > 1:
					if !hit.slot.Request && hit.slot.Position == position {
						match.TaintedParameter = hit.slot.Field
					} else {
						match.TaintedParameter = ""
					}
				}
				if match.TaintedParameter == "" || !params[match.TaintedParameter] {
					if match.IsSamplingRule() {
						continue
					}
					match.TaintedParameter = ""
					if m.taintGaps == nil {
						m.taintGaps = make(map[string]bool)
					}
					m.taintGaps[match.Span.Path] = true
				}
			}
			match.HandlerSpan, match.ToolID, match.SurfaceID = *t.SourceLocation, t.ToolID, t.ToolID
			m.remaining -= 256 + len(match.NormalizedCallee) + len(t.ToolID) + len(match.TaintTrace)*64
			if m.remaining < 0 {
				return
			}
			m.result.Matches = append(m.result.Matches, match)
		}
		if m.remaining < 0 {
			return
		}
	}
}

func (f *sourceFile) bindInputs(env *scope, owner *sitter.Node) {
	body := f.body(owner)
	add := func(formal *sitter.Node) {
		param := formal
		if kind(param) == "required_parameter" || kind(param) == "optional_parameter" {
			param = param.ChildByFieldName("pattern")
		}
		if kind(param) == "assignment_pattern" {
			param = param.ChildByFieldName("left")
		}
		name := ""
		if kind(param) == "identifier" {
			name = f.text(param)
		}
		formalTypeScalar := f.tsTypeNodeScalar(formal.ChildByFieldName("type"), 0)
		fieldScalars := f.tsInlineObjectFieldScalars(formal)
		body.graph.Params = append(body.graph.Params, facts.Formal{Name: name, Span: *f.location(formal)})
		pos := len(body.graph.Params)
		bind := func(local, key string) {
			if local == "" {
				return
			}
			b := env.names[local]
			if pos == 1 {
				b.paramOwner, b.public = owner.Id(), key
			}
			if key == "params" && b.reqParamsOwner == 0 {
				b.reqParamsOwner, b.reqPos = owner.Id(), pos
			}
			b.graphOwner, b.graphSlot = owner.Id(), facts.Slot{Position: pos, Field: key}
			if key != "" {
				b.chainParam = key
				if scalar, ok := fieldScalars[key]; ok {
					b.chainScalar = scalar
				}
				b.chainKnown = true
			} else if name != "" {
				b.chainParam = name
				b.chainScalar = formalTypeScalar
				b.chainKnown = true
				b.chainContainer = true
			}
			if len(fieldScalars) > 0 {
				b.chainFields = fieldScalars
			}
			env.names[local] = b
		}
		bindRequestField := func(local, key string) {
			if local == "" {
				return
			}
			b := env.names[local]
			switch key {
			case "name":
				b.reqNameOwner, b.reqPos = owner.Id(), pos
			case "arguments":
				b.reqArgsOwner, b.reqPos = owner.Id(), pos
			case "uri":
				b.reqURIOwner, b.reqPos = owner.Id(), pos
			}
			env.names[local] = b
		}
		if name != "" {
			bind(name, "")
		}
		if kind(param) == "object_pattern" {
			var inlineTypes map[string]tsParamType
			if pos == 1 {
				inlineTypes = f.extractInlineObjectTypes(formal)
			}
			patternHasKey := func(key string) bool {
				for field := range children(param) {
					if f.pairPatternKey(field) == key {
						return true
					}
				}
				return false
			}
			directParams := pos >= 2 || (pos == 1 && patternHasKey("name") && patternHasKey("arguments"))
			seenKeys := make(map[string]bool)
			for field := range children(param) {
				key := f.pairPatternKey(field)
				local := field
				if kind(local) == "pair_pattern" {
					local = local.ChildByFieldName("value")
				}
				if key == "params" && kind(local) == "object_pattern" {
					paramsBinding := binding{
						paramOwner:     owner.Id(),
						public:         "params",
						reqParamsOwner: owner.Id(),
						reqPos:         pos,
						graphOwner:     owner.Id(),
						graphSlot:      facts.Slot{Position: pos, Field: "params"},
					}
					f.bindNestedParamsPattern(env, local, owner, pos, paramsBinding)
				} else {
					if kind(local) == "assignment_pattern" || kind(local) == "object_assignment_pattern" {
						local = local.ChildByFieldName("left")
					}
					if key != "" && (kind(local) == "shorthand_property_identifier_pattern" || kind(local) == "identifier") {
						bind(f.text(local), key)
						if directParams && (key == "name" || key == "arguments" || key == "uri") {
							bindRequestField(f.text(local), key)
						}
					}
				}
				if pos == 1 && key != "" && !seenKeys[key] {
					seenKeys[key] = true
					astParam := model.Parameter{
						Name:                key,
						TypeUncertain:       true,
						DescriptionResolved: false,
					}
					if t, ok := inlineTypes[key]; ok && t.certain {
						astParam.DeclaredType = t.declaredType
						astParam.TypeUncertain = false
					}
					f.remaining -= 48 + len(astParam.Name) + len(astParam.DeclaredType)
					body.astParams = append(body.astParams, astParam)
				}
			}
		}
	}
	if param := owner.ChildByFieldName("parameter"); param != nil {
		add(param)
	} else {
		for param := range children(owner.ChildByFieldName("parameters")) {
			add(param)
		}
	}
}

// bindNestedParamsPattern binds one level of destructured request params such
// as `async ({ params: { name, arguments: args } }) => ...`.
func (f *sourceFile) bindNestedParamsPattern(env *scope, pattern, owner *sitter.Node, pos int, base binding) {
	if pattern == nil || env == nil || owner == nil {
		return
	}
	for field := range children(pattern) {
		key := f.pairPatternKey(field)
		local := field
		if kind(local) == "pair_pattern" {
			local = local.ChildByFieldName("value")
		}
		if kind(local) == "assignment_pattern" || kind(local) == "object_assignment_pattern" {
			local = local.ChildByFieldName("left")
		}
		if key == "" || (kind(local) != "identifier" && kind(local) != "shorthand_property_identifier_pattern") {
			continue
		}
		inner := member(base, key)
		inner.graphOwner, inner.graphSlot = owner.Id(), facts.Slot{Position: pos, Field: key}
		if inner.reqPos == 0 {
			inner.reqPos = pos
		}
		env.names[f.text(local)] = inner
	}
}

func (f *sourceFile) inputSlot(n *sitter.Node, env *scope, owner *sitter.Node) facts.Slot {
	slot, _ := f.inputSlotDetail(n, env, owner)
	return slot
}

func (f *sourceFile) inputSlotDetail(n *sitter.Node, env *scope, owner *sitter.Node) (facts.Slot, bool) {
	n = unwrapExpr(n)
	switch kind(n) {
	case "member_expression":
		base := f.value(n.ChildByFieldName("object"), env)
		field := f.text(n.ChildByFieldName("property"))
		if base.reqArgsOwner == owner.Id() {
			return facts.Slot{Position: 1, Field: field, Request: true}, false
		}
	case "subscript_expression":
		if k := f.literal(n.ChildByFieldName("index")); k != nil {
			base := f.value(n.ChildByFieldName("object"), env)
			if base.reqArgsOwner == owner.Id() {
				return facts.Slot{Position: 1, Field: *k, Request: true}, false
			}
			if base.graphOwner == owner.Id() && base.graphSlot.Field == "" {
				slot := base.graphSlot
				slot.Field = *k
				return slot, false
			}
		}
	}
	b := f.value(n, env)
	if b.reqURIOwner == owner.Id() {
		return facts.Slot{Position: 1, Field: "uri", Request: true}, true
	}
	if b.reqArgsOwner == owner.Id() {
		return facts.Slot{Position: 1, Request: true}, false
	}
	if b.graphOwner == owner.Id() {
		return b.graphSlot, false
	}
	return facts.Slot{}, false
}

func (f *sourceFile) observeEdge(n, fn *sitter.Node, env *scope, owner *sitter.Node, guard urlGuard) {
	if kind(n) == "new_expression" {
		return
	}
	target := f.reference(fn, env)
	// A callback can close over a module-level const arrow declared later.
	if target.handler == nil && isFunction(target.constant) && owner.EndByte() <= target.constant.StartByte() {
		target.handler = target.constant
	}
	var localClassMethod *handlerBody
	var classFile, edgeClass, classExport string
	var classStatic bool
	if target.handler == nil && target.ref.file == "" && kind(fn) == "member_expression" {
		objNode := unwrapExpr(fn.ChildByFieldName("object"))
		prop := f.text(fn.ChildByFieldName("property"))
		if kind(objNode) != "this" && prop != "" {
			obj := f.value(objNode, env)
			if !obj.mutable {
				switch {
				case obj.instanceClass.local != nil:
					if mb := obj.instanceClass.local.methods[prop]; mb != nil {
						localClassMethod = mb
						edgeClass = obj.instanceClass.local.name
						classExport = prop
					}
				case obj.instanceClass.imported.file != "":
					classFile = obj.instanceClass.imported.file
					edgeClass = obj.instanceClass.imported.name
					classExport = prop
				case obj.classSummary != nil:
					if mb := obj.classSummary.staticMethods[prop]; mb != nil {
						localClassMethod = mb
						edgeClass = obj.classSummary.name
						classExport = prop
						classStatic = true
					}
				case obj.ref.file != "" && obj.ref.name != "" && obj.ref.name != "*":
					classFile = obj.ref.file
					edgeClass = obj.ref.name
					classExport = prop
					classStatic = true
				}
			}
		}
	}
	module := target.ref.file
	if module == "" && classFile != "" {
		module = classFile
	}
	if module == "" && kind(fn) == "member_expression" {
		module = f.helperModule(fn, env)
	}
	dynamic := kind(fn) == "subscript_expression" || kind(fn) == "call_expression" ||
		(kind(fn) == "identifier" && target.graphOwner == owner.Id()) ||
		(kind(fn) == "member_expression" && kind(unwrapExpr(fn.ChildByFieldName("object"))) == "this")
	if target.handler == nil && localClassMethod == nil && module == "" && !dynamic {
		return
	}
	edge := facts.CallEdge{File: target.ref.file, Export: target.ref.name, LimitModule: module, Span: *f.location(n), ContractArgs: f.contractCallArgs[n.Id()]}
	switch {
	case target.handler != nil:
		edge.Local = &f.body(target.handler).graph
	case localClassMethod != nil:
		edge.Local = &localClassMethod.graph
		edge.Class = edgeClass
		edge.Export = classExport
		edge.Static = classStatic
	case classFile != "":
		edge.File = classFile
		edge.Class = edgeClass
		edge.Export = classExport
		edge.Static = classStatic
	}
	pos := 0
	for arg := range children(n.ChildByFieldName("arguments")) {
		pos++
		if kind(arg) == "spread_element" {
			break
		}
		if kind(arg) == "object" {
			start := len(edge.Args)
			keys := make(map[string]bool)
			for field := range children(arg) {
				var key string
				value := field
				switch field.Kind() {
				case "shorthand_property_identifier":
					key = f.text(field)
				case "pair":
					k := field.ChildByFieldName("key")
					if kind(k) == "property_identifier" {
						key = f.text(k)
					} else if lit := f.literal(k); lit != nil {
						key = *lit
					}
					value = field.ChildByFieldName("value")
				}
				if key == "" || keys[key] {
					edge.Args = edge.Args[:start]
					break
				}
				keys[key] = true
				if from := f.inputSlot(value, env, owner); from.Position != 0 {
					var argGuard facts.URLGuard
					if guard.matchesCallArg(f, n, value) {
						argGuard = guard.kind
					}
					edge.Args = append(edge.Args, facts.Forward{From: from, To: facts.Slot{Position: pos, Field: key}, URLGuard: argGuard})
				}
			}
		} else if from := f.inputSlot(arg, env, owner); from.Position != 0 {
			var argGuard facts.URLGuard
			if guard.matchesCallArg(f, n, arg) {
				argGuard = guard.kind
			}
			edge.Args = append(edge.Args, facts.Forward{From: from, To: facts.Slot{Position: pos}, URLGuard: argGuard})
		}
	}
	if edge.Local == nil && module == "" && len(edge.Args) == 0 && kind(fn) != "subscript_expression" && kind(fn) != "call_expression" {
		return
	}
	f.remaining -= 16 + len(edge.Args)*16
	body := f.body(owner)
	body.graph.Edges = append(body.graph.Edges, edge)
	if guard.kind != facts.URLGuardNone && slices.ContainsFunc(edge.Args, func(arg facts.Forward) bool { return arg.URLGuard != facts.URLGuardNone }) {
		f.remaining -= 32
		edgeIdx := len(body.graph.Edges) - 1
		f.urlGuardChecks = append(f.urlGuardChecks, func() {
			if !guard.proven(f) {
				for i := range body.graph.Edges[edgeIdx].Args {
					body.graph.Edges[edgeIdx].Args[i].URLGuard = facts.URLGuardNone
				}
			}
		})
	}
}

func (m *moduleSummary) propagate(ctx context.Context, index moduleIndex, body *handlerBody, s facts.Surface, params map[string]bool, position int) {
	s.EntryParam = func(slot facts.Slot) string {
		if position < 0 {
			return ""
		}
		if slot.Request {
			if position != 0 || slot.Position != 1 {
				return ""
			}
		} else if slot.Position != position {
			return ""
		}
		if params[slot.Field] {
			return slot.Field
		}
		return ""
	}
	startMatches := len(m.result.Matches)
	facts.Propagate(ctx, &body.graph, s, func(file, class, name string, static bool) *facts.FunctionSummary {
		if class != "" {
			if b, _ := m.resolveClassMethod(index, importRef{file, class}, name, static, nil); b != nil {
				return &b.graph
			}
			return nil
		}
		if b, _ := m.resolve(index, handlerRef{imported: importRef{file, name}}, nil); b != nil {
			return &b.graph
		}
		return nil
	}, &m.result, &m.remaining)
	m.joinInterfile(ctx, index, body, s, startMatches)
}

func (m *moduleSummary) joinInterfile(ctx context.Context, index moduleIndex, body *handlerBody, s facts.Surface, startMatches int) {
	if len(body.interfile) == 0 {
		return
	}
	type dedupKey struct {
		rule, reason, param string
		span                model.Location
	}
	seen := make(map[dedupKey]bool, len(m.result.Matches)-startMatches)
	for _, existing := range m.result.Matches[startMatches:] {
		seen[dedupKey{existing.RuleID, existing.GuardReason, existing.TaintedParameter, existing.Span}] = true
	}
	for _, hit := range body.interfile {
		if ctx.Err() != nil {
			return
		}
		if s.Branch != nil && !facts.Encloses(*s.Branch, hit.callSpan) {
			continue
		}
		if s.ToolID != "" && hit.isURI {
			continue
		}
		param := s.EntryParam(hit.slot)
		if param == "" {
			continue
		}
		sinkMod := index[hit.match.Span.Path]
		if sinkMod == nil {
			continue
		}
		enriched, ok := sinkMod.enrichedSinks[sinkKey{hit.match.RuleID, hit.match.Span}]
		if !ok {
			continue
		}
		ruleID := hit.match.RuleID
		if ruleID == "ssrf-url" || ruleID == "ssrf-redirect-bypass" {
			guard := hit.urlGuard
			if g := tsInterfileTraceGuard(index, body, hit.match.TaintTrace); g > guard {
				guard = g
			}
			switch ruleID {
			case "ssrf-redirect-bypass":
				if guard == facts.URLGuardAllowlist {
					continue
				}
			case "ssrf-url":
				switch guard {
				case facts.URLGuardAllowlist:
					continue
				case facts.URLGuardIP:
					if !enriched.followsRedirect {
						continue
					}
					ruleID = "ssrf-redirect-bypass"
				}
			}
		}
		key := dedupKey{ruleID, hit.match.GuardReason, param, hit.match.Span}
		if seen[key] {
			continue
		}
		seen[key] = true
		m.remaining -= 256 + len(enriched.callee) + len(s.ID) + len(param) + len(hit.match.TaintTrace)*64
		if m.remaining < 0 {
			return
		}
		out := hit.match
		out.RuleID = ruleID
		out.NormalizedCallee, out.CallSpan = enriched.callee, enriched.callSpan
		out.BinaryHint = enriched.binaryHint
		out.TaintedParameter = param
		out.ToolID, out.SurfaceID, out.HandlerSpan = s.ToolID, s.ID, s.Location
		out.InterfileAttributed = true
		m.result.Matches = append(m.result.Matches, out)
	}
}

func (f *sourceFile) interfileCallGuarded(call *sitter.Node, env *scope, owner *sitter.Node, slot facts.Slot, guard urlGuard) bool {
	matched := false
	for arg := range children(call.ChildByFieldName("arguments")) {
		if kind(arg) == "spread_element" {
			return false
		}
		if kind(arg) == "object" {
			for field := range children(arg) {
				var value *sitter.Node
				switch field.Kind() {
				case "shorthand_property_identifier":
					value = field
				case "pair":
					value = field.ChildByFieldName("value")
				case "spread_element":
					return false
				}
				if value != nil && f.inputSlot(value, env, owner) == slot {
					if !guard.matchesCallArg(f, call, value) {
						return false
					}
					matched = true
				}
			}
			continue
		}
		if f.inputSlot(arg, env, owner) == slot {
			if !guard.matchesCallArg(f, call, arg) {
				return false
			}
			matched = true
		}
	}
	return matched
}

// Compute the effective URLGuard from intermediate helper functions along an
// interfile trace (minimum within any single helper, maximum across distinct helpers).
func tsInterfileTraceGuard(index moduleIndex, entryBody *handlerBody, trace []model.Location) facts.URLGuard {
	if len(trace) <= 1 {
		return facts.URLGuardNone
	}
	byBody := make(map[*handlerBody][]model.Location)
	for _, loc := range trace[1:] {
		mod := index[loc.Path]
		if mod == nil {
			continue
		}
		var owner *handlerBody
		for _, b := range mod.bodiesList {
			if b == entryBody || b.location == nil || !facts.Encloses(*b.location, loc) {
				continue
			}
			if owner == nil || facts.Encloses(*owner.location, *b.location) {
				owner = b
			}
		}
		if owner != nil {
			byBody[owner] = append(byBody[owner], loc)
		}
	}
	best := facts.URLGuardNone
	for b, spans := range byBody {
		matched := false
		weakest := facts.URLGuardAllowlist
		for i := range b.graph.Edges {
			edge := &b.graph.Edges[i]
			matchedSpan := false
			for _, loc := range spans {
				if facts.Encloses(edge.Span, loc) {
					matchedSpan = true
					break
				}
			}
			if !matchedSpan {
				continue
			}
			edgeMatched := false
			edgeWeakest := facts.URLGuardAllowlist
			for _, arg := range edge.Args {
				edgeMatched = true
				if arg.URLGuard < edgeWeakest {
					edgeWeakest = arg.URLGuard
				}
			}
			if edgeMatched {
				matched = true
				if edgeWeakest < weakest {
					weakest = edgeWeakest
				}
			}
		}
		if matched && weakest > best {
			best = weakest
		}
	}
	return best
}

func unwrapTSType(n *sitter.Node) *sitter.Node {
	for depth := 0; depth < 8 && kind(n) == "parenthesized_type"; depth++ {
		n = first(n)
	}
	return n
}

func (f *sourceFile) extractInlineObjectTypes(formal *sitter.Node) map[string]tsParamType {
	typeAnn := formal.ChildByFieldName("type")
	if kind(typeAnn) != "type_annotation" {
		return nil
	}
	objType := unwrapTSType(first(typeAnn))
	if kind(objType) != "object_type" {
		return nil
	}
	out := make(map[string]tsParamType)
	for prop := range children(objType) {
		if prop.Kind() != "property_signature" {
			continue
		}
		nameNode := prop.ChildByFieldName("name")
		var name string
		switch kind(nameNode) {
		case "property_identifier":
			name = f.text(nameNode)
		case "string":
			if s := f.literal(nameNode); s != nil {
				name = *s
			}
		}
		if name == "" {
			continue
		}
		out[name] = f.extractTSParamType(prop.ChildByFieldName("type"), 0)
	}
	return out
}

func (f *sourceFile) extractTSParamType(n *sitter.Node, depth int) tsParamType {
	if depth > 8 || n == nil {
		return tsParamType{}
	}
	if n.Kind() == "type_annotation" {
		n = first(n)
	}
	n = unwrapTSType(n)
	switch kind(n) {
	case "predefined_type":
		switch f.text(n) {
		case "string", "number", "boolean", "bigint":
			return tsParamType{declaredType: f.text(n), certain: true}
		}
		return tsParamType{}
	case "union_type":
		var members []string
		hasPrimitive := false
		var collect func(*sitter.Node, int) bool
		collect = func(cur *sitter.Node, d int) bool {
			if d > 8 || cur == nil {
				return false
			}
			cur = unwrapTSType(cur)
			if cur.Kind() == "union_type" {
				for child := range children(cur) {
					if !collect(child, d+1) {
						return false
					}
				}
				return true
			}
			switch cur.Kind() {
			case "predefined_type", "literal_type":
				txt := f.text(cur)
				switch txt {
				case "string", "number", "boolean", "bigint":
					hasPrimitive = true
				case "null", "undefined":
				default:
					return false
				}
				if !slices.Contains(members, txt) {
					members = append(members, txt)
				}
				return true
			default:
				return false
			}
		}
		if !collect(n, depth) || !hasPrimitive {
			return tsParamType{}
		}
		return tsParamType{declaredType: strings.Join(members, " | "), certain: true}
	default:
		return tsParamType{}
	}
}

func (f *sourceFile) observeASTParamAccess(n *sitter.Node, env *scope, owner *sitter.Node) {
	if owner == nil || n == nil {
		return
	}
	bodyNode := owner.ChildByFieldName("body")
	if bodyNode == nil || n.StartByte() < bodyNode.StartByte() {
		return
	}
	if kind(n.Parent()) == "call_expression" && n.Parent().ChildByFieldName("function") != nil && n.Parent().ChildByFieldName("function").Id() == n.Id() {
		return
	}
	var obj *sitter.Node
	var key string
	switch n.Kind() {
	case "member_expression":
		obj = n.ChildByFieldName("object")
		prop := n.ChildByFieldName("property")
		if kind(prop) == "property_identifier" {
			key = f.text(prop)
		}
	case "subscript_expression":
		obj = n.ChildByFieldName("object")
		if k := f.literal(n.ChildByFieldName("index")); k != nil {
			key = *k
		}
	}
	if key == "" {
		return
	}
	v := f.value(unwrapExpr(obj), env)
	switch {
	case v.reqArgsOwner == owner.Id():
		body := f.body(owner)
		f.remaining -= 32 + len(key)
		body.reqAstAccesses = append(body.reqAstAccesses, astParamAccess{name: key, span: *f.location(n)})
	case v.paramOwner == owner.Id() && v.public == "":
		body := f.body(owner)
		if body.astAccesses == nil {
			body.astAccesses = make(map[string]bool)
		}
		if !body.astAccesses[key] {
			f.remaining -= 32 + len(key)
			body.astAccesses[key] = true
		}
	case v.graphOwner == owner.Id() && v.graphSlot.Field == "" && v.graphSlot.Position >= 2:
		body := f.body(owner)
		f.remaining -= 32 + len(key)
		body.paramAstAccesses = append(body.paramAstAccesses, astParamAccess{name: key, paramPos: v.graphSlot.Position, span: *f.location(n)})
	}
}

func (f *sourceFile) observeASTDestructure(pattern *sitter.Node, b binding, owner *sitter.Node) {
	isReq := b.reqArgsOwner == owner.Id()
	isHigh := b.paramOwner == owner.Id() && b.public == ""
	isOtherParam := !isReq && !isHigh && b.graphOwner == owner.Id() && b.graphSlot.Field == "" && b.graphSlot.Position >= 2
	if !isReq && !isHigh && !isOtherParam {
		return
	}
	body := f.body(owner)
	for field := range children(pattern) {
		key := f.pairPatternKey(field)
		if key == "" {
			continue
		}
		switch {
		case isReq:
			f.remaining -= 32 + len(key)
			body.reqAstAccesses = append(body.reqAstAccesses, astParamAccess{name: key, span: *f.location(field)})
		case isOtherParam:
			f.remaining -= 32 + len(key)
			body.paramAstAccesses = append(body.paramAstAccesses, astParamAccess{name: key, paramPos: b.graphSlot.Position, span: *f.location(field)})
		default:
			if body.astAccesses == nil {
				body.astAccesses = make(map[string]bool)
			}
			if !body.astAccesses[key] {
				f.remaining -= 32 + len(key)
				body.astAccesses[key] = true
			}
		}
	}
}

func (m *moduleSummary) mergeHandlerASTParamsPos(t *model.ToolFact, body *handlerBody, branch *model.Location, position int) {
	if body == nil {
		return
	}
	existing := make(map[string]bool, len(t.Parameters))
	for _, p := range t.Parameters {
		existing[p.Name] = true
	}
	var added []model.Parameter
	switch {
	case position == 1 && branch == nil:
		for _, p := range body.astParams {
			if existing[p.Name] {
				continue
			}
			existing[p.Name] = true
			added = append(added, p)
		}
		for _, name := range slices.Sorted(maps.Keys(body.astAccesses)) {
			if existing[name] {
				continue
			}
			existing[name] = true
			added = append(added, model.Parameter{
				Name:                name,
				TypeUncertain:       true,
				DescriptionResolved: false,
			})
		}
	case position == 0 && branch != nil:
		seen := make(map[string]bool)
		for _, acc := range body.reqAstAccesses {
			if !existing[acc.name] && !seen[acc.name] && facts.Encloses(*branch, acc.span) {
				seen[acc.name] = true
			}
		}
		for _, name := range slices.Sorted(maps.Keys(seen)) {
			added = append(added, model.Parameter{
				Name:                name,
				TypeUncertain:       true,
				DescriptionResolved: false,
			})
		}
	case position >= 2:
		seen := make(map[string]bool)
		for _, acc := range body.paramAstAccesses {
			if acc.paramPos == position && !existing[acc.name] && !seen[acc.name] && (branch == nil || facts.Encloses(*branch, acc.span)) {
				seen[acc.name] = true
			}
		}
		for _, name := range slices.Sorted(maps.Keys(seen)) {
			added = append(added, model.Parameter{
				Name:                name,
				TypeUncertain:       true,
				DescriptionResolved: false,
			})
		}
	}
	if len(added) == 0 {
		return
	}
	for _, p := range added {
		m.remaining -= 48 + len(p.Name) + len(p.DeclaredType)
		if m.remaining < 0 {
			return
		}
	}
	t.Parameters = append(t.Parameters, added...)
	slices.SortFunc(t.Parameters, func(a, b model.Parameter) int {
		return cmp.Compare(a.Name, b.Name)
	})
}
