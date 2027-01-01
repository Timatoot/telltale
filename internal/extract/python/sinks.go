package python

import (
	"context"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type indexedSink struct {
	match       opengrep.SinkMatch
	argumentKey string
	operand     *sitter.Node
}

func spanNode(root *sitter.Node, s model.Location) *sitter.Node {
	if s.StartLine < 1 || s.EndLine < s.StartLine || s.StartColumn < 1 || s.EndColumn < 1 {
		return nil
	}
	start := sitter.NewPoint(uint(s.StartLine-1), uint(s.StartColumn-1))
	end := sitter.NewPoint(uint(s.EndLine-1), uint(s.EndColumn-1))
	n := root.NamedDescendantForPointRange(start, end)
	if n == nil || n.StartPosition() != start || n.EndPosition() != end {
		return nil
	}
	return n
}

// Structural rules select the call. Taint rules focus on its input or
// receiver, which can itself be a call (e.g. Path(name).open()).
func (f *sourceFile) indexSinks(ctx context.Context, root *sitter.Node) string {
	if len(f.rawSinks) == 0 {
		return ""
	}
	f.callSinks = make(map[uintptr][]indexedSink)
	f.bodySinks = make(map[uintptr][]opengrep.SinkMatch)
	f.bodySinkSlots = make(map[uintptr][]facts.Slot)
	for _, m := range f.rawSinks {
		if ctx.Err() != nil {
			return "timeout"
		}
		operand := spanNode(root, m.Span)
		if operand == nil {
			f.sinkSpanGap = true
			continue
		}
		indexed := indexedSink{match: m, operand: operand}
		if m.IsTaintRule() {
			// A dispatcher accepts one arguments dictionary. Recover a public
			// parameter only from literal keys on that taint source.
			if propagated := spanNode(root, m.PathValueSpan); propagated != nil {
				indexed.argumentKey = f.extractArgumentKey(propagated, m.TaintedParameter)
			}
			if indexed.argumentKey == "" {
				indexed.argumentKey = f.extractArgumentKey(operand, m.TaintedParameter)
			}
		}
		node := operand
		envRule := m.IsEnvRule() || m.IsSecretReturnRule()
		envCall := envRule && node.Kind() == "call"
		if m.IsTaintRule() && !envCall {
			for depth := 0; node != nil; depth++ {
				if depth > maxDepth {
					return "depth_exceeded"
				}
				node = node.Parent()
				if node != nil && node.Kind() == "call" {
					break
				}
			}
		}
		if node == nil || node.Kind() != "call" {
			if envRule {
				if f.exprSinks == nil {
					f.exprSinks = make(map[uintptr][]indexedSink)
				}
				f.exprSinks[operand.Id()] = append(f.exprSinks[operand.Id()], indexed)
				continue
			}
			f.sinkSpanGap = true
			continue
		}
		f.callSinks[node.Id()] = append(f.callSinks[node.Id()], indexed)
	}
	return ""
}

func (f *sourceFile) extractArgumentKey(expr *sitter.Node, param string) string {
	if expr == nil || param == "" {
		return ""
	}
	keys := make(map[string]struct{})
	f.collectArgumentKeys(expr, param, 0, keys)
	if len(keys) != 1 {
		return ""
	}
	for k := range keys {
		return k
	}
	return ""
}

func (f *sourceFile) argumentKeyBase(n *sitter.Node, param string, depth int) bool {
	if n == nil || depth > maxDepth {
		return false
	}
	switch n.Kind() {
	case "parenthesized_expression":
		return f.argumentKeyBase(onlyChild(n), param, depth+1)
	case "binary_operator", "boolean_operator":
		op := f.text(n.ChildByFieldName("operator"))
		if op == "or" || op == "and" {
			return f.argumentKeyBase(n.ChildByFieldName("left"), param, depth+1) ||
				f.argumentKeyBase(n.ChildByFieldName("right"), param, depth+1)
		}
	case "identifier":
		return f.text(n) == param
	}
	return false
}

func (f *sourceFile) collectArgumentKeys(n *sitter.Node, param string, depth int, keys map[string]struct{}) {
	if n == nil || depth > maxDepth || len(keys) > 1 {
		return
	}
	switch n.Kind() {
	case "subscript":
		if f.argumentKeyBase(n.ChildByFieldName("value"), param, 0) {
			if key := f.literal(n.ChildByFieldName("subscript")); key != nil {
				keys[*key] = struct{}{}
			}
		}
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" &&
			f.argumentKeyBase(fn.ChildByFieldName("object"), param, 0) &&
			f.text(fn.ChildByFieldName("attribute")) == "get" {
			if first := firstChild(n.ChildByFieldName("arguments")); first != nil &&
				first.Kind() != "keyword_argument" && first.Kind() != "dictionary_splat" && first.Kind() != "list_splat" {
				if key := f.literal(first); key != nil {
					keys[*key] = struct{}{}
				}
			}
		}
	}
	for child := range children(n) {
		f.collectArgumentKeys(child, param, depth+1, keys)
	}
}

func (f *sourceFile) observeSinks(call *sitter.Node, env *scope, state walkState) bool {
	hits := f.callSinks[call.Id()]
	if state.body == 0 || len(hits) == 0 {
		return true
	}
	name := f.calleeName(call.ChildByFieldName("function"), env, 0)
	span := *f.location(call)
	var binaryHint string
	binaryResolved := false
	g := f.graphs[state.body]
	for _, indexed := range hits {
		hit := indexed.match
		argKey := indexed.argumentKey
		rebased := false
		sourceCallsRejected := false
		var rebasedSlot facts.Slot
		if g != nil && hit.IsTaintRule() && !hit.IsParameterlessEnvRule() && len(hit.TaintTrace) > 0 && len(hit.SourceCalls) > 0 &&
			!pyTraceInOwnerParams(hit.TaintTrace[0], g.Params) && f.pySourceInCallLocal(hit) {
			if ownerNode := f.pyOwnerFunctionForNode(call); ownerNode != nil {
				if rb, slot, ok := f.pyRebaseSourceInCall(hit, ownerNode, g, env); ok {
					hit, rebased, rebasedSlot = rb, true, slot
					if rebasedSlot.Field != "" {
						argKey = rebasedSlot.Field
					} else {
						argKey = f.extractArgumentKey(indexed.operand, hit.TaintedParameter)
					}
				} else {
					sourceCallsRejected = true
				}
			} else {
				sourceCallsRejected = true
			}
		}
		if hit.IsTaintRule() && state.low.server != nil && !state.low.list && !state.low.resource {
			// The dispatch selector cannot carry a schema parameter.
			if !hit.IsParameterlessEnvRule() {
				if hit.TaintedParameter == state.low.param {
					continue
				}
				hit.TaintedParameter = argKey
			}
		}
		if !f.allowExpansion(len(name)) {
			return false
		}
		callee := name
		if hit.RuleID == "fs-weak-guard" {
			callee = f.weakGuardCallee(call.ChildByFieldName("function"), callee)
		}
		hit.NormalizedCallee, hit.CallSpan = callee, span
		proof, contractRequirements := f.contractProofFor(call)
		applyContractProofToHit(&hit, proof)
		if hit.RuleID == "cmd-arg-exec" {
			if !binaryResolved {
				binaryHint = f.argBinaryHint(call, callee, env)
				binaryResolved = true
			}
			hit.BinaryHint = binaryHint
		}
		followsRedirect := hit.RuleID == "ssrf-url" && f.ssrfFollowsRedirects(call, callee, env)
		if hit.IsTaintRule() {
			if f.enrichedSinks == nil {
				f.enrichedSinks = make(map[sinkKey]enrichedSink)
			}
			f.enrichedSinks[sinkKey{hit.RuleID, hit.Span}] = enrichedSink{
				callee: callee, callSpan: span, binaryHint: hit.BinaryHint, followsRedirect: followsRedirect,
			}
		}
		var recordedSlot facts.Slot
		if g != nil {
			var slot facts.Slot
			localSource := false
			if hit.IsTaintRule() {
				for i, p := range g.Params {
					if !f.allowExpansion(1) {
						return false
					}
					if (len(hit.TaintTrace) > 0 && facts.Encloses(p.Span, hit.TaintTrace[0])) ||
						(len(hit.TaintTrace) == 0 && p.Name == indexed.match.TaintedParameter) {
						slot = facts.Slot{Position: i + 1, Field: argKey}
						localSource = true
						break
					}
				}
				if len(hit.TaintTrace) > 0 && !localSource && !hit.IsParameterlessEnvRule() {
					// The source is upstream. Keep its trace for the graph join
					// and bind only an operand we can identify in this helper.
					switch {
					case rebased:
						slot = rebasedSlot
					case sourceCallsRejected:
						slot = facts.Slot{}
					default:
						if idx, ok := pySinkParamIndex(g.Params, hit.SinkParams); ok {
							slot = facts.Slot{Position: idx + 1, Field: argKey}
						} else {
							slot = f.sourceSlot(indexed.operand, env, g)
						}
					}
				}
				if rebased && localSource {
					slot = rebasedSlot
				}
			}
			recordedSlot = slot
			g.Sinks = append(g.Sinks, facts.FunctionSink{Match: hit, Input: slot, FollowsRedirect: followsRedirect, Contract: contractRequirements})
			if hit.IsTaintRule() && len(hit.TaintTrace) > 0 && !localSource && !hit.IsParameterlessEnvRule() {
				continue
			}
		}
		f.bodySinks[state.body] = append(f.bodySinks[state.body], hit)
		f.bodySinkSlots[state.body] = append(f.bodySinkSlots[state.body], recordedSlot)
	}
	return true
}

// observeExprSinks records environment-rule matches that focus an expression
// outside any enclosing call, such as a returned environment object or a
// subscript lookup key.
func (f *sourceFile) observeExprSinks(node *sitter.Node, env *scope, state walkState, hits []indexedSink) bool {
	if state.body == 0 {
		return true
	}
	span := *f.location(node)
	g := f.graphs[state.body]
	for _, indexed := range hits {
		hit := indexed.match
		argKey := indexed.argumentKey
		rebased := false
		sourceCallsRejected := false
		var rebasedSlot facts.Slot
		if g != nil && hit.IsTaintRule() && !hit.IsParameterlessEnvRule() && len(hit.TaintTrace) > 0 && len(hit.SourceCalls) > 0 &&
			!pyTraceInOwnerParams(hit.TaintTrace[0], g.Params) && f.pySourceInCallLocal(hit) {
			if ownerNode := f.pyOwnerFunctionForNode(node); ownerNode != nil {
				if rb, slot, ok := f.pyRebaseSourceInCall(hit, ownerNode, g, env); ok {
					hit, rebased, rebasedSlot = rb, true, slot
					if rebasedSlot.Field != "" {
						argKey = rebasedSlot.Field
					} else {
						argKey = f.extractArgumentKey(indexed.operand, hit.TaintedParameter)
					}
				} else {
					sourceCallsRejected = true
				}
			} else {
				sourceCallsRejected = true
			}
		}
		hit.NormalizedCallee, hit.CallSpan = f.envExprCallee(node, env), span
		if hit.IsTaintRule() {
			if f.enrichedSinks == nil {
				f.enrichedSinks = make(map[sinkKey]enrichedSink)
			}
			f.enrichedSinks[sinkKey{hit.RuleID, hit.Span}] = enrichedSink{callee: hit.NormalizedCallee, callSpan: span}
		}
		var recordedSlot facts.Slot
		if g != nil {
			var slot facts.Slot
			localSource := false
			if hit.IsTaintRule() {
				for i, p := range g.Params {
					if !f.allowExpansion(1) {
						return false
					}
					if (len(hit.TaintTrace) > 0 && facts.Encloses(p.Span, hit.TaintTrace[0])) ||
						(len(hit.TaintTrace) == 0 && p.Name == indexed.match.TaintedParameter) {
						slot = facts.Slot{Position: i + 1, Field: argKey}
						localSource = true
						break
					}
				}
				if len(hit.TaintTrace) > 0 && !localSource && !hit.IsParameterlessEnvRule() {
					switch {
					case rebased:
						slot = rebasedSlot
					case sourceCallsRejected:
						slot = facts.Slot{}
					default:
						if idx, ok := pySinkParamIndex(g.Params, hit.SinkParams); ok {
							slot = facts.Slot{Position: idx + 1, Field: argKey}
						} else {
							slot = f.sourceSlot(indexed.operand, env, g)
						}
					}
				}
				if rebased && localSource {
					slot = rebasedSlot
				}
			}
			recordedSlot = slot
			g.Sinks = append(g.Sinks, facts.FunctionSink{Match: hit, Input: slot})
			if hit.IsTaintRule() && len(hit.TaintTrace) > 0 && !localSource && !hit.IsParameterlessEnvRule() {
				continue
			}
		}
		f.bodySinks[state.body] = append(f.bodySinks[state.body], hit)
		f.bodySinkSlots[state.body] = append(f.bodySinkSlots[state.body], recordedSlot)
	}
	return true
}

func (f *sourceFile) envExprCallee(node *sitter.Node, env *scope) string {
	if parent := node.Parent(); parent != nil {
		if parent.Kind() == "subscript" && parent.ChildByFieldName("subscript") != nil &&
			parent.ChildByFieldName("subscript").Id() == node.Id() {
			return f.calleeName(parent.ChildByFieldName("value"), env, 0)
		}
		if parent.Kind() == "return_statement" {
			return "return"
		}
	}
	return f.calleeName(node, env, 0)
}

func (f *sourceFile) argBinaryHint(call *sitter.Node, callee string, env *scope) string {
	switch {
	case strings.HasSuffix(callee, ".launch"), strings.HasSuffix(callee, ".launch_persistent_context"):
		return "playwright"
	case strings.Contains(callee, ".git."), callee == "git.Git.execute":
		return "gitpython"
	case callee == "StdioServerParameters" || strings.HasSuffix(callee, ".StdioServerParameters"):
		return f.stdioServerCommandHint(call, env)
	}
	args := call.ChildByFieldName("arguments")
	executable := firstChild(args)
	if strings.HasPrefix(callee, "subprocess.") {
		argv := executable
		if argv != nil && argv.Kind() == "keyword_argument" {
			for arg := range children(args) {
				if arg.Kind() == "keyword_argument" && f.text(arg.ChildByFieldName("name")) == "args" {
					argv = arg.ChildByFieldName("value")
					break
				}
			}
		}
		executable = firstChild(argv)
	}
	if literal := f.literal(executable); literal != nil {
		return opengrep.ArgBinaryHint(*literal)
	}
	if executable != nil && executable.Kind() == "identifier" {
		if literal := env.lookup(f.text(executable)).constant; literal != nil {
			return opengrep.ArgBinaryHint(*literal)
		}
	}
	if expr := f.buildConstExpr(executable, env); expr != nil && expr.kind == constExprString {
		return opengrep.ArgBinaryHint(expr.str)
	}
	return ""
}

func (f *sourceFile) stdioServerCommandHint(call *sitter.Node, env *scope) string {
	command := f.keyword(call.ChildByFieldName("arguments"), "command")
	if literal := f.literal(command); literal != nil {
		return opengrep.ArgBinaryHint(*literal)
	}
	if expr := f.buildConstExpr(command, env); expr != nil && expr.kind == constExprString {
		return opengrep.ArgBinaryHint(expr.str)
	}
	return ""
}

func (f *sourceFile) weakGuardCallee(fn *sitter.Node, callee string) string {
	if fn != nil && fn.Kind() == "attribute" {
		switch attr := f.text(fn.ChildByFieldName("attribute")); attr {
		case "startswith", "replace":
			return "str." + attr
		}
	}
	return callee
}

// Retain identifiers and attribute names, resolving imported aliases; omit
// receiver arguments, which can contain sensitive or unstable source text.
func (f *sourceFile) calleeName(n *sitter.Node, env *scope, depth int) string {
	if n == nil || depth > maxDepth {
		return ""
	}
	switch n.Kind() {
	case "identifier":
		name := f.text(n)
		if bound := env.lookup(name).qualified; bound != "" && bound != serverInstance {
			return bound
		}
		return name
	case "attribute":
		method := f.text(n.ChildByFieldName("attribute"))
		base := f.calleeName(n.ChildByFieldName("object"), env, depth+1)
		if base == "" {
			return method
		}
		return base + "." + method
	case "call":
		return f.calleeName(n.ChildByFieldName("function"), env, depth+1)
	case "parenthesized_expression":
		return f.calleeName(firstChild(n), env, depth+1)
	}
	return ""
}

func (f *sourceFile) indexInterfile(ctx context.Context, root *sitter.Node) bool {
	if len(f.sourceSinks) == 0 {
		return true
	}
	for _, m := range f.sourceSinks {
		if len(m.SourceCalls) > 0 {
			continue
		}
		if ctx.Err() != nil {
			return false
		}
		if !f.allowExpansion(64 + len(m.TaintTrace)*16) {
			return false
		}
		srcNode := spanNode(root, m.TaintTrace[0])
		if srcNode == nil {
			continue
		}
		var fn *sitter.Node
		for cur, depth := srcNode.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
			if cur.Kind() == "function_definition" {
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
		g := f.locations[fnLoc]
		if g == nil {
			continue
		}
		paramPos := 0
		for i, p := range g.Params {
			if facts.Encloses(p.Span, m.TaintTrace[0]) {
				paramPos = i + 1
				break
			}
		}
		if paramPos == 0 {
			continue
		}
		paramName := g.Params[paramPos-1].Name
		var spans []interfileSpan
		for _, loc := range m.TaintTrace[1:] {
			if loc.Path != f.path || !facts.Encloses(fnLoc, loc) {
				continue
			}
			var key string
			if tn := spanNode(root, loc); tn != nil {
				key = f.extractArgumentKey(tn, paramName)
				if key == "" {
					for cur, depth := tn.Parent(), 0; cur != nil && depth < 3; cur, depth = cur.Parent(), depth+1 {
						if cur.Kind() == "call" {
							key = f.extractArgumentKey(cur, paramName)
							break
						}
					}
				}
			}
			spans = append(spans, interfileSpan{loc: loc, argKey: key})
		}
		if f.interfile == nil {
			f.interfile = make(map[*facts.FunctionSummary][]interfileCandidate)
		}
		f.interfile[g] = append(f.interfile[g], interfileCandidate{match: m, paramPos: paramPos, spans: spans})
	}
	return true
}

func (f *moduleSummary) joinSinks(ctx context.Context, result *Result, t *registration, params map[string]bool) bool {
	if len(t.body.sinks) == 0 {
		return true
	}
	for i, m := range t.body.sinks {
		if t.branch != nil && !facts.Encloses(*t.branch, m.CallSpan) {
			continue
		}
		if ctx.Err() != nil || !f.allowExpansion(256+len(m.NormalizedCallee)+len(t.ToolID)+len(m.TaintTrace)*64) {
			return false
		}
		if m.IsTaintRule() && !m.IsParameterlessEnvRule() && t.dispatchArgPos > 0 && i < len(t.body.sinkSlots) {
			slot := t.body.sinkSlots[i]
			if slot.Position != 0 {
				if slot.Position == t.dispatchArgPos {
					m.TaintedParameter = slot.Field
				} else {
					// Taint from a non-arguments parameter (e.g. dispatch tool name).
					continue
				}
			}
		}
		if m.IsTaintRule() && !m.IsParameterlessEnvRule() && (m.TaintedParameter == "" || !params[m.TaintedParameter]) {
			if m.IsSamplingRule() {
				continue
			}
			if f.taintPaths == nil {
				f.taintPaths = make(map[string]bool)
			}
			f.taintPaths[m.Span.Path] = true
			m.TaintedParameter = ""
		}
		m.ToolID, m.SurfaceID = t.ToolID, t.ToolID
		if t.SourceLocation != nil {
			m.HandlerSpan = *t.SourceLocation
		} else if loc := t.MetadataLocation(); loc != nil {
			m.HandlerSpan = *loc
		}
		result.Matches = append(result.Matches, m)
	}
	return true
}
