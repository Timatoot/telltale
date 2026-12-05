package typescript

import (
	"cmp"
	"context"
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

type handlerBody struct {
	graph            facts.FunctionSummary
	location         *model.Location
	branches         map[string]*model.Location
	resourceBranches facts.ResourceBranches
	calls            []callEvidence // in source order, excluding nested functions
}

type callEvidence struct {
	span model.Location

	hits []boundHit
}

type boundHit struct {
	match         opengrep.SinkMatch
	dispatchParam string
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
	badSpan := false
	for _, m := range f.raw {
		f.remaining -= 64
		if f.remaining < 0 {
			return
		}
		call := exactNode(root, m.Span)
		expr := call
		if m.IsTaintRule() && call != nil {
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
				if isFunction(cur) {
					break
				}
			}
			call = enclosing
			if m.PathValueSpan.Path == f.path {
				if value := exactNode(root, m.PathValueSpan); value != nil {
					expr = value
				}
			}
		}
		if kind(call) != "call_expression" && kind(call) != "new_expression" {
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
		f.hits[call.Id()] = append(f.hits[call.Id()], indexedHit{m, expr, trace})
	}
	if badSpan {
		f.result.ParseErrors = append(f.result.ParseErrors, model.ParseError{Path: f.path, Engine: "opengrep", Reason: "unresolved_sink_span"})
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
	f.observeEdge(n, fn, env, owner)
	if len(hits) == 0 {
		return
	}
	span := *f.location(n)
	event := callEvidence{span: span}
	body := f.body(owner)
	for _, hit := range hits {
		m := hit.match
		m.CallSpan = span
		m.NormalizedCallee = f.calleeName(fn, env, 0)
		bound := boundHit{match: m}
		if m.IsTaintRule() {
			bound.match.TaintedParameter, bound.dispatchParam = f.taintParameter(hit, owner, env)
		}
		var slot facts.Slot
		if m.IsTaintRule() {
			slot = f.sinkSlot(hit, owner, env, bound)
		}
		body.graph.Sinks = append(body.graph.Sinks, facts.FunctionSink{Match: m, Input: slot})
		// A helper may itself be registered as a tool. Only its own
		// sources belong to the existing direct-handler join.
		if len(m.TaintTrace) == 0 || facts.Encloses(*body.location, m.TaintTrace[0]) {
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
// Recover its public key from the CST, never by parsing that display string.
func (f *sourceFile) taintParameter(hit indexedHit, owner *sitter.Node, env *scope) (string, string) {
	param := firstParameter(owner)
	if param == nil {
		return "", ""
	}
	source := hit.match.TaintedParameter
	switch {
	case len(hit.match.TaintTrace) > 0:
		formal := param
		if p := param.Parent(); kind(p) == "assignment_pattern" {
			formal = p
		}
		if p := formal.Parent(); kind(p) == "required_parameter" || kind(p) == "optional_parameter" {
			formal = p
		}
		if !facts.Encloses(*f.location(formal), hit.match.TaintTrace[0]) {
			return "", ""
		}
	case kind(param) == "identifier" && source != f.text(param):
		return "", ""
	case kind(param) == "object_pattern" && source == "":
		return "", ""
	}
	expr := hit.expr
	if expr == nil || !facts.Encloses(*f.location(owner.ChildByFieldName("body")), *f.location(expr)) {
		return "", ""
	}
	var public, dispatch string
	// Multiple distinct source keys in a single focused argument are ambiguous.
	ambiguous := false
	recordKey := func(key string, isDispatch bool) {
		if key == "" {
			return
		}
		if isDispatch {
			if public != "" || (dispatch != "" && dispatch != key) {
				ambiguous = true
			}
			dispatch = key
		} else {
			if dispatch != "" || (public != "" && public != key) {
				ambiguous = true
			}
			public = key
		}
	}
	checkBase := func(base *sitter.Node, key string) bool {
		base = unwrapExpr(base)
		if b := f.value(base, env); b.reqArgsOwner == owner.Id() {
			if key == "" {
				return false
			}
			recordKey(key, true)
			return true
		}
		if kind(base) != "identifier" {
			return false
		}
		local := f.text(base)
		b, _ := env.lookup(local)
		if b.paramOwner != owner.Id() {
			return false
		}
		if kind(param) == "object_pattern" && len(hit.match.TaintTrace) == 0 && !strings.HasPrefix(source, "{") && source != local && source != b.public {
			return false
		}
		if b.public != "" {
			key = b.public
		}
		if key == "" {
			return false
		}
		recordKey(key, false)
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
			obj := n.ChildByFieldName("object")
			if checkBase(obj, f.text(n.ChildByFieldName("property"))) {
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
	if public == "" && dispatch == "" && !ambiguous && len(hit.trace) > 0 {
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
		return "", ""
	}
	return public, dispatch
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

func (m *moduleSummary) joinBody(t *model.ToolFact, body *handlerBody, branch *model.Location, params map[string]bool) {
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
			if match.IsTaintRule() {
				if branch != nil {
					match.TaintedParameter = hit.dispatchParam
				}
				if match.TaintedParameter == "" || !params[match.TaintedParameter] {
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
			b.graphOwner, b.graphSlot = owner.Id(), facts.Slot{Position: pos, Field: key}
			env.names[local] = b
		}
		if name != "" {
			bind(name, "")
		}
		if kind(param) == "object_pattern" {
			for field := range children(param) {
				key := f.pairPatternKey(field)
				local := field
				if kind(local) == "pair_pattern" {
					local = local.ChildByFieldName("value")
				}
				if kind(local) == "assignment_pattern" || kind(local) == "object_assignment_pattern" {
					local = local.ChildByFieldName("left")
				}
				if key != "" && (kind(local) == "shorthand_property_identifier_pattern" || kind(local) == "identifier") {
					bind(f.text(local), key)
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

func (f *sourceFile) inputSlot(n *sitter.Node, env *scope, owner *sitter.Node) facts.Slot {
	n = unwrapExpr(n)
	if kind(n) == "member_expression" {
		base := f.value(n.ChildByFieldName("object"), env)
		field := f.text(n.ChildByFieldName("property"))
		if base.reqArgsOwner == owner.Id() {
			return facts.Slot{Position: 1, Field: field, Request: true}
		}
	}
	b := f.value(n, env)
	if b.reqURIOwner == owner.Id() {
		return facts.Slot{Position: 1, Field: "uri", Request: true}
	}
	if b.graphOwner == owner.Id() {
		return b.graphSlot
	}
	return facts.Slot{}
}

func (f *sourceFile) sinkSlot(hit indexedHit, owner *sitter.Node, env *scope, bound boundHit) facts.Slot {
	input := f.inputSlot(hit.expr, env, owner)
	if input.Position != 0 {
		formal := f.body(owner).graph.Params[input.Position-1]
		source := hit.match.TaintedParameter
		if len(hit.match.TaintTrace) > 0 || (formal.Name != "" && source == formal.Name) ||
			(input.Field != "" && (source == input.Field || source == f.text(hit.expr) || strings.HasPrefix(source, "{"))) {
			return input
		}
	}
	if bound.dispatchParam != "" {
		return facts.Slot{Position: 1, Field: bound.dispatchParam, Request: true}
	}
	if name := bound.match.TaintedParameter; name != "" {
		return facts.Slot{Position: 1, Field: name}
	}
	for i, p := range f.body(owner).graph.Params {
		f.remaining--
		if f.remaining < 0 {
			break
		}
		if p.Name != "" && ((len(hit.match.TaintTrace) > 0 && facts.Encloses(p.Span, hit.match.TaintTrace[0])) ||
			(len(hit.match.TaintTrace) == 0 && hit.match.TaintedParameter == p.Name)) {
			return facts.Slot{Position: i + 1}
		}
	}
	return facts.Slot{}
}

func (f *sourceFile) observeEdge(n, fn *sitter.Node, env *scope, owner *sitter.Node) {
	target := f.reference(fn, env)
	// A callback can close over a module-level const arrow declared later.
	if target.handler == nil && isFunction(target.constant) && owner.EndByte() <= target.constant.StartByte() {
		target.handler = target.constant
	}
	module := target.ref.file
	if module == "" && kind(fn) == "member_expression" {
		module = f.helperModule(fn, env)
	}
	dynamic := kind(fn) == "subscript_expression" || kind(fn) == "call_expression" || target.graphOwner == owner.Id() ||
		(kind(fn) == "member_expression" && kind(unwrapExpr(fn.ChildByFieldName("object"))) == "this")
	if target.handler == nil && module == "" && !dynamic {
		return
	}
	edge := facts.CallEdge{File: target.ref.file, Export: target.ref.name, LimitModule: module, Span: *f.location(n)}
	if target.handler != nil {
		edge.Local = &f.body(target.handler).graph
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
					edge.Args = append(edge.Args, facts.Forward{From: from, To: facts.Slot{Position: pos, Field: key}})
				}
			}
		} else if from := f.inputSlot(arg, env, owner); from.Position != 0 {
			edge.Args = append(edge.Args, facts.Forward{From: from, To: facts.Slot{Position: pos}})
		}
	}
	if edge.Local == nil && module == "" && len(edge.Args) == 0 && kind(fn) != "subscript_expression" && kind(fn) != "call_expression" {
		return
	}
	f.remaining -= 16 + len(edge.Args)*16
	body := f.body(owner)
	body.graph.Edges = append(body.graph.Edges, edge)
}

func (m *moduleSummary) propagate(ctx context.Context, index moduleIndex, body *handlerBody, s facts.Surface, params map[string]bool, position int) {
	s.EntryParam = func(slot facts.Slot) string {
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
	facts.Propagate(ctx, &body.graph, s, func(file, name string) *facts.FunctionSummary {
		if b, _ := m.resolve(index, handlerRef{imported: importRef{file, name}}, nil); b != nil {
			return &b.graph
		}
		return nil
	}, &m.result, &m.remaining)
}
