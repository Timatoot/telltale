package typescript

import (
	"cmp"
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
	location         *model.Location
	branches         map[string]*model.Location
	resourceBranches facts.ResourceBranches
	calls            []callEvidence // in source order, excluding nested functions
}

type callEvidence struct {
	span   model.Location
	helper string
	hits   []boundHit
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

func (f *sourceFile) bindInput(env *scope, fn *sitter.Node) {
	param := firstParameter(fn)
	switch kind(param) {
	case "identifier":
		name := f.text(param)
		b := env.names[name]
		b.paramOwner = fn.Id()
		env.names[name] = b
	case "object_pattern":
		for item := range children(param) {
			local, key := item, item
			if item.Kind() == "pair_pattern" {
				local, key = item.ChildByFieldName("value"), item.ChildByFieldName("key")
			}
			if kind(local) == "assignment_pattern" || kind(local) == "object_assignment_pattern" {
				local = local.ChildByFieldName("left")
			}
			if kind(local) != "identifier" && kind(local) != "shorthand_property_identifier_pattern" {
				continue
			}
			var name string
			switch kind(key) {
			case "object_assignment_pattern":
				name = f.text(local)
			case "shorthand_property_identifier_pattern", "property_identifier":
				name = f.text(key)
			case "string":
				if literal := f.literal(key); literal != nil {
					name = *literal
				}
			}
			if name != "" {
				env.names[f.text(local)] = binding{paramOwner: fn.Id(), public: name}
			}
		}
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
	calleeFile := f.helperModule(fn, env)
	hits := f.hits[n.Id()]
	if (len(hits) == 0 && calleeFile == "") || n.StartByte() < owner.ChildByFieldName("body").StartByte() {
		return
	}
	span := *f.location(n)
	event := callEvidence{span: span, helper: calleeFile}
	for _, hit := range hits {
		m := hit.match
		m.CallSpan = span
		m.NormalizedCallee = f.calleeName(fn, env, 0)
		bound := boundHit{match: m}
		if m.IsTaintRule() {
			bound.match.TaintedParameter, bound.dispatchParam = f.taintParameter(hit, owner, env)
		}
		event.hits = append(event.hits, bound)
		f.remaining -= 128 + len(m.NormalizedCallee)
		if f.remaining < 0 {
			return
		}
	}
	f.remaining -= 96
	body := f.body(owner)
	body.calls = append(body.calls, event)
}

func (f *sourceFile) helperModule(n *sitter.Node, env *scope) string {
	if file := f.reference(n, env).ref.file; file != "" {
		return file
	}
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

func containsSpan(outer, inner model.Location) bool {
	return outer.Path == inner.Path && compareStart(outer, inner) <= 0 &&
		(inner.EndLine < outer.EndLine || (inner.EndLine == outer.EndLine && inner.EndColumn <= outer.EndColumn))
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
		if !containsSpan(*f.location(formal), hit.match.TaintTrace[0]) {
			return "", ""
		}
	case kind(param) == "identifier" && source != f.text(param):
		return "", ""
	case kind(param) == "object_pattern" && source == "":
		return "", ""
	}
	expr := hit.expr
	if expr == nil || !containsSpan(*f.location(owner.ChildByFieldName("body")), *f.location(expr)) {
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
			if !containsSpan(bodyLoc, *f.location(tn)) {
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

func (m *moduleSummary) joinBody(t *model.ToolFact, body *handlerBody, branch *model.Location) {
	t.SourceLocation = body.location
	calls := body.calls
	if branch != nil {
		t.SourceLocation = branch
		start, _ := slices.BinarySearchFunc(calls, *branch, func(c callEvidence, l model.Location) int { return compareStart(c.span, l) })
		calls = calls[start:]
	}
	params := make(map[string]bool, len(t.Parameters))
	for _, p := range t.Parameters {
		params[p.Name] = true
	}
	helpers := make(map[string]bool)
	for _, call := range calls {
		m.remaining -= 8 // Repeated helper calls still cost work for each registration.
		if branch != nil && !containsSpan(*branch, call.span) {
			break
		}
		if module := call.helper; module != "" && module != body.location.Path && !helpers[module] {
			helpers[module] = true
			m.remaining -= 64 + len(t.ToolID) + len(module)
			m.result.CrossFileHelperCalls = append(m.result.CrossFileHelperCalls, model.HelperCall{ToolID: t.ToolID, CalleeModule: module})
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
			match.HandlerSpan, match.ToolID = *t.SourceLocation, t.ToolID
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
