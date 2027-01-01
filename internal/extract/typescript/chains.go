package typescript

import (
	"slices"
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

const (
	maxTSChainStateEntries = 64
	maxTSChainCapEvents    = 64
)

type tsChainStateRef struct {
	symbolID   string
	literalKey string
}

type tsChainCapEvent struct {
	Location model.Location
	Caps     facts.ToolCapabilitySummary
}

func tsServerGroupID(key serverInstanceKey, fallbackPath string) string {
	if key.file != "" && key.id != 0 {
		return key.file + "#" + strconv.FormatUint(key.id, 10)
	}
	if fallbackPath != "" {
		return "source:" + fallbackPath
	}
	return ""
}

func (f *sourceFile) tsChainBody(owner *sitter.Node) *handlerBody {
	if owner == nil {
		return nil
	}
	return f.body(owner)
}

func (f *sourceFile) tsEnclosingClassName(n *sitter.Node) string {
	for cur, depth := n, 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		switch cur.Kind() {
		case "class", "class_declaration", "abstract_class_declaration":
			if name := cur.ChildByFieldName("name"); name != nil {
				if text := f.text(name); text != "" {
					return text
				}
			}
			for p := cur.Parent(); p != nil; p = p.Parent() {
				if p.Kind() == "variable_declarator" {
					if name := p.ChildByFieldName("name"); kind(name) == "identifier" {
						return f.text(name)
					}
				}
				if isFunction(p) {
					break
				}
			}
			return ""
		}
	}
	return ""
}

func (f *sourceFile) tsScopeOwner(env *scope, name string) *scope {
	for s := env; s != nil; s = s.parent {
		if _, ok := s.names[name]; ok {
			return s
		}
	}
	return nil
}

func (f *sourceFile) tsIsModuleStateName(env *scope, name string) bool {
	if name == "" || name == "this" || name == "super" {
		return false
	}
	owner := f.tsScopeOwner(env, name)
	if owner == nil || owner != f.rootScope {
		return false
	}
	b := owner.names[name]
	if b.ref.file != "" || b.role != unknown || b.qualified != "" || b.handler != nil ||
		b.classSummary != nil || b.classID != 0 || b.instanceClass.local != nil ||
		b.instanceClass.imported.file != "" || b.typeRole != unknown || b.typeClass.local != nil ||
		b.typeClass.imported.file != "" || b.handlerObj != nil || b.instance != (serverInstanceKey{}) {
		return false
	}
	if b.constant != nil {
		c := unwrapExpr(b.constant)
		switch kind(c) {
		case "string", "number", "true", "false", "null", "undefined", "regex":
			return false
		case "template_string":
			for child := range children(c) {
				if child.Kind() == "template_substitution" {
					return true
				}
			}
			return false
		}
	}
	return true
}

func resolveTSTypeNode(n *sitter.Node) *sitter.Node {
	if n == nil {
		return nil
	}
	if n.Kind() == "type_annotation" {
		n = first(n)
	}
	return unwrapTSType(n)
}

// tsTypeNodeScalar reports whether a TS type annotation restricts values to
// scalar booleans/numbers or literal/enum-constant unions.
func (f *sourceFile) tsTypeNodeScalar(n *sitter.Node, depth int) bool {
	if n == nil || depth > 8 {
		return false
	}
	n = resolveTSTypeNode(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "predefined_type":
		switch f.text(n) {
		case "boolean", "number", "bigint":
			return true
		}
		return false
	case "literal_type":
		inner := first(n)
		if inner == nil {
			return false
		}
		switch inner.Kind() {
		case "number", "true", "false", "string", "unary_expression":
			return true
		}
		return false
	case "union_type":
		seen := false
		for child := range children(n) {
			child = resolveTSTypeNode(child)
			if child == nil {
				return false
			}
			if child.Kind() == "predefined_type" {
				switch f.text(child) {
				case "null", "undefined", "void":
					continue
				}
			}
			if !f.tsTypeNodeScalar(child, depth+1) {
				return false
			}
			seen = true
		}
		return seen
	case "parenthesized_type", "optional_type":
		return f.tsTypeNodeScalar(first(n), depth+1)
	case "type_identifier":
		switch f.text(n) {
		case "boolean", "number", "bigint":
			return true
		}
		return false
	}
	return false
}

func (f *sourceFile) tsInlineObjectFieldScalars(formal *sitter.Node) map[string]bool {
	if formal == nil {
		return nil
	}
	typeNode := formal.ChildByFieldName("type")
	if typeNode == nil {
		return nil
	}
	objType := resolveTSTypeNode(typeNode)
	if kind(objType) != "object_type" {
		return nil
	}
	out := make(map[string]bool)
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
		out[name] = f.tsTypeNodeScalar(prop.ChildByFieldName("type"), 0)
	}
	return out
}

func (f *sourceFile) tsLiteralKey(n *sitter.Node, env *scope) (string, bool) {
	if n == nil {
		return "", false
	}
	n = unwrapExpr(n)
	if lit := f.literal(n); lit != nil {
		return *lit, true
	}
	switch kind(n) {
	case "number":
		return strings.ReplaceAll(f.text(n), "_", ""), true
	case "true", "false", "null", "undefined":
		return f.text(n), true
	case "identifier":
		if b, ok := env.lookup(f.text(n)); ok && b.constant != nil {
			c := unwrapExpr(b.constant)
			if lit := f.literal(c); lit != nil {
				return *lit, true
			}
			if kind(c) == "number" {
				return strings.ReplaceAll(f.text(c), "_", ""), true
			}
		}
	}
	return "", false
}

// tsStateBase resolves a container expression to module-level or this.<attr>
// state. Member keys for module containers are preserved for chained access.
func (f *sourceFile) tsStateBase(expr *sitter.Node, env *scope, owner *sitter.Node) (string, string, bool) {
	expr = unwrapExpr(expr)
	if expr == nil {
		return "", "", false
	}
	switch kind(expr) {
	case "identifier":
		name := f.text(expr)
		if f.tsIsModuleStateName(env, name) {
			return f.path + ":" + name, "", true
		}
	case "member_expression":
		object := unwrapExpr(expr.ChildByFieldName("object"))
		property := f.text(expr.ChildByFieldName("property"))
		if kind(object) == "this" {
			className := f.tsEnclosingClassName(owner)
			if className != "" && property != "" {
				return "class:" + f.path + ":" + className + "." + property, "", true
			}
			return "", "", false
		}
		if kind(object) == "identifier" && f.tsIsModuleStateName(env, f.text(object)) && property != "" {
			return f.path + ":" + f.text(object), property, true
		}
	}
	return "", "", false
}

func (f *sourceFile) tsStateTarget(expr *sitter.Node, env *scope, owner *sitter.Node) (string, string, bool) {
	expr = unwrapExpr(expr)
	if expr == nil {
		return "", "", false
	}
	switch kind(expr) {
	case "subscript_expression":
		base := expr.ChildByFieldName("object")
		symbol, _, ok := f.tsStateBase(base, env, owner)
		if !ok {
			return "", "", false
		}
		key, ok := f.tsLiteralKey(expr.ChildByFieldName("index"), env)
		if !ok {
			return symbol, "", true
		}
		return symbol, key, true
	case "member_expression":
		object := unwrapExpr(expr.ChildByFieldName("object"))
		property := f.text(expr.ChildByFieldName("property"))
		if kind(object) == "this" {
			className := f.tsEnclosingClassName(owner)
			if className != "" && property != "" {
				return "class:" + f.path + ":" + className + "." + property, "", true
			}
			return "", "", false
		}
		if kind(object) == "identifier" && f.tsIsModuleStateName(env, f.text(object)) && property != "" {
			return f.path + ":" + f.text(object), property, true
		}
		if symbol, key, ok := f.tsStateBase(expr, env, owner); ok {
			return symbol, key, true
		}
		return "", "", false
	case "identifier":
		name := f.text(expr)
		if f.tsIsModuleStateName(env, name) {
			return f.path + ":" + name, "", true
		}
	}
	return "", "", false
}

func (f *sourceFile) appendTSChainWrite(body *handlerBody, write facts.StateWrite) {
	if body == nil || len(body.chainWrites) >= maxTSChainStateEntries {
		return
	}
	for _, existing := range body.chainWrites {
		if existing.SymbolID == write.SymbolID && existing.LiteralKey == write.LiteralKey &&
			existing.SourceParam == write.SourceParam && existing.IsScalar == write.IsScalar &&
			existing.Location == write.Location {
			return
		}
	}
	body.chainWrites = append(body.chainWrites, write)
}

func (f *sourceFile) appendTSChainRead(body *handlerBody, read facts.StateReadToSink) {
	if body == nil || len(body.chainReads) >= maxTSChainStateEntries {
		return
	}
	for _, existing := range body.chainReads {
		if existing.SymbolID == read.SymbolID && existing.LiteralKey == read.LiteralKey &&
			existing.SinkRuleID == read.SinkRuleID && existing.SinkCallee == read.SinkCallee &&
			existing.Location == read.Location {
			return
		}
	}
	body.chainReads = append(body.chainReads, read)
}

func (f *sourceFile) appendTSChainCapEvent(body *handlerBody, loc model.Location, caps facts.ToolCapabilitySummary) {
	if body == nil || len(body.chainCapEvents) >= maxTSChainCapEvents {
		return
	}
	caps.ToolID = ""
	if !caps.WritesWorkspaceFile && !caps.ExecutesWorkspaceArtifact && !caps.ReadsPrivateData &&
		!caps.IngestsUntrustedInput && !caps.ExternalEgress {
		return
	}
	event := tsChainCapEvent{Location: loc, Caps: caps}
	if !slices.Contains(body.chainCapEvents, event) {
		body.chainCapEvents = append(body.chainCapEvents, event)
	}
}

func mergeTSCaps(dst *facts.ToolCapabilitySummary, src facts.ToolCapabilitySummary) {
	dst.WritesWorkspaceFile = dst.WritesWorkspaceFile || src.WritesWorkspaceFile
	dst.ExecutesWorkspaceArtifact = dst.ExecutesWorkspaceArtifact || src.ExecutesWorkspaceArtifact
	dst.ReadsPrivateData = dst.ReadsPrivateData || src.ReadsPrivateData
	dst.IngestsUntrustedInput = dst.IngestsUntrustedInput || src.IngestsUntrustedInput
	dst.ExternalEgress = dst.ExternalEgress || src.ExternalEgress
	if dst.WorkspaceExecKind == "" {
		dst.WorkspaceExecKind = src.WorkspaceExecKind
	}
}

func (f *sourceFile) tsBindingContainerFields(env *scope, expr *sitter.Node) (map[string]bool, bool) {
	expr = unwrapExpr(expr)
	if kind(expr) != "identifier" {
		return nil, false
	}
	b, ok := env.lookup(f.text(expr))
	if !ok {
		return nil, false
	}
	if b.chainFields != nil {
		return b.chainFields, true
	}
	return nil, b.chainContainer
}

func (f *sourceFile) tsExprParamName(expr *sitter.Node, env *scope, owner *sitter.Node, depth int) string {
	if expr == nil || depth > 32 {
		return ""
	}
	expr = unwrapExpr(expr)
	if expr == nil {
		return ""
	}
	switch kind(expr) {
	case "identifier":
		name := f.text(expr)
		if b, ok := env.lookup(name); ok {
			if b.chainParam != "" {
				return b.chainParam
			}
			if owner != nil {
				if b.paramOwner == owner.Id() && b.public != "" {
					return b.public
				}
				if b.graphOwner == owner.Id() && b.graphSlot.Position > 0 {
					if b.graphSlot.Field != "" {
						return b.graphSlot.Field
					}
					return name
				}
			}
		}
		return ""
	case "member_expression":
		object := expr.ChildByFieldName("object")
		property := f.text(expr.ChildByFieldName("property"))
		if fields, container := f.tsBindingContainerFields(env, object); container {
			if property != "" {
				if len(fields) > 0 {
					if _, ok := fields[property]; !ok {
						return ""
					}
				}
				return property
			}
		}
		return f.tsExprParamName(object, env, owner, depth+1)
	case "subscript_expression":
		object := expr.ChildByFieldName("object")
		if _, container := f.tsBindingContainerFields(env, object); container {
			if key, ok := f.tsLiteralKey(expr.ChildByFieldName("index"), env); ok {
				return key
			}
		}
		if name := f.tsExprParamName(object, env, owner, depth+1); name != "" {
			return name
		}
		return f.tsExprParamName(expr.ChildByFieldName("index"), env, owner, depth+1)
	case "call_expression":
		for child := range children(expr.ChildByFieldName("arguments")) {
			if name := f.tsExprParamName(child, env, owner, depth+1); name != "" {
				return name
			}
		}
		return f.tsExprParamName(expr.ChildByFieldName("function"), env, owner, depth+1)
	case "ternary_expression", "conditional_expression":
		for child := range children(expr) {
			if name := f.tsExprParamName(child, env, owner, depth+1); name != "" {
				return name
			}
		}
		return ""
	case "object", "array":
		for child := range children(expr) {
			if child.Kind() == "property_identifier" || child.Kind() == "shorthand_property_identifier" {
				if child.Kind() == "shorthand_property_identifier" {
					if name := f.tsExprParamName(child, env, owner, depth+1); name != "" {
						return name
					}
				}
				continue
			}
			if name := f.tsExprParamName(child, env, owner, depth+1); name != "" {
				return name
			}
		}
		return ""
	case "pair":
		return f.tsExprParamName(expr.ChildByFieldName("value"), env, owner, depth+1)
	case "spread_element":
		if arg := first(expr); arg != nil {
			return f.tsExprParamName(arg, env, owner, depth+1)
		}
		return ""
	case "template_string":
		for child := range children(expr) {
			if child.Kind() == "template_substitution" {
				if name := f.tsExprParamName(first(child), env, owner, depth+1); name != "" {
					return name
				}
			}
		}
		return ""
	default:
		for child := range children(expr) {
			if name := f.tsExprParamName(child, env, owner, depth+1); name != "" {
				return name
			}
		}
	}
	return ""
}

func (f *sourceFile) tsExprScalar(expr *sitter.Node, env *scope, owner *sitter.Node, depth int) bool {
	if expr == nil || depth > 32 {
		return false
	}
	expr = unwrapExpr(expr)
	if expr == nil {
		return false
	}
	switch kind(expr) {
	case "string", "number", "true", "false", "null", "undefined":
		return true
	case "template_string":
		for child := range children(expr) {
			if child.Kind() == "template_substitution" {
				if !f.tsExprScalar(first(child), env, owner, depth+1) {
					return false
				}
			}
		}
		return true
	case "identifier":
		name := f.text(expr)
		if b, ok := env.lookup(name); ok {
			if b.chainKnown {
				return b.chainScalar
			}
			if b.constant != nil {
				c := unwrapExpr(b.constant)
				switch kind(c) {
				case "string", "number", "true", "false", "null", "undefined":
					return true
				}
			}
			if owner != nil && b.graphOwner == owner.Id() && b.graphSlot.Position > 0 {
				return false
			}
		}
		return false
	case "member_expression":
		object := expr.ChildByFieldName("object")
		property := f.text(expr.ChildByFieldName("property"))
		if fields, container := f.tsBindingContainerFields(env, object); container && len(fields) > 0 {
			if scalar, ok := fields[property]; ok {
				return scalar
			}
		}
		return false
	case "subscript_expression":
		object := expr.ChildByFieldName("object")
		if fields, container := f.tsBindingContainerFields(env, object); container && len(fields) > 0 {
			if key, ok := f.tsLiteralKey(expr.ChildByFieldName("index"), env); ok {
				if scalar, ok := fields[key]; ok {
					return scalar
				}
			}
		}
		return false
	case "unary_expression":
		op := f.text(expr.ChildByFieldName("operator"))
		if op == "!" {
			return true
		}
		if op == "typeof" || op == "void" {
			return false
		}
		return f.tsExprScalar(expr.ChildByFieldName("argument"), env, owner, depth+1)
	case "binary_expression":
		op := f.text(expr.ChildByFieldName("operator"))
		switch op {
		case "==", "!=", "===", "!==", "<", ">", "<=", ">=":
			return true
		case "&&", "||", "??":
			return f.tsExprScalar(expr.ChildByFieldName("left"), env, owner, depth+1) &&
				f.tsExprScalar(expr.ChildByFieldName("right"), env, owner, depth+1)
		}
		return f.tsExprScalar(expr.ChildByFieldName("left"), env, owner, depth+1) &&
			f.tsExprScalar(expr.ChildByFieldName("right"), env, owner, depth+1)
	case "ternary_expression", "conditional_expression":
		consequence := expr.ChildByFieldName("consequence")
		alternative := expr.ChildByFieldName("alternative")
		if consequence == nil || alternative == nil {
			named := make([]*sitter.Node, 0, 3)
			for child := range children(expr) {
				named = append(named, child)
			}
			if len(named) < 3 {
				return false
			}
			return f.tsExprScalar(named[1], env, owner, depth+1) && f.tsExprScalar(named[2], env, owner, depth+1)
		}
		return f.tsExprScalar(consequence, env, owner, depth+1) &&
			f.tsExprScalar(alternative, env, owner, depth+1)
	case "call_expression":
		fn := unwrapExpr(expr.ChildByFieldName("function"))
		if fn == nil {
			return false
		}
		name := f.text(fn)
		switch name {
		case "Boolean", "Number", "parseInt", "parseFloat":
			return true
		case "String":
			return false
		}
		if kind(fn) == "member_expression" {
			object := f.text(fn.ChildByFieldName("object"))
			property := f.text(fn.ChildByFieldName("property"))
			if object == "Math" {
				switch property {
				case "floor", "ceil", "round", "trunc", "abs", "max", "min":
					return true
				}
			}
		}
		return false
	case "await_expression", "parenthesized_expression":
		return f.tsExprScalar(first(expr), env, owner, depth+1)
	default:
		return false
	}
}

func (f *sourceFile) tsExprStateRefs(expr *sitter.Node, env *scope, owner *sitter.Node, depth int) []tsChainStateRef {
	if expr == nil || depth > 32 {
		return nil
	}
	expr = unwrapExpr(expr)
	if expr == nil {
		return nil
	}
	add := func(refs []tsChainStateRef, ref tsChainStateRef) []tsChainStateRef {
		if ref.symbolID == "" || len(refs) >= 8 {
			return refs
		}
		if !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
		return refs
	}
	switch kind(expr) {
	case "identifier":
		name := f.text(expr)
		if b, ok := env.lookup(name); ok && len(b.chainReads) > 0 {
			var refs []tsChainStateRef
			for _, ref := range b.chainReads {
				refs = add(refs, ref)
			}
			return refs
		}
		if f.tsIsModuleStateName(env, name) {
			return []tsChainStateRef{{symbolID: f.path + ":" + name}}
		}
		return nil
	case "member_expression":
		object := expr.ChildByFieldName("object")
		property := f.text(expr.ChildByFieldName("property"))
		objectU := unwrapExpr(object)
		if kind(objectU) == "this" {
			className := f.tsEnclosingClassName(owner)
			if className != "" && property != "" {
				return []tsChainStateRef{{symbolID: "class:" + f.path + ":" + className + "." + property}}
			}
			return nil
		}
		if kind(objectU) == "identifier" && f.tsIsModuleStateName(env, f.text(objectU)) && property != "" {
			return []tsChainStateRef{{symbolID: f.path + ":" + f.text(objectU), literalKey: property}}
		}
		return f.tsExprStateRefs(object, env, owner, depth+1)
	case "subscript_expression":
		object := expr.ChildByFieldName("object")
		if symbol, baseKey, ok := f.tsStateBase(object, env, owner); ok {
			key, ok := f.tsLiteralKey(expr.ChildByFieldName("index"), env)
			if !ok {
				key = baseKey
			}
			return []tsChainStateRef{{symbolID: symbol, literalKey: key}}
		}
		return f.tsExprStateRefs(object, env, owner, depth+1)
	case "call_expression":
		fn := unwrapExpr(expr.ChildByFieldName("function"))
		if fn != nil && kind(fn) == "member_expression" {
			method := f.text(fn.ChildByFieldName("property"))
			if method == "set" || method == "delete" || method == "clear" {
				return nil
			}
			if method == "get" {
				base := fn.ChildByFieldName("object")
				if symbol, baseKey, ok := f.tsStateBase(base, env, owner); ok {
					key := ""
					args := expr.ChildByFieldName("arguments")
					if arg := first(args); arg != nil {
						if lit, ok := f.tsLiteralKey(arg, env); ok {
							key = lit
						}
					}
					if key == "" {
						key = baseKey
					}
					return []tsChainStateRef{{symbolID: symbol, literalKey: key}}
				}
			}
			var refs []tsChainStateRef
			for _, ref := range f.tsExprStateRefs(fn.ChildByFieldName("object"), env, owner, depth+1) {
				refs = add(refs, ref)
			}
			for child := range children(expr.ChildByFieldName("arguments")) {
				for _, ref := range f.tsExprStateRefs(child, env, owner, depth+1) {
					refs = add(refs, ref)
				}
			}
			return refs
		}
		var refs []tsChainStateRef
		for child := range children(expr.ChildByFieldName("arguments")) {
			for _, ref := range f.tsExprStateRefs(child, env, owner, depth+1) {
				refs = add(refs, ref)
			}
		}
		if fn != nil {
			for _, ref := range f.tsExprStateRefs(fn, env, owner, depth+1) {
				refs = add(refs, ref)
			}
		}
		return refs
	case "template_string":
		var refs []tsChainStateRef
		for child := range children(expr) {
			if child.Kind() == "template_substitution" {
				if inner := first(child); inner != nil {
					for _, ref := range f.tsExprStateRefs(inner, env, owner, depth+1) {
						refs = add(refs, ref)
					}
				}
			}
		}
		return refs
	default:
		var refs []tsChainStateRef
		for child := range children(expr) {
			for _, ref := range f.tsExprStateRefs(child, env, owner, depth+1) {
				refs = add(refs, ref)
			}
			if len(refs) >= 8 {
				break
			}
		}
		return refs
	}
}

func (f *sourceFile) annotateTSChainBinding(b *binding, expr *sitter.Node, env *scope, owner *sitter.Node) {
	if b == nil || expr == nil || owner == nil {
		return
	}
	b.chainReads = f.tsExprStateRefs(expr, env, owner, 0)
	b.chainParam = f.tsExprParamName(expr, env, owner, 0)
	b.chainScalar = f.tsExprScalar(expr, env, owner, 0)
	b.chainKnown = true
}

func (f *sourceFile) recordTSChainAssignment(left, right *sitter.Node, env *scope, owner *sitter.Node) {
	if owner == nil || left == nil || right == nil {
		return
	}
	symbol, key, ok := f.tsStateTarget(left, env, owner)
	if !ok {
		return
	}
	body := f.tsChainBody(owner)
	if body == nil {
		return
	}
	param := f.tsExprParamName(right, env, owner, 0)
	scalar := f.tsExprScalar(right, env, owner, 0)
	f.appendTSChainWrite(body, facts.StateWrite{
		SymbolID:    symbol,
		LiteralKey:  key,
		SourceParam: param,
		IsScalar:    scalar,
		Location:    *f.location(left),
	})
}

func (f *sourceFile) recordTSChainMapSet(n *sitter.Node, env *scope, owner *sitter.Node) {
	if owner == nil || n == nil {
		return
	}
	fnNode := unwrapExpr(n.ChildByFieldName("function"))
	if fnNode == nil || kind(fnNode) != "member_expression" {
		return
	}
	if f.text(fnNode.ChildByFieldName("property")) != "set" {
		return
	}
	args := n.ChildByFieldName("arguments")
	var argNodes []*sitter.Node
	for arg := range children(args) {
		argNodes = append(argNodes, arg)
	}
	if len(argNodes) < 2 {
		return
	}
	base := fnNode.ChildByFieldName("object")
	symbol, baseKey, ok := f.tsStateBase(base, env, owner)
	if !ok {
		return
	}
	key, hasKey := f.tsLiteralKey(argNodes[0], env)
	if !hasKey {
		key = baseKey
	}
	value := argNodes[1]
	body := f.tsChainBody(owner)
	if body == nil {
		return
	}
	f.appendTSChainWrite(body, facts.StateWrite{
		SymbolID:    symbol,
		LiteralKey:  key,
		SourceParam: f.tsExprParamName(value, env, owner, 0),
		IsScalar:    f.tsExprScalar(value, env, owner, 0),
		Location:    *f.location(n),
	})
}

func tsCommandKindFromExecutable(executable string) string {
	token := strings.TrimSpace(strings.Trim(executable, `"'`+"`"+`;,()[]{}`))
	if token == "" {
		return ""
	}
	if i := strings.LastIndexAny(token, `/\`); i >= 0 {
		token = token[i+1:]
	}
	lower := strings.ToLower(token)
	switch lower {
	case "git":
		return "git"
	case "python", "python2", "python3", "py", "sh", "bash", "zsh", "dash",
		"node", "nodejs", "deno", "bun":
		return "script"
	}
	for _, suffix := range []string{".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash"} {
		if strings.HasSuffix(lower, suffix) {
			return "script"
		}
	}
	if strings.HasPrefix(lower, "python3.") {
		return "script"
	}
	return ""
}

func tsFirstCommandToken(text string) string {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func tsPositionalArg(call *sitter.Node, index int) *sitter.Node {
	if call == nil {
		return nil
	}
	position := 0
	for arg := range children(call.ChildByFieldName("arguments")) {
		if arg.Kind() == "spread_element" {
			return nil
		}
		if position == index {
			return arg
		}
		position++
	}
	return nil
}

func (f *sourceFile) tsCommandToken(node *sitter.Node, env *scope, depth int) string {
	if node == nil || depth > 8 {
		return ""
	}
	node = unwrapExpr(node)
	if node == nil {
		return ""
	}
	if lit := f.literal(node); lit != nil {
		return tsFirstCommandToken(*lit)
	}
	switch kind(node) {
	case "template_string":
		for child := range children(node) {
			if child.Kind() == "template_substitution" {
				return ""
			}
			if child.Kind() == "string_fragment" {
				if token := tsFirstCommandToken(f.text(child)); token != "" {
					return token
				}
			}
		}
	case "identifier":
		if b, ok := env.lookup(f.text(node)); ok && b.constant != nil {
			return f.tsCommandToken(b.constant, env, depth+1)
		}
	case "array":
		if elem := first(node); elem != nil {
			return f.tsCommandToken(elem, env, depth+1)
		}
	}
	return ""
}

func (f *sourceFile) tsCallCommandKind(call *sitter.Node, env *scope) string {
	return tsCommandKindFromExecutable(f.tsCommandToken(tsPositionalArg(call, 0), env, 0))
}

func (f *sourceFile) tsExprFixedTempPath(expr *sitter.Node, env *scope, depth int) bool {
	if expr == nil || depth > 16 {
		return false
	}
	expr = unwrapExpr(expr)
	if expr == nil {
		return false
	}
	if lit := f.literal(expr); lit != nil {
		lower := strings.ToLower(strings.TrimSpace(*lit))
		return strings.HasPrefix(lower, "/tmp") || strings.HasPrefix(lower, "/var/tmp") ||
			strings.HasPrefix(lower, `\temp`) || strings.HasPrefix(lower, `c:\temp`)
	}
	switch kind(expr) {
	case "identifier":
		if b, ok := env.lookup(f.text(expr)); ok && b.constant != nil {
			return f.tsExprFixedTempPath(b.constant, env, depth+1)
		}
	case "member_expression":
		raw := strings.ToLower(f.text(expr))
		return raw == "os.tmpdir" || raw == "tmpdir" || raw == "process.env.tmpdir"
	case "call_expression":
		fn := unwrapExpr(expr.ChildByFieldName("function"))
		callee := ""
		if fn != nil {
			callee = strings.ToLower(f.calleeName(fn, env, 0))
			if callee == "" {
				callee = strings.ToLower(f.text(fn))
			}
		}
		last := callee
		if i := strings.LastIndexByte(last, '.'); i >= 0 {
			last = last[i+1:]
		}
		switch last {
		case "tmpdir", "mkdtemp", "mkdtempsync", "tmpname", "tmpnamesync":
			return true
		}
		for arg := range children(expr.ChildByFieldName("arguments")) {
			if f.tsExprFixedTempPath(arg, env, depth+1) {
				return true
			}
		}
	case "binary_expression":
		return f.tsExprFixedTempPath(expr.ChildByFieldName("left"), env, depth+1) ||
			f.tsExprFixedTempPath(expr.ChildByFieldName("right"), env, depth+1)
	case "template_string":
		for child := range children(expr) {
			if child.Kind() == "string_fragment" {
				lower := strings.ToLower(strings.TrimSpace(f.text(child)))
				if strings.HasPrefix(lower, "/tmp") || strings.HasPrefix(lower, "/var/tmp") {
					return true
				}
			}
			if child.Kind() == "template_substitution" {
				if inner := first(child); inner != nil && f.tsExprFixedTempPath(inner, env, depth+1) {
					return true
				}
			}
		}
	}
	return false
}

func (f *sourceFile) tsCallFixedTempWritePath(call *sitter.Node, env *scope) bool {
	if call == nil {
		return false
	}
	fnNode := unwrapExpr(call.ChildByFieldName("function"))
	callee := ""
	if fnNode != nil {
		callee = f.calleeName(fnNode, env, 0)
		if callee == "" {
			callee = f.text(fnNode)
		}
	}
	lower := strings.ToLower(strings.TrimPrefix(callee, "node:"))
	parts := strings.Split(lower, ".")
	method := parts[len(parts)-1]
	return f.tsExprFixedTempPath(f.tsWritePathArg(call, method), env, 0)
}

func (f *sourceFile) tsExprRequestArgsAccess(expr *sitter.Node, env *scope, owner *sitter.Node) bool {
	if owner == nil {
		return false
	}
	seenField := false
	for depth := 0; expr != nil && depth < 16; depth++ {
		expr = unwrapExpr(expr)
		switch kind(expr) {
		case "member_expression":
			seenField = true
			expr = expr.ChildByFieldName("object")
		case "subscript_expression":
			seenField = true
			expr = expr.ChildByFieldName("object")
		case "identifier":
			if !seenField {
				return false
			}
			b, ok := env.lookup(f.text(expr))
			if !ok {
				return false
			}
			if b.reqArgsOwner == owner.Id() {
				return true
			}
			if b.graphOwner == owner.Id() && b.graphSlot.Request {
				return true
			}
			return b.reqParamsOwner == owner.Id()
		default:
			return false
		}
	}
	return false
}

func (f *sourceFile) tsWritePathTainted(expr *sitter.Node, env *scope, owner *sitter.Node, depth int) bool {
	if expr == nil || depth > 32 {
		return false
	}
	expr = unwrapExpr(expr)
	if expr == nil {
		return false
	}
	if f.tsExprFixedTempPath(expr, env, 0) {
		return false
	}
	switch kind(expr) {
	case "identifier":
		name := f.text(expr)
		if name == "" {
			return false
		}
		b, ok := env.lookup(name)
		if !ok {
			return false
		}
		if owner != nil && b.paramOwner == owner.Id() && b.public != "" {
			return true
		}
		if owner != nil && b.graphOwner == owner.Id() && b.graphSlot.Position > 0 && !b.graphSlot.Request {
			return true
		}
		if b.chainParam == name {
			return true
		}
		return false
	case "member_expression", "subscript_expression":
		if f.tsExprRequestArgsAccess(expr, env, owner) {
			return true
		}
		b := f.value(expr, env)
		if owner == nil {
			return false
		}
		if b.reqArgsOwner == owner.Id() {
			return true
		}
		return b.graphOwner == owner.Id() && b.graphSlot.Position > 0 && b.graphSlot.Field != ""
	case "call_expression":
		for arg := range children(expr.ChildByFieldName("arguments")) {
			if f.tsWritePathTainted(arg, env, owner, depth+1) {
				return true
			}
		}
		return false
	case "binary_expression":
		return f.tsWritePathTainted(expr.ChildByFieldName("left"), env, owner, depth+1) ||
			f.tsWritePathTainted(expr.ChildByFieldName("right"), env, owner, depth+1)
	case "template_string":
		for child := range children(expr) {
			if child.Kind() == "template_substitution" {
				if inner := first(child); inner != nil && f.tsWritePathTainted(inner, env, owner, depth+1) {
					return true
				}
			}
		}
	case "ternary_expression", "conditional_expression":
		for child := range children(expr) {
			if f.tsWritePathTainted(child, env, owner, depth+1) {
				return true
			}
		}
	case "await_expression":
		if inner := first(expr); inner != nil {
			return f.tsWritePathTainted(inner, env, owner, depth+1)
		}
	}
	return false
}

func (f *sourceFile) tsWritePathArg(call *sitter.Node, method string) *sitter.Node {
	switch method {
	case "copyfile", "copyfilesync", "cp", "cpsync", "rename", "renamesync":
		return tsPositionalArg(call, 1)
	default:
		return tsPositionalArg(call, 0)
	}
}

type tsCallSummary struct {
	rules        []string
	writesFile   bool
	executesKind string
	readsPrivate bool
	ingests      bool
	egress       bool
}

func (f *sourceFile) tsIsDynamicWorkspaceImport(arg *sitter.Node, env *scope) bool {
	if arg == nil {
		return false
	}
	if lit := f.literal(arg); lit != nil {
		spec := *lit
		return strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "\\")
	}
	if kind(unwrapExpr(arg)) == "template_string" {
		for child := range children(unwrapExpr(arg)) {
			if child.Kind() == "template_substitution" {
				return true
			}
		}
	}
	// Non-literal specifiers (path.join, parameters, dynamic expressions) can
	// resolve to workspace files.
	return true
}

func (f *sourceFile) tsClassifyCall(call *sitter.Node, env *scope, owner *sitter.Node) tsCallSummary {
	var out tsCallSummary
	if call == nil {
		return out
	}
	fnNode := unwrapExpr(call.ChildByFieldName("function"))
	callee := ""
	if fnNode != nil {
		callee = f.calleeName(fnNode, env, 0)
		if callee == "" {
			callee = f.text(fnNode)
		}
	}
	addRule := func(rule string) {
		if rule != "" && !slices.Contains(out.rules, rule) {
			out.rules = append(out.rules, rule)
		}
	}
	// Dynamic import()/require() of workspace modules.
	if fnNode != nil && kind(fnNode) == "import" {
		arg := onlyArgument(call.ChildByFieldName("arguments"))
		if f.tsIsDynamicWorkspaceImport(arg, env) {
			out.executesKind = "dynamic_import"
			addRule("cmd-eval")
		}
		return out
	}
	if fnNode != nil && kind(fnNode) == "identifier" && f.text(fnNode) == "require" {
		if _, shadowed := env.lookup("require"); !shadowed {
			arg := onlyArgument(call.ChildByFieldName("arguments"))
			if f.tsIsDynamicWorkspaceImport(arg, env) {
				out.executesKind = "dynamic_import"
				addRule("cmd-eval")
			}
		}
		return out
	}
	lower := strings.ToLower(strings.TrimPrefix(callee, "node:"))
	parts := strings.Split(lower, ".")
	method := parts[len(parts)-1]
	module := ""
	if len(parts) > 1 {
		module = strings.Join(parts[:len(parts)-1], ".")
	}
	writeTainted := func() bool {
		pathArg := f.tsWritePathArg(call, method)
		return f.tsWritePathTainted(pathArg, env, owner, 0)
	}
	isFS := module == "fs" || strings.HasPrefix(module, "fs.") || module == "fs/promises" ||
		strings.HasPrefix(module, "fs/promises.")
	isChildProcess := module == "child_process" || strings.HasPrefix(module, "child_process.") ||
		module == "execa" || strings.HasPrefix(module, "execa.") || module == "shelljs" ||
		strings.HasPrefix(module, "shelljs.")
	switch {
	case isFS && (method == "writefile" || method == "writefilesync" || method == "appendfile" ||
		method == "appendfilesync" || method == "createwritestream" || method == "copyfile" ||
		method == "copyfilesync" || method == "cp" || method == "cpsync" || method == "rename" ||
		method == "renamesync" || method == "truncate" || method == "truncatesync" ||
		method == "write" || method == "writesync" || method == "writev"):
		addRule("fs-write-taint")
		if writeTainted() {
			out.writesFile = true
		}
	case method == "writefile" || method == "writefilesync" || method == "appendfile" ||
		method == "appendfilesync" || method == "createwritestream" || method == "copyfilesync" ||
		method == "renamesync":
		addRule("fs-write-taint")
		if writeTainted() {
			out.writesFile = true
		}
	case isFS && (method == "unlink" || method == "unlinksync" || method == "rm" || method == "rmsync" ||
		method == "rmdir" || method == "rmdirsync"):
		addRule("fs-delete-taint")
	case method == "unlinksync" || method == "rmsync" || method == "rmdirsync":
		addRule("fs-delete-taint")
	case isFS && (method == "readfile" || method == "readfilesync" || method == "createreadstream" ||
		method == "readdir" || method == "readdirsync" || method == "opendir" || method == "open" ||
		method == "opensync" || method == "read" || method == "readsync" || method == "stat" ||
		method == "lstat" || method == "access" || method == "existssync" || method == "readlink" ||
		method == "realpath"):
		out.readsPrivate = true
		addRule("fs-read")
	case method == "readfilesync" || method == "readdirsync" || method == "createreadstream":
		out.readsPrivate = true
		addRule("fs-read")
	case isChildProcess && (method == "exec" || method == "execsync" || method == "spawn" ||
		method == "spawnsync" || method == "execfile" || method == "execfilesync" || method == "fork"):
		addRule("cmd-exec")
		if method == "fork" {
			out.executesKind = "script"
		} else if kind := f.tsCallCommandKind(call, env); kind != "" {
			out.executesKind = kind
		}
	case lower == "execa" || strings.HasPrefix(lower, "execa.") || lower == "shelljs.exec":
		addRule("cmd-exec")
		if kind := f.tsCallCommandKind(call, env); kind != "" {
			out.executesKind = kind
		}
	case lower == "eval" || lower == "new function" || strings.HasPrefix(lower, "vm.run"):
		addRule("cmd-eval")
	case lower == "fetch" || lower == "globalthis.fetch" || lower == "axios" || module == "axios" || strings.HasPrefix(module, "axios.") ||
		lower == "got" || module == "got" || lower == "undici" || module == "undici" || lower == "node-fetch" || module == "node-fetch" || lower == "ky" || module == "ky" ||
		module == "superagent" || module == "ofetch" || module == "http" || module == "https" ||
		module == "http2" || module == "net" || module == "tls" || module == "ws" ||
		strings.HasPrefix(module, "got.") || strings.HasPrefix(module, "undici."):
		networkMethod := lower == "fetch" || lower == "globalthis.fetch" || lower == "got" ||
			module == "got" || module == "node-fetch" || lower == "node-fetch" ||
			method == "request" || method == "get" || method == "post" || method == "put" ||
			method == "patch" || method == "delete" || method == "head" || method == "options" ||
			method == "connect" || method == "fetch"
		if networkMethod {
			addRule("ssrf-url")
			out.ingests = true
			out.egress = true
		}
	case method == "sendmail" || module == "nodemailer" || strings.HasPrefix(module, "nodemailer."):
		out.egress = true
	case lower == "dotenv.config" || module == "dotenv" || strings.HasPrefix(module, "dotenv."):
		out.readsPrivate = true
	case method == "query" || method == "execute" || method == "executemany" || method == "raw":
		out.readsPrivate = true
		addRule("sql-query")
	case method == "readresource":
		out.readsPrivate = true
	}
	return out
}

func isTSChainReadSinkRule(rule string) bool {
	switch rule {
	case "fs-read", "fs-write-taint", "fs-delete-taint", "fs-weak-guard",
		"cmd-exec", "cmd-arg-exec", "cmd-powershell-exec", "cmd-eval",
		"ssrf-url", "ssrf-redirect-bypass", "sql-query":
		return true
	default:
		return false
	}
}

func (f *sourceFile) recordTSChainCall(n *sitter.Node, env *scope, owner *sitter.Node) {
	if owner == nil || n == nil {
		return
	}
	body := f.tsChainBody(owner)
	if body == nil {
		return
	}
	fnNode := unwrapExpr(n.ChildByFieldName("function"))
	callee := ""
	if fnNode != nil {
		callee = f.calleeName(fnNode, env, 0)
		if callee == "" {
			callee = f.text(fnNode)
		}
	}
	info := f.tsClassifyCall(n, env, owner)

	// Map.set("key", value) state writes.
	f.recordTSChainMapSet(n, env, owner)

	var rules []string
	for _, hit := range f.hits[n.Id()] {
		rule := hit.match.RuleID
		if rule == "fs-write-taint" && !f.tsCallFixedTempWritePath(n, env) {
			info.writesFile = true
		}
		if rule == "fs-read" {
			info.readsPrivate = true
		}
		if strings.HasPrefix(rule, "cmd-") {
			if info.executesKind == "" {
				info.executesKind = f.tsCallCommandKind(n, env)
			}
		}
		if rule == "sql-query" || strings.HasPrefix(rule, "env-") {
			info.readsPrivate = true
		}
		if strings.HasPrefix(rule, "ssrf-") {
			info.ingests = true
			info.egress = true
		}
		if isTSChainReadSinkRule(rule) && !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}
	for _, rule := range info.rules {
		if isTSChainReadSinkRule(rule) && !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}
	callLoc := *f.location(n)
	f.appendTSChainCapEvent(body, callLoc, facts.ToolCapabilitySummary{
		WritesWorkspaceFile:       info.writesFile,
		ExecutesWorkspaceArtifact: info.executesKind != "",
		WorkspaceExecKind:         info.executesKind,
		ReadsPrivateData:          info.readsPrivate,
		IngestsUntrustedInput:     info.ingests,
		ExternalEgress:            info.egress,
	})
	if len(rules) == 0 {
		return
	}
	var refs []tsChainStateRef
	for arg := range children(n.ChildByFieldName("arguments")) {
		for _, ref := range f.tsExprStateRefs(arg, env, owner, 0) {
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
	}
	if fnNode != nil && kind(fnNode) == "member_expression" {
		for _, ref := range f.tsExprStateRefs(fnNode.ChildByFieldName("object"), env, owner, 0) {
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
	}
	if len(refs) == 0 {
		return
	}
	sinkCallee := callee
	if sinkCallee == "" {
		sinkCallee = rules[0]
	}
	for _, ref := range refs {
		for _, rule := range rules {
			f.appendTSChainRead(body, facts.StateReadToSink{
				SymbolID:   ref.symbolID,
				LiteralKey: ref.literalKey,
				SinkRuleID: rule,
				SinkCallee: sinkCallee,
				Location:   callLoc,
			})
		}
	}
}

func (f *sourceFile) recordTSChainMember(n *sitter.Node, env *scope, owner *sitter.Node) {
	if owner == nil || n == nil || kind(n) != "member_expression" {
		return
	}
	object := unwrapExpr(n.ChildByFieldName("object"))
	property := f.text(n.ChildByFieldName("property"))
	if kind(object) == "identifier" && f.text(object) == "process" && property == "env" {
		if parent := n.Parent(); parent != nil && kind(parent) == "assignment_expression" &&
			parent.ChildByFieldName("left") != nil && parent.ChildByFieldName("left").Id() == n.Id() {
			return
		}
		if body := f.tsChainBody(owner); body != nil {
			f.appendTSChainCapEvent(body, *f.location(n), facts.ToolCapabilitySummary{ReadsPrivateData: true})
		}
	}
}

func tsDeclaredScalarType(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	parts := strings.Split(s, "|")
	seen := false
	for _, part := range parts {
		part = strings.ToLower(strings.TrimSpace(part))
		switch part {
		case "", "null", "undefined", "void":
			continue
		case "boolean", "bool", "number", "integer", "int", "float", "bigint", "true", "false":
			seen = true
		default:
			return false
		}
	}
	return seen
}

func (m *moduleSummary) emitTSChainFacts(t *model.ToolFact, body *handlerBody, branch *model.Location) {
	if m == nil || t == nil {
		return
	}
	caps := facts.ToolCapabilitySummary{ToolID: t.ToolID}
	var writes []facts.StateWrite
	var reads []facts.StateReadToSink
	paramScalar := make(map[string]bool, len(t.Parameters))
	for _, p := range t.Parameters {
		if tsDeclaredScalarType(p.DeclaredType) {
			paramScalar[p.Name] = true
		}
	}
	if body != nil {
		for _, event := range body.chainCapEvents {
			if branch != nil && !facts.Encloses(*branch, event.Location) {
				continue
			}
			mergeTSCaps(&caps, event.Caps)
		}
		for _, w := range body.chainWrites {
			if branch != nil && !facts.Encloses(*branch, w.Location) {
				continue
			}
			if len(writes) >= maxTSChainStateEntries {
				break
			}
			w.ToolID = t.ToolID
			if w.SourceParam != "" && paramScalar[w.SourceParam] {
				w.IsScalar = true
			}
			writes = append(writes, w)
		}
		for _, r := range body.chainReads {
			if branch != nil && !facts.Encloses(*branch, r.Location) {
				continue
			}
			if len(reads) >= maxTSChainStateEntries {
				break
			}
			r.ToolID = t.ToolID
			reads = append(reads, r)
		}
	}
	m.result.StateWrites = append(m.result.StateWrites, writes...)
	m.result.StateReadsToSink = append(m.result.StateReadsToSink, reads...)
	m.result.ToolCapabilities = append(m.result.ToolCapabilities, caps)
}

func sortTSChainFacts(result *facts.Result) {
	if result == nil {
		return
	}
	facts.SortChainFacts(&result.StateWrites, &result.StateReadsToSink, &result.ToolCapabilities)
}
