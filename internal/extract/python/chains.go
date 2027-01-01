package python

import (
	"slices"
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

const (
	maxChainStateEntries   = 64
	maxChainCapEvents      = 64
	maxScalarAnnotationLen = 4096
	maxScalarTypeDepth     = 32
	maxPyCallSearchNodes   = 4096
)

type chainStateRef struct {
	symbolID   string
	literalKey string
}

type chainCapEvent struct {
	Location model.Location
	Caps     facts.ToolCapabilitySummary
}

type chainBodySummary struct {
	writes    []facts.StateWrite
	reads     []facts.StateReadToSink
	capEvents []chainCapEvent
}

type pyFunctionParams struct {
	names     map[string]bool
	scalar    map[string]bool
	receiver  string
	className string
}

func pyServerGroupID(key serverInstanceKey, fallbackPath string) string {
	if key.file != "" && key.id != 0 {
		return key.file + "#" + strconv.FormatUint(key.id, 10)
	}
	if fallbackPath != "" {
		return "source:" + fallbackPath
	}
	return ""
}

func (f *sourceFile) ensureChainBody(id uintptr) *chainBodySummary {
	if id == 0 {
		return nil
	}
	if f.chainBodies == nil {
		f.chainBodies = make(map[uintptr]*chainBodySummary)
	}
	body := f.chainBodies[id]
	if body == nil {
		body = &chainBodySummary{}
		f.chainBodies[id] = body
	}
	return body
}

func nearestPyFunction(n *sitter.Node) *sitter.Node {
	for cur, depth := n, 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		switch cur.Kind() {
		case "function_definition", "lambda":
			return cur
		}
	}
	return nil
}

func (f *sourceFile) pyFunctionParams(fn *sitter.Node) pyFunctionParams {
	info := pyFunctionParams{names: make(map[string]bool), scalar: make(map[string]bool)}
	if fn == nil {
		return info
	}
	if cls := f.methodClass(fn); cls != nil {
		info.className = f.text(cls.ChildByFieldName("name"))
		if first := parameterName(firstChild(fn.ChildByFieldName("parameters"))); first != nil {
			info.receiver = f.text(first)
		}
	}
	params := fn.ChildByFieldName("parameters")
	if params == nil {
		if single := fn.ChildByFieldName("parameter"); single != nil {
			params = single
		}
	}
	first := true
	for param := range children(params) {
		if param.Kind() == "positional_separator" || param.Kind() == "keyword_separator" {
			continue
		}
		ident := parameterName(param)
		if ident == nil {
			continue
		}
		name := f.text(ident)
		if info.receiver != "" && first && name == info.receiver {
			first = false
			continue
		}
		first = false
		info.names[name] = true
		info.scalar[name] = pyScalarType(f.text(param.ChildByFieldName("type")))
	}
	return info
}

func pyScalarTypeText(raw string) string {
	return strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
}

func pyBracketInner(s string, prefixes ...string) (string, bool) {
	matched := ""
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			matched = prefix
			break
		}
	}
	if matched == "" || !strings.HasSuffix(s, "]") || len(s) < len(matched)+1 {
		return "", false
	}
	return s[len(matched) : len(s)-1], true
}

// pyScalarType classifies declared scalar types: booleans, numbers, and
// enum/literal-restricted annotations. Unknown or string-carried types remain
// non-scalar so attacker-controlled text can still join state.
func pyScalarType(raw string) bool {
	if len(raw) > maxScalarAnnotationLen {
		return false
	}
	return pyScalarTypeNormalized(pyScalarTypeText(raw), 0)
}

func pyScalarTypeNormalized(s string, depth int) bool {
	if depth > maxScalarTypeDepth || s == "" || len(s) > maxScalarAnnotationLen {
		return false
	}
	switch s {
	case "bool", "builtins.bool", "int", "builtins.int", "integer", "float", "builtins.float", "number":
		return true
	}
	if strings.HasPrefix(s, "Literal[") || strings.HasPrefix(s, "typing.Literal[") || strings.HasPrefix(s, "typing_extensions.Literal[") {
		return true
	}
	if inner, ok := pyBracketInner(s, "Annotated[", "typing.Annotated[", "typing_extensions.Annotated["); ok {
		first, _, _ := strings.Cut(inner, ",")
		return pyScalarTypeNormalized(first, depth+1)
	}
	if inner, ok := pyBracketInner(s, "Optional[", "typing.Optional[", "typing_extensions.Optional["); ok {
		return pyScalarTypeNormalized(inner, depth+1)
	}
	if inner, ok := pyBracketInner(s, "Union[", "typing.Union[", "typing_extensions.Union["); ok {
		for _, part := range splitTopLevel(inner, ',') {
			part = strings.TrimSpace(part)
			if part == "None" || part == "NoneType" {
				continue
			}
			if !pyScalarTypeNormalized(part, depth+1) {
				return false
			}
		}
		return inner != ""
	}
	if strings.Contains(s, "|") {
		parts := splitTopLevel(s, '|')
		if len(parts) > 1 {
			for _, part := range parts {
				part = strings.TrimSpace(part)
				if part == "None" || part == "NoneType" {
					continue
				}
				if !pyScalarTypeNormalized(part, depth+1) {
					return false
				}
			}
			return true
		}
	}
	return false
}

func splitTopLevel(s string, sep rune) []string {
	var out []string
	depth := 0
	start := 0
	for i, r := range s {
		switch r {
		case '[', '(':
			depth++
		case ']', ')':
			if depth > 0 {
				depth--
			}
		default:
			if r == sep && depth == 0 {
				out = append(out, s[start:i])
				start = i + len(string(r))
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func (f *sourceFile) pyDeclaredGlobal(fn *sitter.Node, name string) bool {
	if fn == nil || f.pyDeclaredGlobals == nil {
		return false
	}
	return f.pyDeclaredGlobals[fn.Id()][name]
}

func (f *sourceFile) pyScopeOwner(env *scope, name string) *scope {
	for s := env; s != nil; s = s.parent {
		if _, ok := s.names[name]; ok {
			return s
		}
	}
	return nil
}

func (f *sourceFile) pyIsModuleStateName(env *scope, name string, fn *sitter.Node) bool {
	if name == "" || name == "self" || name == "cls" {
		return false
	}
	if f.pyDeclaredGlobal(fn, name) {
		return true
	}
	owner := f.pyScopeOwner(env, name)
	if owner != nil && owner.parent != nil {
		return false
	}
	if f.pyGlobalNames != nil && f.pyGlobalNames[name] {
		return true
	}
	if owner == nil {
		return false
	}
	b := owner.names[name]
	if b.fn != nil || b.class != nil || b.imported.file != "" || b.qualified != "" && b.qualified != serverInstance ||
		b.tool != nil || b.handlerMap != nil || b.classID != 0 || b.subclass != unknownServer || b.toolDecorator ||
		b.instanceClass.local != nil || b.instanceClass.imported.file != "" || b.constant != nil {
		return false
	}
	return true
}

func (f *sourceFile) pyLiteralKey(n *sitter.Node, env *scope, depth int) (string, bool) {
	if n == nil || depth > 8 {
		return "", false
	}
	for n.Kind() == "parenthesized_expression" {
		n = firstChild(n)
		if n == nil {
			return "", false
		}
	}
	switch n.Kind() {
	case "string":
		if lit := f.literal(n); lit != nil {
			return *lit, true
		}
	case "integer", "float":
		return strings.ReplaceAll(f.text(n), "_", ""), true
	case "true", "false", "none":
		return f.text(n), true
	case "unary_operator":
		if arg := firstChild(n); arg != nil {
			if key, ok := f.pyLiteralKey(arg, env, depth+1); ok {
				return f.text(n)[:1] + key, true
			}
		}
	case "identifier":
		if b := env.lookup(f.text(n)); b.constant != nil {
			return *b.constant, true
		}
	}
	return "", false
}

// pyStateRoot resolves a base expression to a module-level or class-instance
// state symbol. literalKey is populated for keyed member/subscript targets.
func (f *sourceFile) pyStateBase(expr *sitter.Node, env *scope, fn *sitter.Node, params pyFunctionParams) (string, string, bool) {
	if expr == nil {
		return "", "", false
	}
	for depth := 0; expr != nil && expr.Kind() == "parenthesized_expression" && depth < 8; depth++ {
		expr = firstChild(expr)
	}
	if expr == nil {
		return "", "", false
	}
	switch expr.Kind() {
	case "identifier":
		name := f.text(expr)
		if params.receiver != "" && name == params.receiver {
			return "", "", false
		}
		if f.pyIsModuleStateName(env, name, fn) {
			return f.path + ":" + name, "", true
		}
	case "attribute":
		obj := expr.ChildByFieldName("object")
		attr := f.text(expr.ChildByFieldName("attribute"))
		if obj != nil && obj.Kind() == "identifier" {
			name := f.text(obj)
			if params.receiver != "" && name == params.receiver && params.className != "" {
				return "class:" + f.path + ":" + params.className + "." + attr, "", true
			}
			if f.pyIsModuleStateName(env, name, fn) && attr != "" {
				return f.path + ":" + name, attr, true
			}
		}
	}
	return "", "", false
}

func (f *sourceFile) pyStateTarget(expr *sitter.Node, env *scope, fn *sitter.Node, params pyFunctionParams) (string, string, bool) {
	if expr == nil {
		return "", "", false
	}
	for depth := 0; expr != nil && expr.Kind() == "parenthesized_expression" && depth < 8; depth++ {
		expr = firstChild(expr)
	}
	if expr == nil {
		return "", "", false
	}
	if expr.Kind() == "subscript" {
		base := expr.ChildByFieldName("value")
		symbol, _, ok := f.pyStateBase(base, env, fn, params)
		if !ok {
			return "", "", false
		}
		key, ok := f.pyLiteralKey(expr.ChildByFieldName("subscript"), env, 0)
		if !ok {
			return symbol, "", true
		}
		return symbol, key, true
	}
	return f.pyStateBase(expr, env, fn, params)
}

func (f *sourceFile) appendChainWrite(body *chainBodySummary, write facts.StateWrite) {
	if body == nil || len(body.writes) >= maxChainStateEntries {
		return
	}
	for _, existing := range body.writes {
		if existing.SymbolID == write.SymbolID && existing.LiteralKey == write.LiteralKey &&
			existing.SourceParam == write.SourceParam && existing.IsScalar == write.IsScalar &&
			existing.Location == write.Location {
			return
		}
	}
	body.writes = append(body.writes, write)
}

func (f *sourceFile) appendChainRead(body *chainBodySummary, read facts.StateReadToSink) {
	if body == nil || len(body.reads) >= maxChainStateEntries {
		return
	}
	for _, existing := range body.reads {
		if existing.SymbolID == read.SymbolID && existing.LiteralKey == read.LiteralKey &&
			existing.SinkRuleID == read.SinkRuleID && existing.SinkCallee == read.SinkCallee &&
			existing.Location == read.Location {
			return
		}
	}
	body.reads = append(body.reads, read)
}

func (f *sourceFile) appendPyChainCapEvent(body *chainBodySummary, loc model.Location, caps facts.ToolCapabilitySummary) {
	if body == nil || len(body.capEvents) >= maxChainCapEvents {
		return
	}
	caps.ToolID = ""
	if !caps.WritesWorkspaceFile && !caps.ExecutesWorkspaceArtifact && !caps.ReadsPrivateData &&
		!caps.IngestsUntrustedInput && !caps.ExternalEgress {
		return
	}
	event := chainCapEvent{Location: loc, Caps: caps}
	if !slices.Contains(body.capEvents, event) {
		body.capEvents = append(body.capEvents, event)
	}
}

func mergeChainCaps(dst *facts.ToolCapabilitySummary, src facts.ToolCapabilitySummary) {
	dst.WritesWorkspaceFile = dst.WritesWorkspaceFile || src.WritesWorkspaceFile
	dst.ExecutesWorkspaceArtifact = dst.ExecutesWorkspaceArtifact || src.ExecutesWorkspaceArtifact
	dst.ReadsPrivateData = dst.ReadsPrivateData || src.ReadsPrivateData
	dst.IngestsUntrustedInput = dst.IngestsUntrustedInput || src.IngestsUntrustedInput
	dst.ExternalEgress = dst.ExternalEgress || src.ExternalEgress
	if dst.WorkspaceExecKind == "" {
		dst.WorkspaceExecKind = src.WorkspaceExecKind
	}
}

func (f *sourceFile) pyExprParamInfo(expr *sitter.Node, env *scope, params pyFunctionParams, depth int) (string, bool) {
	if expr == nil || depth > 32 {
		return "", false
	}
	for expr.Kind() == "parenthesized_expression" {
		expr = firstChild(expr)
		if expr == nil {
			return "", false
		}
	}
	if expr == nil {
		return "", false
	}
	switch expr.Kind() {
	case "identifier":
		name := f.text(expr)
		if name == params.receiver || name == "self" || name == "cls" {
			return "", false
		}
		b := env.lookup(name)
		if b.chainParam != "" {
			return b.chainParam, true
		}
		if b.parameter || params.names[name] {
			return name, true
		}
		return "", false
	case "keyword_argument":
		return f.pyExprParamInfo(expr.ChildByFieldName("value"), env, params, depth+1)
	case "attribute":
		return f.pyExprParamInfo(expr.ChildByFieldName("object"), env, params, depth+1)
	case "lambda", "function_definition", "class_definition":
		return "", false
	default:
		for child := range children(expr) {
			if name, ok := f.pyExprParamInfo(child, env, params, depth+1); ok {
				return name, true
			}
		}
	}
	return "", false
}

func (f *sourceFile) pyExprScalar(expr *sitter.Node, env *scope, params pyFunctionParams, depth int) bool {
	if expr == nil || depth > 32 {
		return false
	}
	for expr.Kind() == "parenthesized_expression" {
		expr = firstChild(expr)
		if expr == nil {
			return false
		}
	}
	if expr == nil {
		return false
	}
	switch expr.Kind() {
	case "true", "false", "none", "integer", "float":
		return true
	case "string", "concatenated_string":
		// A string literal with no interpolation is a fixed literal. Interpolated
		// strings are scalar only when every embedded expression is scalar.
		for child := range children(expr) {
			switch child.Kind() {
			case "interpolation", "string":
				if !f.pyExprScalar(child, env, params, depth+1) {
					return false
				}
			}
		}
		return true
	case "interpolation":
		if inner := firstChild(expr); inner != nil {
			return f.pyExprScalar(inner, env, params, depth+1)
		}
		return false
	case "list", "dictionary", "set", "tuple", "list_comprehension", "dictionary_comprehension",
		"set_comprehension", "generator_expression", "lambda":
		return false
	case "identifier":
		name := f.text(expr)
		if name == params.receiver || name == "self" || name == "cls" {
			return false
		}
		b := env.lookup(name)
		if b.chainParam != "" {
			return b.chainScalar
		}
		if b.parameter || params.names[name] {
			return params.scalar[name]
		}
		if b.constant != nil {
			return true
		}
		return false
	case "boolean_operator":
		left, right := expr.ChildByFieldName("left"), expr.ChildByFieldName("right")
		if left == nil || right == nil {
			return false
		}
		return f.pyExprScalar(left, env, params, depth+1) && f.pyExprScalar(right, env, params, depth+1)
	case "not_operator", "comparison_operator":
		return true
	case "unary_operator":
		if arg := firstChild(expr); arg != nil {
			return f.pyExprScalar(arg, env, params, depth+1)
		}
		return false
	case "binary_operator":
		left, right := expr.ChildByFieldName("left"), expr.ChildByFieldName("right")
		if left == nil || right == nil {
			return false
		}
		return f.pyExprScalar(left, env, params, depth+1) && f.pyExprScalar(right, env, params, depth+1)
	case "call":
		fn := expr.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "identifier" {
			return false
		}
		switch f.text(fn) {
		case "bool", "int", "float", "round", "len":
			return true
		case "str":
			return false
		}
		return false
	case "keyword_argument":
		return f.pyExprScalar(expr.ChildByFieldName("value"), env, params, depth+1)
	case "conditional_expression":
		for child := range children(expr) {
			if !f.pyExprScalar(child, env, params, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (f *sourceFile) pyExprStateRefs(expr *sitter.Node, env *scope, fn *sitter.Node, params pyFunctionParams, depth int) []chainStateRef {
	if expr == nil || depth > 32 {
		return nil
	}
	for expr.Kind() == "parenthesized_expression" {
		expr = firstChild(expr)
		if expr == nil {
			return nil
		}
	}
	if expr == nil {
		return nil
	}
	add := func(refs []chainStateRef, ref chainStateRef) []chainStateRef {
		if ref.symbolID == "" || len(refs) >= 8 {
			return refs
		}
		if !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
		return refs
	}
	switch expr.Kind() {
	case "identifier":
		name := f.text(expr)
		b := env.lookup(name)
		if len(b.chainReads) > 0 {
			var refs []chainStateRef
			for _, ref := range b.chainReads {
				refs = add(refs, ref)
			}
			return refs
		}
		if f.pyIsModuleStateName(env, name, fn) {
			return []chainStateRef{{symbolID: f.path + ":" + name}}
		}
		return nil
	case "attribute":
		obj := expr.ChildByFieldName("object")
		attr := f.text(expr.ChildByFieldName("attribute"))
		if obj != nil && obj.Kind() == "identifier" {
			name := f.text(obj)
			if params.receiver != "" && name == params.receiver && params.className != "" {
				return []chainStateRef{{symbolID: "class:" + f.path + ":" + params.className + "." + attr}}
			}
			if f.pyIsModuleStateName(env, name, fn) && attr != "" {
				return []chainStateRef{{symbolID: f.path + ":" + name, literalKey: attr}}
			}
		}
		return f.pyExprStateRefs(obj, env, fn, params, depth+1)
	case "subscript":
		base := expr.ChildByFieldName("value")
		symbol, _, ok := f.pyStateBase(base, env, fn, params)
		if ok {
			key, _ := f.pyLiteralKey(expr.ChildByFieldName("subscript"), env, 0)
			return []chainStateRef{{symbolID: symbol, literalKey: key}}
		}
		return f.pyExprStateRefs(base, env, fn, params, depth+1)
	case "call":
		fnNode := expr.ChildByFieldName("function")
		if fnNode != nil && fnNode.Kind() == "attribute" {
			method := f.text(fnNode.ChildByFieldName("attribute"))
			if method == "get" {
				base := fnNode.ChildByFieldName("object")
				symbol, baseKey, ok := f.pyStateBase(base, env, fn, params)
				if ok {
					key := ""
					for arg := range children(expr.ChildByFieldName("arguments")) {
						if arg.Kind() == "keyword_argument" {
							continue
						}
						if lit, ok := f.pyLiteralKey(arg, env, 0); ok {
							key = lit
						}
						break
					}
					if key == "" {
						key = baseKey
					}
					return []chainStateRef{{symbolID: symbol, literalKey: key}}
				}
			}
			if refs := f.pyExprStateRefs(fnNode.ChildByFieldName("object"), env, fn, params, depth+1); len(refs) > 0 {
				return refs
			}
		}
		var refs []chainStateRef
		for child := range children(expr.ChildByFieldName("arguments")) {
			if child.Kind() == "keyword_argument" {
				child = child.ChildByFieldName("value")
			}
			for _, ref := range f.pyExprStateRefs(child, env, fn, params, depth+1) {
				refs = add(refs, ref)
			}
		}
		if fnNode != nil && fnNode.Kind() != "attribute" {
			for _, ref := range f.pyExprStateRefs(fnNode, env, fn, params, depth+1) {
				refs = add(refs, ref)
			}
		}
		return refs
	case "keyword_argument":
		return f.pyExprStateRefs(expr.ChildByFieldName("value"), env, fn, params, depth+1)
	default:
		var refs []chainStateRef
		for child := range children(expr) {
			for _, ref := range f.pyExprStateRefs(child, env, fn, params, depth+1) {
				refs = add(refs, ref)
			}
			if len(refs) >= 8 {
				break
			}
		}
		return refs
	}
}

func (f *sourceFile) annotatePyChainBinding(b *binding, right *sitter.Node, env *scope, state walkState, fn *sitter.Node, params pyFunctionParams) {
	if b == nil || right == nil || fn == nil || state.body == 0 {
		return
	}
	b.chainReads = f.pyExprStateRefs(right, env, fn, params, 0)
	b.chainParam, _ = f.pyExprParamInfo(right, env, params, 0)
	if b.chainParam != "" {
		b.chainScalar = f.pyExprScalar(right, env, params, 0)
	}
}

func (f *sourceFile) recordPyChainAssignment(n, left, right *sitter.Node, env *scope, state walkState) {
	if state.body == 0 || left == nil || right == nil {
		return
	}
	fn := nearestPyFunction(n)
	if fn == nil {
		return
	}
	params := f.pyFunctionParams(fn)
	symbol, key, ok := f.pyStateTarget(left, env, fn, params)
	if !ok {
		return
	}
	body := f.ensureChainBody(state.body)
	param, hasParam := f.pyExprParamInfo(right, env, params, 0)
	if !hasParam {
		param = ""
	}
	scalar := f.pyExprScalar(right, env, params, 0)
	f.appendChainWrite(body, facts.StateWrite{
		SymbolID:    symbol,
		LiteralKey:  key,
		SourceParam: param,
		IsScalar:    scalar,
		Location:    *f.location(left),
	})
}

func (f *sourceFile) recordPyChainMethodWrite(n *sitter.Node, env *scope, state walkState) {
	if state.body == 0 || n == nil {
		return
	}
	fnNode := n.ChildByFieldName("function")
	if fnNode == nil || fnNode.Kind() != "attribute" {
		return
	}
	method := f.text(fnNode.ChildByFieldName("attribute"))
	args := n.ChildByFieldName("arguments")
	switch method {
	case "append", "add", "extend", "update", "setdefault", "insert":
	default:
		return
	}
	fn := nearestPyFunction(n)
	if fn == nil {
		return
	}
	params := f.pyFunctionParams(fn)
	obj := fnNode.ChildByFieldName("object")
	symbol, key, ok := f.pyStateTarget(obj, env, fn, params)
	if !ok {
		return
	}
	var argNodes []*sitter.Node
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" {
			argNodes = append(argNodes, arg.ChildByFieldName("value"))
		} else {
			argNodes = append(argNodes, arg)
		}
	}
	value := (*sitter.Node)(nil)
	switch method {
	case "append", "add", "extend", "update":
		if len(argNodes) > 0 {
			value = argNodes[0]
		}
	case "insert":
		if len(argNodes) > 1 {
			value = argNodes[1]
		}
	case "setdefault":
		if len(argNodes) > 0 {
			if lit, ok := f.pyLiteralKey(argNodes[0], env, 0); ok && key == "" {
				key = lit
			}
		}
		if len(argNodes) > 1 {
			value = argNodes[1]
		}
	}
	if value == nil {
		return
	}
	param, hasParam := f.pyExprParamInfo(value, env, params, 0)
	if !hasParam {
		param = ""
	}
	body := f.ensureChainBody(state.body)
	f.appendChainWrite(body, facts.StateWrite{
		SymbolID:    symbol,
		LiteralKey:  key,
		SourceParam: param,
		IsScalar:    f.pyExprScalar(value, env, params, 0),
		Location:    *f.location(n),
	})
}

func commandKindFromExecutable(executable string) string {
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

func firstCommandField(text string) string {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func (f *sourceFile) pyStringLiteralNode(n *sitter.Node, env *scope, depth int) *string {
	if n == nil || depth > 8 {
		return nil
	}
	for n.Kind() == "parenthesized_expression" {
		n = firstChild(n)
		if n == nil {
			return nil
		}
	}
	if lit := f.literal(n); lit != nil {
		return lit
	}
	if n.Kind() == "identifier" {
		if b := env.lookup(f.text(n)); b.constant != nil {
			return b.constant
		}
	}
	return nil
}

func (f *sourceFile) pyCallCommandExecutable(call *sitter.Node, env *scope) string {
	if call == nil {
		return ""
	}
	args := call.ChildByFieldName("arguments")
	var first *sitter.Node
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" {
			name := arg.ChildByFieldName("name")
			if name != nil && f.text(name) == "args" {
				first = arg.ChildByFieldName("value")
				break
			}
			continue
		}
		if first == nil {
			first = arg
		}
	}
	if first == nil {
		return ""
	}
	for first.Kind() == "parenthesized_expression" {
		first = firstChild(first)
		if first == nil {
			return ""
		}
	}
	switch first.Kind() {
	case "list", "tuple":
		elem := firstChild(first)
		if elem == nil {
			return ""
		}
		if lit := f.pyStringLiteralNode(elem, env, 0); lit != nil {
			return firstCommandField(*lit)
		}
		return ""
	case "attribute":
		if strings.HasSuffix(f.text(first), "sys.executable") {
			return "python3"
		}
		return ""
	default:
		if lit := f.pyStringLiteralNode(first, env, 0); lit != nil {
			return firstCommandField(*lit)
		}
		return ""
	}
}

func (f *sourceFile) pyCallCommandKind(call *sitter.Node, env *scope) string {
	return commandKindFromExecutable(f.pyCallCommandExecutable(call, env))
}

func (f *sourceFile) pyExprFixedTempPath(expr *sitter.Node, env *scope, depth int) bool {
	if expr == nil || depth > 16 {
		return false
	}
	for expr.Kind() == "parenthesized_expression" || expr.Kind() == "keyword_argument" {
		if expr.Kind() == "keyword_argument" {
			expr = expr.ChildByFieldName("value")
		} else {
			expr = firstChild(expr)
		}
		if expr == nil {
			return false
		}
	}
	if lit := f.literal(expr); lit != nil {
		lower := strings.ToLower(strings.TrimSpace(*lit))
		return strings.HasPrefix(lower, "/tmp") || strings.HasPrefix(lower, "/var/tmp") ||
			strings.HasPrefix(lower, `/tmp\`) || strings.HasPrefix(lower, `\temp`)
	}
	switch expr.Kind() {
	case "identifier":
		if b := env.lookup(f.text(expr)); b.constant != nil {
			lower := strings.ToLower(strings.TrimSpace(*b.constant))
			return strings.HasPrefix(lower, "/tmp") || strings.HasPrefix(lower, "/var/tmp") ||
				strings.HasPrefix(lower, `\temp`)
		}
	case "attribute":
		raw := strings.ToLower(f.text(expr))
		return raw == "tempfile.gettempdir" || raw == "tempfile.gettempprefix"
	case "call":
		callee := ""
		fn := expr.ChildByFieldName("function")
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
		case "mkstemp", "mkdtemp", "mktemp", "namedtemporaryfile", "temporaryfile",
			"temporarydirectory", "spooledtemporaryfile", "gettempdir":
			return true
		}
		for arg := range children(expr.ChildByFieldName("arguments")) {
			if f.pyExprFixedTempPath(arg, env, depth+1) {
				return true
			}
		}
	case "binary_operator", "boolean_operator", "conditional_expression", "interpolation":
		for child := range children(expr) {
			if f.pyExprFixedTempPath(child, env, depth+1) {
				return true
			}
		}
	case "string", "concatenated_string":
		for child := range children(expr) {
			if child.Kind() == "string_content" {
				lower := strings.ToLower(strings.TrimSpace(f.text(child)))
				if strings.HasPrefix(lower, "/tmp") || strings.HasPrefix(lower, "/var/tmp") ||
					strings.HasPrefix(lower, `/tmp\`) || strings.HasPrefix(lower, `\temp`) {
					return true
				}
			}
			if child.Kind() == "interpolation" && f.pyExprFixedTempPath(child, env, depth+1) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) pyCallFixedTempWritePath(call *sitter.Node, env *scope) bool {
	if call == nil {
		return false
	}
	fnNode := call.ChildByFieldName("function")
	if fnNode == nil {
		return false
	}
	callee := f.calleeName(fnNode, env, 0)
	if callee == "" {
		callee = f.text(fnNode)
	}
	lower := strings.ToLower(callee)
	last := lower
	if i := strings.LastIndexByte(last, '.'); i >= 0 {
		last = last[i+1:]
	}
	if openKind := f.pyOpenCallKind(callee); openKind == "function" || openKind == "path_method" {
		return f.pyExprFixedTempPath(f.pyOpenPathArg(call, fnNode, openKind, env), env, 0)
	}
	if arg := f.pyWritePathArg(call, env, last); arg != nil && f.pyExprFixedTempPath(arg, env, 0) {
		return true
	}
	return f.pyExprFixedTempPath(f.pyCallPathArg(call, env, 0, "file", "path", "dst", "dest", "filename"), env, 0)
}

func (f *sourceFile) pyWritePathTainted(expr *sitter.Node, env *scope, params pyFunctionParams, depth int) bool {
	if expr == nil || depth > 32 {
		return false
	}
	for expr.Kind() == "parenthesized_expression" {
		expr = firstChild(expr)
		if expr == nil {
			return false
		}
	}
	if f.pyExprFixedTempPath(expr, env, 0) {
		return false
	}
	switch expr.Kind() {
	case "identifier":
		name := f.text(expr)
		if name == "" || name == params.receiver || name == "self" || name == "cls" {
			return false
		}
		if params.names[name] {
			return true
		}
		if b := env.lookup(name); b.chainParam != "" && params.names[b.chainParam] {
			return true
		}
		return false
	case "subscript":
		base := expr.ChildByFieldName("value")
		for base != nil && base.Kind() == "parenthesized_expression" {
			base = firstChild(base)
		}
		if base != nil && base.Kind() == "identifier" {
			name := f.text(base)
			if params.names[name] && name != params.receiver {
				return true
			}
		}
		return f.pyWritePathTainted(base, env, params, depth+1)
	case "call":
		for arg := range children(expr.ChildByFieldName("arguments")) {
			if arg.Kind() == "keyword_argument" {
				arg = arg.ChildByFieldName("value")
			}
			if f.pyWritePathTainted(arg, env, params, depth+1) {
				return true
			}
		}
		return false
	case "binary_operator", "boolean_operator", "conditional_expression":
		for child := range children(expr) {
			if f.pyWritePathTainted(child, env, params, depth+1) {
				return true
			}
		}
	case "interpolation":
		if inner := firstChild(expr); inner != nil {
			return f.pyWritePathTainted(inner, env, params, depth+1)
		}
	case "string", "concatenated_string":
		for child := range children(expr) {
			if child.Kind() == "interpolation" && f.pyWritePathTainted(child, env, params, depth+1) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) pyCallPathArg(call *sitter.Node, env *scope, positional int, keywords ...string) *sitter.Node {
	_ = env
	args := call.ChildByFieldName("arguments")
	index := 0
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" {
			name := arg.ChildByFieldName("name")
			if name != nil {
				for _, keyword := range keywords {
					if f.text(name) == keyword {
						return arg.ChildByFieldName("value")
					}
				}
			}
			continue
		}
		if index == positional {
			return arg
		}
		index++
	}
	return nil
}

func (f *sourceFile) pyOpenPathArg(call, fnNode *sitter.Node, openKind string, env *scope) *sitter.Node {
	if openKind == "path_method" && fnNode != nil && fnNode.Kind() == "attribute" {
		return fnNode.ChildByFieldName("object")
	}
	return f.pyWritePathArg(call, env, "open")
}

func (f *sourceFile) pyWritePathArg(call *sitter.Node, env *scope, method string) *sitter.Node {
	method = strings.ReplaceAll(strings.ToLower(method), "_", "")
	switch method {
	case "writetext", "writebytes", "touch", "writelines":
		fn := call.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" {
			return fn.ChildByFieldName("object")
		}
		return nil
	case "copy", "copyfile", "copy2", "copytree", "move", "rename", "replace":
		return f.pyCallPathArg(call, env, 1, "dst", "dest")
	default:
		return f.pyCallPathArg(call, env, 0, "file", "path", "filename", "name")
	}
}

func (f *sourceFile) pyOpenCallKind(callee string) string {
	lower := strings.ToLower(callee)
	switch lower {
	case "open", "builtins.open", "io.open", "aiofiles.open", "codecs.open",
		"gzip.open", "bz2.open", "lzma.open", "tarfile.open":
		return "function"
	case "os.open":
		return "os"
	case "pathlib.path.open":
		return "path_method"
	}
	return ""
}

func (f *sourceFile) pyCallOpenMode(call *sitter.Node, env *scope, kind string) (write bool, modeKnown bool) {
	args := call.ChildByFieldName("arguments")
	modeArg := (*sitter.Node)(nil)
	modePos := 2
	if kind == "path_method" {
		modePos = 1
	}
	positional := 0
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" {
			if f.text(arg.ChildByFieldName("name")) == "mode" {
				modeArg = arg.ChildByFieldName("value")
				break
			}
			continue
		}
		positional++
		if positional == modePos {
			modeArg = arg
			break
		}
	}
	if modeArg == nil {
		return false, true
	}
	mode := ""
	if lit := f.literal(modeArg); lit != nil {
		mode = *lit
	} else if modeArg.Kind() == "identifier" {
		if b := env.lookup(f.text(modeArg)); b.constant != nil {
			mode = *b.constant
		}
	}
	if mode == "" {
		return false, false
	}
	return strings.ContainsAny(mode, "wax+"), true
}

type pyCallSummary struct {
	rules        []string
	writesFile   bool
	executesKind string
	readsPrivate bool
	ingests      bool
	egress       bool
}

func (f *sourceFile) pyDynamicImportIsWorkspace(call *sitter.Node, env *scope) bool {
	arg := f.pyCallPathArg(call, env, 0, "name", "path", "module")
	if arg == nil {
		return false
	}
	if lit := f.pyStringLiteralNode(arg, env, 0); lit != nil {
		trimmed := strings.TrimSpace(*lit)
		return strings.HasPrefix(trimmed, ".") || strings.HasPrefix(trimmed, "/") ||
			strings.HasPrefix(trimmed, `\`) || strings.Contains(trimmed, "/")
	}
	return true
}

func (f *sourceFile) pyClassifyCall(call *sitter.Node, env *scope, params pyFunctionParams) pyCallSummary {
	var out pyCallSummary
	if call == nil {
		return out
	}
	fnNode := call.ChildByFieldName("function")
	if fnNode == nil {
		return out
	}
	callee := f.calleeName(fnNode, env, 0)
	if callee == "" {
		callee = f.text(fnNode)
	}
	lower := strings.ToLower(callee)
	last := lower
	if i := strings.LastIndexByte(last, '.'); i >= 0 {
		last = last[i+1:]
	}
	addRule := func(rule string) {
		if rule != "" && !slices.Contains(out.rules, rule) {
			out.rules = append(out.rules, rule)
		}
	}
	args := call.ChildByFieldName("arguments")
	openKind := f.pyOpenCallKind(callee)
	switch {
	case openKind == "os":
		// os.open flags are numeric; conservatively treat as read/write capable.
		out.readsPrivate = true
		addRule("fs-read")
	case openKind == "function" || openKind == "path_method":
		write, _ := f.pyCallOpenMode(call, env, openKind)
		if write {
			addRule("fs-write-taint")
			if f.pyWritePathTainted(f.pyOpenPathArg(call, fnNode, openKind, env), env, params, 0) {
				out.writesFile = true
			}
		} else {
			out.readsPrivate = true
			addRule("fs-read")
		}
	case last == "write_text" || last == "write_bytes" || last == "touch" || last == "writelines":
		addRule("fs-write-taint")
		if f.pyWritePathTainted(f.pyWritePathArg(call, env, last), env, params, 0) {
			out.writesFile = true
		}
	case last == "read_text" || last == "read_bytes" || last == "read" || last == "readline" || last == "readlines":
		out.readsPrivate = true
		addRule("fs-read")
	case lower == "os.listdir" || lower == "os.scandir" || lower == "os.walk" ||
		lower == "glob.glob" || lower == "glob.iglob" || last == "glob" || last == "rglob" ||
		last == "exists" || last == "isfile" || last == "isdir" || last == "stat":
		out.readsPrivate = true
		addRule("fs-read")
	case lower == "shutil.copy" || lower == "shutil.copyfile" || lower == "shutil.copy2" ||
		lower == "shutil.copytree" || lower == "shutil.move" ||
		lower == "os.rename" || lower == "os.replace":
		addRule("fs-write-taint")
		if f.pyWritePathTainted(f.pyWritePathArg(call, env, last), env, params, 0) {
			out.writesFile = true
		}
	case lower == "os.remove" || lower == "os.unlink" || lower == "os.rmdir" ||
		lower == "shutil.rmtree" || lower == "os.removedirs":
		addRule("fs-delete-taint")
	case callee == "eval" || callee == "exec":
		addRule("cmd-eval")
		if callee == "exec" {
			if strings.Contains(f.text(args), "open(") || f.pyCallContainsFunc(args, "open") {
				out.executesKind = "dynamic_import"
			}
		}
	case lower == "subprocess.run" || lower == "subprocess.popen" || lower == "subprocess.call" ||
		lower == "subprocess.check_call" || lower == "subprocess.check_output" ||
		lower == "os.system" || lower == "os.popen" || lower == "pty.spawn" ||
		strings.HasPrefix(lower, "subprocess.") || strings.HasPrefix(lower, "asyncio.create_subprocess_") ||
		strings.HasPrefix(lower, "os.exec") || strings.HasPrefix(lower, "os.spawn"):
		addRule("cmd-exec")
		if kind := f.pyCallCommandKind(call, env); kind != "" {
			out.executesKind = kind
		}
	case lower == "importlib.import_module" || lower == "__import__" ||
		lower == "runpy.run_path" || lower == "runpy.run_module" || lower == "imp.load_source":
		addRule("cmd-eval")
		if f.pyDynamicImportIsWorkspace(call, env) {
			out.executesKind = "dynamic_import"
		}
	case strings.HasPrefix(lower, "requests.") || strings.HasPrefix(lower, "httpx.") ||
		strings.HasPrefix(lower, "urllib.request.") || lower == "urllib.urlopen" ||
		strings.HasPrefix(lower, "urllib3.") || strings.HasPrefix(lower, "aiohttp.") ||
		strings.HasPrefix(lower, "http.client.") || strings.HasPrefix(lower, "websockets.") ||
		strings.HasPrefix(lower, "socket.") || strings.HasPrefix(lower, "smtplib."):
		addRule("ssrf-url")
		out.ingests = true
		out.egress = true
		if lower == "smtplib.smtp" || strings.HasPrefix(lower, "smtplib.") {
			out.ingests = false
		}
	case lower == "os.getenv" || lower == "os.environ.get" || lower == "os.environ.setdefault" ||
		strings.HasPrefix(lower, "dotenv."):
		out.readsPrivate = true
	case callee == "input" || lower == "sys.stdin.read" || lower == "sys.stdin.readline":
		out.ingests = true
	case lower == "sqlite3.connect" || strings.HasPrefix(lower, "psycopg2.") ||
		strings.HasPrefix(lower, "pymysql.") || strings.HasPrefix(lower, "sqlalchemy."):
		out.readsPrivate = true
	case last == "execute" || last == "executemany" || last == "executescript" || last == "query" || last == "raw":
		out.readsPrivate = true
		addRule("sql-query")
	}
	if last == "execute" || last == "executemany" || last == "executescript" {
		out.readsPrivate = true
		addRule("sql-query")
	}
	return out
}

func (f *sourceFile) pyCallContainsFunc(n *sitter.Node, name string) bool {
	if n == nil {
		return false
	}
	stack := []*sitter.Node{n}
	visited := 0
	for len(stack) > 0 {
		if visited >= maxPyCallSearchNodes {
			return false
		}
		visited++
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur == nil {
			continue
		}
		if cur.Kind() == "call" {
			if fn := cur.ChildByFieldName("function"); fn != nil && f.text(fn) == name {
				return true
			}
		}
		for child := range children(cur) {
			if child == nil {
				continue
			}
			if len(stack) >= maxPyCallSearchNodes {
				return false
			}
			stack = append(stack, child)
		}
	}
	return false
}

func isChainReadSinkRule(rule string) bool {
	switch rule {
	case "fs-read", "fs-write-taint", "fs-delete-taint", "fs-weak-guard",
		"cmd-exec", "cmd-arg-exec", "cmd-powershell-exec", "cmd-eval",
		"ssrf-url", "ssrf-redirect-bypass", "sql-query":
		return true
	default:
		return false
	}
}

func (f *sourceFile) recordPyChainCall(n *sitter.Node, env *scope, state walkState) {
	if state.body == 0 || n == nil {
		return
	}
	fn := nearestPyFunction(n)
	if fn == nil {
		return
	}
	params := f.pyFunctionParams(fn)
	body := f.ensureChainBody(state.body)
	fnNode := n.ChildByFieldName("function")
	callee := ""
	if fnNode != nil {
		callee = f.calleeName(fnNode, env, 0)
		if callee == "" {
			callee = f.text(fnNode)
		}
	}
	info := f.pyClassifyCall(n, env, params)

	// Method-call writes (STATE.append(param), self.cache.setdefault("k", param)).
	f.recordPyChainMethodWrite(n, env, state)

	// Incorporate attributed Opengrep sink rules and capabilities.
	var rules []string
	for _, hit := range f.callSinks[n.Id()] {
		rule := hit.match.RuleID
		if rule == "fs-write-taint" && !f.pyCallFixedTempWritePath(n, env) {
			info.writesFile = true
		}
		if rule == "fs-read" {
			info.readsPrivate = true
		}
		if strings.HasPrefix(rule, "cmd-") {
			if info.executesKind == "" {
				info.executesKind = f.pyCallCommandKind(n, env)
			}
		}
		if rule == "sql-query" || strings.HasPrefix(rule, "env-") {
			info.readsPrivate = true
		}
		if strings.HasPrefix(rule, "ssrf-") {
			info.ingests = true
			info.egress = true
		}
		if isChainReadSinkRule(rule) && !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}
	for _, rule := range info.rules {
		if isChainReadSinkRule(rule) && !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}

	callLoc := *f.location(n)
	f.appendPyChainCapEvent(body, callLoc, facts.ToolCapabilitySummary{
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
	// Inspect call arguments and receiver expressions for state reads.
	var refs []chainStateRef
	for child := range children(n.ChildByFieldName("arguments")) {
		if child.Kind() == "keyword_argument" {
			child = child.ChildByFieldName("value")
		}
		for _, ref := range f.pyExprStateRefs(child, env, fn, params, 0) {
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
	}
	if fnNode != nil && fnNode.Kind() == "attribute" {
		obj := fnNode.ChildByFieldName("object")
		for _, ref := range f.pyExprStateRefs(obj, env, fn, params, 0) {
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
	}
	if len(refs) == 0 {
		return
	}
	sinkCallee := callee
	if sinkCallee == "" && len(rules) > 0 {
		sinkCallee = rules[0]
	}
	for _, ref := range refs {
		for _, rule := range rules {
			f.appendChainRead(body, facts.StateReadToSink{
				SymbolID:   ref.symbolID,
				LiteralKey: ref.literalKey,
				SinkRuleID: rule,
				SinkCallee: sinkCallee,
				Location:   callLoc,
			})
		}
	}
}

func (f *sourceFile) recordPyChainAttribute(n *sitter.Node, env *scope, state walkState) {
	if state.body == 0 || n == nil {
		return
	}
	obj := n.ChildByFieldName("object")
	attr := f.text(n.ChildByFieldName("attribute"))
	if obj == nil || obj.Kind() != "identifier" || attr != "environ" {
		return
	}
	if f.text(obj) != "os" && env.resolve(f.text(obj)) != "os" {
		return
	}
	// Skip assignment targets; reads of os.environ[*] qualify as private data.
	cur := n
	target := false
	for depth := 0; cur != nil && depth < 4; depth++ {
		parent := cur.Parent()
		if parent == nil {
			break
		}
		if parent.Kind() == "subscript" && parent.ChildByFieldName("value") != nil &&
			parent.ChildByFieldName("value").Id() == cur.Id() {
			cur = parent
			continue
		}
		if parent.Kind() == "assignment" && parent.ChildByFieldName("left") != nil &&
			parent.ChildByFieldName("left").Id() == cur.Id() {
			target = true
		}
		break
	}
	if target {
		return
	}
	f.appendPyChainCapEvent(f.ensureChainBody(state.body), *f.location(n), facts.ToolCapabilitySummary{ReadsPrivateData: true})
}

func pySchemaScalarType(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "boolean", "bool", "integer", "int", "number", "float":
		return true
	}
	return false
}

func (f *moduleSummary) emitChainFacts(result *Result, t *registration) {
	if result == nil || t == nil {
		return
	}
	caps := facts.ToolCapabilitySummary{ToolID: t.ToolID}
	var writes []facts.StateWrite
	var reads []facts.StateReadToSink
	paramScalar := make(map[string]bool, len(t.Parameters))
	for _, p := range t.Parameters {
		if pySchemaScalarType(p.DeclaredType) {
			paramScalar[p.Name] = true
		}
	}
	if t.body.chain != nil {
		for _, event := range t.body.chain.capEvents {
			if t.branch != nil && !facts.Encloses(*t.branch, event.Location) {
				continue
			}
			mergeChainCaps(&caps, event.Caps)
		}
		for _, w := range t.body.chain.writes {
			if t.branch != nil && !facts.Encloses(*t.branch, w.Location) {
				continue
			}
			if len(writes) >= maxChainStateEntries {
				break
			}
			w.ToolID = t.ToolID
			if w.SourceParam != "" && paramScalar[w.SourceParam] {
				w.IsScalar = true
			}
			writes = append(writes, w)
		}
		for _, r := range t.body.chain.reads {
			if t.branch != nil && !facts.Encloses(*t.branch, r.Location) {
				continue
			}
			if len(reads) >= maxChainStateEntries {
				break
			}
			r.ToolID = t.ToolID
			reads = append(reads, r)
		}
	}
	result.StateWrites = append(result.StateWrites, writes...)
	result.StateReadsToSink = append(result.StateReadsToSink, reads...)
	result.ToolCapabilities = append(result.ToolCapabilities, caps)
}

func sortPyChainFacts(result *Result) {
	if result == nil {
		return
	}
	facts.SortChainFacts(&result.StateWrites, &result.StateReadsToSink, &result.ToolCapabilities)
}
