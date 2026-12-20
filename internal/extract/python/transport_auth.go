package python

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

func unwrapPythonParens(n *sitter.Node) *sitter.Node {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = firstChild(n)
	}
	return n
}

// isMCPPathCoverageExpr reports whether expr conditions a middleware guard on
// the default MCP endpoint path. Path comparisons are structural and
// segment-aware across the mounted prefix boundary.
func (f *sourceFile) isMCPPathCoverageExpr(n *sitter.Node, env *scope) bool {
	n = unwrapPythonParens(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "attribute" || f.text(fn.ChildByFieldName("attribute")) != "startswith" {
			return false
		}
		if !f.isRequestPathExpr(fn.ChildByFieldName("object"), env) {
			return false
		}
		args := n.ChildByFieldName("arguments")
		if args == nil {
			return false
		}
		count := 0
		var prefix *string
		for arg := range children(args) {
			if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
				return false
			}
			count++
			if count > 1 {
				return false
			}
			prefix = f.literal(arg)
		}
		if count != 1 || prefix == nil || *prefix == "" {
			return false
		}
		// Match Python string startswith semantics for the /mcp endpoint.
		_, ok := strings.CutPrefix("/mcp", *prefix)
		return ok
	case "comparison_operator":
		op, left, right := n.ChildByFieldName("operators"), firstChild(n), nthChild(n, 1)
		if op == nil || left == nil || right == nil || nthChild(n, 2) != nil || op.Kind() != "==" {
			return false
		}
		if f.isRequestPathExpr(left, env) {
			lit := f.literal(right)
			return lit != nil && *lit == "/mcp"
		}
		if f.isRequestPathExpr(right, env) {
			lit := f.literal(left)
			return lit != nil && *lit == "/mcp"
		}
	}
	return false
}

func (f *sourceFile) classMethodNamed(classNode *sitter.Node, name string) *sitter.Node {
	if classNode == nil {
		return nil
	}
	for method := range children(classNode.ChildByFieldName("body")) {
		if method.Kind() == "decorated_definition" {
			method = method.ChildByFieldName("definition")
		}
		if method != nil && method.Kind() == "function_definition" && f.text(method.ChildByFieldName("name")) == name {
			return method
		}
	}
	return nil
}

func (f *sourceFile) pyFunctionParamNames(fn *sitter.Node) []string {
	if fn == nil {
		return nil
	}
	var names []string
	for param := range children(fn.ChildByFieldName("parameters")) {
		if param.Kind() == "positional_separator" || param.Kind() == "keyword_separator" {
			continue
		}
		if name := parameterName(param); name != nil {
			names = append(names, f.text(name))
		}
	}
	return names
}

type pyASGILocals struct {
	headerMaps   map[string]bool
	headerValues map[string]bool
	secretVars   map[string]bool
}

func newPyASGILocals() *pyASGILocals {
	return &pyASGILocals{
		headerMaps:   make(map[string]bool),
		headerValues: make(map[string]bool),
		secretVars:   make(map[string]bool),
	}
}

func (l *pyASGILocals) clone() *pyASGILocals {
	if l == nil {
		return newPyASGILocals()
	}
	out := newPyASGILocals()
	for k, v := range l.headerMaps {
		out.headerMaps[k] = v
	}
	for k, v := range l.headerValues {
		out.headerValues[k] = v
	}
	for k, v := range l.secretVars {
		out.secretVars[k] = v
	}
	return out
}

func (f *sourceFile) isScopeHeadersExpr(n *sitter.Node, scopeParam string) bool {
	n = unwrapPythonParens(n)
	if n == nil || scopeParam == "" {
		return false
	}
	switch n.Kind() {
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "attribute" || f.text(fn.ChildByFieldName("attribute")) != "get" {
			return false
		}
		obj := fn.ChildByFieldName("object")
		if obj == nil || obj.Kind() != "identifier" || f.text(obj) != scopeParam {
			return false
		}
		first := firstChild(n.ChildByFieldName("arguments"))
		if first == nil || first.Kind() == "keyword_argument" {
			return false
		}
		lit := f.literal(first)
		return lit != nil && *lit == "headers"
	case "subscript":
		val := n.ChildByFieldName("value")
		if val == nil || val.Kind() != "identifier" || f.text(val) != scopeParam {
			return false
		}
		lit := f.literal(n.ChildByFieldName("subscript"))
		return lit != nil && *lit == "headers"
	}
	return false
}

func (f *sourceFile) isScopeHeaderMapExpr(n *sitter.Node, scopeParam string) bool {
	n = unwrapPythonParens(n)
	if n == nil {
		return false
	}
	if f.isScopeHeadersExpr(n, scopeParam) {
		return true
	}
	if n.Kind() == "call" {
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "identifier" && f.text(fn) == "dict" {
			args := n.ChildByFieldName("arguments")
			only := firstChild(args)
			if only != nil && nthChild(args, 1) == nil && only.Kind() != "keyword_argument" {
				return f.isScopeHeadersExpr(only, scopeParam)
			}
		}
	}
	return false
}

func (f *sourceFile) isScopeHeaderValueExpr(n *sitter.Node, scopeParam string, locals *pyASGILocals) bool {
	n = unwrapPythonParens(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "identifier":
		return locals != nil && locals.headerValues[f.text(n)]
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "attribute" {
			return false
		}
		attr := f.text(fn.ChildByFieldName("attribute"))
		obj := fn.ChildByFieldName("object")
		switch attr {
		case "decode", "strip", "rstrip", "lstrip", "lower", "upper":
			return f.isScopeHeaderValueExpr(obj, scopeParam, locals)
		case "get":
			if obj == nil {
				return false
			}
			isMap := f.isScopeHeadersExpr(obj, scopeParam)
			if !isMap && obj.Kind() == "identifier" && locals != nil {
				isMap = locals.headerMaps[f.text(obj)]
			}
			if !isMap {
				return false
			}
			args := n.ChildByFieldName("arguments")
			key := firstChild(args)
			if key == nil || key.Kind() == "keyword_argument" || key.Kind() == "dictionary_splat" || key.Kind() == "list_splat" {
				return false
			}
			// The key is a literal bytes/str header name.
			switch key.Kind() {
			case "string", "concatenated_string":
				return true
			}
		}
	case "subscript":
		val := n.ChildByFieldName("value")
		if val == nil {
			return false
		}
		isMap := f.isScopeHeadersExpr(val, scopeParam)
		if !isMap && val.Kind() == "identifier" && locals != nil {
			isMap = locals.headerMaps[f.text(val)]
		}
		if !isMap {
			return false
		}
		key := n.ChildByFieldName("subscript")
		return key != nil && (key.Kind() == "string" || key.Kind() == "concatenated_string")
	}
	return false
}

func (f *sourceFile) isASGISecretExpr(n *sitter.Node, locals *pyASGILocals, receiver, appField string, selfFields map[string]bool, env *scope) bool {
	n = unwrapPythonParens(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "identifier":
		return locals != nil && locals.secretVars[f.text(n)]
	case "attribute":
		obj := n.ChildByFieldName("object")
		field := f.text(n.ChildByFieldName("attribute"))
		return obj != nil && obj.Kind() == "identifier" && f.text(obj) == receiver &&
			field != "" && field != appField && selfFields[field]
	case "call", "subscript":
		return f.isEnvReadExpr(n, env)
	}
	return false
}

func (f *sourceFile) isASGIHeaderCredentialExpr(n *sitter.Node, locals *pyASGILocals, scopeParam string) bool {
	n = unwrapPythonParens(n)
	if n == nil {
		return false
	}
	if n.Kind() == "identifier" {
		return locals != nil && locals.headerValues[f.text(n)]
	}
	return f.isScopeHeaderValueExpr(n, scopeParam, locals)
}

func (f *sourceFile) updatePyASGILocal(assign *sitter.Node, locals *pyASGILocals, scopeParam, receiver, appField string, selfFields map[string]bool, env *scope) {
	if assign == nil || assign.Kind() != "assignment" {
		return
	}
	left, right := assign.ChildByFieldName("left"), assign.ChildByFieldName("right")
	if left == nil || left.Kind() != "identifier" || right == nil {
		return
	}
	name := f.text(left)
	delete(locals.headerMaps, name)
	delete(locals.headerValues, name)
	delete(locals.secretVars, name)
	switch {
	case f.isScopeHeaderMapExpr(right, scopeParam):
		locals.headerMaps[name] = true
	case f.isScopeHeaderValueExpr(right, scopeParam, locals):
		locals.headerValues[name] = true
	case f.isASGISecretExpr(right, locals, receiver, appField, selfFields, env):
		locals.secretVars[name] = true
	}
}

func (f *sourceFile) isASGIHTTPTypeCond(n *sitter.Node, scopeParam string) bool {
	n = unwrapPythonParens(n)
	if n == nil || n.Kind() != "comparison_operator" {
		return false
	}
	op, left, right := n.ChildByFieldName("operators"), firstChild(n), nthChild(n, 1)
	if op == nil || left == nil || right == nil || nthChild(n, 2) != nil || op.Kind() != "==" {
		return false
	}
	isType := func(e *sitter.Node) bool {
		e = unwrapPythonParens(e)
		if e == nil {
			return false
		}
		switch e.Kind() {
		case "subscript":
			val := e.ChildByFieldName("value")
			if val == nil || val.Kind() != "identifier" || f.text(val) != scopeParam {
				return false
			}
			lit := f.literal(e.ChildByFieldName("subscript"))
			return lit != nil && *lit == "type"
		case "call":
			fn := e.ChildByFieldName("function")
			if fn == nil || fn.Kind() != "attribute" || f.text(fn.ChildByFieldName("attribute")) != "get" {
				return false
			}
			obj := fn.ChildByFieldName("object")
			if obj == nil || obj.Kind() != "identifier" || f.text(obj) != scopeParam {
				return false
			}
			first := firstChild(e.ChildByFieldName("arguments"))
			if first == nil || first.Kind() == "keyword_argument" {
				return false
			}
			lit := f.literal(first)
			return lit != nil && *lit == "type"
		}
		return false
	}
	isHTTP := func(e *sitter.Node) bool {
		lit := f.literal(e)
		return lit != nil && *lit == "http"
	}
	return (isType(left) && isHTTP(right)) || (isType(right) && isHTTP(left))
}

func flattenPythonOr(f *sourceFile, n *sitter.Node) []*sitter.Node {
	n = unwrapPythonParens(n)
	if n == nil {
		return nil
	}
	if n.Kind() == "boolean_operator" {
		op := n.ChildByFieldName("operator")
		if op != nil && op.Kind() == "or" {
			var out []*sitter.Node
			out = append(out, flattenPythonOr(f, n.ChildByFieldName("left"))...)
			out = append(out, flattenPythonOr(f, n.ChildByFieldName("right"))...)
			return out
		}
	}
	return []*sitter.Node{n}
}

func (f *sourceFile) isASGICompareDigestCall(call *sitter.Node, locals *pyASGILocals, scopeParam, receiver, appField string, selfFields map[string]bool, env *scope) bool {
	if call == nil || call.Kind() != "call" || call.EndByte()-call.StartByte() > 2048 {
		return false
	}
	fn := call.ChildByFieldName("function")
	if fn == nil || fn.EndByte()-fn.StartByte() > 256 {
		return false
	}
	resolved := env.resolve(f.text(fn))
	if resolved != "secrets.compare_digest" && resolved != "hmac.compare_digest" {
		return false
	}
	args := call.ChildByFieldName("arguments")
	a0, a1 := nthChild(args, 0), nthChild(args, 1)
	if a0 == nil || a1 == nil || nthChild(args, 2) != nil {
		return false
	}
	for _, a := range []*sitter.Node{a0, a1} {
		if a.Kind() == "keyword_argument" || a.Kind() == "list_splat" || a.Kind() == "dictionary_splat" {
			return false
		}
	}
	if f.text(a0) == f.text(a1) {
		return false
	}
	headerAndSecret := func(header, secret *sitter.Node) bool {
		if !f.isASGIHeaderCredentialExpr(header, locals, scopeParam) ||
			!f.isASGISecretExpr(secret, locals, receiver, appField, selfFields, env) {
			return false
		}
		return !f.isAbsentAuthLiteral(secret) && f.text(header) != f.text(secret)
	}
	return (headerAndSecret(a0, a1) || headerAndSecret(a1, a0))
}

func (f *sourceFile) isASGIAuthRejectCondition(cond *sitter.Node, locals *pyASGILocals, scopeParam, receiver, appField string, selfFields map[string]bool, env *scope) bool {
	emptySecret, invalidCredential := false, false
	for _, branch := range flattenPythonOr(f, cond) {
		branch = unwrapPythonParens(branch)
		if branch == nil {
			return false
		}
		if branch.Kind() == "not_operator" {
			arg := branch.ChildByFieldName("argument")
			if arg == nil {
				arg = firstChild(branch)
			}
			arg = unwrapPythonParens(arg)
			if arg == nil {
				return false
			}
			switch arg.Kind() {
			case "call":
				if f.isASGICompareDigestCall(arg, locals, scopeParam, receiver, appField, selfFields, env) {
					invalidCredential = true
				}
			case "comparison_operator":
				op, left, right := arg.ChildByFieldName("operators"), firstChild(arg), nthChild(arg, 1)
				if op != nil && left != nil && right != nil && nthChild(arg, 2) == nil && op.Kind() == "==" &&
					((f.isASGIHeaderCredentialExpr(left, locals, scopeParam) && f.isASGISecretExpr(right, locals, receiver, appField, selfFields, env)) ||
						(f.isASGIHeaderCredentialExpr(right, locals, scopeParam) && f.isASGISecretExpr(left, locals, receiver, appField, selfFields, env))) {
					invalidCredential = true
				}
			default:
				if f.isASGISecretExpr(arg, locals, receiver, appField, selfFields, env) {
					emptySecret = true
				}
			}
			continue
		}
		if branch.Kind() == "comparison_operator" {
			op, left, right := branch.ChildByFieldName("operators"), firstChild(branch), nthChild(branch, 1)
			if op == nil || left == nil || right == nil || nthChild(branch, 2) != nil {
				continue
			}
			headerSecret := func(a, b *sitter.Node) bool {
				return f.isASGIHeaderCredentialExpr(a, locals, scopeParam) &&
					f.isASGISecretExpr(b, locals, receiver, appField, selfFields, env) &&
					!f.isAbsentAuthLiteral(b) && f.text(a) != f.text(b)
			}
			switch op.Kind() {
			case "!=":
				if headerSecret(left, right) || headerSecret(right, left) {
					invalidCredential = true
				}
			case "==":
				secretEmpty := func(sec, litExpr *sitter.Node) bool {
					return f.isASGISecretExpr(sec, locals, receiver, appField, selfFields, env) && f.isAbsentAuthLiteral(litExpr)
				}
				if secretEmpty(left, right) || secretEmpty(right, left) {
					emptySecret = true
				}
			}
		}
	}
	return emptySecret && invalidCredential
}

func (f *sourceFile) asgiDictStatus(msg *sitter.Node, env *scope) (*sitter.Node, bool) {
	if msg == nil || msg.Kind() != "dictionary" {
		return nil, false
	}
	for pair := range children(msg) {
		if pair.Kind() != "pair" {
			continue
		}
		key := f.literal(pair.ChildByFieldName("key"))
		if key != nil && *key == "status" {
			return pair.ChildByFieldName("value"), true
		}
	}
	return nil, false
}

func (f *sourceFile) asgiRejectsWithSend(block *sitter.Node, sendParam string, env *scope) bool {
	if block == nil {
		return false
	}
	sawReject := false
	steps := 0
	for stmt := range children(block) {
		steps++
		if steps > 8 {
			return false
		}
		switch stmt.Kind() {
		case "expression_statement":
			inner := firstChild(stmt)
			if inner == nil {
				return false
			}
			if inner.Kind() == "await" {
				inner = firstChild(inner)
			}
			if inner == nil || inner.Kind() != "call" {
				return false
			}
			fn := inner.ChildByFieldName("function")
			if fn == nil || fn.Kind() != "identifier" || f.text(fn) != sendParam {
				return false
			}
			args := inner.ChildByFieldName("arguments")
			msg := firstChild(args)
			if msg != nil && msg.Kind() == "keyword_argument" {
				msg = msg.ChildByFieldName("value")
			}
			if msg == nil || msg.Kind() != "dictionary" {
				return false
			}
			if status, hasStatus := f.asgiDictStatus(msg, env); hasStatus {
				if status == nil || !f.isAuthRejectStatus(status, env) {
					return false
				}
				sawReject = true
			}
		case "return_statement":
			return firstChild(stmt) == nil && sawReject
		default:
			return false
		}
	}
	return false
}

func (f *sourceFile) findASGIAuthGuard(block *sitter.Node, locals *pyASGILocals, scopeParam, receiver, appField, sendParam string, selfFields map[string]bool, env *scope, depth int) *sitter.Node {
	if block == nil || depth > maxDepth {
		return nil
	}
	for stmt := range children(block) {
		switch stmt.Kind() {
		case "expression_statement":
			if inner := firstChild(stmt); inner != nil && inner.Kind() == "assignment" {
				f.updatePyASGILocal(inner, locals, scopeParam, receiver, appField, selfFields, env)
			}
		case "if_statement":
			cond := stmt.ChildByFieldName("condition")
			if f.isASGIHTTPTypeCond(cond, scopeParam) && stmt.ChildByFieldName("alternative") == nil {
				if guard := f.findASGIAuthGuard(stmt.ChildByFieldName("consequence"), locals.clone(), scopeParam, receiver, appField, sendParam, selfFields, env, depth+1); guard != nil {
					return guard
				}
				continue
			}
			if f.isASGIAuthRejectCondition(cond, locals, scopeParam, receiver, appField, selfFields, env) {
				return stmt
			}
		}
	}
	return nil
}

func (f *sourceFile) asgiForwardingCalls(body *sitter.Node, receiver, appField, scopeParam, receiveParam, sendParam string) []int {
	var starts []int
	f.fallbackWalk(body, func(n *sitter.Node) {
		if n == nil || n.Kind() != "call" {
			return
		}
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "attribute" {
			return
		}
		obj := fn.ChildByFieldName("object")
		if obj == nil || obj.Kind() != "identifier" || f.text(obj) != receiver || f.text(fn.ChildByFieldName("attribute")) != appField {
			return
		}
		args := n.ChildByFieldName("arguments")
		if firstChild(args) == nil || nthChild(args, 3) != nil {
			return
		}
		want := []string{scopeParam, receiveParam, sendParam}
		ok := true
		for i, name := range want {
			arg := nthChild(args, i)
			if arg == nil || arg.Kind() != "identifier" || f.text(arg) != name {
				ok = false
				break
			}
		}
		if ok {
			starts = append(starts, int(n.StartByte()))
		}
	})
	return starts
}

// provenASGIAuthMiddleware structurally verifies a raw ASGI callable class
// whose __call__ rejects unauthorized HTTP requests before forwarding.
func (f *sourceFile) provenASGIAuthMiddleware(classNode *sitter.Node, env *scope) uintptr {
	init := f.classMethodNamed(classNode, "__init__")
	call := f.classMethodNamed(classNode, "__call__")
	if init == nil || call == nil {
		return 0
	}
	if !strings.HasPrefix(strings.TrimSpace(f.text(call)), "async") {
		return 0
	}
	initParams := f.pyFunctionParamNames(init)
	if len(initParams) < 2 {
		return 0
	}
	initReceiver, appParam := initParams[0], initParams[1]
	appField := ""
	selfFields := make(map[string]bool)
	for stmt := range children(init.ChildByFieldName("body")) {
		if stmt.Kind() != "expression_statement" {
			continue
		}
		expr := firstChild(stmt)
		if expr == nil || expr.Kind() != "assignment" {
			continue
		}
		left, right := expr.ChildByFieldName("left"), expr.ChildByFieldName("right")
		if left == nil || right == nil || left.Kind() != "attribute" {
			continue
		}
		obj := left.ChildByFieldName("object")
		if obj == nil || obj.Kind() != "identifier" || f.text(obj) != initReceiver {
			continue
		}
		field := f.text(left.ChildByFieldName("attribute"))
		if field == "" {
			continue
		}
		selfFields[field] = true
		if right.Kind() == "identifier" && f.text(right) == appParam {
			appField = field
		}
	}
	if appField == "" {
		return 0
	}
	callParams := f.pyFunctionParamNames(call)
	if len(callParams) < 4 {
		return 0
	}
	callReceiver, scopeParam, receiveParam, sendParam := callParams[0], callParams[1], callParams[2], callParams[3]
	body := call.ChildByFieldName("body")
	locals := newPyASGILocals()
	guard := f.findASGIAuthGuard(body, locals, scopeParam, callReceiver, appField, sendParam, selfFields, env, 0)
	if guard == nil || !f.asgiRejectsWithSend(guard.ChildByFieldName("consequence"), sendParam, env) {
		return 0
	}
	guardEnd := int(guard.EndByte())
	starts := f.asgiForwardingCalls(body, callReceiver, appField, scopeParam, receiveParam, sendParam)
	if len(starts) == 0 {
		return 0
	}
	for _, start := range starts {
		if start <= guardEnd {
			return 0
		}
	}
	return body.Id()
}
