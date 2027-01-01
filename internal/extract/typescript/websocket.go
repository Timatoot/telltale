package typescript

import (
	"path"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

type tsWebSocketCandidate struct {
	id          uintptr
	loc         model.Location
	optionsNode *sitter.Node
	env         *scope
	protected   bool
	fakeHelper  bool
}

func (f *sourceFile) isTSWebSocketServerRef(ref binding) bool {
	q := ref.qualified
	if q == "ws.WebSocketServer" || q == "ws.Server" {
		return true
	}
	if strings.HasPrefix(q, "ws.") && strings.HasSuffix(q, ".WebSocketServer") {
		return true
	}
	return false
}

func isTSSmokeTestScriptPath(rel string) bool {
	slash := strings.ReplaceAll(rel, "\\", "/")
	base := strings.ToLower(path.Base(slash))
	stem := strings.TrimSuffix(base, path.Ext(base))
	if strings.HasSuffix(stem, ".smoke") || strings.HasPrefix(stem, "smoke-") || strings.HasPrefix(stem, "smoke_") {
		return true
	}
	inScripts := strings.HasPrefix(slash, "scripts/") || strings.Contains(slash, "/scripts/")
	if inScripts && (strings.Contains(stem, "smoke") || strings.HasPrefix(stem, "fake-") || strings.HasPrefix(stem, "fake_") || strings.HasPrefix(stem, "mock-") || strings.HasPrefix(stem, "mock_")) {
		return true
	}
	return false
}

func (f *sourceFile) isFakeOrMockWSServerHelper(n *sitter.Node) bool {
	for p := n; p != nil; p = p.Parent() {
		if !isFunction(p) {
			continue
		}
		name := strings.ToLower(f.tsAuthFunctionName(p))
		for _, prefix := range []string{"startfake", "createfake", "makefake", "fake", "startmock", "createmock", "makemock"} {
			if strings.HasPrefix(name, prefix) {
				return true
			}
		}
		return false
	}
	return false
}

// tsRegisterWebSocketServer records a ws WebSocketServer candidate. The site is
// only published after the walk when the module is wired to an MCP server.
func (f *sourceFile) tsRegisterWebSocketServer(n *sitter.Node, env *scope) {
	if n == nil || n.Kind() != "new_expression" || f.remaining < 0 {
		return
	}
	id := n.Id()
	if f.wsCandidates == nil {
		f.wsCandidates = make(map[uintptr]*tsWebSocketCandidate)
	}
	if f.wsCandidates[id] != nil {
		return
	}
	cand := &tsWebSocketCandidate{
		id:          id,
		loc:         *f.location(n),
		optionsNode: first(n.ChildByFieldName("arguments")),
		env:         env,
		fakeHelper:  f.isFakeOrMockWSServerHelper(n),
	}
	f.wsCandidates[id] = cand
	f.wsCandidateOrder = append(f.wsCandidateOrder, id)
	f.deferTransport(func() {
		f.finalizeTSWebSocketServer(cand)
	})
}

func (f *sourceFile) finalizeTSWebSocketServer(cand *tsWebSocketCandidate) {
	if cand == nil || cand.fakeHelper || isTSSmokeTestScriptPath(f.path) || !f.hasMCPWebSocketBinding() {
		return
	}
	resolved := f.constantValue(cand.optionsNode)
	options := f.object(resolved)
	if verify := options.values["verifyClient"]; verify != nil && f.tsWebSocketCallbackProtected(verify, cand.env, 0) {
		cand.protected = true
	}
	if cand.protected {
		opts := f.transports.Options(cand.id)
		opts.DNS = true
		opts.ExplicitHostOrigin = true
	}
	switch {
	case options.values["host"] != nil:
		f.transportHost(cand.id, options.values["host"])
	case options.values["server"] != nil:
		if serverID := f.transportNode(options.values["server"], cand.env); serverID != 0 {
			f.transports.Inherit(cand.id, serverID)
		}
	case options.values["port"] != nil:
		f.transports.Options(cand.id).Bind(new("::"))
	case options.complete && len(options.values) > 0:
		// Server-only/noServer forms acquire a host from the shared HTTP listener
		// when one is present; otherwise the bind remains unresolved.
		f.transports.Options(cand.id).Bind(nil)
	}
	f.transports.Declare(cand.id, model.KindWebSocket, cand.loc)
}

func (f *sourceFile) hasMCPWebSocketBinding() bool {
	return f.mcpServerSDK || len(f.wrapperLines) > 0 || f.mcpConnectCalls || f.mcpJSONRPC
}

func (f *sourceFile) tsWebSocketEventArgsProtected(args *sitter.Node, env *scope) bool {
	for arg := range children(args) {
		if fn := f.tsWebSocketHandlerNode(arg, env); fn != nil {
			if f.tsWebSocketProtectedNode(fn, env, 0, make(map[uintptr]bool)) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) tsWebSocketEventArgsConnect(args *sitter.Node, env *scope) bool {
	for arg := range children(args) {
		if fn := f.tsWebSocketHandlerNode(arg, env); fn != nil {
			if f.tsNodeContainsMCPConnect(fn, 0) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) tsNodeContainsMCPConnect(n *sitter.Node, depth int) bool {
	if n == nil || depth > 64 || f.remaining < 0 {
		return false
	}
	if n.Kind() == "call_expression" {
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "member_expression" && f.text(fn.ChildByFieldName("property")) == "connect" && childCount(n.ChildByFieldName("arguments")) > 0 {
			return true
		}
	}
	for child := range children(n) {
		if f.tsNodeContainsMCPConnect(child, depth+1) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsWebSocketCallbackProtected(expr *sitter.Node, env *scope, depth int) bool {
	if depth > 2 || f.remaining < 0 {
		return false
	}
	fn := f.tsWebSocketHandlerNode(expr, env)
	if fn == nil {
		return false
	}
	return f.tsWebSocketProtected(fn, env, depth, make(map[uintptr]bool), true)
}

func (f *sourceFile) tsWebSocketHandlerNode(expr *sitter.Node, env *scope) *sitter.Node {
	u := unwrapExpr(expr)
	if u == nil {
		return nil
	}
	if isFunction(u) {
		return u
	}
	if kind(u) != "identifier" && kind(u) != "member_expression" {
		return nil
	}
	b := f.reference(u, env)
	if b.handler != nil {
		return b.handler
	}
	if b.constant != nil {
		if fn := unwrapExpr(b.constant); isFunction(fn) {
			return fn
		}
	}
	return nil
}

func (f *sourceFile) tsWebSocketProtectedNode(fn *sitter.Node, env *scope, depth int, seen map[uintptr]bool) bool {
	return f.tsWebSocketProtected(fn, env, depth, seen, false)
}

func (f *sourceFile) tsWebSocketProtected(fn *sitter.Node, env *scope, depth int, seen map[uintptr]bool, allowReturnCheck bool) bool {
	if fn == nil || depth > 2 || seen[fn.Id()] || f.remaining < 0 {
		return false
	}
	seen[fn.Id()] = true
	body := fn.ChildByFieldName("body")
	if body == nil {
		return false
	}

	headerVars := make(map[string]bool)
	if allowReturnCheck {
		if params := fn.ChildByFieldName("parameters"); params != nil {
			f.tsCollectDestructuredOriginOrHostVars(params, headerVars, 0)
		}
	}

	var reads []*sitter.Node
	steps := 0
	f.tsWalkWebSocketBody(body, &steps, func(n *sitter.Node) bool {
		if f.tsWebSocketHeaderRead(n, env, allowReturnCheck) {
			reads = append(reads, n)
			return false
		}
		if n.Kind() == "variable_declarator" {
			name := unwrapExpr(n.ChildByFieldName("name"))
			value := unwrapExpr(n.ChildByFieldName("value"))
			if name != nil && kind(name) == "object_pattern" && f.tsWebSocketHeadersContainer(value, allowReturnCheck) {
				f.tsCollectDestructuredOriginOrHostVars(name, headerVars, 0)
			}
		}
		return false
	})

	for _, read := range reads {
		if tsNodeInValidationCondition(read, allowReturnCheck) {
			return true
		}
		for cur := read.Parent(); cur != nil; cur = cur.Parent() {
			if isFunction(cur) || cur.Kind() == "class_declaration" || cur.Kind() == "class" {
				break
			}
			if cur.Kind() == "variable_declarator" {
				val := cur.ChildByFieldName("value")
				if val != nil && read.StartByte() >= val.StartByte() && read.EndByte() <= val.EndByte() {
					if name := unwrapExpr(cur.ChildByFieldName("name")); kind(name) == "identifier" {
						headerVars[f.text(name)] = true
					}
				}
				break
			}
			if cur.Kind() == "assignment_expression" {
				right := cur.ChildByFieldName("right")
				if right != nil && read.StartByte() >= right.StartByte() && read.EndByte() <= right.EndByte() {
					if left := unwrapExpr(cur.ChildByFieldName("left")); kind(left) == "identifier" {
						headerVars[f.text(left)] = true
					}
				}
				break
			}
		}
	}

	found := false
	steps = 0
	f.tsWalkWebSocketBody(body, &steps, func(n *sitter.Node) bool {
		if len(headerVars) > 0 && n.Kind() == "identifier" && headerVars[f.text(n)] {
			if p := n.Parent(); p != nil {
				if (p.Kind() == "variable_declarator" && p.ChildByFieldName("name") == n) ||
					(p.Kind() == "pair_pattern" && p.ChildByFieldName("value") == n) ||
					(p.Kind() == "shorthand_property_identifier_pattern") {
					return false
				}
			}
			if tsNodeInValidationCondition(n, allowReturnCheck) {
				found = true
				return true
			}
		}
		if depth < 2 && n.Kind() == "call_expression" && tsNodeInValidationCondition(n, allowReturnCheck) {
			if helper := f.tsWebSocketHandlerNode(n.ChildByFieldName("function"), env); helper != nil {
				if f.tsWebSocketProtected(helper, env, depth+1, seen, true) {
					found = true
					return true
				}
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) tsWalkWebSocketBody(body *sitter.Node, steps *int, visit func(*sitter.Node) bool) bool {
	var walk func(n *sitter.Node, depth int) bool
	walk = func(n *sitter.Node, depth int) bool {
		if n == nil || depth > 128 || *steps > 4096 || f.remaining < 0 {
			return false
		}
		(*steps)++
		f.remaining--
		if f.remaining < 0 {
			return false
		}
		if n != body && (isFunction(n) || n.Kind() == "class_declaration" || n.Kind() == "class") {
			return false
		}
		if visit(n) {
			return true
		}
		for child := range children(n) {
			if walk(child, depth+1) {
				return true
			}
		}
		return false
	}
	return walk(body, 0)
}

func (f *sourceFile) tsCollectDestructuredOriginOrHostVars(n *sitter.Node, out map[string]bool, depth int) {
	if n == nil || depth > 16 {
		return
	}
	switch n.Kind() {
	case "shorthand_property_identifier_pattern":
		name := f.text(n)
		lower := strings.ToLower(name)
		if lower == "origin" || lower == "host" {
			out[name] = true
		}
		return
	case "pair_pattern":
		key := unwrapExpr(n.ChildByFieldName("key"))
		val := unwrapExpr(n.ChildByFieldName("value"))
		if key != nil && val != nil {
			keyText := strings.ToLower(strings.Trim(f.text(key), `"'`))
			if keyText == "origin" || keyText == "host" {
				if kind(val) == "identifier" {
					out[f.text(val)] = true
				} else if kind(val) == "assignment_pattern" {
					if left := unwrapExpr(val.ChildByFieldName("left")); kind(left) == "identifier" {
						out[f.text(left)] = true
					}
				}
				return
			}
		}
	}
	for child := range children(n) {
		f.tsCollectDestructuredOriginOrHostVars(child, out, depth+1)
	}
}

func (f *sourceFile) tsWebSocketHeadersContainer(value *sitter.Node, allowInfo bool) bool {
	value = unwrapExpr(value)
	if value == nil {
		return false
	}
	if kind(value) == "member_expression" && strings.EqualFold(f.text(value.ChildByFieldName("property")), "headers") {
		return true
	}
	if kind(value) == "identifier" {
		lower := strings.ToLower(f.text(value))
		if lower == "headers" || lower == "hdr" || (allowInfo && strings.Contains(lower, "info")) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsWebSocketHeaderRead(u *sitter.Node, env *scope, allowInfo bool) bool {
	u = unwrapExpr(u)
	if u == nil {
		return false
	}
	switch u.Kind() {
	case "member_expression":
		prop := strings.ToLower(f.text(u.ChildByFieldName("property")))
		if prop != "origin" && prop != "host" {
			return false
		}
		obj := unwrapExpr(u.ChildByFieldName("object"))
		if kind(obj) == "member_expression" && strings.EqualFold(f.text(obj.ChildByFieldName("property")), "headers") {
			return true
		}
		if kind(obj) == "identifier" {
			lower := strings.ToLower(f.text(obj))
			if lower == "headers" || lower == "hdr" || strings.Contains(lower, "req") || strings.Contains(lower, "request") || (allowInfo && strings.Contains(lower, "info")) {
				return true
			}
		}
	case "subscript_expression":
		key := f.literal(f.constantValue(u.ChildByFieldName("index")))
		if key == nil {
			key = f.literal(unwrapExpr(u.ChildByFieldName("index")))
		}
		if key == nil || (!strings.EqualFold(*key, "origin") && !strings.EqualFold(*key, "host")) {
			return false
		}
		obj := unwrapExpr(u.ChildByFieldName("object"))
		if kind(obj) == "member_expression" && strings.EqualFold(f.text(obj.ChildByFieldName("property")), "headers") {
			return true
		}
		if kind(obj) == "identifier" {
			lower := strings.ToLower(f.text(obj))
			if lower == "headers" || lower == "hdr" {
				return true
			}
		}
	case "call_expression":
		return f.tsWebSocketHeaderGetCall(u, env)
	}
	return false
}

func (f *sourceFile) tsWebSocketHeaderGetCall(u *sitter.Node, env *scope) bool {
	_ = env
	fn := unwrapExpr(u.ChildByFieldName("function"))
	if kind(fn) != "member_expression" {
		return false
	}
	method := strings.ToLower(f.text(fn.ChildByFieldName("property")))
	if method != "get" && method != "header" && method != "has" && method != "hasheader" {
		return false
	}
	for arg := range children(u.ChildByFieldName("arguments")) {
		if arg.Kind() == "spread_element" {
			return false
		}
		lit := f.literal(f.constantValue(arg))
		if lit == nil {
			lit = f.literal(arg)
		}
		if lit == nil {
			return false
		}
		if strings.EqualFold(*lit, "origin") || strings.EqualFold(*lit, "host") {
			obj := unwrapExpr(fn.ChildByFieldName("object"))
			if kind(obj) == "member_expression" && strings.EqualFold(f.text(obj.ChildByFieldName("property")), "headers") {
				return true
			}
			if kind(obj) == "identifier" {
				lower := strings.ToLower(f.text(obj))
				if strings.Contains(lower, "header") || strings.Contains(lower, "req") || strings.Contains(lower, "request") {
					return true
				}
			}
		}
		return false
	}
	return false
}

func tsNodeInValidationCondition(n *sitter.Node, allowReturnCheck bool) bool {
	if n == nil {
		return false
	}
	start, end := n.StartByte(), n.EndByte()
	hasCheck := false
	for cur := n.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Kind() {
		case "binary_expression":
			hasCheck = true
		case "unary_expression":
			hasCheck = true
		case "call_expression":
			if cur.Id() != n.Id() {
				hasCheck = true
			}
		case "if_statement", "ternary_expression":
			cond := cur.ChildByFieldName("condition")
			return hasCheck && cond != nil && start >= cond.StartByte() && end <= cond.EndByte()
		case "switch_statement":
			val := cur.ChildByFieldName("value")
			return val != nil && start >= val.StartByte() && end <= val.EndByte()
		case "return_statement":
			return allowReturnCheck && hasCheck
		case "arrow_function":
			body := cur.ChildByFieldName("body")
			return allowReturnCheck && hasCheck && body != nil && body.Kind() != "statement_block"
		case "expression_statement":
			// Inside verifyClient, allow cb(allowed.includes(origin)) callback decisions.
			if !allowReturnCheck || !hasCheck {
				return false
			}
			call := unwrapExpr(first(cur))
			if kind(call) != "call_expression" {
				return false
			}
			// Require a nested check expression inside the callback argument, not a
			// bare console.log(origin) or logOrigin(origin) statement.
			fn := unwrapExpr(call.ChildByFieldName("function"))
			if kind(fn) != "identifier" {
				return false
			}
			return tsCallArgContainsCheck(call, start, end)
		case "function_declaration", "function_expression", "method_definition", "class_declaration", "class":
			return false
		}
	}
	return false
}

func tsCallArgContainsCheck(call *sitter.Node, start, end uint) bool {
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return false
	}
	for arg := range children(args) {
		if start < arg.StartByte() || end > arg.EndByte() {
			continue
		}
		u := unwrapExpr(arg)
		if u == nil {
			return false
		}
		switch u.Kind() {
		case "binary_expression", "unary_expression", "call_expression", "ternary_expression":
			return true
		}
	}
	return false
}
