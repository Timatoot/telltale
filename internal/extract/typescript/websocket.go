package typescript

import (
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
}

func (f *sourceFile) isTSWebSocketServerRef(ref binding) bool {
	q := ref.qualified
	if q == "ws" || q == "ws.WebSocketServer" || q == "ws.Server" {
		return true
	}
	if strings.HasPrefix(q, "ws.") && strings.HasSuffix(q, ".WebSocketServer") {
		return true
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
	}
	f.wsCandidates[id] = cand
	f.wsCandidateOrder = append(f.wsCandidateOrder, id)
	f.deferTransport(func() {
		f.finalizeTSWebSocketServer(cand)
	})
}

func (f *sourceFile) finalizeTSWebSocketServer(cand *tsWebSocketCandidate) {
	if cand == nil || !f.hasMCPWebSocketBinding() {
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
	return f.sdkLine != 0 || len(f.wrapperLines) > 0 || f.mcpConnectCalls || f.mcpJSONRPC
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
	return f.tsWebSocketProtectedNode(fn, env, depth, make(map[uintptr]bool))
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
	if fn == nil || depth > 2 || seen[fn.Id()] || f.remaining < 0 {
		return false
	}
	seen[fn.Id()] = true
	if params := fn.ChildByFieldName("parameters"); params != nil {
		if f.tsParamsBindOriginOrHost(params) {
			return true
		}
	}
	return f.tsScanWebSocketProtectedNode(fn, env, depth, seen, 0)
}

func (f *sourceFile) tsParamsBindOriginOrHost(params *sitter.Node) bool {
	found := false
	var walk func(n *sitter.Node, depth int)
	walk = func(n *sitter.Node, depth int) {
		if n == nil || found || depth > 16 {
			return
		}
		switch n.Kind() {
		case "shorthand_property_identifier_pattern", "property_identifier":
			name := strings.ToLower(f.text(n))
			if name == "origin" || name == "host" {
				found = true
				return
			}
		}
		for child := range children(n) {
			walk(child, depth+1)
		}
	}
	walk(params, 0)
	return found
}

func (f *sourceFile) tsScanWebSocketProtectedNode(n *sitter.Node, env *scope, depth int, seen map[uintptr]bool, steps int) bool {
	if n == nil || depth > 2 || steps > 4096 || f.remaining < 0 {
		return false
	}
	f.remaining--
	if f.remaining < 0 {
		return false
	}
	u := unwrapExpr(n)
	if u == nil {
		return false
	}
	switch u.Kind() {
	case "member_expression":
		prop := strings.ToLower(f.text(u.ChildByFieldName("property")))
		if prop == "origin" || prop == "host" {
			obj := unwrapExpr(u.ChildByFieldName("object"))
			if kind(obj) == "member_expression" && strings.EqualFold(f.text(obj.ChildByFieldName("property")), "headers") {
				return true
			}
			if kind(obj) == "identifier" {
				lower := strings.ToLower(f.text(obj))
				if lower == "headers" || lower == "hdr" || strings.Contains(lower, "req") || strings.Contains(lower, "request") || strings.Contains(lower, "info") {
					return true
				}
			}
		}
	case "subscript_expression":
		key := f.literal(f.constantValue(u.ChildByFieldName("index")))
		if key == nil {
			key = f.literal(unwrapExpr(u.ChildByFieldName("index")))
		}
		if key != nil && (strings.EqualFold(*key, "origin") || strings.EqualFold(*key, "host")) {
			obj := unwrapExpr(u.ChildByFieldName("object"))
			if kind(obj) == "member_expression" && strings.EqualFold(f.text(obj.ChildByFieldName("property")), "headers") {
				return true
			}
		}
	case "call_expression":
		if f.tsWebSocketHeaderCall(u, env) {
			return true
		}
	case "variable_declarator":
		name := unwrapExpr(u.ChildByFieldName("name"))
		if name != nil && kind(name) == "object_pattern" {
			lowerName := strings.ToLower(f.text(name))
			value := unwrapExpr(u.ChildByFieldName("value"))
			if (strings.Contains(lowerName, "origin") || strings.Contains(lowerName, "host")) &&
				kind(value) == "member_expression" && strings.EqualFold(f.text(value.ChildByFieldName("property")), "headers") {
				return true
			}
		}
	}
	for child := range children(u) {
		if f.tsScanWebSocketProtectedNode(child, env, depth, seen, steps+1) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsWebSocketHeaderCall(u *sitter.Node, env *scope) bool {
	fn := unwrapExpr(u.ChildByFieldName("function"))
	if kind(fn) == "identifier" {
		name := strings.ToLower(f.text(fn))
		if strings.Contains(name, "origin") || strings.Contains(name, "host") {
			return true
		}
		return false
	}
	if kind(fn) != "member_expression" {
		return false
	}
	method := strings.ToLower(f.text(fn.ChildByFieldName("property")))
	if strings.Contains(method, "origin") || strings.Contains(method, "host") {
		return true
	}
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
