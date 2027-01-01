package python

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

func isPyWebSocketServerName(name, raw string) bool {
	for _, candidate := range []string{name, strings.TrimSpace(raw)} {
		if candidate == "mcp.server.websocket.websocket_server" {
			return true
		}
		if strings.HasPrefix(candidate, "mcp.") && strings.HasSuffix(candidate, ".websocket_server") {
			return true
		}
		if strings.HasSuffix(candidate, "mcp.server.websocket.websocket_server") {
			return true
		}
	}
	return false
}

func isPyWebSocketRouteName(name string) bool {
	return name == "starlette.routing.WebSocketRoute" || name == "fastapi.routing.WebSocketRoute"
}

func (f *sourceFile) markPyWebSocketRoute(body, parent uintptr) {
	if body == 0 {
		return
	}
	if f.pyWebSocketRouteBodies == nil {
		f.pyWebSocketRouteBodies = make(map[uintptr]bool)
	}
	f.pyWebSocketRouteBodies[body] = true
	if parent != 0 {
		if f.pyWebSocketRouteParents == nil {
			f.pyWebSocketRouteParents = make(map[uintptr]uintptr)
		}
		f.pyWebSocketRouteParents[body] = parent
	}
}

func (f *sourceFile) registerPyWebSocketRouteCall(n, args *sitter.Node, env *scope) {
	if n == nil || args == nil {
		return
	}
	target := nthChild(args, 1)
	if target != nil && target.Kind() == "keyword_argument" {
		target = nil
	}
	if endpoint := f.keyword(args, "endpoint"); endpoint != nil {
		target = endpoint
	}
	if target == nil {
		return
	}
	f.markPyRouteHandlerExpr(target, env)
	var body uintptr
	if u := unwrapPyExpr(target); u != nil && u.Kind() == "identifier" {
		if b := env.lookup(f.text(u)); b.fn != nil && b.fn.node != nil {
			if bnode := b.fn.node.ChildByFieldName("body"); bnode != nil {
				body = bnode.Id()
			}
		}
	}
	if body != 0 {
		f.markPyWebSocketRoute(body, n.Id())
	}
	f.transports.Mount(f.transportNode(target, env), n.Id())
}

func (f *sourceFile) isPyWebSocketDispatch(body uintptr) bool {
	if body == 0 {
		return false
	}
	return f.pyWebSocketRouteBodies[body] || f.pyWebSocketContextBodies[body]
}

func (f *sourceFile) pyIsMCPServerExpr(obj *sitter.Node, env *scope) bool {
	if obj == nil || env == nil {
		return false
	}
	sv := f.serverValue(obj, env)
	if sv.qualified == serverInstance || sv.low != nil {
		return true
	}
	if u := unwrapPyExpr(obj); u != nil && u.Kind() == "identifier" {
		b := env.lookup(f.text(u))
		if b.serverKind() != unknownServer || b.subclass != unknownServer {
			return true
		}
		if b.fn != nil && b.fn.returnKind() != unknownServer {
			return true
		}
		if b.qualified != "" {
			lower := strings.ToLower(b.qualified)
			if strings.HasPrefix(lower, "mcp.") || strings.HasPrefix(lower, "fastmcp.") ||
				strings.Contains(lower, ".mcp.server") || strings.Contains(lower, "fastmcp.") {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) declarePyWebSocket(n *sitter.Node, env *scope) {
	if n == nil || f.remaining < 0 {
		return
	}
	fn := pyEnclosingFunction(n)
	var handlerBody uintptr
	if fn != nil {
		if body := fn.ChildByFieldName("body"); body != nil {
			handlerBody = body.Id()
		}
	}
	key := handlerBody
	if key == 0 {
		key = n.Id()
	}
	if f.pyWebSocketSiteByHandler == nil {
		f.pyWebSocketSiteByHandler = make(map[uintptr]uintptr)
	}
	if _, exists := f.pyWebSocketSiteByHandler[key]; exists {
		return
	}
	f.pyWebSocketSiteByHandler[key] = n.Id()
	if handlerBody != 0 {
		if f.pyWebSocketContextBodies == nil {
			f.pyWebSocketContextBodies = make(map[uintptr]bool)
		}
		f.pyWebSocketContextBodies[handlerBody] = true
	}
	id := n.Id()
	f.transports.Declare(id, model.KindWebSocket, *f.location(n))
	if handlerBody != 0 {
		if parent := f.pyWebSocketRouteParents[handlerBody]; parent != 0 {
			f.transports.Inherit(id, parent)
		}
	}
	if fn != nil && f.pyWebSocketOriginValidated(fn, n, env) {
		opts := f.transports.Options(id)
		opts.DNS = true
		opts.ExplicitHostOrigin = true
	}
}

func (f *sourceFile) pyWebSocketOriginValidated(fn, dispatch *sitter.Node, env *scope) bool {
	if fn == nil || dispatch == nil || f.remaining < 0 {
		return false
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return false
	}
	limit := dispatch.StartByte()
	acceptLimit := limit
	steps := 0
	f.pyWalkWebSocketBody(body, limit, &steps, func(n *sitter.Node) bool {
		if n.Kind() != "call" {
			return false
		}
		fnNode := n.ChildByFieldName("function")
		if fnNode == nil || fnNode.Kind() != "attribute" {
			return false
		}
		if f.text(fnNode.ChildByFieldName("attribute")) != "accept" {
			return false
		}
		if n.StartByte() < acceptLimit {
			acceptLimit = n.StartByte()
		}
		return false
	})
	limit = acceptLimit

	var reads []*sitter.Node
	steps = 0
	f.pyWalkWebSocketBody(body, limit, &steps, func(n *sitter.Node) bool {
		if f.pyWebSocketHeaderRead(n) {
			reads = append(reads, n)
		}
		return false
	})
	if len(reads) == 0 {
		return false
	}
	headerVars := make(map[string]bool)
	for _, read := range reads {
		if pyNodeInValidationCondition(read) {
			return true
		}
		for cur := read.Parent(); cur != nil; cur = cur.Parent() {
			if cur.Kind() == "function_definition" || cur.Kind() == "lambda" || cur.Kind() == "class_definition" {
				break
			}
			if cur.Kind() != "assignment" {
				continue
			}
			right := cur.ChildByFieldName("right")
			if right == nil || read.StartByte() < right.StartByte() || read.EndByte() > right.EndByte() {
				continue
			}
			if left := cur.ChildByFieldName("left"); left != nil && left.Kind() == "identifier" {
				headerVars[f.text(left)] = true
			}
			break
		}
	}
	if len(headerVars) == 0 {
		return false
	}
	found := false
	steps = 0
	f.pyWalkWebSocketBody(body, limit, &steps, func(n *sitter.Node) bool {
		if n.Kind() == "identifier" && headerVars[f.text(n)] && pyNodeInValidationCondition(n) {
			found = true
			return true
		}
		return false
	})
	return found
}

func (f *sourceFile) pyWalkWebSocketBody(body *sitter.Node, limit uint, steps *int, visit func(*sitter.Node) bool) bool {
	var walk func(n *sitter.Node, depth int) bool
	walk = func(n *sitter.Node, depth int) bool {
		if n == nil || depth > 128 || n.StartByte() >= limit || *steps > 4096 || !f.allowExpansion(1) {
			return false
		}
		(*steps)++
		if n.Kind() == "function_definition" || n.Kind() == "class_definition" || n.Kind() == "lambda" {
			return false
		}
		if visit(n) {
			return true
		}
		for child := range children(n) {
			if child.StartByte() >= limit {
				break
			}
			if walk(child, depth+1) {
				return true
			}
		}
		return false
	}
	return walk(body, 0)
}

func (f *sourceFile) pyWebSocketHeaderRead(n *sitter.Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "attribute" || f.text(fn.ChildByFieldName("attribute")) != "get" {
			return false
		}
		if !f.pyIsHeadersBase(fn.ChildByFieldName("object")) {
			return false
		}
		args := n.ChildByFieldName("arguments")
		key := firstChild(args)
		if key != nil && key.Kind() == "keyword_argument" {
			key = key.ChildByFieldName("value")
		}
		lit := f.literal(key)
		if lit == nil {
			return false
		}
		lower := strings.ToLower(strings.TrimSpace(*lit))
		return lower == "origin" || lower == "host"
	case "subscript":
		if !f.pyIsHeadersBase(n.ChildByFieldName("value")) {
			return false
		}
		lit := f.literal(n.ChildByFieldName("subscript"))
		if lit == nil {
			return false
		}
		lower := strings.ToLower(strings.TrimSpace(*lit))
		return lower == "origin" || lower == "host"
	}
	return false
}

func (f *sourceFile) pyIsHeadersBase(n *sitter.Node) bool {
	u := unwrapPyExpr(n)
	if u == nil {
		return false
	}
	switch u.Kind() {
	case "attribute":
		return strings.EqualFold(f.text(u.ChildByFieldName("attribute")), "headers")
	case "identifier":
		lower := strings.ToLower(f.text(u))
		return lower == "headers" || strings.Contains(lower, "headers")
	}
	return false
}

func pyNodeInValidationCondition(n *sitter.Node) bool {
	if n == nil {
		return false
	}
	start, end := n.StartByte(), n.EndByte()
	hasCheck := false
	for cur := n.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Kind() {
		case "comparison_operator":
			hasCheck = true
		case "call":
			if cur.Id() != n.Id() {
				hasCheck = true
			}
		case "if_statement", "elif_clause", "while_statement":
			cond := cur.ChildByFieldName("condition")
			return hasCheck && cond != nil && start >= cond.StartByte() && end <= cond.EndByte()
		case "assert_statement":
			return hasCheck
		case "function_definition", "lambda", "class_definition":
			return false
		}
	}
	return false
}
