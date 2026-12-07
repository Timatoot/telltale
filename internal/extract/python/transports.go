package python

import (
	"iter"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

func (f *sourceFile) transportNode(n *sitter.Node, env *scope) uintptr {
	if n == nil {
		return 0
	}
	switch n.Kind() {
	case "identifier":
		b := env.lookup(f.text(n))
		if b.fn != nil {
			return b.fn.node.ChildByFieldName("body").Id()
		}
		return b.transportNode
	case "attribute":
		return f.serverField(n, env).transportNode
	case "call":
		return n.Id()
	}
	return 0
}

func (f *sourceFile) transportHost(id uintptr, args *sitter.Node, env *scope) {
	if id == 0 {
		return
	}
	host := f.keyword(args, "host")
	if host == nil && keywordSplat(args) == nil {
		return
	}
	f.transports.Options(id).Bind(f.metadataLiteral(host, env))
}

func (f *sourceFile) transportCall(n *sitter.Node, env *scope, body uintptr) {
	fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
	// Only simple dotted names identify framework calls. Avoid copying the text
	// of arbitrary nested receivers into every enclosing call.
	if fn.EndByte()-fn.StartByte() > 1024 {
		return
	}
	name := env.resolve(f.text(fn))
	id := n.Id()
	first := firstChild(args)
	var receiver uintptr
	var method string
	if fn.Kind() == "attribute" {
		receiver = f.transportNode(fn.ChildByFieldName("object"), env)
		method = f.text(fn.ChildByFieldName("attribute"))
		switch method {
		case "run", "sse_app", "streamable_http_app":
			if f.serverValue(fn.ChildByFieldName("object"), env).qualified == serverInstance {
				name = serverInstance + "." + method
			}
		}
	}
	kind := ""
	switch {
	case isConstructor(name):
		f.appMiddleware(id, args, env)
		f.transportHost(id, args, env)
		if cfg := f.keyword(args, "transport_security"); cfg != nil {
			f.transports.Inherit(id, f.transportNode(cfg, env))
		}
		if auth := f.keyword(args, "auth"); auth != nil && auth.Kind() != "none" {
			f.transports.Options(id).Auth = true
		}
	case name == serverInstance+".run":
		f.appMiddleware(id, args, env)
		kind = "stdio"
		transport := f.keyword(args, "transport")
		if transport == nil && first != nil && first.Kind() != "keyword_argument" {
			transport = first
		}
		if transport != nil {
			s := f.metadataLiteral(transport, env)
			if s == nil {
				return
			}
			switch *s {
			case "sse", "stdio":
				kind = *s
			case "streamable-http":
				kind = "streamable_http"
			default:
				return
			}
		} else if keywordSplat(args) != nil {
			return
		}
		f.transportHost(id, args, env)
		f.transports.Inherit(id, receiver)
	case name == "mcp.server.stdio.stdio_server":
		kind = "stdio"
	case name == "mcp.server.sse.SseServerTransport":
		kind = "sse"
	case name == "mcp.server.streamable_http_manager.StreamableHTTPSessionManager":
		kind = "streamable_http"
	case name == serverInstance+".sse_app" || name == serverInstance+".streamable_http_app":
		kind = "sse"
		if method == "streamable_http_app" {
			kind = "streamable_http"
		}
		f.transports.Inherit(id, receiver)
	case name == "uvicorn.run":
		app := first
		if v := f.keyword(args, "app"); v != nil {
			app = v
		}
		f.transportHost(f.transportNode(app, env), args, env)
	case name == "mcp.server.transport_security.TransportSecuritySettings":
		enabled := f.keyword(args, "enable_dns_rebinding_protection")
		if enabled != nil && enabled.Kind() == "false" {
			break
		}
		if (enabled != nil && enabled.Kind() == "true") ||
			f.nonWildcardHostList(f.keyword(args, "allowed_hosts"), env) ||
			f.nonWildcardHostList(f.keyword(args, "allowed_origins"), env) {
			f.transports.Options(id).DNS = true
		}
	case name == "fastapi.security.HTTPBearer" || name == "fastapi.security.APIKeyHeader":
		auto := f.keyword(args, "auto_error")
		f.transports.Options(id).Auth = auto == nil || auto.Kind() == "true"
	case name == "fastapi.Depends" || name == "fastapi.Security":
		if dep := f.keyword(args, "dependency"); dep != nil {
			first = dep
		}
		f.transports.Inherit(id, f.transportNode(first, env))
	case name == "starlette.middleware.cors.CORSMiddleware" || name == "fastapi.middleware.cors.CORSMiddleware" ||
		name == "starlette.middleware.trustedhost.TrustedHostMiddleware" || name == "fastapi.middleware.trustedhost.TrustedHostMiddleware":
		f.transportMiddleware(id, name, args, env)
		if app := f.keyword(args, "app"); app != nil {
			first = app
		}
		f.transports.Inherit(f.transportNode(first, env), id)
	case name == "starlette.middleware.Middleware":
		f.transportMiddleware(id, env.resolve(f.text(first)), args, env)
		f.transports.Middleware(id, f.transportNode(first, env))
	case method == "add_middleware" && receiver != 0:
		f.transportMiddleware(receiver, env.resolve(f.text(first)), args, env)
		f.transports.Middleware(receiver, f.transportNode(first, env))
	case name == "starlette.routing.Route" || name == "starlette.routing.Mount":
		target := nthChild(args, 1)
		if target != nil && target.Kind() == "keyword_argument" {
			target = nil
		}
		for _, key := range []string{"endpoint", "app"} {
			if v := f.keyword(args, key); v != nil {
				target = v
			}
		}
		f.transports.Inherit(f.transportNode(target, env), id)
	case name == "fastapi.FastAPI" || name == "starlette.applications.Starlette":
		for route := range children(f.keyword(args, "routes")) {
			f.transports.Inherit(f.transportNode(route, env), id)
		}
		f.appMiddleware(id, args, env)
	case method == "mount" && receiver != 0:
		target := nthChild(args, 1)
		if target != nil && target.Kind() == "keyword_argument" {
			target = nil
		}
		if app := f.keyword(args, "app"); app != nil {
			target = app
		}
		f.transports.Inherit(f.transportNode(target, env), receiver)
	case method == "connect_sse" || method == "handle_request" || method == "handle_post_message":
		f.transports.Inherit(receiver, body)
	case method == "get":
		f.headerGuard(n, body, f.headerName(n, env), env)
	}
	if kind != "" {
		f.transports.Declare(id, kind, *f.location(n))
		f.transports.Inherit(id, body)
	}
	if receiver != 0 && n.Parent().Kind() == "decorator" {
		f.transportDecorator(n, receiver, method, args, env)
	}
}

func (f *sourceFile) transportDecorator(n *sitter.Node, app uintptr, method string, args *sitter.Node, env *scope) {
	fn := n.Parent().Parent().ChildByFieldName("definition")
	if fn == nil || fn.Kind() != "function_definition" {
		return
	}
	body := fn.ChildByFieldName("body").Id()
	switch method {
	case "middleware":
		if proto := f.literal(firstChild(args)); proto != nil && *proto == "http" {
			f.transports.Middleware(app, body)
		}
	case "get", "post", "api_route", "route":
		f.transports.Inherit(body, app)
		for dep := range children(f.keyword(args, "dependencies")) {
			f.transports.Inherit(body, f.transportNode(dep, env))
		}
	}
}

func (f *sourceFile) appMiddleware(id uintptr, args *sitter.Node, env *scope) {
	for _, key := range []string{"dependencies", "middleware"} {
		for entry := range children(f.keyword(args, key)) {
			f.transports.Inherit(id, f.transportNode(entry, env))
		}
	}
}

func (f *sourceFile) transportDependencies(fn *sitter.Node, env *scope) {
	body := fn.ChildByFieldName("body").Id()
	checkDep := func(expr *sitter.Node) {
		if expr == nil || expr.Kind() != "call" {
			return
		}
		name := env.resolve(f.text(expr.ChildByFieldName("function")))
		if name == "fastapi.Depends" || name == "fastapi.Security" {
			f.transports.Inherit(body, expr.Id())
		}
	}
	for param := range children(fn.ChildByFieldName("parameters")) {
		checkDep(param.ChildByFieldName("value"))
		generic := firstChild(param.ChildByFieldName("type"))
		if generic == nil {
			continue
		}
		var head *sitter.Node
		var items iter.Seq[*sitter.Node]
		switch generic.Kind() {
		case "generic_type":
			head = firstChild(generic)
			items = children(nthChild(generic, 1))
		case "subscript":
			head = generic.ChildByFieldName("value")
			items = children(generic)
		default:
			continue
		}
		sym := env.resolve(f.text(head))
		if sym != "typing.Annotated" && sym != "typing_extensions.Annotated" {
			continue
		}
		firstArg := true
		for item := range items {
			if head != nil && item.StartByte() == head.StartByte() {
				continue
			}
			if firstArg {
				firstArg = false
				continue
			}
			expr := item
			if expr.Kind() == "type" {
				expr = firstChild(expr)
			}
			checkDep(expr)
		}
	}
}

func (f *sourceFile) nonWildcardHostList(hosts *sitter.Node, env *scope) bool {
	if hosts == nil || (hosts.Kind() != "list" && hosts.Kind() != "tuple") {
		return false
	}
	count := 0
	for h := range children(hosts) {
		count++
		s := f.metadataLiteral(h, env)
		if s == nil || *s == "*" {
			return false
		}
	}
	return count > 0
}

func (f *sourceFile) transportMiddleware(id uintptr, name string, args *sitter.Node, env *scope) {
	switch name {
	case "fastapi.middleware.cors.CORSMiddleware", "starlette.middleware.cors.CORSMiddleware":
		for origin := range children(f.keyword(args, "allow_origins")) {
			if s := f.metadataLiteral(origin, env); s != nil && *s == "*" {
				f.transports.Options(id).CORS = true
			}
		}
	case "starlette.middleware.trustedhost.TrustedHostMiddleware", "fastapi.middleware.trustedhost.TrustedHostMiddleware":
		if f.nonWildcardHostList(f.keyword(args, "allowed_hosts"), env) {
			f.transports.Options(id).DNS = true
		}
	case "starlette.middleware.authentication.AuthenticationMiddleware":
		if f.keyword(args, "backend") != nil {
			f.transports.Options(id).Auth = true
		}
	}
}

func (f *sourceFile) headerName(n *sitter.Node, env *scope) string {
	if n == nil || (n.Kind() != "call" && n.Kind() != "subscript") {
		return ""
	}
	var base, key *sitter.Node
	if n.Kind() == "call" {
		fn := n.ChildByFieldName("function")
		if fn.Kind() != "attribute" || f.text(fn.ChildByFieldName("attribute")) != "get" {
			return ""
		}
		base = fn.ChildByFieldName("object")
		key = firstChild(n.ChildByFieldName("arguments"))
	} else {
		base = n.ChildByFieldName("value")
		key = n.ChildByFieldName("subscript")
	}
	if base == nil || base.Kind() != "attribute" || f.text(base.ChildByFieldName("attribute")) != "headers" {
		return ""
	}
	req := base.ChildByFieldName("object")
	if req == nil || req.Kind() != "identifier" || !env.lookup(f.text(req)).parameter {
		return ""
	}
	if s := f.literal(key); s != nil {
		switch strings.ToLower(*s) {
		case "origin", "host", "authorization", "x-api-key", "api-key":
			return strings.ToLower(*s)
		}
	}
	return ""
}

func (f *sourceFile) headerGuard(n *sitter.Node, body uintptr, key string, env *scope) {
	if body == 0 || key == "" {
		return
	}
	auth := key != "origin" && key != "host"
	compared, rejectsMissing, disjunction := false, false, false
	child, p := n, n.Parent()
	for p != nil {
		switch p.Kind() {
		case "attribute":
			if key != "authorization" || f.text(p.ChildByFieldName("attribute")) != "startswith" {
				return
			}
			call := p.Parent()
			if call == nil || call.Kind() != "call" {
				return
			}
			child, p = call, call.Parent()
			continue
		case "comparison_operator":
			// A presence test alone does not validate the value of Host or Origin.
			compared = true
			for operand := range children(p) {
				if operand.Kind() == "none" || operand.Kind() == "true" || operand.Kind() == "false" {
					compared = false
				}
				if literal := f.literal(operand); literal != nil && (*literal == "" || *literal == "*") {
					compared = false
				}
			}
			if auth {
				op, left, right := p.ChildByFieldName("operators"), firstChild(p), nthChild(p, 1)
				if disjunction || op == nil || left == nil || right == nil || nthChild(p, 2) != nil ||
					p.EndByte()-p.StartByte() > 1024 || f.text(left) == f.text(right) {
					return
				}
				other := left
				if left.Id() == child.Id() {
					other = right
				}
				switch op.Kind() {
				case "not in":
					rejectsMissing = left.Id() == child.Id()
				case "!=", "is not", "==", "is":
					absent := other.Kind() == "none" || other.Kind() == "false"
					if value := f.literal(other); value != nil && *value == "" {
						absent = true
					}
					rejectsMissing = absent != (op.Kind() == "!=" || op.Kind() == "is not")
				default:
					return
				}
			}
			child, p = p, p.Parent()
			continue
		case "not_operator", "parenthesized_expression", "boolean_operator":
			if p.Kind() == "not_operator" {
				if auth && disjunction {
					return
				}
				rejectsMissing = !rejectsMissing
			}
			if p.Kind() == "boolean_operator" && auth {
				op := p.ChildByFieldName("operator")
				if op == nil || op.Kind() != "or" || !rejectsMissing {
					return
				}
				disjunction = true
			}
			child, p = p, p.Parent()
			continue
		case "if_statement", "elif_clause":
			opts := f.transports.Options(body)
			switch key {
			case "origin", "host":
				opts.DNS = opts.DNS || compared
			case "authorization", "x-api-key", "api-key":
				if p.Kind() == "if_statement" && rejectsMissing &&
					p.ChildByFieldName("condition").Id() == child.Id() &&
					p.Parent() != nil && p.Parent().Id() == body &&
					f.rejectsAuthentication(p.ChildByFieldName("consequence")) && f.authBeforeDispatch(p, env) {
					opts.Auth = true
				}
			}
		}
		break
	}
}

// An HTTP rejection must finish the branch before it can call downstream.
func (f *sourceFile) rejectsAuthentication(block *sitter.Node) bool {
	stmt := firstChild(block)
	if stmt == nil {
		return false
	}
	if stmt.Kind() == "raise_statement" {
		return true
	}
	if stmt.Kind() != "return_statement" {
		return false
	}
	response := firstChild(stmt)
	if response == nil || response.Kind() != "call" {
		return false
	}
	args := response.ChildByFieldName("arguments")
	status := f.keyword(args, "status_code")
	return status != nil && status.Kind() == "integer" && (f.text(status) == "401" || f.text(status) == "403")
}

func (f *sourceFile) authBeforeDispatch(guard *sitter.Node, env *scope) bool {
	for prev, steps := guard.PrevNamedSibling(), 0; prev != nil; prev, steps = prev.PrevNamedSibling(), steps+1 {
		if steps == 8 {
			return false
		}
		switch prev.Kind() {
		case "comment":
		case "expression_statement":
			assign := firstChild(prev)
			if assign == nil || assign.Kind() != "assignment" || f.headerName(assign.ChildByFieldName("right"), env) == "" {
				return false
			}
		case "if_statement":
			if prev.ChildByFieldName("alternative") != nil ||
				!f.rejectsAuthentication(prev.ChildByFieldName("consequence")) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
