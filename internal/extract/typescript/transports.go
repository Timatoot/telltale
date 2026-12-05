package typescript

import (
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

func (f *sourceFile) transportNode(expr *sitter.Node, env *scope) uintptr {
	n := unwrapExpr(expr)
	switch kind(n) {
	case "call_expression", "new_expression", "arrow_function", "function_expression":
		return n.Id()
	case "identifier", "member_expression":
		b := f.reference(n, env)
		if b.handler != nil {
			return b.handler.Id()
		}
		return b.transportNode
	}
	return 0
}

func (f *sourceFile) deferTransport(fn func()) {
	f.remaining -= 32
	f.transportActions = append(f.transportActions, fn)
}

func (f *sourceFile) transportHost(id uintptr, n *sitter.Node) {
	if id == 0 || n == nil {
		return
	}
	f.transports.Options(id).Bind(f.literal(f.constantValue(n)))
}

func (f *sourceFile) dnsOptions(id uintptr, options fields) {
	enabled := f.constantValue(options.values["enableDnsRebindingProtection"])
	if kind(enabled) == "false" {
		return
	}
	if kind(enabled) == "true" {
		f.transports.Options(id).DNS = true
		return
	}
	for _, key := range []string{"allowedHosts", "allowedOrigins"} {
		list := f.constantValue(options.values[key])
		if kind(list) != "array" {
			continue
		}
		count := 0
		valid := true
		for entry := range children(list) {
			count++
			v := f.literal(f.constantValue(entry))
			if v == nil || *v == "*" {
				valid = false
				break
			}
		}
		if count > 0 && valid {
			f.transports.Options(id).DNS = true
			return
		}
	}
}

func (f *sourceFile) transportCall(n *sitter.Node, env *scope, owner *sitter.Node) {
	id := n.Id()
	args := n.ChildByFieldName("arguments")
	firstArg := first(args)
	fn := n.ChildByFieldName("function")
	if n.Kind() == "new_expression" {
		fn = n.ChildByFieldName("constructor")
	}
	if fn == nil {
		return
	}
	ref := f.reference(fn, env)
	var body uintptr
	if owner != nil {
		body = owner.Id()
	}
	var kindName string
	switch ref.qualified {
	case "@modelcontextprotocol/sdk/server/stdio.StdioServerTransport":
		kindName = "stdio"
	case "@modelcontextprotocol/sdk/server/sse.SSEServerTransport":
		kindName = "sse"
	case "@modelcontextprotocol/sdk/server/streamableHttp.StreamableHTTPServerTransport":
		kindName = "streamable_http"
		f.deferTransport(func() {
			f.dnsOptions(id, f.object(f.constantValue(firstArg)))
		})
	case "express":
		if f.expressApps == nil {
			f.expressApps = make(map[uintptr]bool)
		}
		f.expressApps[id] = true
	case "node:http.createServer", "node:https.createServer":
		if f.nodeListeners == nil {
			f.nodeListeners = make(map[uintptr]bool)
		}
		f.nodeListeners[id] = true
		// The listener belongs to the callback or Express app passed to createServer.
		for arg := range children(args) {
			f.transports.Inherit(f.transportNode(arg, env), id)
		}
	case "@hono/node-server.serve":
		options := f.object(firstArg)
		fetch := options.values["fetch"]
		if kind(fetch) == "member_expression" && f.text(fetch.ChildByFieldName("property")) == "fetch" {
			target := f.transportNode(fetch.ChildByFieldName("object"), env)
			hostNode := options.values["hostname"]
			f.deferTransport(func() {
				f.transportHost(target, hostNode)
			})
		}
	case "cors", "hono/cors.cors":
		f.deferTransport(func() {
			if origin := f.literal(f.constantValue(f.object(f.constantValue(firstArg)).values["origin"])); origin != nil && *origin == "*" {
				f.transports.Options(id).CORS = true
			}
		})
	case "hono/bearer-auth.bearerAuth":
		f.transports.Options(id).Auth = true
	}
	if ref.role == fastConstructor {
		auth := f.object(firstArg).values["authenticate"]
		authRef := f.reference(auth, env)
		if isFunction(auth) || authRef.handler != nil || authRef.ref.file != "" {
			f.transports.Options(id).Auth = true
		}
	}
	if kind(fn) == "member_expression" {
		obj := fn.ChildByFieldName("object")
		recv := f.transportNode(obj, env)
		method := f.text(fn.ChildByFieldName("property"))
		switch method {
		case "start":
			if f.reference(obj, env).role != fastServer {
				break
			}
			loc := *f.location(n)
			f.deferTransport(func() {
				config := f.object(f.constantValue(firstArg))
				mode := f.literal(f.constantValue(config.values["transportType"]))
				if mode == nil {
					return
				}
				var fastKind string
				switch *mode {
				case "stdio":
					fastKind = "stdio"
				case "sse":
					fastKind = "sse"
				case "httpStream":
					fastKind = "streamable_http"
				default:
					return
				}
				http := f.object(f.constantValue(config.values[*mode]))
				host := http.values["host"]
				if host == nil {
					host = config.values["host"]
				}
				f.transportHost(id, host)
				f.dnsOptions(id, http)
				f.transports.Inherit(id, recv)
				f.transports.Declare(id, fastKind, loc)
				f.transports.Inherit(id, body)
			})
		case "listen":
			if recv != 0 {
				second := nth(args, 1)
				secondIsHandler := second != nil && (isFunction(second) || f.reference(second, env).handler != nil)
				f.deferTransport(func() {
					options := f.constantValue(firstArg)
					fields := f.object(options)
					host := fields.values["host"]
					switch {
					case host != nil:
						f.transportHost(recv, host)
					case kind(options) == "object" && !fields.complete:
						f.transports.Options(recv).Bind(nil)
					case kind(options) != "object" && second != nil && !secondIsHandler && kind(second) != "number":
						f.transportHost(recv, second)
					case f.nodeListeners[recv] || f.expressApps[recv]:
						// Numeric port overloads and options with a port use the
						// unspecified address. Paths and handles have no TCP bind.
						if kind(options) == "object" && fields.values["port"] == nil || kind(options) == "string" {
							f.transports.Options(recv).Bind(nil)
						} else {
							f.transports.Options(recv).Bind(new("::"))
						}
					}
				})
			}
		case "connect":
			f.transports.Inherit(f.transportNode(firstArg, env), body)
		case "handleRequest", "handlePostMessage":
			f.transports.Inherit(recv, body)
		case "use", "get", "post", "all", "addHook", "register":
			if recv != 0 {
				f.registerTransportMiddleware(n, recv, method, env)
			}
		case "writeHead", "header", "set", "setHeader", "headers":
			if body != 0 {
				second := nth(args, 1)
				third := nth(args, 2)
				argc := childCount(args)
				f.deferTransport(func() {
					headerMap := firstArg
					if method == "writeHead" {
						headerMap = second
						if kind(f.constantValue(headerMap)) != "object" && third != nil {
							headerMap = third
						}
					}
					for key, value := range f.object(f.constantValue(headerMap)).values {
						if strings.EqualFold(key, "Access-Control-Allow-Origin") {
							if origin := f.literal(f.constantValue(value)); origin != nil && *origin == "*" {
								f.transports.Options(body).CORS = true
							}
						}
					}
					if argc == 2 {
						key, value := f.literal(f.constantValue(firstArg)), f.literal(f.constantValue(second))
						if key != nil && strings.EqualFold(*key, "Access-Control-Allow-Origin") && value != nil && *value == "*" {
							f.transports.Options(body).CORS = true
						}
					}
				})
			}
		}
		if method == "get" || method == "header" {
			if key := f.headerName(n, env, owner); key != "" {
				f.headerGuard(n, owner, key, env)
			}
		}
	}
	if kindName != "" {
		loc := *f.location(n)
		f.deferTransport(func() {
			f.transports.Declare(id, kindName, loc)
			f.transports.Inherit(id, body)
		})
	}
}

type transportRoute struct {
	app  uintptr
	path string
}

func (f *sourceFile) registerTransportMiddleware(n *sitter.Node, app uintptr, method string, env *scope) {
	args := n.ChildByFieldName("arguments")
	firstArg := first(args)
	// Each registration inherits the middleware installed before it. Keep route
	// callbacks separate even when GET and POST share the same literal path.
	key := transportRoute{app: app}
	dest := n.Id()
	global := key
	switch method {
	case "register":
		if opts := nth(args, 1); f.reference(firstArg, env).qualified == "@fastify/cors" && opts != nil {
			f.deferTransport(func() {
				if s := f.literal(f.constantValue(f.object(f.constantValue(opts)).values["origin"])); s != nil && *s == "*" {
					f.transports.Options(dest).CORS = true
				}
			})
		} else {
			return
		}
	case "addHook":
		hook := f.literal(firstArg)
		if hook == nil || (*hook != "preHandler" && *hook != "onRequest" && *hook != "preValidation") {
			return
		}
	default:
		path := f.literal(firstArg)
		if path == nil && method != "use" {
			return
		}
		if path != nil && *path != "*" && *path != "/*" && (*path != "/" || method != "use") {
			key.path = *path
		}
	}
	f.transports.Inherit(dest, app)
	f.transports.Inherit(dest, f.transportMiddleware[global])
	if key != global {
		if f.expressApps[app] {
			// Express matches literal mount paths at segment boundaries.
			key.path = strings.TrimSuffix(key.path, "/")
			for path := key.path; path != ""; {
				f.remaining -= len(path) + 1
				if f.remaining < 0 {
					return
				}
				f.transports.Inherit(dest, f.transportMiddleware[transportRoute{app, path}])
				slash := strings.LastIndexByte(path, '/')
				if slash <= 0 {
					break
				}
				path = path[:slash]
			}
		} else {
			f.transports.Inherit(dest, f.transportMiddleware[key])
		}
	}
	if method == "use" || method == "addHook" || method == "register" {
		if f.transportMiddleware == nil {
			f.transportMiddleware = make(map[transportRoute]uintptr)
		}
		f.transportMiddleware[key] = dest
	}
	for arg := range children(args) {
		h := f.transportNode(arg, env)
		if h == 0 {
			continue
		}
		f.transports.Middleware(dest, h)
		f.transports.Inherit(h, dest)
	}
}

// A header getter must be rooted in the current callback's request (or Hono context).
func (f *sourceFile) headerName(n *sitter.Node, env *scope, owner *sitter.Node) string {
	if owner == nil {
		return ""
	}
	var key string
	var req *sitter.Node
	switch kind(n) {
	case "member_expression", "subscript_expression":
		obj := n.ChildByFieldName("object")
		if kind(obj) != "member_expression" || f.text(obj.ChildByFieldName("property")) != "headers" {
			return ""
		}
		req = obj.ChildByFieldName("object")
		key = f.text(n.ChildByFieldName("property"))
		if s := f.literal(n.ChildByFieldName("index")); s != nil {
			key = *s
		}
	case "call_expression":
		fn := n.ChildByFieldName("function")
		if kind(fn) != "member_expression" {
			return ""
		}
		method := f.text(fn.ChildByFieldName("property"))
		if method != "get" && method != "header" {
			return ""
		}
		req = fn.ChildByFieldName("object")
		if kind(req) == "member_expression" {
			prop := f.text(req.ChildByFieldName("property"))
			if prop != "req" && prop != "headers" {
				return ""
			}
			req = req.ChildByFieldName("object")
		}
		if s := f.literal(onlyArgument(n.ChildByFieldName("arguments"))); s != nil {
			key = *s
		}
	default:
		return ""
	}
	if kind(req) != "identifier" || f.reference(req, env).paramOwner != owner.Id() {
		return ""
	}
	switch strings.ToLower(key) {
	case "authorization", "x-api-key", "origin", "host":
		return strings.ToLower(key)
	}
	return ""
}

func (f *sourceFile) headerGuard(n, owner *sitter.Node, key string, env *scope) {
	auth := key != "origin" && key != "host"
	compared, rejectsMissing, disjunction := false, false, false
	child := n
	for p := n.Parent(); p != nil; child, p = p, p.Parent() {
		switch p.Kind() {
		case "binary_expression":
			switch f.text(p.ChildByFieldName("operator")) {
			case "||":
				if auth && !rejectsMissing {
					return
				}
				disjunction = true
				continue
			case "===", "!==", "==", "!=":
				op := f.text(p.ChildByFieldName("operator"))
				rejectsMissing = op == "!==" || op == "!="
				if auth {
					other := p.ChildByFieldName("left")
					if other.Id() == child.Id() {
						other = p.ChildByFieldName("right")
					}
					if disjunction || other.EndByte()-other.StartByte() > 1024 ||
						f.text(unwrapExpr(other)) == f.text(unwrapExpr(child)) {
						return
					}
					switch kind(unwrapExpr(other)) {
					case "null", "undefined", "false":
						rejectsMissing = !rejectsMissing
					case "true":
						return
					default:
						if literal := f.literal(other); literal != nil && *literal == "" {
							rejectsMissing = !rejectsMissing
						}
					}
				}
				compared = true
				for _, operand := range []*sitter.Node{p.ChildByFieldName("left"), p.ChildByFieldName("right")} {
					switch kind(operand) {
					case "null", "undefined", "true", "false":
						compared = false
					}
					if literal := f.literal(operand); literal != nil && (*literal == "" || *literal == "*") {
						compared = false
					}
				}
			default:
				if auth {
					return
				}
			}
			continue
		case "parenthesized_expression":
			continue
		case "unary_expression":
			if kind(p.ChildByFieldName("operator")) != "!" || (auth && disjunction) {
				return
			}
			rejectsMissing = !rejectsMissing
			continue
		case "member_expression":
			switch f.text(p.ChildByFieldName("property")) {
			case "startsWith", "includes", "has":
				if !auth {
					continue
				}
			}
		case "call_expression":
			if !auth && kind(p.ChildByFieldName("function")) == "member_expression" {
				continue
			}
		case "arguments":
			call := p.Parent()
			if auth || kind(call) != "call_expression" {
				return
			}
			fn := call.ChildByFieldName("function")
			if kind(fn) == "member_expression" {
				switch f.text(fn.ChildByFieldName("property")) {
				case "includes", "has":
					compared = true
					continue
				}
			}
		case "if_statement", "ternary_expression":
			o := f.transports.Options(owner.Id())
			if key == "origin" || key == "host" {
				o.DNS = o.DNS || compared
			} else if p.Kind() == "if_statement" && rejectsMissing &&
				p.ChildByFieldName("condition").Id() == child.Id() &&
				p.Parent() != nil && p.Parent().Id() == owner.ChildByFieldName("body").Id() &&
				f.rejectsAuthentication(p.ChildByFieldName("consequence"), owner, env) && f.authBeforeDispatch(p, owner, env) {
				o.Auth = true
			}
		}
		return
	}
}

func (f *sourceFile) rejectsAuthentication(stmt, owner *sitter.Node, env *scope) bool {
	var after *sitter.Node
	if kind(stmt) == "statement_block" {
		after = nth(stmt, 1)
		stmt = first(stmt)
	}
	switch kind(stmt) {
	case "throw_statement":
		return true
	case "expression_statement":
		// Middleware can send the response and exit with a bare return.
		if kind(after) != "return_statement" || first(after) != nil {
			return false
		}
	case "return_statement":
	default:
		return false
	}
	call := unwrapExpr(first(stmt))
	if kind(call) != "call_expression" || call.EndByte()-call.StartByte() > 4096 {
		return false
	}
	fn, args := call.ChildByFieldName("function"), call.ChildByFieldName("arguments")
	var status *sitter.Node
	method := f.text(fn.ChildByFieldName("property"))
	switch method {
	case "sendStatus":
		status = first(args)
	case "status", "code":
		if stmt.Kind() == "return_statement" {
			status = first(args)
		}
	case "text", "json", "body", "send", "end":
		if recv := fn.ChildByFieldName("object"); kind(recv) == "call_expression" {
			switch f.text(recv.ChildByFieldName("function").ChildByFieldName("property")) {
			case "status", "code":
				status = first(recv.ChildByFieldName("arguments"))
			}
		}
		if status == nil && stmt.Kind() == "return_statement" && (method == "text" || method == "json" || method == "body") {
			status = nth(args, 1) // Hono response helper.
		}
	}
	if kind(status) != "number" || status.EndByte()-status.StartByte() != 3 {
		return false
	}
	code, err := strconv.Atoi(f.text(status))
	return err == nil && (code == 401 || code == 403) && !f.callsMiddlewareContinuation(call, owner, env, 0)
}

func (f *sourceFile) callsMiddlewareContinuation(n, owner *sitter.Node, env *scope, depth int) bool {
	if depth >= maxDepth {
		return true // The rejection is unproven when the continuation check hits its bound.
	}
	if n.Kind() == "call_expression" {
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "identifier" {
			b := f.reference(fn, env)
			if f.text(fn) == "next" || (b.graphOwner == owner.Id() && b.graphSlot.Position == 3) {
				return true
			}
		}
	}
	for child := range children(n) {
		if f.callsMiddlewareContinuation(child, owner, env, depth+1) {
			return true
		}
	}
	return false
}

// The guard must precede side effects in the callback. Allow local reads such
// as extracting a header into a const before testing it.
func (f *sourceFile) authBeforeDispatch(guard, owner *sitter.Node, env *scope) bool {
	for prev, steps := guard.PrevNamedSibling(), 0; prev != nil; prev, steps = prev.PrevNamedSibling(), steps+1 {
		if steps == 8 {
			return false
		}
		switch prev.Kind() {
		case "comment":
		case "lexical_declaration":
			decl := first(prev)
			if childCount(prev) != 1 || kind(decl.ChildByFieldName("name")) != "identifier" {
				return false
			}
			value := unwrapExpr(decl.ChildByFieldName("value"))
			switch kind(value) {
			case "identifier", "string":
			case "call_expression":
				if f.headerName(value, env, owner) == "" {
					return false
				}
			case "member_expression", "subscript_expression":
				if kind(unwrapExpr(value.ChildByFieldName("object"))) != "identifier" &&
					kind(unwrapExpr(value.ChildByFieldName("object"))) != "member_expression" {
					return false
				}
			default:
				return false
			}
		default:
			return false
		}
	}
	return true
}
