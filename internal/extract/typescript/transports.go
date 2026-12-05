package typescript

import (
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

func (f *sourceFile) transportHost(id uintptr, n *sitter.Node) {
	if id == 0 || n == nil {
		return
	}
	f.transports.Options(id).Bind(f.literal(n))
}

func (f *sourceFile) dnsOptions(id uintptr, options fields) {
	enabled := options.values["enableDnsRebindingProtection"]
	if kind(enabled) == "false" {
		return
	}
	if kind(enabled) == "true" {
		f.transports.Options(id).DNS = true
		return
	}
	for _, key := range []string{"allowedHosts", "allowedOrigins"} {
		list := options.values[key]
		if kind(list) != "array" || list.NamedChildCount() == 0 {
			continue
		}
		valid := true
		for entry := range children(list) {
			v := f.literal(entry)
			if v == nil || *v == "*" {
				valid = false
				break
			}
		}
		if valid {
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
		f.dnsOptions(id, f.object(firstArg))
	case "node:http.createServer", "node:https.createServer":
		// The listener belongs to the callback or Express app passed to createServer.
		for arg := range children(args) {
			f.transports.Inherit(f.transportNode(arg, env), id)
		}
	case "@hono/node-server.serve":
		options := f.object(firstArg)
		fetch := options.values["fetch"]
		if kind(fetch) == "member_expression" && f.text(fetch.ChildByFieldName("property")) == "fetch" {
			f.transportHost(f.transportNode(fetch.ChildByFieldName("object"), env), options.values["hostname"])
		}
	case "cors", "hono/cors.cors":
		if origin := f.literal(f.object(firstArg).values["origin"]); origin != nil && *origin == "*" {
			f.transports.Options(id).CORS = true
		}
	case "hono/bearer-auth.bearerAuth":
		f.transports.Options(id).Auth = true
	}
	if ref.role == fastConstructor {
		auth := f.object(firstArg).values["authenticate"]
		if isFunction(auth) || f.reference(auth, env).handler != nil {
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
			config := f.object(firstArg)
			mode := f.literal(config.values["transportType"])
			if mode == nil {
				break
			}
			switch *mode {
			case "stdio":
				kindName = "stdio"
			case "sse":
				kindName = "sse"
			case "httpStream":
				kindName = "streamable_http"
			default:
				return
			}
			http := f.object(config.values[*mode])
			host := http.values["host"]
			if host == nil {
				host = config.values["host"]
			}
			f.transportHost(id, host)
			f.dnsOptions(id, http)
			f.transports.Inherit(id, recv)
		case "listen":
			if recv != 0 {
				host := f.object(firstArg).values["host"]
				if host == nil && args.NamedChildCount() >= 2 {
					arg := args.NamedChild(1)
					if !isFunction(arg) && f.reference(arg, env).handler == nil {
						host = arg
					}
				}
				f.transportHost(recv, host)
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
				headerMap := firstArg
				if method == "writeHead" {
					headerMap = args.NamedChild(1)
				}
				for key, value := range f.object(headerMap).values {
					if strings.EqualFold(key, "Access-Control-Allow-Origin") {
						if origin := f.literal(value); origin != nil && *origin == "*" {
							f.transports.Options(body).CORS = true
						}
					}
				}
			}
			if body != 0 && args.NamedChildCount() == 2 {
				key, value := f.literal(firstArg), f.literal(args.NamedChild(1))
				if key != nil && strings.EqualFold(*key, "Access-Control-Allow-Origin") && value != nil && *value == "*" {
					f.transports.Options(body).CORS = true
				}
			}
		}
		if method == "get" || method == "header" {
			if key := f.headerName(n, env, owner); key != "" {
				f.headerGuard(n, owner, key)
			}
		}
	}
	if kindName != "" {
		f.transports.Declare(id, kindName, *f.location(n))
		f.transports.Inherit(id, body)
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
		if f.reference(firstArg, env).qualified == "@fastify/cors" && args.NamedChildCount() >= 2 {
			if s := f.literal(f.object(args.NamedChild(1)).values["origin"]); s != nil && *s == "*" {
				f.transports.Options(dest).CORS = true
			}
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
		f.transports.Inherit(dest, f.transportMiddleware[key])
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

func (f *sourceFile) headerGuard(n, owner *sitter.Node, key string) {
	compared := false
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch p.Kind() {
		case "binary_expression":
			switch f.text(p.ChildByFieldName("operator")) {
			case "===", "!==", "==", "!=":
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
			}
			continue
		case "parenthesized_expression", "unary_expression":
			continue
		case "member_expression":
			switch f.text(p.ChildByFieldName("property")) {
			case "startsWith", "includes", "has":
				continue
			}
		case "call_expression":
			if kind(p.ChildByFieldName("function")) == "member_expression" {
				continue
			}
		case "arguments":
			call := p.Parent()
			if kind(call) != "call_expression" {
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
			} else {
				o.Auth = true
			}
		}
		return
	}
}
