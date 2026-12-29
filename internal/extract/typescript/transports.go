package typescript

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

func (f *sourceFile) proxyForImport(ref importRef, fallback uintptr) uintptr {
	if ref.file == "" || ref.name == "" {
		return fallback
	}
	if id := f.importTransportProxy[ref]; id != 0 {
		return id
	}
	f.importTransportProxy[ref] = fallback
	return fallback
}

func (f *sourceFile) transportNode(expr *sitter.Node, env *scope) uintptr {
	n := unwrapExpr(expr)
	switch kind(n) {
	case "call_expression", "new_expression", "arrow_function", "function_expression":
		return n.Id()
	case "object":
		if fetch := f.object(f.constantValue(n)).values["fetch"]; fetch != nil {
			return f.transportNode(fetch, env)
		}
		return 0
	case "identifier":
		b := f.reference(n, env)
		if b.handler != nil {
			return b.handler.Id()
		}
		return b.transportNode
	case "member_expression":
		if f.text(n.ChildByFieldName("property")) == "fetch" {
			if target := f.transportNode(n.ChildByFieldName("object"), env); target != 0 {
				return target
			}
		}
		b := f.reference(n, env)
		if b.handler != nil {
			return b.handler.Id()
		}
		return b.transportNode
	}
	return 0
}

func (f *sourceFile) transportSymbol(expr *sitter.Node, env *scope) facts.TransportSymbol {
	n := unwrapExpr(expr)
	if n == nil {
		return facts.TransportSymbol{}
	}
	switch n.Kind() {
	case "identifier", "member_expression":
		b := f.reference(n, env)
		if b.transportImport.File != "" {
			return b.transportImport
		}
		if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
			return facts.TransportSymbol{File: b.ref.file, Name: b.ref.name}
		}
	case "call_expression":
		return f.transportSymbol(n.ChildByFieldName("function"), env)
	}
	return facts.TransportSymbol{}
}

func (f *sourceFile) recordFactoryTransportReturn(fnID uintptr, expr *sitter.Node, env *scope) {
	if fnID == 0 || f.fnTransportConf[fnID] {
		return
	}
	id := f.transportNode(expr, env)
	if id == 0 {
		if _, exists := f.fnTransportReturn[fnID]; exists {
			delete(f.fnTransportReturn, fnID)
			f.fnTransportConf[fnID] = true
		}
		return
	}
	if prev, exists := f.fnTransportReturn[fnID]; !exists {
		f.fnTransportReturn[fnID] = id
	} else if prev != id {
		delete(f.fnTransportReturn, fnID)
		f.fnTransportConf[fnID] = true
	}
}

func (f *sourceFile) exportTransport(name string, node *sitter.Node, b binding) {
	if name == "" {
		return
	}
	switch {
	case b.handler != nil:
		if f.authFactoryFns[b.handler.Id()] {
			f.transports.Export(name, b.handler.Id(), false)
			return
		}
		if !f.fnTransportConf[b.handler.Id()] {
			if retID := f.fnTransportReturn[b.handler.Id()]; f.transports.HasScope(retID) {
				f.transports.Export(name, retID, true)
				return
			}
		}
		if b.handler.Kind() == "arrow_function" {
			if body := unwrapExpr(b.handler.ChildByFieldName("body")); body != nil && body.Kind() != "statement_block" {
				if (kind(body) == "call_expression" || kind(body) == "new_expression") && f.transports.HasScope(body.Id()) {
					f.transports.Export(name, body.Id(), true)
					return
				}
			}
		}
		f.transports.Export(name, b.handler.Id(), false)
	case b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" &&
		(b.transportNode == 0 || b.transportNode == f.importTransportProxy[b.ref]):
		f.transports.ReExport(name, facts.TransportSymbol{File: b.ref.file, Name: b.ref.name})
	case b.transportNode != 0:
		f.transports.Export(name, b.transportNode, false)
	case node != nil:
		u := unwrapExpr(node)
		switch kind(u) {
		case "call_expression", "new_expression", "arrow_function", "function_expression", "function_declaration":
			f.transports.Export(name, u.Id(), false)
		}
	}
}

func (f *sourceFile) deferTransport(fn func()) {
	f.remaining -= 32
	f.transportActions = append(f.transportActions, fn)
}

func (f *sourceFile) isProcessEnvExpr(n *sitter.Node) bool {
	u := unwrapExpr(n)
	if u == nil {
		return false
	}
	var obj *sitter.Node
	switch u.Kind() {
	case "member_expression", "subscript_expression":
		obj = unwrapExpr(u.ChildByFieldName("object"))
	default:
		return false
	}
	if kind(obj) != "member_expression" {
		return false
	}
	root := unwrapExpr(obj.ChildByFieldName("object"))
	return kind(root) == "identifier" && f.text(root) == "process" && f.text(obj.ChildByFieldName("property")) == "env"
}

func (f *sourceFile) envDefaultHost(n *sitter.Node) (*string, bool) {
	u := unwrapExpr(f.constantValue(n))
	if kind(u) == "ternary_expression" {
		condition := unwrapExpr(u.ChildByFieldName("condition"))
		consequence := unwrapExpr(u.ChildByFieldName("consequence"))
		if f.isProcessEnvExpr(condition) && f.isProcessEnvExpr(consequence) && f.text(condition) == f.text(consequence) {
			lit := f.literal(f.constantValue(u.ChildByFieldName("alternative")))
			return lit, lit != nil
		}
		return nil, false
	}
	if kind(u) != "binary_expression" {
		return nil, false
	}
	op := f.text(u.ChildByFieldName("operator"))
	if op != "||" && op != "??" {
		return nil, false
	}
	if !f.envHostChain(u.ChildByFieldName("left"), 0) {
		return nil, false
	}
	if lit := f.literal(f.constantValue(u.ChildByFieldName("right"))); lit != nil {
		return lit, true
	}
	return nil, false
}

func (f *sourceFile) envHostChain(n *sitter.Node, depth int) bool {
	if depth > maxConstDepth || f.remaining < 0 {
		return false
	}
	f.remaining--
	u := unwrapExpr(f.constantValue(n))
	if f.isProcessEnvExpr(u) {
		return true
	}
	if kind(u) != "binary_expression" {
		return false
	}
	op := f.text(u.ChildByFieldName("operator"))
	return (op == "||" || op == "??") && f.envHostChain(u.ChildByFieldName("left"), depth+1) && f.envHostChain(u.ChildByFieldName("right"), depth+1)
}

func (f *sourceFile) transportHost(id uintptr, n *sitter.Node) {
	if id == 0 || n == nil {
		return
	}
	if lit := f.literal(f.constantValue(n)); lit != nil {
		f.transports.Options(id).Bind(lit)
		return
	}
	if envLit, ok := f.envDefaultHost(n); ok && envLit != nil {
		f.transports.Options(id).BindWithSource(envLit, "env_default")
		return
	}
	f.transports.Options(id).Bind(nil)
}

func (f *sourceFile) dnsOptions(id uintptr, options fields) {
	enabled := f.constantValue(options.values["enableDnsRebindingProtection"])
	wildcard := false
	restricted := false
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
			if v == nil {
				valid = false
				continue
			}
			if strings.TrimSpace(*v) == "*" {
				wildcard = true
				valid = false
			}
		}
		if count > 0 && valid {
			restricted = true
		}
	}
	opts := f.transports.Options(id)
	if wildcard {
		opts.WildcardAllowedHosts = true
	}
	if kind(enabled) == "false" {
		opts.DNSDisabled = true
		return
	}
	if restricted && !wildcard {
		opts.DNS = true
		opts.ExplicitHostOrigin = true
	} else if kind(enabled) == "true" {
		opts.DNS = true
	}
}

func (f *sourceFile) dnsOptionsFromArgs(id uintptr, args *sitter.Node) {
	count := 0
	for arg := range children(args) {
		count++
		if count > 8 {
			return
		}
		opts := f.object(f.constantValue(arg))
		if len(opts.values) == 0 {
			continue
		}
		if opts.values["enableDnsRebindingProtection"] == nil &&
			opts.values["allowedHosts"] == nil &&
			opts.values["allowedOrigins"] == nil {
			continue
		}
		f.dnsOptions(id, opts)
	}
}

func (f *sourceFile) regexPattern(n *sitter.Node) (string, bool) {
	u := unwrapExpr(n)
	if kind(u) != "regex" {
		return "", false
	}
	if pat := u.ChildByFieldName("pattern"); pat != nil {
		return f.text(pat), true
	}
	raw := f.text(u)
	if len(raw) >= 2 && raw[0] == '/' {
		if end := strings.LastIndexByte(raw, '/'); end > 0 {
			return raw[1:end], true
		}
	}
	return "", false
}

func (f *sourceFile) isPermissiveOriginCallback(fn *sitter.Node) bool {
	u := unwrapExpr(fn)
	if !isFunction(u) || u.EndByte()-u.StartByte() > 512 {
		return false
	}
	var originParam, cbParam string
	params := u.ChildByFieldName("parameters")
	if params == nil {
		if single := u.ChildByFieldName("parameter"); kind(single) == "identifier" {
			originParam = f.text(single)
		}
	} else {
		if p0 := first(params); p0 != nil {
			originParam = f.paramIdent(p0)
		}
		if p1 := nth(params, 1); p1 != nil {
			cbParam = f.paramIdent(p1)
		}
	}
	body := u.ChildByFieldName("body")
	if body == nil {
		return false
	}
	expr := unwrapExpr(body)
	if kind(expr) == "statement_block" {
		if childCount(expr) != 1 {
			return false
		}
		stmt := first(expr)
		switch kind(stmt) {
		case "return_statement", "expression_statement":
			expr = unwrapExpr(first(stmt))
		default:
			return false
		}
	}
	if kind(expr) == "true" || (originParam != "" && kind(expr) == "identifier" && f.text(expr) == originParam) {
		return true
	}
	if cbParam != "" && kind(expr) == "call_expression" {
		callee := unwrapExpr(expr.ChildByFieldName("function"))
		if kind(callee) == "identifier" && f.text(callee) == cbParam {
			second := unwrapExpr(nth(expr.ChildByFieldName("arguments"), 1))
			if kind(second) == "true" || (originParam != "" && kind(second) == "identifier" && f.text(second) == originParam) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) paramIdent(p *sitter.Node) string {
	switch kind(p) {
	case "identifier":
		return f.text(p)
	case "required_parameter", "optional_parameter":
		if pat := p.ChildByFieldName("pattern"); kind(pat) == "identifier" {
			return f.text(pat)
		}
	}
	return ""
}

func (f *sourceFile) applyCORSOptions(id uintptr, optsNode *sitter.Node, bareDefaultWildcard bool) {
	if optsNode == nil {
		if bareDefaultWildcard {
			f.transports.Options(id).CORS = true
		}
		return
	}
	resolved := f.constantValue(optsNode)
	if kind(resolved) != "object" {
		return
	}
	obj := f.object(resolved)
	opts := f.transports.Options(id)
	creds := f.constantValue(obj.values["credentials"])
	credentialString := f.literal(creds)
	if kind(creds) == "true" || (kind(creds) == "number" && f.text(creds) == "1") ||
		(credentialString != nil && *credentialString == "true") {
		opts.CredentialsCORS = true
	}
	originNode := obj.values["origin"]
	if originNode == nil {
		if bareDefaultWildcard && obj.complete {
			opts.CORS = true
		}
		return
	}
	orig := f.constantValue(originNode)
	switch kind(orig) {
	case "true":
		opts.ReflectedCORS = true
	case "regex":
		if pat, ok := f.regexPattern(orig); ok && facts.IsPermissiveOriginRegex(pat) {
			opts.ReflectedCORS = true
		}
	case "array":
		for item := range children(orig) {
			el := f.constantValue(item)
			if s := f.literal(el); s != nil && *s == "*" {
				opts.CORS = true
			} else if pat, ok := f.regexPattern(el); ok && facts.IsPermissiveOriginRegex(pat) {
				opts.ReflectedCORS = true
			}
		}
	default:
		if s := f.literal(orig); s != nil && *s == "*" {
			opts.CORS = true
		} else if f.isPermissiveOriginCallback(orig) {
			opts.ReflectedCORS = true
		}
	}
}

func (f *sourceFile) isOriginHeaderExpr(n *sitter.Node, env *scope, owner *sitter.Node) bool {
	u := unwrapExpr(n)
	if u == nil {
		return false
	}
	switch u.Kind() {
	case "identifier":
		return f.reference(u, env).header == "origin"
	case "member_expression", "subscript_expression", "call_expression":
		return f.headerName(u, env, owner) == "origin"
	case "binary_expression":
		op := f.text(u.ChildByFieldName("operator"))
		switch op {
		case "||", "??":
			if f.isOriginHeaderExpr(u.ChildByFieldName("left"), env, owner) {
				return true
			}
			return f.tsIsAbsentValue(u.ChildByFieldName("left")) && f.isOriginHeaderExpr(u.ChildByFieldName("right"), env, owner)
		case "&&":
			return f.isOriginHeaderExpr(u.ChildByFieldName("left"), env, owner) && f.isOriginHeaderExpr(u.ChildByFieldName("right"), env, owner)
		}
	}
	return false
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
	if n.Kind() == "call_expression" && body != 0 {
		callFn := unwrapExpr(fn)
		var target uintptr
		var sym facts.TransportSymbol
		switch kind(callFn) {
		case "identifier":
			if b, ok := env.lookup(f.text(callFn)); ok {
				target = b.transportNode
				if target == 0 && b.handler != nil {
					target = b.handler.Id()
				}
				if target != 0 && (b.transportNode != 0 || (b.handler != nil && (f.transports.HasScope(target) || f.transports.IsLinked(target)))) {
					if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
						sym = facts.TransportSymbol{File: b.ref.file, Name: b.ref.name}
					}
				} else {
					target = 0
				}
			}
		case "member_expression":
			if f.text(callFn.ChildByFieldName("property")) == "fetch" {
				obj := unwrapExpr(callFn.ChildByFieldName("object"))
				if kind(obj) == "identifier" {
					if b, ok := env.lookup(f.text(obj)); ok {
						target = b.transportNode
						if target == 0 && b.handler != nil {
							target = b.handler.Id()
						}
						relevant := b.transportNode != 0 || (b.handler != nil && (f.transports.HasScope(target) || f.transports.IsLinked(target)))
						if target != 0 && !relevant {
							target = 0
						}
					}
				} else {
					target = f.transportNode(obj, env)
				}
			}
		case "call_expression":
			if innerFn := unwrapExpr(callFn.ChildByFieldName("function")); innerFn != nil {
				ref := f.reference(innerFn, env)
				if strings.HasPrefix(ref.qualified, "@modelcontextprotocol/node.") &&
					strings.HasSuffix(ref.qualified, ".toNodeHandler") {
					target = callFn.Id()
				}
			}
		}
		if target != 0 && target != n.Id() && target != body {
			f.transports.Inherit(target, body)
			if sym.File != "" {
				f.transports.MountImport(sym, body)
			}
		}
	}
	var kindName string
	switch ref.qualified {
	case "@modelcontextprotocol/sdk/server/stdio.StdioServerTransport", "@modelcontextprotocol/server.StdioServerTransport", "@modelcontextprotocol/node.StdioServerTransport":
		kindName = "stdio"
	case "@modelcontextprotocol/server.serveStdio":
		kindName = "stdio"
	case "@modelcontextprotocol/sdk/server/sse.SSEServerTransport", "@modelcontextprotocol/server.SSEServerTransport", "@modelcontextprotocol/node.SSEServerTransport":
		kindName = "sse"
	case "@modelcontextprotocol/sdk/server/streamableHttp.StreamableHTTPServerTransport",
		"@modelcontextprotocol/server.WebStandardStreamableHTTPServerTransport", "@modelcontextprotocol/server.StreamableHTTPServerTransport",
		"@modelcontextprotocol/node.NodeStreamableHTTPServerTransport", "@modelcontextprotocol/node.StreamableHTTPServerTransport":
		kindName = "streamable_http"
		f.deferTransport(func() {
			f.dnsOptionsFromArgs(id, args)
		})
	case "@modelcontextprotocol/server.createMcpHandler":
		kindName = "streamable_http"
		f.transports.Options(id).HelperOnly = true
		f.deferTransport(func() {
			f.dnsOptionsFromArgs(id, args)
		})
	case "@modelcontextprotocol/node.toNodeHandler":
		f.transports.Inherit(f.transportNode(firstArg, env), id)
		if sym := f.transportSymbol(firstArg, env); sym.File != "" {
			f.transports.MountImport(sym, id)
		}
		f.deferTransport(func() {
			f.dnsOptionsFromArgs(id, args)
		})
	case "express", "@modelcontextprotocol/express.createMcpExpressApp", "@modelcontextprotocol/sdk/server/express.createMcpExpressApp":
		if f.expressApps == nil {
			f.expressApps = make(map[uintptr]bool)
		}
		f.expressApps[id] = true
		f.transports.MarkExpressOrNode(id)
		if ref.qualified != "express" {
			f.transports.Options(id).FrameworkDefaultDNS = true
			f.deferTransport(func() {
				f.dnsOptionsFromArgs(id, args)
			})
		}
	case "express.Router":
		if f.expressRouters == nil {
			f.expressRouters = make(map[uintptr]bool)
		}
		f.expressRouters[id] = true
		f.transports.Options(id)
	case "fastify", "hono.Hono":
		f.transports.Options(id)
	case "node:http.createServer", "node:https.createServer":
		if f.nodeListeners == nil {
			f.nodeListeners = make(map[uintptr]bool)
		}
		f.nodeListeners[id] = true
		f.transports.MarkExpressOrNode(id)
		// The listener belongs to the callback or Express app passed to createServer.
		for arg := range children(args) {
			f.transports.Inherit(f.transportNode(arg, env), id)
			if sym := f.transportSymbol(arg, env); sym.File != "" {
				f.transports.MountImport(sym, id)
			}
		}
	case "@hono/node-server.serve":
		options := f.object(firstArg)
		fetch := options.values["fetch"]
		if kind(fetch) == "member_expression" && f.text(fetch.ChildByFieldName("property")) == "fetch" {
			obj := fetch.ChildByFieldName("object")
			target := f.transportNode(obj, env)
			sym := f.transportSymbol(obj, env)
			hostNode := options.values["hostname"]
			f.deferTransport(func() {
				if target != 0 {
					f.transportHost(target, hostNode)
				}
				if sym.File != "" {
					mountID := target
					if mountID == 0 {
						mountID = id
						f.transportHost(mountID, hostNode)
					}
					f.transports.MountImport(sym, mountID)
				}
			})
		}
	case "cors", "hono/cors.cors":
		f.deferTransport(func() {
			f.applyCORSOptions(id, firstArg, true)
		})
	case "hono/bearer-auth.bearerAuth", "@modelcontextprotocol/express.requireBearerAuth":
		f.transports.Options(id).Auth = true
	}
	if f.isSDKLocalhostGuardRef(ref) {
		f.markHostOriginGuardScope(id)
	}
	if localFn := ref.handler; localFn != nil {
		if f.fnTransportReturnIsHostOriginGuard(localFn.Id()) {
			f.markHostOriginGuardScope(id)
		} else if localFn.StartByte() > n.StartByte() {
			f.deferTransport(func() {
				if f.fnTransportReturnIsHostOriginGuard(localFn.Id()) {
					f.markHostOriginGuardScope(id)
				}
			})
		}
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
		recvSym := f.transportSymbol(obj, env)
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
				f.transports.Options(id).DefaultLoopback = true
				f.transportHost(id, host)
				f.dnsOptions(id, http)
				f.transports.Inherit(id, recv)
				if recvSym.File != "" {
					f.transports.InheritImport(id, recvSym)
				}
				f.transports.Declare(id, fastKind, loc)
				f.transports.Inherit(id, body)
			})
		case "listen":
			if recv != 0 || recvSym.File != "" {
				targetID := recv
				if targetID == 0 {
					targetID = id
				}
				second := nth(args, 1)
				secondIsHandler := second != nil && (isFunction(second) || f.reference(second, env).handler != nil)
				f.deferTransport(func() {
					f.transports.Options(targetID).DefaultLoopback = true
					options := f.constantValue(firstArg)
					fields := f.object(options)
					host := fields.values["host"]
					switch {
					case host != nil:
						f.transportHost(targetID, host)
					case kind(options) == "object" && !fields.complete:
						f.transports.Options(targetID).Bind(nil)
					case kind(options) != "object" && second != nil && !secondIsHandler && kind(second) != "number":
						f.transportHost(targetID, second)
					case f.nodeListeners[targetID] || f.expressApps[targetID]:
						// Numeric port overloads and options with a port use the
						// unspecified address. Paths and handles have no TCP bind.
						if kind(options) == "object" && fields.values["port"] == nil || kind(options) == "string" {
							f.transports.Options(targetID).Bind(nil)
						} else {
							f.transports.Options(targetID).Bind(new("::"))
						}
					case recvSym.File != "":
						if kind(options) == "object" && fields.values["port"] == nil || kind(options) == "string" {
							f.transports.Options(targetID).Bind(nil)
						} else {
							f.transports.Options(targetID).ImplicitNodeHost = true
						}
					}
					if recvSym.File != "" {
						f.transports.MountImport(recvSym, targetID)
					}
				})
			}
		case "connect":
			f.transports.Inherit(f.transportNode(firstArg, env), body)
		case "handleRequest", "handlePostMessage", "fetch":
			f.transports.Inherit(recv, body)
		case "use", "get", "post", "all", "addHook", "register":
			if recv != 0 || recvSym.File != "" {
				appID := recv
				if appID == 0 {
					appID = id
				}
				f.registerTransportMiddleware(n, appID, recvSym, method, env)
			}
		case "writeHead", "header", "set", "setHeader", "headers":
			if body != 0 {
				second := nth(args, 1)
				third := nth(args, 2)
				argc := childCount(args)
				firstIsOrigin := f.isOriginHeaderExpr(firstArg, env, owner)
				secondIsOrigin := f.isOriginHeaderExpr(second, env, owner)
				var mapOriginKeys map[string]bool
				headerMapArg := firstArg
				if method == "writeHead" {
					headerMapArg = second
					if kind(unwrapExpr(headerMapArg)) != "object" && third != nil {
						headerMapArg = third
					}
				}
				for key, value := range f.object(headerMapArg).values {
					if strings.EqualFold(key, "Access-Control-Allow-Origin") && f.isOriginHeaderExpr(value, env, owner) {
						if mapOriginKeys == nil {
							mapOriginKeys = make(map[string]bool)
						}
						mapOriginKeys[key] = true
					}
				}
				f.deferTransport(func() {
					opts := f.transports.Options(body)
					headerMap := firstArg
					if method == "writeHead" {
						headerMap = second
						if kind(f.constantValue(headerMap)) != "object" && third != nil {
							headerMap = third
						}
					}
					for key, value := range f.object(f.constantValue(headerMap)).values {
						switch {
						case strings.EqualFold(key, "Access-Control-Allow-Origin"):
							if origin := f.literal(f.constantValue(value)); origin != nil && *origin == "*" {
								opts.CORS = true
							} else if mapOriginKeys[key] && !opts.ExplicitHostOrigin {
								opts.ReflectedCORS = true
							}
						case strings.EqualFold(key, "Access-Control-Allow-Credentials"):
							v := f.constantValue(value)
							if kind(v) == "true" {
								opts.CredentialsCORS = true
							} else if s := f.literal(v); s != nil && strings.EqualFold(*s, "true") {
								opts.CredentialsCORS = true
							}
						}
					}
					if argc == 2 {
						key := f.literal(f.constantValue(firstArg))
						valNode := f.constantValue(second)
						value := f.literal(valNode)
						if key != nil {
							switch {
							case strings.EqualFold(*key, "Access-Control-Allow-Origin"):
								if value != nil && *value == "*" {
									opts.CORS = true
								} else if (secondIsOrigin || firstIsOrigin) && !opts.ExplicitHostOrigin {
									opts.ReflectedCORS = true
								}
							case strings.EqualFold(*key, "Access-Control-Allow-Credentials"):
								if kind(valNode) == "true" || (value != nil && strings.EqualFold(*value, "true")) {
									opts.CredentialsCORS = true
								}
							}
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

func isSDKLocalhostGuardName(name string) bool {
	switch strings.ToLower(name) {
	case "localhostoriginvalidation", "localhosthostvalidation",
		"localhostoriginmiddleware", "localhosthostmiddleware":
		return true
	}
	return false
}

func (f *sourceFile) isSDKLocalhostGuardRef(b binding) bool {
	if !strings.HasPrefix(b.qualified, "@modelcontextprotocol/") {
		return false
	}
	name := b.qualified[strings.LastIndexByte(b.qualified, '.')+1:]
	return isSDKLocalhostGuardName(name)
}

func (f *sourceFile) isHostOriginGuardScope(id uintptr) bool {
	if id == 0 || !f.transports.HasScope(id) {
		return false
	}
	opts := f.transports.Options(id)
	return opts.DNS && opts.ExplicitHostOrigin
}

func (f *sourceFile) markHostOriginGuardScope(id uintptr) {
	if id == 0 {
		return
	}
	opts := f.transports.Options(id)
	opts.DNS = true
	opts.ExplicitHostOrigin = true
}

func (f *sourceFile) fnTransportReturnIsHostOriginGuard(fnID uintptr) bool {
	if fnID == 0 || f.fnTransportConf[fnID] {
		return false
	}
	return f.isHostOriginGuardScope(f.fnTransportReturn[fnID])
}

func hostOriginGuardContext(call, owner *sitter.Node) (condition, returned bool) {
	if call == nil || owner == nil {
		return false, false
	}
	for p := call.Parent(); p != nil; p = p.Parent() {
		if p.Id() == owner.Id() {
			if kind(p) == "arrow_function" {
				body := p.ChildByFieldName("body")
				if body != nil && kind(body) != "statement_block" &&
					call.StartByte() >= body.StartByte() && call.EndByte() <= body.EndByte() {
					return false, true
				}
			}
			return false, false
		}
		if isFunction(p) {
			return false, false
		}
		switch p.Kind() {
		case "if_statement":
			cond := p.ChildByFieldName("condition")
			return cond != nil && call.StartByte() >= cond.StartByte() && call.EndByte() <= cond.EndByte(), false
		case "ternary_expression":
			cond := p.ChildByFieldName("condition")
			return cond != nil && call.StartByte() >= cond.StartByte() && call.EndByte() <= cond.EndByte(), false
		case "return_statement":
			return false, true
		case "statement_block":
			return false, false
		}
	}
	return false, false
}

func (f *sourceFile) observeHostOriginGuardCall(n *sitter.Node, env *scope, owner *sitter.Node) {
	if n == nil || owner == nil || f.remaining < 0 {
		return
	}
	inCondition, inReturn := hostOriginGuardContext(n, owner)
	if !inCondition && !inReturn {
		return
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	if fn == nil {
		return
	}
	switch kind(fn) {
	case "identifier", "member_expression":
		b := f.reference(fn, env)
		if f.isHostOriginGuardScope(b.transportNode) || (b.handler != nil && f.isHostOriginGuardScope(b.handler.Id())) {
			f.markHostOriginGuardScope(owner.Id())
			return
		}
		if b.handler != nil && b.handler.StartByte() > n.StartByte() {
			f.deferTransport(func() {
				if f.isHostOriginGuardScope(b.handler.Id()) {
					f.markHostOriginGuardScope(owner.Id())
				}
			})
		}
	case "call_expression":
		if f.isHostOriginGuardScope(fn.Id()) {
			f.markHostOriginGuardScope(owner.Id())
			return
		}
		f.deferTransport(func() {
			if f.isHostOriginGuardScope(fn.Id()) {
				f.markHostOriginGuardScope(owner.Id())
			}
		})
	}
}

func (f *sourceFile) registerTransportMiddleware(n *sitter.Node, app uintptr, appSym facts.TransportSymbol, method string, env *scope) {
	args := n.ChildByFieldName("arguments")
	firstArg := first(args)
	// Each registration inherits the middleware installed before it. Keep route
	// callbacks separate even when GET and POST share the same literal path.
	key := transportRoute{app: app}
	dest := n.Id()
	f.transports.MarkRouteMount(dest)
	global := key
	explicitPath := f.literal(firstArg)
	guardPrefix := ""
	guardExact := false
	switch method {
	case "register":
		if f.reference(firstArg, env).qualified == "@fastify/cors" {
			opts := nth(args, 1)
			f.deferTransport(func() {
				f.applyCORSOptions(dest, opts, true)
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
		if explicitPath == nil && method != "use" {
			return
		}
		if explicitPath != nil && *explicitPath != "*" && *explicitPath != "/*" && (*explicitPath != "/" || method != "use") {
			key.path = *explicitPath
		}
		if method == "use" && (explicitPath == nil || *explicitPath == "/") {
			var handlers []*sitter.Node
			for arg := range children(args) {
				if explicitPath != nil && firstArg != nil && arg.Id() == firstArg.Id() {
					continue
				}
				handlers = append(handlers, arg)
			}
			if len(handlers) == 1 {
				if fn := f.middlewareFunctionNode(handlers[0], env); fn != nil {
					if prefix, exact, ok := f.tsMiddlewareGuardPrefix(fn); ok && prefix != "" && prefix != "/" {
						guardPrefix = prefix
						guardExact = exact
					}
				}
			}
		}
	}
	guarded := guardPrefix != "" || guardExact
	f.transports.Inherit(dest, app)
	f.transports.Inherit(dest, f.transportMiddleware[global])
	if key != global {
		if f.expressApps[app] || f.expressRouters[app] {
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
	if !guarded {
		for _, gm := range f.transportGuarded[app] {
			if key.path == "" || tsGuardPathCoversExact(gm.prefix, key.path, gm.exact) {
				f.transports.Inherit(dest, gm.scope)
			}
		}
	}
	if method == "use" || method == "addHook" || method == "register" {
		if f.transportMiddleware == nil {
			f.transportMiddleware = make(map[transportRoute]uintptr)
		}
		if guarded {
			if f.transportGuarded == nil {
				f.transportGuarded = make(map[uintptr][]transportGuardedMiddleware)
			}
			f.transportGuarded[app] = append(f.transportGuarded[app], transportGuardedMiddleware{prefix: guardPrefix, exact: guardExact, scope: dest})
		} else {
			f.transportMiddleware[key] = dest
		}
		if appSym.File != "" && key == global {
			f.transports.MountImport(appSym, dest)
		}
	}
	for arg := range children(args) {
		h := f.transportNode(arg, env)
		if h != 0 {
			f.transports.Middleware(dest, h)
			f.transports.Mount(h, dest)
		}
		if f.isSDKLocalhostGuardRef(f.reference(arg, env)) {
			f.markHostOriginGuardScope(dest)
		}
		if sym := f.transportSymbol(arg, env); sym.File != "" {
			f.transports.MiddlewareImport(dest, sym)
			f.transports.MountImport(sym, dest)
		}
		u := unwrapExpr(arg)
		if kind(u) == "call_expression" && f.authCallArgsLiteral(u) {
			if sym := f.transportSymbol(arg, env); sym.File != "" {
				f.transports.MiddlewareCall(dest, sym)
			}
			callee := unwrapExpr(u.ChildByFieldName("function"))
			if localFn := f.reference(callee, env).handler; localFn != nil {
				hID := h
				if hID == 0 {
					hID = u.Id()
				}
				fnNode := localFn
				f.deferTransport(func() {
					if f.authFactoryFns[fnNode.Id()] {
						f.transports.Options(hID).Auth = true
					}
				})
			}
		}
	}
}

func (f *sourceFile) tsHeaderReceiverRoot(obj *sitter.Node, env *scope, owner *sitter.Node, requireHeaders bool) bool {
	if owner == nil {
		return false
	}
	n := unwrapExpr(obj)
	seenHeaders := false
	for depth := 0; depth < 5 && n != nil; depth++ {
		switch kind(n) {
		case "identifier":
			if requireHeaders && !seenHeaders {
				return false
			}
			return f.reference(n, env).paramOwner == owner.Id()
		case "member_expression":
			prop := f.text(n.ChildByFieldName("property"))
			switch prop {
			case "headers":
				seenHeaders = true
			case "req", "raw":
			default:
				return false
			}
			n = unwrapExpr(n.ChildByFieldName("object"))
		default:
			return false
		}
	}
	return false
}

func normalizeAuthHeaderKey(key string) string {
	switch strings.ToLower(key) {
	case "authorization", "x-api-key", "origin", "host":
		return strings.ToLower(key)
	}
	return ""
}

// A header getter must be rooted in the current callback's request (or Hono context).
func (f *sourceFile) headerName(n *sitter.Node, env *scope, owner *sitter.Node) string {
	if owner == nil {
		return ""
	}
	n = unwrapExpr(n)
	if n == nil {
		return ""
	}
	if recv, ok := f.tsStringNormalizationCall(n); ok {
		return f.headerName(recv, env, owner)
	}
	if base, ok := f.tsAuthTokenSplitBase(n); ok {
		if f.headerName(base, env, owner) == "authorization" {
			return "authorization"
		}
		return ""
	}
	switch kind(n) {
	case "identifier":
		return f.reference(n, env).header
	case "member_expression", "subscript_expression":
		obj := n.ChildByFieldName("object")
		if !f.tsHeaderReceiverRoot(obj, env, owner, true) {
			return ""
		}
		key := f.text(n.ChildByFieldName("property"))
		if s := f.literal(n.ChildByFieldName("index")); s != nil {
			key = *s
		}
		return normalizeAuthHeaderKey(key)
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) != "member_expression" {
			return ""
		}
		method := f.text(fn.ChildByFieldName("property"))
		if method != "get" && method != "header" {
			return ""
		}
		if !f.tsHeaderReceiverRoot(fn.ChildByFieldName("object"), env, owner, false) {
			return ""
		}
		if s := f.literal(onlyArgument(n.ChildByFieldName("arguments"))); s != nil {
			return normalizeAuthHeaderKey(*s)
		}
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		if op == "&&" || op == "||" || op == "??" {
			left := f.headerName(n.ChildByFieldName("left"), env, owner)
			right := f.headerName(n.ChildByFieldName("right"), env, owner)
			if left != "" && (right == "" || right == left) {
				return left
			}
			if left == "" && right != "" && f.tsIsAbsentValue(n.ChildByFieldName("left")) {
				return right
			}
		}
	}
	return ""
}

func (f *sourceFile) headerGuard(n, owner *sitter.Node, key string, env *scope) {
	auth := key != "origin" && key != "host"
	compared, rejectsMissing, disjunction := false, false, false
	var predicateCall, hostOriginHelperCall uintptr
	pendingPredicate, pendingHostGuard := false, false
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
					unwrapped := unwrapExpr(operand)
					switch kind(unwrapped) {
					case "null", "undefined", "true", "false":
						compared = false
					}
					if literal := f.literal(unwrapped); literal != nil && (*literal == "" || *literal == "*") {
						compared = false
					}
				}
			default:
				if auth {
					return
				}
			}
			continue
		case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "await_expression":
			continue
		case "unary_expression":
			if kind(p.ChildByFieldName("operator")) != "!" || (auth && disjunction) {
				return
			}
			rejectsMissing = !rejectsMissing
			continue
		case "member_expression":
			prop := f.text(p.ChildByFieldName("property"))
			switch prop {
			case "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString":
				if p.ChildByFieldName("object").Id() == child.Id() || f.text(unwrapExpr(p.ChildByFieldName("object"))) == f.text(unwrapExpr(child)) {
					continue
				}
			case "split", "at", "slice":
				if f.text(unwrapExpr(p.ChildByFieldName("object"))) == f.text(unwrapExpr(child)) {
					continue
				}
			case "startsWith", "includes", "has":
				if !auth {
					continue
				}
			}
		case "subscript_expression":
			if f.text(unwrapExpr(p.ChildByFieldName("object"))) == f.text(unwrapExpr(child)) {
				continue
			}
		case "call_expression":
			if auth && p.Id() == predicateCall {
				continue
			}
			if p.Id() == hostOriginHelperCall {
				continue
			}
			if _, ok := f.tsStringNormalizationCall(p); ok {
				continue
			}
			if callee := unwrapExpr(p.ChildByFieldName("function")); kind(callee) == "member_expression" {
				if prop := f.text(callee.ChildByFieldName("property")); prop == "split" || prop == "at" {
					continue
				}
			}
			if !auth && kind(p.ChildByFieldName("function")) == "member_expression" {
				continue
			}
		case "arguments":
			call := p.Parent()
			if kind(call) != "call_expression" {
				return
			}
			if auth {
				if f.provenAuthPredicate(call, child, env) {
					predicateCall = call.Id()
					continue
				}
				if target, awaited, ok := f.importedAuthPredicateCall(call, child, env); ok {
					f.transports.AuthPredicateImport(owner.Id(), target, awaited)
					predicateCall = call.Id()
					pendingPredicate = true
					continue
				}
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
			if kind(fn) == "identifier" || kind(fn) == "member_expression" {
				if f.isLocalhostGuardCall(call, env) {
					compared = true
					hostOriginHelperCall = call.Id()
					continue
				}
				if target, ok := f.importedLocalhostGuardCall(call, env); ok {
					f.transports.LocalhostGuardImport(owner.Id(), target)
					hostOriginHelperCall = call.Id()
					pendingHostGuard = true
					continue
				}
			}
		case "if_statement", "ternary_expression":
			o := f.transports.Options(owner.Id())
			if key == "origin" || key == "host" {
				if compared && !pendingHostGuard {
					o.DNS = true
					o.ExplicitHostOrigin = true
				}
			} else if p.Kind() == "if_statement" && rejectsMissing &&
				p.ChildByFieldName("condition").Id() == child.Id() &&
				p.Parent() != nil && p.Parent().Id() == owner.ChildByFieldName("body").Id() &&
				f.rejectsAuthentication(p.ChildByFieldName("consequence"), owner, env) && f.authBeforeDispatch(p, owner, env) {
				if !pendingPredicate {
					o.Auth = true
				}
			}
		}
		return
	}
}

// isLocalhostGuardCall recognizes a locally defined localhost host/origin
// validation helper (e.g. isLocalhostOrigin(origin)).
func (f *sourceFile) isLocalhostGuardCall(call *sitter.Node, env *scope) bool {
	if call == nil || kind(call) != "call_expression" {
		return false
	}
	callee := unwrapExpr(call.ChildByFieldName("function"))
	if kind(callee) != "identifier" && kind(callee) != "member_expression" {
		return false
	}
	if f.isSDKLocalhostGuardRef(f.reference(callee, env)) {
		return true
	}
	helper := f.bindingHandler(f.reference(callee, env))
	if helper == nil {
		return false
	}
	return f.provenLocalhostGuardFunction(helper)
}

func (f *sourceFile) importedLocalhostGuardCall(call *sitter.Node, env *scope) (facts.TransportSymbol, bool) {
	if call == nil || kind(call) != "call_expression" {
		return facts.TransportSymbol{}, false
	}
	callee := unwrapExpr(call.ChildByFieldName("function"))
	if kind(callee) != "identifier" && kind(callee) != "member_expression" {
		return facts.TransportSymbol{}, false
	}
	if kind(callee) == "identifier" {
		name := strings.ToLower(f.text(callee))
		if !strings.Contains(name, "localhost") && !strings.Contains(name, "loopback") {
			return facts.TransportSymbol{}, false
		}
	}
	ref := f.reference(callee, env)
	if f.bindingHandler(ref) != nil || ref.ref.file == "" || ref.ref.name == "" || ref.ref.name == "*" {
		return facts.TransportSymbol{}, false
	}
	return facts.TransportSymbol{File: ref.ref.file, Name: ref.ref.name}, true
}

// importedAuthPredicateCall records a call whose proof lives in an exported
// predicate function from another snapshot file.
func (f *sourceFile) importedAuthPredicateCall(call, header *sitter.Node, env *scope) (facts.TransportSymbol, bool, bool) {
	if call == nil || kind(call) != "call_expression" {
		return facts.TransportSymbol{}, false, false
	}
	callee := unwrapExpr(call.ChildByFieldName("function"))
	if kind(callee) != "identifier" && kind(callee) != "member_expression" {
		return facts.TransportSymbol{}, false, false
	}
	ref := f.reference(callee, env)
	if f.bindingHandler(ref) != nil || ref.ref.file == "" || ref.ref.name == "" || ref.ref.name == "*" {
		return facts.TransportSymbol{}, false, false
	}
	args := call.ChildByFieldName("arguments")
	if args == nil || childCount(args) == 0 || kind(first(args)) == "spread_element" {
		return facts.TransportSymbol{}, false, false
	}
	headerID := unwrapExpr(header).Id()
	matched := false
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			return facts.TransportSymbol{}, false, false
		}
		if unwrapExpr(arg).Id() == headerID {
			matched = true
			continue
		}
		v := f.classifyAuthValue(arg, nil, "", env, 0, nil)
		if !v.isSecret() {
			return facts.TransportSymbol{}, false, false
		}
	}
	if !matched {
		return facts.TransportSymbol{}, false, false
	}
	return facts.TransportSymbol{File: ref.ref.file, Name: ref.ref.name}, tsCallAwaited(call), true
}

func (f *sourceFile) rejectsAuthentication(stmt, owner *sitter.Node, env *scope) bool {
	var after *sitter.Node
	if kind(stmt) == "statement_block" {
		after = nth(stmt, 1)
		stmt = first(stmt)
	}
	return f.rejectsAuthenticationSequence(stmt, after, owner, env)
}

func (f *sourceFile) rejectsAuthenticationSequence(stmt, after, owner *sitter.Node, env *scope) bool {
	if stmt == nil {
		return false
	}
	returning := false
	switch kind(stmt) {
	case "throw_statement":
		return true
	case "expression_statement":
		// Middleware can send the response and exit with a bare return.
		if kind(after) != "return_statement" || first(after) != nil {
			return false
		}
	case "return_statement":
		returning = true
	default:
		return false
	}
	call := unwrapExpr(first(stmt))
	if call == nil || call.EndByte()-call.StartByte() > 4096 {
		return false
	}
	status := f.tsRejectionStatus(call, returning)
	status = unwrapExpr(f.constantValue(status))
	if kind(status) != "number" || status.EndByte()-status.StartByte() != 3 {
		return false
	}
	code, err := strconv.Atoi(f.text(status))
	return err == nil && (code == 401 || code == 403) && !f.callsMiddlewareContinuation(call, owner, env, 0)
}

func (f *sourceFile) rejectsAuthenticationAtEnd(stmt, owner *sitter.Node, env *scope) bool {
	if stmt == nil {
		return false
	}
	if kind(stmt) == "expression_statement" {
		expr := unwrapExpr(first(stmt))
		if expr == nil || expr.EndByte()-expr.StartByte() > 4096 {
			return false
		}
		status := unwrapExpr(f.constantValue(f.tsRejectionStatus(expr, false)))
		if kind(status) != "number" || status.EndByte()-status.StartByte() != 3 {
			return false
		}
		code, err := strconv.Atoi(f.text(status))
		return err == nil && (code == 401 || code == 403) && !f.callsMiddlewareContinuation(expr, owner, env, 0)
	}
	return f.rejectsAuthentication(stmt, owner, env)
}

func (f *sourceFile) tsStatusFromArg(n *sitter.Node) *sitter.Node {
	n = unwrapExpr(f.constantValue(n))
	if n == nil {
		return nil
	}
	if kind(n) == "number" {
		return n
	}
	if kind(n) != "object" {
		return nil
	}
	if status := f.object(n).values["status"]; status != nil {
		return unwrapExpr(status)
	}
	return nil
}

func (f *sourceFile) tsRejectionStatus(expr *sitter.Node, returning bool) *sitter.Node {
	expr = unwrapExpr(expr)
	switch kind(expr) {
	case "new_expression":
		ctor := unwrapExpr(expr.ChildByFieldName("constructor"))
		if kind(ctor) != "identifier" || f.text(ctor) != "Response" {
			return nil
		}
		args := expr.ChildByFieldName("arguments")
		return f.tsStatusFromArg(nth(args, 1))
	case "call_expression":
		fn, args := expr.ChildByFieldName("function"), expr.ChildByFieldName("arguments")
		if kind(fn) != "member_expression" {
			return nil
		}
		method := f.text(fn.ChildByFieldName("property"))
		switch method {
		case "sendStatus":
			return first(args)
		case "status", "code":
			if returning {
				return first(args)
			}
		case "text", "json", "body", "send", "end":
			if recv := unwrapExpr(fn.ChildByFieldName("object")); kind(recv) == "call_expression" {
				recvFn := unwrapExpr(recv.ChildByFieldName("function"))
				if kind(recvFn) == "member_expression" {
					switch f.text(recvFn.ChildByFieldName("property")) {
					case "status", "code":
						return first(recv.ChildByFieldName("arguments"))
					}
				}
			}
			if method == "text" || method == "json" || method == "body" {
				second := nth(args, 1)
				if kind(unwrapExpr(second)) == "number" {
					return second // Hono response helper.
				}
				if recv := unwrapExpr(fn.ChildByFieldName("object")); kind(recv) == "identifier" && f.text(recv) == "Response" {
					return f.tsStatusFromArg(second)
				}
			}
		}
	}
	return nil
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
			if kind(value) == "await_expression" {
				value = unwrapExpr(first(value))
			}
			switch kind(value) {
			case "identifier", "string":
			case "call_expression":
				if f.headerName(value, env, owner) == "" {
					return false
				}
			case "member_expression", "subscript_expression":
				if f.headerName(value, env, owner) == "" {
					if obj := kind(unwrapExpr(value.ChildByFieldName("object"))); obj != "identifier" && obj != "member_expression" {
						return false
					}
				}
			default:
				if f.headerName(value, env, owner) == "" {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func (f *sourceFile) oauthURLString(n *sitter.Node) *string {
	u := unwrapExpr(f.constantValue(n))
	if u == nil {
		return nil
	}
	if s := f.literal(u); s != nil {
		return s
	}
	if u.Kind() == "new_expression" {
		ctor := unwrapExpr(u.ChildByFieldName("constructor"))
		if kind(ctor) == "identifier" && f.text(ctor) == "URL" {
			return f.literal(f.constantValue(first(u.ChildByFieldName("arguments"))))
		}
	}
	return nil
}

func (f *sourceFile) recordOAuthIssue(ruleID, trigger string, locNode *sitter.Node, detail, excerpt string) {
	if locNode == nil {
		return
	}
	f.remaining -= 128 + len(detail) + len(excerpt)
	if f.remaining < 0 {
		return
	}
	f.result.OAuthConfigIssues = append(f.result.OAuthConfigIssues, model.OAuthIssue{
		Lang:     f.lang,
		RuleID:   ruleID,
		Trigger:  trigger,
		Location: *f.location(locNode),
		Detail:   detail,
		Excerpt:  excerpt,
	})
}

func (f *sourceFile) inspectOAuthObject(n *sitter.Node) {
	if n == nil || n.Kind() != "object" {
		return
	}
	obj := f.object(n)
	if len(obj.values) == 0 {
		return
	}
	oauthContext := false
	wifContext := false
	for key := range obj.values {
		switch key {
		case "issuerUrl", "issuer_url", "authorizationEndpoint", "authorization_endpoint", "authorizationUrl",
			"tokenEndpoint", "token_endpoint", "tokenUrl", "registrationEndpoint", "registration_endpoint",
			"registrationUrl", "revocationEndpoint", "revocation_endpoint", "revocationUrl",
			"resourceServerUrl", "resource_server_url", "serviceDocumentationUrl", "service_documentation_url",
			"jwksUri", "jwks_uri", "authorization_servers", "authorizationServers",
			"code_challenge_methods_supported", "codeChallengeMethodsSupported",
			"bearer_methods_supported", "grant_types_supported", "response_types_supported",
			"endpoints", "provider":
			oauthContext = true
		}
		if f.wifContextKey(key) {
			wifContext = true
		}
	}
	blockContext := oauthContext || wifContext
	for _, key := range slices.Sorted(maps.Keys(obj.values)) {
		val := obj.values[key]
		if val == nil {
			continue
		}
		f.checkWIFObjectEntry(key, val, val, blockContext)
		switch key {
		case "redirect_uris", "redirectUris", "allowed_redirect_uris", "allowedRedirectUris":
			f.checkOAuthRedirectURIs(val)
		case "issuerUrl", "issuer_url", "authorizationEndpoint", "authorization_endpoint", "authorizationUrl",
			"tokenEndpoint", "token_endpoint", "tokenUrl", "registrationEndpoint", "registration_endpoint",
			"registrationUrl", "revocationEndpoint", "revocation_endpoint", "revocationUrl",
			"resourceServerUrl", "resource_server_url", "serviceDocumentationUrl", "service_documentation_url",
			"jwksUri", "jwks_uri":
			if s := f.oauthURLString(val); s != nil && facts.IsNonLoopbackHTTPURL(*s) {
				f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_http_endpoint", val,
					"Non-loopback plaintext http:// URL in OAuth "+key, *s)
			}
		case "issuer", "resource":
			if oauthContext {
				if s := f.oauthURLString(val); s != nil && facts.IsNonLoopbackHTTPURL(*s) {
					f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_http_endpoint", val,
						"Non-loopback plaintext http:// URL in OAuth "+key, *s)
				}
			}
		case "authorization_servers", "authorizationServers":
			arr := f.constantValue(val)
			if kind(arr) == "array" {
				for item := range children(arr) {
					if s := f.oauthURLString(item); s != nil && facts.IsNonLoopbackHTTPURL(*s) {
						f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_http_endpoint", item,
							"Non-loopback plaintext http:// URL in OAuth "+key, *s)
					}
				}
			}
		case "code_challenge_methods_supported", "codeChallengeMethodsSupported":
			arr := f.constantValue(val)
			if kind(arr) == "array" {
				count := 0
				hasPlain := false
				for item := range children(arr) {
					count++
					if s := f.literal(f.constantValue(item)); s != nil && strings.EqualFold(strings.TrimSpace(*s), "plain") {
						hasPlain = true
					}
				}
				if hasPlain {
					f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_weak_pkce", val,
						"OAuth "+key+" allows plain PKCE", "plain")
				} else if count == 0 {
					f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_weak_pkce", val,
						"OAuth "+key+" is empty", "[]")
				}
			}
		case "requirePkce", "requirePKCE", "require_pkce", "pkceRequired", "enforcePkce":
			if kind(f.constantValue(val)) == "false" {
				f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_weak_pkce", val,
					"OAuth PKCE enforcement is explicitly disabled", key+": false")
			}
		}
	}
}

func cliWildcardAllowedHostsLiteral(raw string) bool {
	fields := strings.Fields(raw)
	for i, field := range fields {
		token := strings.Trim(field, `"'`)
		if value, ok := strings.CutPrefix(token, "--allowed-hosts="); ok && strings.Trim(value, `"'`) == "*" {
			return true
		}
		if token != "--allowed-hosts" || i+1 >= len(fields) {
			continue
		}
		if strings.Trim(fields[i+1], `"'`) == "*" {
			return true
		}
	}
	return false
}

func (f *sourceFile) observeCLIAllowedHosts(n *sitter.Node) {
	if f.cliWildcardAllowedHosts || n == nil {
		return
	}
	lit := f.literal(n)
	if lit == nil {
		return
	}
	if cliWildcardAllowedHostsLiteral(*lit) {
		f.cliWildcardAllowedHosts = true
		return
	}
	if strings.TrimSpace(*lit) != "--allowed-hosts" {
		return
	}
	parent := n.Parent()
	if parent == nil {
		return
	}
	found := false
	steps := 0
	for child := range children(parent) {
		if !found {
			if child.Id() == n.Id() {
				found = true
			}
			continue
		}
		steps++
		if steps > 4 {
			return
		}
		if s := f.literal(child); s != nil && strings.TrimSpace(*s) == "*" {
			f.cliWildcardAllowedHosts = true
			return
		}
	}
}

func (f *sourceFile) checkOAuthRedirectURIs(val *sitter.Node) {
	resolved := f.constantValue(val)
	if s := f.oauthURLString(resolved); s != nil && facts.IsWildcardRedirectURI(*s) {
		f.recordOAuthIssue("TRANSPORT-OAUTH-OPEN-REDIRECT", "oauth_open_redirect", val,
			"Wildcard or catch-all redirect_uri in OAuth configuration", *s)
		return
	}
	if pat, ok := f.regexPattern(resolved); ok && facts.IsPermissiveOriginRegex(pat) {
		f.recordOAuthIssue("TRANSPORT-OAUTH-OPEN-REDIRECT", "oauth_open_redirect", val,
			"Wildcard or catch-all redirect_uri regex in OAuth configuration", "/"+pat+"/")
		return
	}
	if kind(resolved) == "array" {
		for item := range children(resolved) {
			el := f.constantValue(item)
			if s := f.oauthURLString(el); s != nil && facts.IsWildcardRedirectURI(*s) {
				f.recordOAuthIssue("TRANSPORT-OAUTH-OPEN-REDIRECT", "oauth_open_redirect", item,
					"Wildcard or catch-all redirect_uri in OAuth configuration", *s)
			} else if pat, ok := f.regexPattern(el); ok && facts.IsPermissiveOriginRegex(pat) {
				f.recordOAuthIssue("TRANSPORT-OAUTH-OPEN-REDIRECT", "oauth_open_redirect", item,
					"Wildcard or catch-all redirect_uri regex in OAuth configuration", "/"+pat+"/")
			}
		}
	}
}
