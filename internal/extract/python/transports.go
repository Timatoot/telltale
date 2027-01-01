package python

import (
	"iter"
	"maps"
	"slices"
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

func (f *sourceFile) transportNode(n *sitter.Node, env *scope) uintptr {
	if n == nil {
		return 0
	}
	switch n.Kind() {
	case "parenthesized_expression":
		return f.transportNode(firstChild(n), env)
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
	case "conditional_expression":
		return f.joinTransportNodes(f.transportNode(nthChild(n, 0), env), f.transportNode(nthChild(n, 2), env))
	}
	return 0
}

func (f *sourceFile) joinTransportNodes(ids ...uintptr) uintptr {
	return f.joinTransportBranches(ids, nil)
}

func (f *sourceFile) joinTransportBranches(localIDs []uintptr, imports []facts.TransportSymbol) uintptr {
	var uniqueIDs []uintptr
	for _, id := range localIDs {
		if id == 0 || slices.Contains(uniqueIDs, id) {
			continue
		}
		uniqueIDs = append(uniqueIDs, id)
	}
	var uniqueImports []facts.TransportSymbol
	for _, sym := range imports {
		if sym.File == "" || sym.Name == "" || slices.Contains(uniqueImports, sym) {
			continue
		}
		uniqueImports = append(uniqueImports, sym)
	}
	total := len(uniqueIDs) + len(uniqueImports)
	if total == 0 {
		return 0
	}
	if len(uniqueIDs) == 1 && len(uniqueImports) == 0 {
		return uniqueIDs[0]
	}
	if !f.allowExpansion(32 * total) {
		return 0
	}
	joinID := f.transports.NewScope()
	for _, id := range uniqueIDs {
		f.transports.Inherit(id, joinID)
	}
	for _, sym := range uniqueImports {
		f.transports.MountImport(sym, joinID)
	}
	return joinID
}

func (f *sourceFile) middlewareClassBody(fn *sitter.Node, env *scope) uintptr {
	for depth := 0; fn != nil && fn.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		fn = firstChild(fn)
	}
	if fn == nil || fn.Kind() != "identifier" {
		return 0
	}
	b := env.lookup(f.text(fn))
	if b.middlewareClass && b.transportNode != 0 {
		return b.transportNode
	}
	return 0
}

func (f *sourceFile) transportSymbol(n *sitter.Node, env *scope) facts.TransportSymbol {
	if n == nil {
		return facts.TransportSymbol{}
	}
	switch n.Kind() {
	case "parenthesized_expression":
		return f.transportSymbol(firstChild(n), env)
	case "identifier":
		b := env.lookup(f.text(n))
		if b.transportImport.File != "" {
			return b.transportImport
		}
		if b.imported.file != "" {
			return facts.TransportSymbol{File: b.imported.file, Name: b.imported.name}
		}
	case "attribute":
		obj := n.ChildByFieldName("object")
		attr := f.text(n.ChildByFieldName("attribute"))
		if sym := f.moduleAttrSymbol(obj, attr, env); sym.file != "" {
			return facts.TransportSymbol{File: sym.file, Name: sym.name}
		}
	case "call":
		return f.transportSymbol(n.ChildByFieldName("function"), env)
	}
	return facts.TransportSymbol{}
}

func (f *sourceFile) recordFactoryTransportReturn(fnID uint64, expr *sitter.Node, env *scope) {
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

func (f *sourceFile) exportTransports(global *scope) {
	if global == nil {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(global.names)) {
		b := global.names[name]
		switch {
		case b.fn != nil:
			if !f.fnTransportConf[b.fn.id] {
				if retID := f.fnTransportReturn[b.fn.id]; f.transports.HasScope(retID) {
					f.transports.Export(name, retID, true)
					if f.simpleAppWrapper(b.fn.node, global) {
						f.transports.MarkWrapper(name)
					}
					continue
				}
			}
			if body := b.fn.node.ChildByFieldName("body"); body != nil {
				f.transports.Export(name, body.Id(), false)
			}
		case b.imported.file != "" && b.transportImport.File != "":
			f.transports.ReExport(name, b.transportImport)
		case b.transportNode != 0:
			f.transports.Export(name, b.transportNode, b.middlewareClass)
			if b.middlewareClass {
				f.transports.MarkWrapper(name)
			}
		}
	}
}

func (f *sourceFile) isEnvReadExpr(n *sitter.Node, env *scope) bool {
	if n == nil {
		return false
	}
	if n.Kind() == "parenthesized_expression" {
		return f.isEnvReadExpr(firstChild(n), env)
	}
	switch n.Kind() {
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.EndByte()-fn.StartByte() > 256 {
			return false
		}
		name := env.resolve(f.text(fn))
		return name == "os.getenv" || name == "os.environ.get"
	case "subscript":
		val := n.ChildByFieldName("value")
		if val == nil || val.EndByte()-val.StartByte() > 256 {
			return false
		}
		return env.resolve(f.text(val)) == "os.environ"
	}
	return false
}

func (f *sourceFile) envDefaultHost(n *sitter.Node, env *scope) (*string, bool) {
	if n == nil {
		return nil, false
	}
	if n.Kind() == "parenthesized_expression" {
		return f.envDefaultHost(firstChild(n), env)
	}
	switch n.Kind() {
	case "identifier":
		if b := env.lookup(f.text(n)); b.envDefaultHost != nil {
			return b.envDefaultHost, true
		}
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.EndByte()-fn.StartByte() > 256 {
			return nil, false
		}
		name := env.resolve(f.text(fn))
		if name != "os.getenv" && name != "os.environ.get" {
			return nil, false
		}
		args := n.ChildByFieldName("arguments")
		defArg := f.keyword(args, "default")
		if defArg == nil {
			second := nthChild(args, 1)
			if second != nil && second.Kind() != "keyword_argument" && second.Kind() != "list_splat" && second.Kind() != "dictionary_splat" {
				defArg = second
			}
		}
		if defArg != nil {
			if lit := f.metadataLiteral(defArg, env); lit != nil {
				return lit, true
			}
		}
	case "boolean_operator":
		op := n.ChildByFieldName("operator")
		if op == nil || op.Kind() != "or" {
			return nil, false
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if f.isEnvReadExpr(left, env) {
			if lit := f.metadataLiteral(right, env); lit != nil {
				return lit, true
			}
		}
	}
	return nil, false
}

func (f *sourceFile) transportHost(id uintptr, args *sitter.Node, env *scope) {
	if id == 0 {
		return
	}
	host := f.keyword(args, "host")
	if host == nil && keywordSplat(args) == nil {
		return
	}
	if host != nil {
		if lit := f.metadataLiteral(host, env); lit != nil {
			f.transports.Options(id).Bind(lit)
			return
		}
		if envLit, ok := f.envDefaultHost(host, env); ok && envLit != nil {
			f.transports.Options(id).BindWithSource(envLit, "env_default")
			return
		}
	}
	f.transports.Options(id).Bind(nil)
}

// Constructor and HTTP app factory options share the same local/imported graph.
func (f *sourceFile) transportAppOptions(id uintptr, args *sitter.Node, env *scope) {
	f.appMiddleware(id, args, env)
	f.transportHost(id, args, env)
	f.applyDNSRebindingKeywords(id, args, env)
	if cfg := f.keyword(args, "transport_security"); cfg != nil {
		f.transports.Inherit(id, f.transportNode(cfg, env))
		if sym := f.transportSymbol(cfg, env); sym.File != "" {
			f.transports.InheritImport(id, sym)
		}
	}
}

func (f *sourceFile) applyDNSRebindingKeywords(id uintptr, args *sitter.Node, env *scope) {
	if id == 0 {
		return
	}
	opts := f.transports.Options(id)
	if enabled, present, literal := f.keywordBool(args, "enable_dns_rebinding_protection"); present && literal && !enabled {
		opts.DNSDisabled = true
	}
	if f.wildcardHostList(f.keyword(args, "allowed_hosts"), env) ||
		f.wildcardHostList(f.keyword(args, "allowed_origins"), env) {
		opts.WildcardAllowedHosts = true
	}
}

func (f *sourceFile) wildcardHostList(hosts *sitter.Node, env *scope) bool {
	if hosts == nil {
		return false
	}
	hosts = unwrapPyExpr(hosts)
	if hosts == nil {
		return false
	}
	switch hosts.Kind() {
	case "list", "tuple", "set":
		for item := range children(hosts) {
			if s := f.metadataLiteral(item, env); s != nil && strings.TrimSpace(*s) == "*" {
				return true
			}
		}
		return false
	case "string", "concatenated_string", "identifier", "call", "binary_operator":
		for _, s := range f.configStringList(hosts, env, 0) {
			if strings.TrimSpace(s) == "*" {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) falsyAuthLiteral(n *sitter.Node) bool {
	// Parentheses are syntax-only; this loop cannot expand the input tree.
	for n != nil && n.Kind() == "parenthesized_expression" {
		n = firstChild(n)
	}
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "none", "false":
		return true
	case "integer", "float":
		value, err := strconv.ParseFloat(strings.ReplaceAll(f.text(n), "_", ""), 64)
		return err == nil && value == 0
	case "list", "dictionary", "tuple", "set":
		return firstChild(n) == nil
	case "string", "concatenated_string":
		value := f.literal(n)
		return value != nil && *value == ""
	}
	return false
}

func (f *sourceFile) annotatePyTransportBinding(b *binding, right *sitter.Node, env *scope) {
	if b == nil || right == nil {
		return
	}
	expr := unwrapPyExpr(right)
	if expr == nil {
		return
	}
	switch expr.Kind() {
	case "subscript":
		b.sessionLookup = true
	case "call":
		fn := expr.ChildByFieldName("function")
		name := env.resolve(f.text(fn))
		switch {
		case isStreamableHTTPTransportName(name):
			b.transportKind = "streamable_http"
		case strings.HasSuffix(name, ".SseServerTransport") || name == "SseServerTransport":
			b.transportKind = "sse"
		case name == "mcp.server.stdio.stdio_server":
			b.stdioTransport = true
		default:
			if fn != nil && fn.Kind() == "attribute" {
				switch f.text(fn.ChildByFieldName("attribute")) {
				case "get", "getOrCreate", "lookup":
					b.sessionLookup = true
				}
			}
		}
	case "identifier":
		if prev := env.lookup(f.text(expr)); prev.transportKind != "" || prev.stdioTransport || prev.sessionLookup {
			if b.transportKind == "" {
				b.transportKind = prev.transportKind
			}
			b.stdioTransport = b.stdioTransport || prev.stdioTransport
			b.sessionLookup = b.sessionLookup || prev.sessionLookup
		}
	}
}

func isStreamableHTTPTransportName(name string) bool {
	switch name {
	case "mcp.server.streamable_http.StreamableHTTPServerTransport",
		"mcp.server.streamable_http_manager.StreamableHTTPServerTransport",
		"fastmcp.server.streamable_http.StreamableHTTPServerTransport":
		return true
	}
	return strings.HasSuffix(name, ".StreamableHTTPServerTransport") &&
		(strings.HasPrefix(name, "mcp.") || strings.HasPrefix(name, "fastmcp."))
}

func (f *sourceFile) markPyRouteHandler(id uintptr) {
	if id == 0 {
		return
	}
	if f.transportRouteHandlers == nil {
		f.transportRouteHandlers = make(map[uintptr]bool)
	}
	f.transportRouteHandlers[id] = true
}

func (f *sourceFile) markPyRouteHandlerExpr(expr *sitter.Node, env *scope) {
	if expr == nil {
		return
	}
	u := unwrapPyExpr(expr)
	if u == nil || u.Kind() != "identifier" {
		return
	}
	b := env.lookup(f.text(u))
	if b.fn == nil || b.fn.node == nil {
		return
	}
	if body := b.fn.node.ChildByFieldName("body"); body != nil {
		f.markPyRouteHandler(body.Id())
	}
}

func (f *sourceFile) isRawASGIHandler(fn *sitter.Node) bool {
	if fn == nil || fn.Kind() != "function_definition" {
		return false
	}
	var names [3]string
	count := 0
	for param := range children(fn.ChildByFieldName("parameters")) {
		if ident := parameterName(param); ident != nil {
			if count < len(names) {
				names[count] = f.text(ident)
			}
			count++
			if count == len(names) {
				break
			}
		}
	}
	return count == len(names) && names[0] == "scope" && names[1] == "receive" && names[2] == "send"
}

func (f *sourceFile) pySharedTransportExpr(expr *sitter.Node, env *scope) bool {
	u := unwrapPyExpr(expr)
	if u == nil || u.Kind() != "identifier" {
		return false
	}
	b := env.lookup(f.text(u))
	if !b.moduleScoped || b.parameter || b.sessionLookup || b.stdioTransport || b.transportKind == "sse" {
		return false
	}
	if b.transportKind == "streamable_http" {
		return true
	}
	return b.imported.file != "" || b.transportImport.File != "" || b.moduleRef != ""
}

func (f *sourceFile) pySharedServerExpr(expr *sitter.Node, env *scope) bool {
	u := unwrapPyExpr(expr)
	if u == nil || u.Kind() != "identifier" {
		return false
	}
	b := env.lookup(f.text(u))
	if !b.moduleScoped || b.parameter {
		return false
	}
	if b.low != nil {
		return true
	}
	return b.imported.file != "" || b.moduleRef != ""
}

func (f *sourceFile) potentialPySharedTransportExpr(expr *sitter.Node, env *scope) bool {
	u := unwrapPyExpr(expr)
	if u == nil || u.Kind() != "identifier" {
		return false
	}
	name := f.text(u)
	if !env.isBound(name) {
		return true
	}
	return env.lookup(name).moduleScoped
}

func (f *sourceFile) potentialPySharedServerExpr(expr *sitter.Node, env *scope) bool {
	u := unwrapPyExpr(expr)
	if u == nil || u.Kind() != "identifier" {
		return false
	}
	name := f.text(u)
	if !env.isBound(name) {
		return true
	}
	b := env.lookup(name)
	if !b.moduleScoped {
		return false
	}
	if b.low != nil || b.imported.file != "" || b.moduleRef != "" {
		return true
	}
	return b.qualified == "" || b.qualified == serverInstance
}

func (f *sourceFile) deferPySharedCheck(body uintptr, check func() (server, transport bool)) {
	if body == 0 || !f.allowExpansion(8) {
		return
	}
	f.transportSharedChecks = append(f.transportSharedChecks, func() {
		if !f.transportRouteHandlers[body] {
			return
		}
		sharedServer, sharedTransport := check()
		if sharedServer {
			f.transports.MarkSharedServer(body)
		}
		if sharedTransport {
			f.transports.MarkSharedTransport(body)
		}
	})
}

func (f *sourceFile) deferPyTransportLink(expr *sitter.Node, env *scope, body uintptr) {
	if expr == nil || body == 0 || !f.allowExpansion(8) {
		return
	}
	f.transportSharedChecks = append(f.transportSharedChecks, func() {
		if target := f.transportNode(expr, env); target != 0 {
			f.transports.Inherit(target, body)
		}
	})
}

func (f *sourceFile) transportCall(n *sitter.Node, env *scope, body uintptr) {
	fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
	f.inspectOAuthCall(n, fn, args, env)
	// Only simple dotted names identify framework calls. Avoid copying the text
	// of arbitrary nested receivers into every enclosing call.
	if fn.EndByte()-fn.StartByte() > 1024 {
		return
	}
	name := env.resolve(f.text(fn))
	id := n.Id()
	first := firstChild(args)
	var receiver uintptr
	var receiverSym facts.TransportSymbol
	var receiverExpr *sitter.Node
	var method string
	if fn.Kind() == "attribute" {
		obj := fn.ChildByFieldName("object")
		receiverExpr = obj
		receiver = f.transportNode(obj, env)
		receiverSym = f.transportSymbol(obj, env)
		method = f.text(fn.ChildByFieldName("attribute"))
		switch method {
		case "run", "sse_app", "streamable_http_app", "http_app":
			if f.serverValue(obj, env).qualified == serverInstance {
				name = serverInstance + "." + method
			}
		}
	}
	if isPyWebSocketServerName(name, f.text(fn)) {
		f.declarePyWebSocket(n, env)
		return
	}
	if method == "run" && f.isPyWebSocketDispatch(body) && f.pyIsMCPServerExpr(receiverExpr, env) {
		f.declarePyWebSocket(n, env)
		return
	}
	if isPyWebSocketRouteName(name) {
		f.registerPyWebSocketRouteCall(n, args, env)
		return
	}
	f.inspectPySessionIDGenerator(n, name, args, env)
	kind := ""
	switch {
	case isConstructor(name):
		f.transportAppOptions(id, args, env)
		if auth := f.keyword(args, "auth"); auth != nil && !f.falsyAuthLiteral(auth) {
			f.transports.Options(id).Auth = true
		}
		if path := f.keyword(args, "streamable_http_path"); path != nil {
			if lit := f.metadataLiteral(path, env); lit == nil || !strings.HasPrefix(*lit, "/mcp") {
				f.transports.Options(id).CustomStreamableHTTPPath = true
			}
		}
	case name == serverInstance+".run":
		explicitHost := f.keyword(args, "host") != nil || keywordSplat(args) != nil
		if !explicitHost && !f.settingsHostMutated {
			f.transports.Options(id).DefaultLoopback = true
		}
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
		f.applyDNSRebindingKeywords(id, args, env)
		f.transports.Inherit(id, receiver)
		if receiverSym.File != "" {
			f.transports.InheritImport(id, receiverSym)
		}
		if !explicitHost && kind != "stdio" {
			if f.settingsHostMutated {
				f.applySettingsHost(id, env)
			} else if kind == "streamable_http" {
				f.transports.Options(id).FrameworkDefaultDNS = true
			}
		}
	case name == "mcp.server.stdio.stdio_server":
		kind = "stdio"
	case name == "mcp.server.sse.SseServerTransport":
		kind = "sse"
	case name == "mcp.server.streamable_http_manager.StreamableHTTPSessionManager":
		kind = "streamable_http"
	case isStreamableHTTPTransportName(name):
		kind = "streamable_http"
	case name == serverInstance+".sse_app" || name == serverInstance+".streamable_http_app" || name == serverInstance+".http_app":
		f.transportAppOptions(id, args, env)
		kind = "sse"
		if method == "streamable_http_app" || method == "http_app" {
			kind = "streamable_http"
			if f.keyword(args, "host") == nil && keywordSplat(args) == nil {
				if f.settingsHostMutated {
					f.applySettingsHost(id, env)
				} else {
					f.transports.Options(id).FrameworkDefaultDNS = true
				}
			}
		}
		f.transports.Inherit(id, receiver)
		if receiverSym.File != "" {
			f.transports.InheritImport(id, receiverSym)
		}
	case name == "uvicorn.run":
		app := first
		if v := f.keyword(args, "app"); v != nil {
			app = v
		}
		target := f.transportNode(app, env)
		if target != 0 {
			f.transports.Options(target).DefaultLoopback = true
			f.transportHost(target, args, env)
		}
		if sym := f.transportSymbol(app, env); sym.File != "" {
			mountID := target
			if mountID == 0 {
				mountID = id
				f.transports.Options(mountID).DefaultLoopback = true
				f.transportHost(mountID, args, env)
			}
			f.transports.MountImport(sym, mountID)
		} else if target == 0 {
			if spec := f.metadataLiteral(app, env); spec != nil {
				if modName, attr, ok := strings.Cut(*spec, ":"); ok && modName != "" && attr != "" {
					if targetFile := f.modules[f.moduleName(modName, false)]; targetFile != "" {
						f.transports.Options(id).DefaultLoopback = true
						f.transportHost(id, args, env)
						f.transports.MountImport(facts.TransportSymbol{File: targetFile, Name: attr}, id)
					}
				}
			}
		}
	case name == "mcp.server.transport_security.TransportSecuritySettings":
		opts := f.transports.Options(id)
		if f.wildcardHostList(f.keyword(args, "allowed_hosts"), env) ||
			f.wildcardHostList(f.keyword(args, "allowed_origins"), env) {
			opts.WildcardAllowedHosts = true
		}
		enabled, present, literal := f.keywordBool(args, "enable_dns_rebinding_protection")
		if present && literal && !enabled {
			opts.DNSDisabled = true
			break
		}
		if f.nonWildcardHostList(f.keyword(args, "allowed_hosts"), env) ||
			f.nonWildcardHostList(f.keyword(args, "allowed_origins"), env) {
			opts.DNS = true
			opts.ExplicitHostOrigin = true
		} else if present && literal && enabled {
			opts.DNS = true
		}
	case name == "fastapi.security.HTTPBearer" || name == "fastapi.security.APIKeyHeader":
		auto := f.keyword(args, "auto_error")
		f.transports.Options(id).Auth = auto == nil || auto.Kind() == "true"
	case name == "fastapi.Depends" || name == "fastapi.Security":
		if dep := f.keyword(args, "dependency"); dep != nil {
			first = dep
		}
		f.transports.Inherit(id, f.transportNode(first, env))
		if sym := f.transportSymbol(first, env); sym.File != "" {
			f.transports.InheritImport(id, sym)
		}
	case name == "mcp.server.auth.middleware.bearer_auth.RequireAuthMiddleware" ||
		name == "mcp.server.auth.middleware.auth_context.AuthContextMiddleware" ||
		name == "starlette.middleware.cors.CORSMiddleware" || name == "fastapi.middleware.cors.CORSMiddleware" ||
		name == "starlette.middleware.trustedhost.TrustedHostMiddleware" || name == "fastapi.middleware.trustedhost.TrustedHostMiddleware":
		f.transports.Options(id)
		f.transportMiddleware(id, name, args, env)
		if app := f.keyword(args, "app"); app != nil {
			first = app
		}
		f.transports.Mount(f.transportNode(first, env), id)
		if sym := f.transportSymbol(first, env); sym.File != "" {
			f.transports.MountImport(sym, id)
		}
	case name == "starlette.middleware.Middleware":
		f.transportMiddleware(id, env.resolve(f.text(first)), args, env)
		f.transports.Middleware(id, f.transportNode(first, env))
		if sym := f.transportSymbol(first, env); sym.File != "" {
			f.transports.MiddlewareImport(id, sym)
		}
	case method == "add_middleware" && receiver != 0:
		mw := first
		if kw := f.keyword(args, "middleware_class"); kw != nil {
			mw = kw
		}
		f.transportMiddleware(receiver, env.resolve(f.text(mw)), args, env)
		f.transports.Middleware(receiver, f.transportNode(mw, env))
		if sym := f.transportSymbol(mw, env); sym.File != "" {
			f.transports.MiddlewareImport(receiver, sym)
		}
		if receiverSym.File != "" {
			f.transports.MountImport(receiverSym, receiver)
		}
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
		f.markPyRouteHandlerExpr(target, env)
		f.transports.Mount(f.transportNode(target, env), id)
		if sym := f.transportSymbol(target, env); sym.File != "" {
			f.transports.MountImport(sym, id)
		}
	case name == "fastapi.FastAPI" || name == "starlette.applications.Starlette" ||
		name == "fastapi.APIRouter" || name == "fastapi.routing.APIRouter":
		f.transports.Options(id)
		for route := range children(f.keyword(args, "routes")) {
			f.transports.Mount(f.transportNode(route, env), id)
		}
		f.appMiddleware(id, args, env)
	case method == "include_router" && receiver != 0:
		f.appMiddleware(id, args, env)
		f.transports.Inherit(id, receiver)
		router := first
		if router != nil && router.Kind() == "keyword_argument" {
			router = nil
		}
		if r := f.keyword(args, "router"); r != nil {
			router = r
		}
		f.transports.Mount(f.transportNode(router, env), id)
		if sym := f.transportSymbol(router, env); sym.File != "" {
			f.transports.MountImport(sym, id)
		}
	case method == "mount" && receiver != 0:
		target := nthChild(args, 1)
		if target != nil && target.Kind() == "keyword_argument" {
			target = nil
		}
		if app := f.keyword(args, "app"); app != nil {
			target = app
		}
		f.transports.Mount(f.transportNode(target, env), receiver)
		if sym := f.transportSymbol(target, env); sym.File != "" {
			f.transports.MountImport(sym, receiver)
		}
	case method == "connect_sse" || method == "handle_request" || method == "handle_post_message":
		f.transports.Inherit(receiver, body)
		if receiver == 0 && body != 0 {
			f.deferPyTransportLink(receiverExpr, env, body)
		}
		if method == "handle_request" && body != 0 {
			if sym := f.transportSymbol(receiverExpr, env); sym.File != "" {
				f.transports.MountImport(sym, body)
			}
			if f.potentialPySharedTransportExpr(receiverExpr, env) {
				receiverNode, envRef := receiverExpr, env
				f.deferPySharedCheck(body, func() (bool, bool) {
					return false, f.pySharedTransportExpr(receiverNode, envRef)
				})
			}
		}
	case method == "run" && f.potentialPySharedServerExpr(receiverExpr, env):
		receiverNode, envRef := receiverExpr, env
		f.deferPySharedCheck(body, func() (bool, bool) {
			return f.pySharedServerExpr(receiverNode, envRef), false
		})
	case method == "get":
		f.headerGuard(n, body, f.headerName(n, env), false, env)
	default:
		if mwBody := f.middlewareClassBody(fn, env); mwBody != 0 {
			f.transports.Options(id)
			f.transports.Middleware(id, mwBody)
			target := first
			if app := f.keyword(args, "app"); app != nil {
				target = app
			}
			f.transports.Mount(f.transportNode(target, env), id)
			if sym := f.transportSymbol(target, env); sym.File != "" {
				f.transports.MountImport(sym, id)
			}
		} else if calleeSym := f.transportSymbol(fn, env); calleeSym.File != "" {
			target := first
			if app := f.keyword(args, "app"); app != nil {
				target = app
			}
			if targetID := f.transportNode(target, env); targetID != 0 {
				f.transports.WrapImport(calleeSym, targetID, id)
				f.transports.MiddlewareImport(id, calleeSym)
			}
		}
	}
	if kind != "" {
		f.transports.Declare(id, kind, *f.location(n))
		f.transports.Inherit(id, body)
	}
	if receiver != 0 && n.Parent().Kind() == "decorator" {
		f.transportDecorator(n, receiver, receiverSym, method, args, env)
	}
}

func (f *sourceFile) transportDecorator(n *sitter.Node, app uintptr, appSym facts.TransportSymbol, method string, args *sitter.Node, env *scope) {
	fn := n.Parent().Parent().ChildByFieldName("definition")
	if fn == nil || fn.Kind() != "function_definition" {
		return
	}
	body := fn.ChildByFieldName("body").Id()
	switch method {
	case "middleware":
		if proto := f.literal(firstChild(args)); proto != nil && *proto == "http" {
			f.transports.Middleware(app, body)
			if appSym.File != "" {
				f.transports.MountImport(appSym, app)
			}
		}
	case "get", "post", "put", "delete", "patch", "options", "head", "api_route", "route", "websocket":
		f.markPyRouteHandler(body)
		if method == "websocket" {
			f.markPyWebSocketRoute(body, app)
		}
		f.transports.Mount(body, app)
		for dep := range children(f.keyword(args, "dependencies")) {
			f.transports.Inherit(body, f.transportNode(dep, env))
			if sym := f.transportSymbol(dep, env); sym.File != "" {
				f.transports.InheritImport(body, sym)
			}
		}
	}
}

func (f *sourceFile) appMiddleware(id uintptr, args *sitter.Node, env *scope) {
	for _, key := range []string{"dependencies", "middleware"} {
		for entry := range children(f.keyword(args, key)) {
			f.transports.Inherit(id, f.transportNode(entry, env))
			if sym := f.transportSymbol(entry, env); sym.File != "" {
				f.transports.InheritImport(id, sym)
			}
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

// configStringList resolves bounded, stable local string sequences for config
// diagnostics. Nil means unknown; a non-nil empty slice is a known empty list.
func (f *sourceFile) configStringList(n *sitter.Node, env *scope, depth int) []string {
	if n == nil || depth > maxConstDepth || !f.allowExpansion(16) {
		return nil
	}
	switch n.Kind() {
	case "parenthesized_expression":
		return f.configStringList(firstChild(n), env, depth+1)
	case "identifier":
		return env.lookup(f.text(n)).configStrings
	case "list", "tuple", "set":
		out := make([]string, 0)
		for item := range children(n) {
			value := f.metadataLiteral(item, env)
			if value == nil || len(out) >= maxStaticListItems || !f.allowExpansion(16+len(*value)) {
				return nil
			}
			out = append(out, *value)
		}
		return out
	case "binary_operator":
		if f.text(n.ChildByFieldName("operator")) != "+" {
			return nil
		}
		left := f.configStringList(n.ChildByFieldName("left"), env, depth+1)
		right := f.configStringList(n.ChildByFieldName("right"), env, depth+1)
		if left == nil || right == nil || len(left)+len(right) > maxStaticListItems || !f.allowExpansion(16*(len(left)+len(right))) {
			return nil
		}
		out := make([]string, 0, len(left)+len(right))
		out = append(out, left...)
		return append(out, right...)
	}
	return nil
}

func (f *sourceFile) credentialsEnabled(n *sitter.Node, env *scope) bool {
	if n == nil {
		return false
	}
	if n.Kind() == "true" || (n.Kind() == "integer" && f.text(n) == "1") {
		return true
	}
	value := f.metadataLiteral(n, env)
	return value != nil && *value == "true"
}

func (f *sourceFile) transportMiddleware(id uintptr, name string, args *sitter.Node, env *scope) {
	switch name {
	case "mcp.server.auth.middleware.bearer_auth.RequireAuthMiddleware":
		f.transports.Options(id).Auth = true
	case "fastapi.middleware.cors.CORSMiddleware", "starlette.middleware.cors.CORSMiddleware":
		opts := f.transports.Options(id)
		for _, origin := range f.configStringList(f.keyword(args, "allow_origins"), env, 0) {
			if origin == "*" {
				opts.CORS = true
			}
		}
		if regex := f.keyword(args, "allow_origin_regex"); regex != nil {
			if s := f.metadataLiteral(regex, env); s != nil && facts.IsPermissiveOriginRegex(*s) {
				opts.ReflectedCORS = true
			}
		}
		if creds := f.keyword(args, "allow_credentials"); f.credentialsEnabled(creds, env) && (opts.CORS || opts.ReflectedCORS) {
			opts.CredentialsCORS = true
		}
	case "starlette.middleware.trustedhost.TrustedHostMiddleware", "fastapi.middleware.trustedhost.TrustedHostMiddleware":
		opts := f.transports.Options(id)
		if f.wildcardHostList(f.keyword(args, "allowed_hosts"), env) {
			opts.WildcardAllowedHosts = true
		} else if f.nonWildcardHostList(f.keyword(args, "allowed_hosts"), env) {
			opts.DNS = true
			opts.ExplicitHostOrigin = true
		}
	case "starlette.middleware.authentication.AuthenticationMiddleware":
		if f.keyword(args, "backend") != nil {
			f.transports.Options(id).Auth = true
		}
	}
}

func (f *sourceFile) responseHeaderAssign(left, right *sitter.Node, env *scope, body uintptr) {
	if body == 0 || left == nil || right == nil || left.Kind() != "subscript" {
		return
	}
	val := left.ChildByFieldName("value")
	if val == nil || val.Kind() != "attribute" || f.text(val.ChildByFieldName("attribute")) != "headers" {
		return
	}
	key := f.literal(left.ChildByFieldName("subscript"))
	if key == nil {
		return
	}
	opts := f.transports.Options(body)
	switch strings.ToLower(*key) {
	case "access-control-allow-origin":
		if lit := f.metadataLiteral(right, env); lit != nil && *lit == "*" {
			opts.CORS = true
			return
		}
		if f.isOriginHeaderExpr(right, env) && !opts.ExplicitHostOrigin {
			opts.ReflectedCORS = true
		}
	case "access-control-allow-credentials":
		if right.Kind() == "true" {
			opts.CredentialsCORS = true
			return
		}
		if lit := f.metadataLiteral(right, env); lit != nil && strings.EqualFold(*lit, "true") {
			opts.CredentialsCORS = true
		}
	}
}

func (f *sourceFile) isOriginHeaderExpr(n *sitter.Node, env *scope) bool {
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "parenthesized_expression":
		return f.isOriginHeaderExpr(firstChild(n), env)
	case "identifier":
		return env.lookup(f.text(n)).header == "origin"
	case "call", "subscript":
		return f.headerName(n, env) == "origin"
	case "boolean_operator":
		if op := n.ChildByFieldName("operator"); op != nil && op.Kind() == "or" {
			return f.isOriginHeaderExpr(n.ChildByFieldName("left"), env)
		}
	}
	return false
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
		lower := strings.ToLower(*s)
		if lower == "origin" || lower == "host" {
			return lower
		}
		if auth, ok := explicitTransportAuthHeader(lower); ok {
			if n.Kind() == "call" {
				args := n.ChildByFieldName("arguments")
				for arg := range children(args) {
					if arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
						return ""
					}
				}
				def := f.keyword(args, "default")
				if def == nil {
					if second := nthChild(args, 1); second != nil && second.Kind() != "keyword_argument" {
						def = second
					}
				}
				if def != nil && !f.isAbsentAuthLiteral(def) {
					return ""
				}
			}
			return auth
		}
	}
	return ""
}

func explicitTransportAuthHeader(lower string) (string, bool) {
	lower = strings.ReplaceAll(lower, "_", "-")
	switch lower {
	case "authorization", "x-api-key", "api-key":
		return lower, true
	case "x-auth-token", "auth-token", "x-access-token", "access-token",
		"x-bearer-token", "bearer-token", "x-pairing-token", "pairing-token",
		"x-pairing-code", "pairing-code":
		return "authorization", true
	}
	if strings.HasSuffix(lower, "-auth-token") || strings.HasSuffix(lower, "-access-token") ||
		strings.HasSuffix(lower, "-pairing-token") || strings.HasSuffix(lower, "-pairing-code") {
		return "authorization", true
	}
	return "", false
}

func (f *sourceFile) observeSettingsHostMutation(n, target *sitter.Node) {
	if target == nil || target.Kind() != "attribute" || f.text(target.ChildByFieldName("attribute")) != "host" {
		return
	}
	obj := target.ChildByFieldName("object")
	if obj == nil {
		return
	}
	mutated := false
	switch obj.Kind() {
	case "attribute":
		mutated = f.text(obj.ChildByFieldName("attribute")) == "settings"
	case "identifier":
		mutated = f.text(obj) == "settings"
	}
	if !mutated {
		return
	}
	f.settingsHostMutated = true
	var rhs *sitter.Node
	if n != nil && n.Kind() == "assignment" {
		if left := n.ChildByFieldName("left"); left != nil && left.Id() == target.Id() {
			rhs = n.ChildByFieldName("right")
		}
	}
	f.settingsHostRHS = append(f.settingsHostRHS, rhs)
}

func isLoopbackHostLiteral(host string) bool {
	return facts.IsLoopbackHost(host)
}

// applySettingsHost resolves settings.host mutations for HTTP transport
// declarations without an explicit host argument.
func (f *sourceFile) applySettingsHost(id uintptr, env *scope) bool {
	if id == 0 || !f.settingsHostMutated {
		return false
	}
	opts := f.transports.Options(id)
	if len(f.settingsHostRHS) == 0 {
		opts.UnknownHost = true
		opts.FrameworkDefaultDNS = false
		return false
	}
	var host *string
	var source string
	for _, rhs := range f.settingsHostRHS {
		if rhs == nil {
			opts.UnknownHost = true
			opts.FrameworkDefaultDNS = false
			return false
		}
		var candidate *string
		var candidateSource string
		if lit := f.metadataLiteral(rhs, env); lit != nil {
			candidate = lit
		} else if envLit, ok := f.envDefaultHost(rhs, env); ok && envLit != nil {
			candidate = envLit
			candidateSource = "env_default"
		} else {
			opts.UnknownHost = true
			opts.FrameworkDefaultDNS = false
			return false
		}
		if host != nil && *host != *candidate {
			opts.UnknownHost = true
			opts.FrameworkDefaultDNS = false
			return false
		}
		if host == nil {
			host = candidate
			source = candidateSource
		} else if candidateSource == "" {
			source = ""
		}
	}
	if host == nil {
		opts.UnknownHost = true
		opts.FrameworkDefaultDNS = false
		return false
	}
	opts.BindWithSource(host, source)
	loopback := isLoopbackHostLiteral(*host)
	opts.FrameworkDefaultDNS = loopback
	return loopback
}

func (f *sourceFile) isAbsentAuthLiteral(n *sitter.Node) bool {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = firstChild(n)
	}
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "none":
		return true
	case "string":
		if value := f.literal(n); value != nil {
			return *value == ""
		}
		txt := strings.ToLower(f.text(n))
		return txt == `b""` || txt == `b''` || txt == `rb""` || txt == `rb''` || txt == `br""` || txt == `br''`
	}
	return false
}

func isAuthScalarTransform(method string) bool {
	switch method {
	case "removeprefix", "strip", "lstrip", "rstrip", "lower", "upper", "encode":
		return true
	default:
		return false
	}
}

func isAuthSequenceTransform(method string) bool {
	switch method {
	case "split", "rsplit", "partition", "rpartition":
		return true
	default:
		return false
	}
}

func (f *sourceFile) isNonEmptyStringPrefixArg(args *sitter.Node) bool {
	if args == nil {
		return false
	}
	for arg := range children(args) {
		if arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" || arg.Kind() == "keyword_argument" {
			return false
		}
	}
	prefix := firstChild(args)
	for depth := 0; prefix != nil && prefix.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		prefix = firstChild(prefix)
	}
	if prefix == nil {
		return false
	}
	if lit := f.literal(prefix); lit != nil {
		return *lit != ""
	}
	if prefix.Kind() == "tuple" {
		count := 0
		for item := range children(prefix) {
			count++
			lit := f.literal(item)
			if lit == nil || *lit == "" {
				return false
			}
		}
		return count > 0
	}
	return false
}

func (f *sourceFile) derivedHeaderInfo(n *sitter.Node, env *scope, depth int) (string, bool) {
	if n == nil || depth > 8 {
		return "", false
	}
	if key := f.headerName(n, env); key != "" {
		return key, false
	}
	switch n.Kind() {
	case "parenthesized_expression":
		return f.derivedHeaderInfo(firstChild(n), env, depth+1)
	case "identifier":
		b := env.lookup(f.text(n))
		return b.header, b.headerParts
	case "subscript":
		key, _ := f.derivedHeaderInfo(n.ChildByFieldName("value"), env, depth+1)
		if key != "" && key != "origin" && key != "host" {
			return key, false
		}
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" {
			attr := f.text(fn.ChildByFieldName("attribute"))
			switch {
			case isAuthScalarTransform(attr):
				key, seq := f.derivedHeaderInfo(fn.ChildByFieldName("object"), env, depth+1)
				if !seq && key != "" && key != "origin" && key != "host" {
					return key, false
				}
			case isAuthSequenceTransform(attr):
				key, seq := f.derivedHeaderInfo(fn.ChildByFieldName("object"), env, depth+1)
				if !seq && key != "" && key != "origin" && key != "host" {
					return key, true
				}
			}
		}
	case "boolean_operator":
		if op := n.ChildByFieldName("operator"); op != nil && op.Kind() == "or" {
			if f.isAbsentAuthLiteral(n.ChildByFieldName("right")) {
				key, seq := f.derivedHeaderInfo(n.ChildByFieldName("left"), env, depth+1)
				if !seq {
					return key, false
				}
			}
		}
	case "conditional_expression":
		leftKey, leftSeq := f.derivedHeaderInfo(nthChild(n, 0), env, depth+1)
		rightKey, rightSeq := f.derivedHeaderInfo(nthChild(n, 2), env, depth+1)
		if !leftSeq && leftKey != "" && leftKey != "origin" && leftKey != "host" {
			if (!rightSeq && rightKey == leftKey) || f.isAbsentAuthLiteral(nthChild(n, 2)) {
				return leftKey, false
			}
		}
		if !rightSeq && rightKey != "" && rightKey != "origin" && rightKey != "host" && f.isAbsentAuthLiteral(nthChild(n, 0)) {
			return rightKey, false
		}
	}
	return "", false
}

func (f *sourceFile) isRequestPathExpr(n *sitter.Node, env *scope) bool {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = firstChild(n)
	}
	if n == nil {
		return false
	}
	if n.Kind() == "identifier" {
		return env.lookup(f.text(n)).requestPath
	}
	if n.Kind() != "attribute" || f.text(n.ChildByFieldName("attribute")) != "path" {
		return false
	}
	urlObj := n.ChildByFieldName("object")
	if urlObj == nil || urlObj.Kind() != "attribute" || f.text(urlObj.ChildByFieldName("attribute")) != "url" {
		return false
	}
	req := urlObj.ChildByFieldName("object")
	return req != nil && req.Kind() == "identifier" && env.lookup(f.text(req)).parameter
}

func (f *sourceFile) isRequestMethodExpr(n *sitter.Node, env *scope) bool {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = firstChild(n)
	}
	if n == nil || n.Kind() != "attribute" || f.text(n.ChildByFieldName("attribute")) != "method" {
		return false
	}
	req := n.ChildByFieldName("object")
	return req != nil && req.Kind() == "identifier" && env.lookup(f.text(req)).parameter
}

func (f *sourceFile) isCompareDigestCall(call, arg *sitter.Node, env *scope) bool {
	if call == nil || call.Kind() != "call" || arg == nil || call.EndByte()-call.StartByte() > 1024 {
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
	var other *sitter.Node
	switch {
	case a0.Id() == arg.Id():
		other = a1
	case a1.Id() == arg.Id():
		other = a0
	default:
		return false
	}
	if f.text(a0) == f.text(a1) || f.isAbsentAuthLiteral(other) {
		return false
	}
	if otherKey, _ := f.derivedHeaderInfo(other, env, 0); otherKey != "" {
		return false
	}
	if f.pyWeakUnguardedEnvSecret(other, call, env) {
		return false
	}
	return true
}

func (f *sourceFile) headerGuard(n *sitter.Node, body uintptr, key string, isSeq bool, env *scope) {
	if body == 0 || key == "" {
		return
	}
	auth := key != "origin" && key != "host"
	compared, boolExpr, absentCompare, rejectsMissing, disjunction, conjunction := false, false, false, false, false, false
	mcpPathOnly := false
	child, p := n, n.Parent()
	for p != nil {
		switch p.Kind() {
		case "attribute":
			if !auth || boolExpr || isSeq {
				return
			}
			attr := f.text(p.ChildByFieldName("attribute"))
			call := p.Parent()
			if call == nil || call.Kind() != "call" || p.ChildByFieldName("object") == nil || p.ChildByFieldName("object").Id() != child.Id() {
				return
			}
			switch {
			case key == "authorization" && attr == "startswith":
				if !f.isNonEmptyStringPrefixArg(call.ChildByFieldName("arguments")) {
					return
				}
				boolExpr = true
			case isAuthScalarTransform(attr):
			case isAuthSequenceTransform(attr):
				isSeq = true
			default:
				return
			}
			child, p = call, call.Parent()
			continue
		case "subscript":
			if !auth || boolExpr || p.ChildByFieldName("value") == nil || p.ChildByFieldName("value").Id() != child.Id() {
				return
			}
			isSeq = false
			child, p = p, p.Parent()
			continue
		case "argument_list":
			if !auth || boolExpr || isSeq || disjunction || conjunction {
				return
			}
			call := p.Parent()
			if !f.isCompareDigestCall(call, child, env) {
				return
			}
			compared = true
			boolExpr = true
			rejectsMissing = false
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
				if boolExpr || isSeq || disjunction || conjunction || op == nil || left == nil || right == nil || nthChild(p, 2) != nil ||
					p.EndByte()-p.StartByte() > 1024 || f.text(left) == f.text(right) {
					return
				}
				other := left
				if left.Id() == child.Id() {
					other = right
				}
				if other.Kind() == "true" || other.Kind() == "false" {
					return
				}
				if f.pyWeakUnguardedEnvSecret(other, p, env) {
					return
				}
				switch op.Kind() {
				case "not in":
					if left.Id() != child.Id() {
						return
					}
					rejectsMissing = true
				case "!=", "is not", "==", "is":
					absent := f.isAbsentAuthLiteral(other)
					absentCompare = absent
					rejectsMissing = absent != (op.Kind() == "!=" || op.Kind() == "is not")
				default:
					return
				}
				boolExpr = true
			}
			child, p = p, p.Parent()
			continue
		case "not_operator", "parenthesized_expression", "boolean_operator":
			if auth && isSeq && p.Kind() != "parenthesized_expression" {
				return
			}
			if p.Kind() == "not_operator" {
				if auth && disjunction {
					return
				}
				rejectsMissing = !rejectsMissing
				if auth {
					boolExpr = true
					if conjunction {
						conjunction = false
						disjunction = true
					}
				}
			}
			if p.Kind() == "boolean_operator" && auth {
				op := p.ChildByFieldName("operator")
				if op == nil {
					return
				}
				switch op.Kind() {
				case "or":
					if !rejectsMissing || conjunction {
						return
					}
					disjunction = true
					boolExpr = true
				case "and":
					if rejectsMissing || disjunction {
						if disjunction || !rejectsMissing || !f.isMCPRouteGuardOperand(p, child, env) {
							return
						}
						mcpPathOnly = true
					}
					conjunction = true
					boolExpr = true
				default:
					return
				}
			}
			child, p = p, p.Parent()
			continue
		case "if_statement", "elif_clause":
			opts := f.transports.Options(body)
			switch key {
			case "origin", "host":
				opts.DNS = opts.DNS || compared
				if compared {
					opts.ExplicitHostOrigin = true
				}
			case "authorization", "x-api-key", "api-key":
				if isSeq {
					return
				}
				if p.Kind() == "if_statement" &&
					p.ChildByFieldName("condition").Id() == child.Id() &&
					p.Parent() != nil && p.Parent().Id() == body &&
					f.authBeforeDispatch(p, env) {
					setAuth := func() {
						if mcpPathOnly {
							opts.AuthStreamableHTTPOnly = true
						} else {
							opts.Auth = true
						}
					}
					if rejectsMissing && f.rejectsAuthentication(p.ChildByFieldName("consequence"), env) {
						setAuth()
					} else if !rejectsMissing && !absentCompare && f.rejectsFallthrough(p, env) {
						setAuth()
					}
				}
			}
		}
		break
	}
}

func (f *sourceFile) isStarletteResponseCall(call *sitter.Node, env *scope) bool {
	fn := call.ChildByFieldName("function")
	if fn == nil || fn.EndByte()-fn.StartByte() > 256 {
		return false
	}
	resolved := env.resolve(f.text(fn))
	switch resolved {
	case "starlette.responses.Response", "starlette.responses.JSONResponse",
		"starlette.responses.PlainTextResponse", "starlette.responses.HTMLResponse",
		"fastapi.responses.Response", "fastapi.responses.JSONResponse",
		"fastapi.responses.PlainTextResponse", "fastapi.responses.HTMLResponse",
		"fastapi.Response":
		return true
	}
	last := f.text(fn)
	if idx := strings.LastIndexByte(last, '.'); idx >= 0 {
		last = last[idx+1:]
	}
	switch last {
	case "Response", "JSONResponse", "PlainTextResponse", "HTMLResponse":
		return resolved == ""
	}
	return false
}

func (f *sourceFile) isAuthRejectStatus(status *sitter.Node, env *scope) bool {
	for depth := 0; status != nil && status.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		status = firstChild(status)
	}
	if status == nil {
		return false
	}
	if status.Kind() == "integer" {
		txt := f.text(status)
		return txt == "401" || txt == "403"
	}
	if (status.Kind() == "attribute" || status.Kind() == "identifier") && status.EndByte()-status.StartByte() <= 256 {
		switch env.resolve(f.text(status)) {
		case "starlette.status.HTTP_401_UNAUTHORIZED", "starlette.status.HTTP_403_FORBIDDEN",
			"fastapi.status.HTTP_401_UNAUTHORIZED", "fastapi.status.HTTP_403_FORBIDDEN",
			"http.HTTPStatus.UNAUTHORIZED", "http.HTTPStatus.FORBIDDEN":
			return true
		}
	}
	return false
}

// rejectsFallthrough reports whether an early-allow `if valid_auth:` statement
// immediately rejects authentication when the condition is false (via `else:`
// or the immediately following statement in the same block).
func (f *sourceFile) rejectsFallthrough(ifStmt *sitter.Node, env *scope) bool {
	if alt := ifStmt.ChildByFieldName("alternative"); alt != nil {
		if alt.Kind() == "else_clause" {
			return f.rejectsAuthentication(alt.ChildByFieldName("body"), env)
		}
		return false
	}
	for next, steps := ifStmt.NextNamedSibling(), 0; next != nil && steps < 8; next, steps = next.NextNamedSibling(), steps+1 {
		if next.Kind() == "comment" {
			continue
		}
		if next.Kind() == "raise_statement" {
			return true
		}
		if next.Kind() == "return_statement" {
			return f.rejectsReturnStmt(next, env)
		}
		if next.Kind() == "expression_statement" && f.isBenignRejectPrelude(firstChild(next), env) {
			continue
		}
		return false
	}
	return false
}

func (f *sourceFile) rejectsReturnStmt(stmt *sitter.Node, env *scope) bool {
	response := firstChild(stmt)
	if response == nil || response.Kind() != "call" {
		return false
	}
	args := response.ChildByFieldName("arguments")
	status := f.keyword(args, "status_code")
	if status == nil && f.isStarletteResponseCall(response, env) {
		firstArg, secondArg := nthChild(args, 0), nthChild(args, 1)
		if firstArg != nil && secondArg != nil &&
			firstArg.Kind() != "keyword_argument" && firstArg.Kind() != "list_splat" && firstArg.Kind() != "dictionary_splat" &&
			secondArg.Kind() != "keyword_argument" && secondArg.Kind() != "list_splat" && secondArg.Kind() != "dictionary_splat" {
			status = secondArg
		}
	}
	return f.isAuthRejectStatus(status, env)
}

// An HTTP rejection must finish the branch before it can call downstream.
func (f *sourceFile) rejectsAuthentication(block *sitter.Node, env *scope) bool {
	if block == nil {
		return false
	}
	steps := 0
	for stmt := range children(block) {
		steps++
		if steps > 4 {
			return false
		}
		switch stmt.Kind() {
		case "raise_statement":
			return true
		case "return_statement":
			return f.rejectsReturnStmt(stmt, env)
		case "expression_statement":
			inner := firstChild(stmt)
			if inner == nil || !f.isBenignRejectPrelude(inner, env) {
				return false
			}
		default:
			return false
		}
	}
	return false
}

func (f *sourceFile) isBenignRejectPrelude(n *sitter.Node, env *scope) bool {
	if n == nil || n.EndByte()-n.StartByte() > 1024 {
		return false
	}
	if n.Kind() == "assignment" {
		left := n.ChildByFieldName("left")
		return left != nil && left.Kind() == "identifier" && f.isBenignPreGuardExpr(n.ChildByFieldName("right"), env, 0)
	}
	// Allow logging calls such as logger.warning(...) before returning 401/403.
	if n.Kind() == "call" {
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" {
			switch f.text(fn.ChildByFieldName("attribute")) {
			case "debug", "info", "warning", "warn", "error":
				return f.isBenignPreGuardExpr(fn.ChildByFieldName("object"), env, 0) &&
					f.benignChildren(n.ChildByFieldName("arguments"), env, 1)
			}
		}
	}
	return false
}

func (f *sourceFile) benignChildren(n *sitter.Node, env *scope, depth int) bool {
	for child := range children(n) {
		if child.Kind() == "keyword_argument" {
			if !f.isBenignPreGuardExpr(child.ChildByFieldName("value"), env, depth+1) {
				return false
			}
			continue
		}
		if !f.isBenignPreGuardExpr(child, env, depth+1) {
			return false
		}
	}
	return true
}

func isPurePreGuardMethod(method string) bool {
	switch method {
	case "removeprefix", "removesuffix", "strip", "lstrip", "rstrip",
		"split", "rsplit", "partition", "rpartition",
		"startswith", "endswith", "lower", "upper",
		"encode", "decode", "replace", "get":
		return true
	default:
		return false
	}
}

func (f *sourceFile) isBenignPreGuardExpr(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > 16 {
		return false
	}
	switch n.Kind() {
	case "identifier", "integer", "float", "true", "false", "none", "string_start", "string_content", "string_end", "escape_sequence", "format_specifier", "type_conversion":
		return true
	case "string", "concatenated_string", "interpolation", "parenthesized_expression",
		"list", "tuple", "set", "dictionary", "pair", "slice", "subscript",
		"unary_operator", "not_operator", "binary_operator", "boolean_operator",
		"comparison_operator", "conditional_expression":
		return f.benignChildren(n, env, depth)
	case "attribute":
		return f.isBenignPreGuardExpr(n.ChildByFieldName("object"), env, depth+1)
	case "call":
		if f.headerName(n, env) != "" || f.isEnvReadExpr(n, env) {
			return f.benignChildren(n.ChildByFieldName("arguments"), env, depth+1)
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return false
		}
		if fn.Kind() == "attribute" && isPurePreGuardMethod(f.text(fn.ChildByFieldName("attribute"))) {
			return f.isBenignPreGuardExpr(fn.ChildByFieldName("object"), env, depth+1) &&
				f.benignChildren(n.ChildByFieldName("arguments"), env, depth+1)
		}
		if fn.Kind() == "identifier" {
			switch f.text(fn) {
			case "str", "len", "bool", "bytes":
				if env.lookup(f.text(fn)).fn == nil && !env.lookup(f.text(fn)).parameter {
					return f.benignChildren(n.ChildByFieldName("arguments"), env, depth+1)
				}
			}
		}
		return false
	default:
		return false
	}
}

func isHealthProbePath(path string) bool {
	switch path {
	case "/health", "/healthz", "/ready", "/readyz", "/live", "/livez", "/ping":
		return true
	default:
		return false
	}
}

func (f *sourceFile) isHealthProbeExemption(ifStmt *sitter.Node, env *scope) bool {
	if ifStmt == nil || ifStmt.Kind() != "if_statement" || ifStmt.ChildByFieldName("alternative") != nil {
		return false
	}
	consequence := ifStmt.ChildByFieldName("consequence")
	stmt := firstChild(consequence)
	if stmt == nil || nthChild(consequence, 1) != nil || stmt.Kind() != "return_statement" {
		return false
	}
	cond := ifStmt.ChildByFieldName("condition")
	for depth := 0; cond != nil && cond.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		cond = firstChild(cond)
	}
	if cond == nil || cond.Kind() != "comparison_operator" {
		return false
	}
	op, left, right := cond.ChildByFieldName("operators"), firstChild(cond), nthChild(cond, 1)
	if op == nil || left == nil || right == nil || nthChild(cond, 2) != nil {
		return false
	}
	switch op.Kind() {
	case "==":
		if f.isRequestPathExpr(left, env) {
			lit := f.literal(right)
			return lit != nil && isHealthProbePath(*lit)
		}
		if f.isRequestPathExpr(right, env) {
			lit := f.literal(left)
			return lit != nil && isHealthProbePath(*lit)
		}
		if f.isRequestMethodExpr(left, env) {
			lit := f.literal(right)
			return lit != nil && *lit == "OPTIONS"
		}
		if f.isRequestMethodExpr(right, env) {
			lit := f.literal(left)
			return lit != nil && *lit == "OPTIONS"
		}
	case "in":
		if !f.isRequestPathExpr(left, env) {
			return false
		}
		if right.Kind() != "tuple" && right.Kind() != "list" && right.Kind() != "set" {
			return false
		}
		count := 0
		for item := range children(right) {
			count++
			lit := f.literal(item)
			if lit == nil || !isHealthProbePath(*lit) {
				return false
			}
		}
		return count > 0
	}
	return false
}

func (f *sourceFile) isBenignPreGuardAssign(assign *sitter.Node, env *scope) bool {
	if assign == nil || assign.Kind() != "assignment" || assign.EndByte()-assign.StartByte() > 1024 {
		return false
	}
	left, right := assign.ChildByFieldName("left"), assign.ChildByFieldName("right")
	if left == nil || right == nil {
		return false
	}
	switch left.Kind() {
	case "identifier":
	case "pattern_list", "tuple_pattern":
		for target := range children(left) {
			if target.Kind() != "identifier" {
				return false
			}
		}
	default:
		return false
	}
	return f.isBenignPreGuardExpr(right, env, 0)
}

func (f *sourceFile) authBeforeDispatch(guard *sitter.Node, env *scope) bool {
	stmts := 0
	for prev, total := guard.PrevNamedSibling(), 0; prev != nil; prev, total = prev.PrevNamedSibling(), total+1 {
		if total >= 32 {
			return false
		}
		if prev.Kind() == "comment" {
			continue
		}
		stmts++
		if stmts > 12 {
			return false
		}
		switch prev.Kind() {
		case "expression_statement":
			inner := firstChild(prev)
			if inner == nil {
				return false
			}
			if inner.Kind() == "string" || inner.Kind() == "concatenated_string" {
				continue // Docstring.
			}
			if !f.isBenignPreGuardAssign(inner, env) {
				return false
			}
		case "if_statement":
			if prev.ChildByFieldName("alternative") != nil {
				return false
			}
			if !f.rejectsAuthentication(prev.ChildByFieldName("consequence"), env) &&
				!f.isHealthProbeExemption(prev, env) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (f *sourceFile) isMCPRouteGuardOperand(p, child *sitter.Node, env *scope) bool {
	if p == nil || child == nil {
		return false
	}
	left, right := p.ChildByFieldName("left"), p.ChildByFieldName("right")
	if left == nil || right == nil {
		return false
	}
	var other *sitter.Node
	switch {
	case left.Id() == child.Id():
		other = right
	case right.Id() == child.Id():
		other = left
	default:
		return false
	}
	return f.isMCPPathCoverageExpr(other, env)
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
		value := child
		if child.Kind() == "keyword_argument" {
			value = child.ChildByFieldName("value")
		}
		if s := f.literal(value); s != nil && strings.TrimSpace(*s) == "*" {
			f.cliWildcardAllowedHosts = true
			return
		}
	}
}

func (f *sourceFile) oauthURLString(n *sitter.Node, env *scope) *string {
	if n == nil {
		return nil
	}
	if s := f.metadataLiteral(n, env); s != nil {
		return s
	}
	if n.Kind() == "call" {
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.EndByte()-fn.StartByte() <= 128 {
			last := f.text(fn)
			if idx := strings.LastIndexByte(last, '.'); idx >= 0 {
				last = last[idx+1:]
			}
			switch last {
			case "AnyHttpUrl", "HttpUrl", "AnyUrl", "str":
				return f.metadataLiteral(firstChild(n.ChildByFieldName("arguments")), env)
			}
		}
	}
	return nil
}

func (f *sourceFile) recordOAuthIssue(ruleID, trigger string, locNode *sitter.Node, detail, excerpt string) {
	if locNode == nil || !f.allowExpansion(128+len(detail)+len(excerpt)) {
		return
	}
	f.oauthIssues = append(f.oauthIssues, model.OAuthIssue{
		Lang:               model.LangPython,
		RuleID:             ruleID,
		Trigger:            trigger,
		Location:           *f.location(locNode),
		Detail:             detail,
		Excerpt:            excerpt,
		RequiresOAuthScope: true,
	})
}

func (f *sourceFile) checkOAuthEntry(key string, val *sitter.Node, locNode *sitter.Node, oauthContext bool, env *scope) {
	if val == nil {
		return
	}
	switch key {
	case "redirect_uris", "allowed_redirect_uris":
		f.checkOAuthRedirectURIs(val, locNode, env)
	case "issuer_url", "authorization_endpoint", "token_endpoint", "registration_endpoint",
		"revocation_endpoint", "resource_server_url", "service_documentation_url", "jwks_uri":
		if s := f.oauthURLString(val, env); s != nil && facts.IsNonLoopbackHTTPURL(*s) {
			f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_http_endpoint", locNode,
				"Non-loopback plaintext http:// URL in OAuth "+key, *s)
		}
	case "issuer", "resource":
		if oauthContext {
			if s := f.oauthURLString(val, env); s != nil && facts.IsNonLoopbackHTTPURL(*s) {
				f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_http_endpoint", locNode,
					"Non-loopback plaintext http:// URL in OAuth "+key, *s)
			}
		}
	case "authorization_servers":
		if val.Kind() == "list" || val.Kind() == "tuple" {
			for item := range children(val) {
				if s := f.oauthURLString(item, env); s != nil && facts.IsNonLoopbackHTTPURL(*s) {
					f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_http_endpoint", item,
						"Non-loopback plaintext http:// URL in OAuth authorization_servers", *s)
				}
			}
		}
	case "code_challenge_methods_supported":
		if methods := f.configStringList(val, env, 0); methods != nil {
			hasPlain := false
			for _, method := range methods {
				if strings.EqualFold(strings.TrimSpace(method), "plain") {
					hasPlain = true
				}
			}
			if hasPlain {
				f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_weak_pkce", locNode,
					"OAuth code_challenge_methods_supported allows plain PKCE", "plain")
			} else if len(methods) == 0 {
				f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_weak_pkce", locNode,
					"OAuth code_challenge_methods_supported is empty", "[]")
			}
		}
	case "require_pkce", "pkce_required", "enforce_pkce":
		if val.Kind() == "false" {
			f.recordOAuthIssue("TRANSPORT-OAUTH-INSECURE-CONFIG", "oauth_weak_pkce", locNode,
				"OAuth PKCE enforcement is explicitly disabled", key+"=False")
		}
	}
}

func (f *sourceFile) checkOAuthRedirectURIs(val, locNode *sitter.Node, env *scope) {
	if s := f.oauthURLString(val, env); s != nil && facts.IsWildcardRedirectURI(*s) {
		f.recordOAuthIssue("TRANSPORT-OAUTH-OPEN-REDIRECT", "oauth_open_redirect", locNode,
			"Wildcard or catch-all redirect_uri in OAuth configuration", *s)
		return
	}
	if val.Kind() == "list" || val.Kind() == "tuple" || val.Kind() == "set" {
		for item := range children(val) {
			if uri := f.oauthURLString(item, env); uri != nil && facts.IsWildcardRedirectURI(*uri) {
				f.recordOAuthIssue("TRANSPORT-OAUTH-OPEN-REDIRECT", "oauth_open_redirect", item,
					"Wildcard or catch-all redirect_uri in OAuth configuration", *uri)
			}
		}
		return
	}
	for _, uri := range f.configStringList(val, env, 0) {
		if facts.IsWildcardRedirectURI(uri) {
			f.recordOAuthIssue("TRANSPORT-OAUTH-OPEN-REDIRECT", "oauth_open_redirect", locNode,
				"Wildcard or catch-all redirect_uri in OAuth configuration", uri)
		}
	}
}

func (f *sourceFile) inspectOAuthCall(n, fn, args *sitter.Node, env *scope) {
	if fn == nil || args == nil {
		return
	}
	f.inspectPythonJWTDecode(n, fn, args, env)
	oauthContext := false
	if fn.EndByte()-fn.StartByte() <= 256 {
		resolved := env.resolve(f.text(fn))
		last := resolved[strings.LastIndexByte(resolved, '.')+1:]
		if strings.HasPrefix(resolved, "mcp.server.auth.") {
			oauthContext = true
		}
		switch last {
		case "AuthSettings", "OAuthMetadata", "OAuthClientMetadata", "OAuthClientInformationFull",
			"ClientRegistrationOptions", "RevocationOptions", "ProtectedResourceMetadata":
			oauthContext = true
		}
	}
	wifContext := f.wifCallContext(fn, env)
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" {
			continue
		}
		if f.wifContextKey(f.text(arg.ChildByFieldName("name"))) {
			wifContext = true
		}
	}
	blockContext := oauthContext || wifContext
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" {
			continue
		}
		key := f.text(arg.ChildByFieldName("name"))
		val := arg.ChildByFieldName("value")
		f.checkWIFEntry(key, val, arg, blockContext, env)
		f.checkOAuthEntry(key, val, arg, oauthContext, env)
	}
}

func (f *sourceFile) inspectOAuthDict(n *sitter.Node, env *scope) {
	if n == nil || n.Kind() != "dictionary" {
		return
	}
	type kv struct {
		key  string
		val  *sitter.Node
		pair *sitter.Node
	}
	var pairs []kv
	oauthContext := false
	wifContext := false
	for pair := range children(n) {
		if pair.Kind() != "pair" {
			continue
		}
		k := f.literal(pair.ChildByFieldName("key"))
		if k == nil {
			continue
		}
		v := pair.ChildByFieldName("value")
		pairs = append(pairs, kv{key: *k, val: v, pair: pair})
		switch *k {
		case "authorization_endpoint", "token_endpoint", "registration_endpoint", "revocation_endpoint",
			"jwks_uri", "code_challenge_methods_supported", "authorization_servers",
			"bearer_methods_supported", "grant_types_supported", "response_types_supported",
			"issuer_url", "resource_server_url":
			oauthContext = true
		}
		if f.wifContextKey(*k) {
			wifContext = true
		}
	}
	blockContext := oauthContext || wifContext
	for _, p := range pairs {
		f.checkWIFEntry(p.key, p.val, p.pair, blockContext, env)
		f.checkOAuthEntry(p.key, p.val, p.pair, oauthContext, env)
	}
}

// Only a direct return of a recognized app wrapper proves forwarding. Helper
// names and unrelated auth activity inside a function never establish this.
func (f *sourceFile) simpleAppWrapper(fn *sitter.Node, env *scope) bool {
	body := fn.ChildByFieldName("body")
	stmt := firstChild(body)
	if stmt == nil || stmt.Kind() != "return_statement" || nthChild(body, 1) != nil {
		return false
	}
	call := firstChild(stmt)
	if call == nil || call.Kind() != "call" {
		return false
	}
	callee := call.ChildByFieldName("function")
	if callee == nil || callee.EndByte()-callee.StartByte() > 256 {
		return false
	}
	root, _, _ := strings.Cut(f.text(callee), ".")
	if f.unstable[root] {
		return false
	}
	params := fn.ChildByFieldName("parameters")
	if firstChild(params) == nil {
		return false
	}
	firstParam := parameterName(firstChild(params))
	if firstParam == nil {
		return false
	}
	for param := range children(params) {
		if name := parameterName(param); name != nil && f.text(name) == root {
			return false
		}
	}
	if !knownAppWrapper(env.resolve(f.text(callee))) && f.middlewareClassBody(callee, env) == 0 {
		return false
	}
	args := call.ChildByFieldName("arguments")
	app := f.keyword(args, "app")
	if app == nil {
		app = firstChild(args)
	}
	return app != nil && app.Kind() == "identifier" && f.text(app) == f.text(firstParam)
}

func knownAppWrapper(name string) bool {
	switch name {
	case "mcp.server.auth.middleware.bearer_auth.RequireAuthMiddleware",
		"mcp.server.auth.middleware.auth_context.AuthContextMiddleware",
		"starlette.middleware.cors.CORSMiddleware", "fastapi.middleware.cors.CORSMiddleware",
		"starlette.middleware.trustedhost.TrustedHostMiddleware", "fastapi.middleware.trustedhost.TrustedHostMiddleware":
		return true
	default:
		return false
	}
}
