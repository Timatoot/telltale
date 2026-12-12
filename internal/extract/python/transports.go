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
			f.transports.Export(name, b.transportNode, false)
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
	if cfg := f.keyword(args, "transport_security"); cfg != nil {
		f.transports.Inherit(id, f.transportNode(cfg, env))
		if sym := f.transportSymbol(cfg, env); sym.File != "" {
			f.transports.InheritImport(id, sym)
		}
	}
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
	var method string
	if fn.Kind() == "attribute" {
		obj := fn.ChildByFieldName("object")
		receiver = f.transportNode(obj, env)
		receiverSym = f.transportSymbol(obj, env)
		method = f.text(fn.ChildByFieldName("attribute"))
		switch method {
		case "run", "sse_app", "streamable_http_app":
			if f.serverValue(obj, env).qualified == serverInstance {
				name = serverInstance + "." + method
			}
		}
	}
	kind := ""
	switch {
	case isConstructor(name):
		f.transportAppOptions(id, args, env)
		if auth := f.keyword(args, "auth"); auth != nil && !f.falsyAuthLiteral(auth) {
			f.transports.Options(id).Auth = true
		}
	case name == serverInstance+".run":
		f.transports.Options(id).DefaultLoopback = true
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
		if receiverSym.File != "" {
			f.transports.InheritImport(id, receiverSym)
		}
	case name == "mcp.server.stdio.stdio_server":
		kind = "stdio"
	case name == "mcp.server.sse.SseServerTransport":
		kind = "sse"
	case name == "mcp.server.streamable_http_manager.StreamableHTTPSessionManager":
		kind = "streamable_http"
	case name == serverInstance+".sse_app" || name == serverInstance+".streamable_http_app":
		f.transportAppOptions(id, args, env)
		kind = "sse"
		if method == "streamable_http_app" {
			kind = "streamable_http"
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
		f.transportMiddleware(receiver, env.resolve(f.text(first)), args, env)
		f.transports.Middleware(receiver, f.transportNode(first, env))
		if sym := f.transportSymbol(first, env); sym.File != "" {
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
	case method == "get":
		f.headerGuard(n, body, f.headerName(n, env), env)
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
	case "get", "post", "api_route", "route":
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
		if creds := f.keyword(args, "allow_credentials"); f.credentialsEnabled(creds, env) {
			opts.CredentialsCORS = true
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
		if f.isOriginHeaderExpr(right, env) && !opts.DNS {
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
		Lang:     model.LangPython,
		RuleID:   ruleID,
		Trigger:  trigger,
		Location: *f.location(locNode),
		Detail:   detail,
		Excerpt:  excerpt,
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
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" {
			continue
		}
		key := f.text(arg.ChildByFieldName("name"))
		f.checkOAuthEntry(key, arg.ChildByFieldName("value"), arg, oauthContext, env)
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
	}
	for _, p := range pairs {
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
	if !knownAppWrapper(env.resolve(f.text(callee))) {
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
