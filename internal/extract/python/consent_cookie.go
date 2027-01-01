package python

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

func (f *sourceFile) inspectPyConsentCookieCall(n *sitter.Node, env *scope) {
	if n == nil || n.Kind() != "call" {
		return
	}
	f.observePyAuthRouteCall(n, env)
	fn := unwrapPyExpr(n.ChildByFieldName("function"))
	if fn == nil || fn.Kind() != "attribute" {
		return
	}
	args := n.ChildByFieldName("arguments")
	attr := f.text(fn.ChildByFieldName("attribute"))
	switch attr {
	case "set_cookie":
		f.inspectPySetCookieCall(n, args, env)
	case "append", "add", "set", "add_header":
		f.inspectPySetCookieHeaderCall(n, args, env)
	}
	if headers := f.keyword(args, "headers"); headers != nil {
		f.inspectPySetCookieHeadersDict(n, headers, env)
	}
}

func (f *sourceFile) inspectPySetCookieCall(call, args *sitter.Node, env *scope) {
	nameNode := f.pyCallArg(args, 0, "key", "name")
	name := ""
	if nameNode != nil {
		if lit := f.metadataLiteral(nameNode, env); lit != nil {
			name = *lit
		}
	}
	missing := samplingCookieMissing(name,
		f.pyKeywordTrue(args, "secure"),
		f.pyKeywordTrue(args, "httponly") || f.pyKeywordTrue(args, "httpOnly"),
		f.pyKeywordSameSite(args, env))
	if len(missing) == 0 {
		return
	}
	excerpt := name
	if excerpt == "" {
		excerpt = "cookie"
	}
	f.schedulePyConsentCookieIssue(call, env, "OAuth consent cookie is missing required attributes: "+strings.Join(missing, ", "), excerpt)
}

func (f *sourceFile) inspectPySetCookieHeaderCall(call, args *sitter.Node, env *scope) {
	headerNode := f.pyCallArg(args, 0, "key", "name", "header")
	if headerNode == nil {
		return
	}
	header := f.metadataLiteral(headerNode, env)
	if header == nil || !strings.EqualFold(strings.TrimSpace(*header), "set-cookie") {
		return
	}
	f.inspectPySetCookieHeaderValue(call, f.pyCallArg(args, 1, "value"), env)
}

func (f *sourceFile) inspectPySetCookieHeadersDict(call, headers *sitter.Node, env *scope) {
	headers = unwrapPyExpr(headers)
	if headers == nil || headers.Kind() != "dictionary" {
		return
	}
	for pair := range children(headers) {
		if pair.Kind() != "pair" {
			continue
		}
		key := f.metadataLiteral(pair.ChildByFieldName("key"), env)
		if key == nil || !strings.EqualFold(strings.TrimSpace(*key), "set-cookie") {
			continue
		}
		f.inspectPySetCookieHeaderValue(call, pair.ChildByFieldName("value"), env)
	}
}

func (f *sourceFile) inspectPySetCookieHeaderValue(call, value *sitter.Node, env *scope) {
	if value == nil {
		return
	}
	lit := f.metadataLiteral(value, env)
	if lit == nil {
		return
	}
	name, secure, httpOnly, sameSite := parseSamplingCookieHeader(*lit)
	missing := samplingCookieMissing(name, secure, httpOnly, sameSite)
	if len(missing) == 0 {
		return
	}
	excerpt := name
	if excerpt == "" {
		excerpt = "Set-Cookie"
	}
	f.schedulePyConsentCookieIssue(call, env, "OAuth consent cookie is missing required attributes: "+strings.Join(missing, ", "), excerpt)
}

func (f *sourceFile) inspectPyConsentCookieAssign(n, left, right *sitter.Node, env *scope) {
	left = unwrapPyExpr(left)
	if left == nil || left.Kind() != "subscript" || right == nil {
		return
	}
	keyNode := left.ChildByFieldName("subscript")
	if keyNode == nil {
		return
	}
	key := f.metadataLiteral(keyNode, env)
	if key == nil || !strings.EqualFold(strings.TrimSpace(*key), "set-cookie") {
		return
	}
	f.inspectPySetCookieHeaderValue(n, right, env)
}

func (f *sourceFile) schedulePyConsentCookieIssue(call *sitter.Node, env *scope, detail, excerpt string) {
	if call == nil || len(f.samplingChecks) >= 512 {
		return
	}
	f.samplingChecks = append(f.samplingChecks, func() {
		if !f.pyInAuthRouteHandler(call, env) {
			return
		}
		f.recordOAuthIssue("TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK", "oauth_consent_cookie_weak", call, detail, excerpt)
	})
}

func (f *sourceFile) pyInAuthRouteHandler(n *sitter.Node, env *scope) bool {
	fn := pyEnclosingFunction(n)
	if fn == nil {
		return false
	}
	if f.authRouteFunctionIDs[fn.Id()] {
		return true
	}
	name := f.text(fn.ChildByFieldName("name"))
	if name != "" && f.authRouteFunctionNames[name] {
		return true
	}
	parent := fn.Parent()
	if parent == nil || parent.Kind() != "decorated_definition" {
		return false
	}
	for dec := range children(parent) {
		if dec.Kind() != "decorator" {
			continue
		}
		call := firstChild(dec)
		if call == nil || call.Kind() != "call" {
			continue
		}
		callee := unwrapPyExpr(call.ChildByFieldName("function"))
		if callee == nil || callee.Kind() != "attribute" {
			continue
		}
		if !pyAuthRouteDecoratorMethod(f.text(callee.ChildByFieldName("attribute"))) {
			continue
		}
		if pyAuthRoutePath(f.pyRoutePathLiteral(call.ChildByFieldName("arguments"), env)) {
			return true
		}
	}
	return false
}

func (f *sourceFile) observePyAuthRouteCall(n *sitter.Node, env *scope) {
	fn := unwrapPyExpr(n.ChildByFieldName("function"))
	if fn == nil {
		return
	}
	raw := strings.TrimSpace(f.text(fn))
	resolved := raw
	if env != nil {
		if r := env.resolve(f.text(fn)); r != "" {
			resolved = r
		}
	}
	last := resolved[strings.LastIndexByte(resolved, '.')+1:]
	method := ""
	if fn.Kind() == "attribute" {
		method = f.text(fn.ChildByFieldName("attribute"))
	}
	routeCtor := last == "Route" || last == "APIRoute" || strings.HasSuffix(raw, ".Route") || strings.HasSuffix(raw, ".APIRoute")
	addRoute := method == "add_route" || method == "add_api_route"
	if !routeCtor && !addRoute {
		return
	}
	args := n.ChildByFieldName("arguments")
	if args == nil {
		return
	}
	if !pyAuthRoutePath(f.pyRoutePathLiteral(args, env)) {
		return
	}
	endpoint := f.pyCallArg(args, 1, "endpoint")
	if endpoint == nil {
		return
	}
	endpoint = unwrapPyExpr(endpoint)
	if endpoint == nil || endpoint.Kind() != "identifier" {
		return
	}
	name := f.text(endpoint)
	if f.authRouteFunctionNames == nil {
		f.authRouteFunctionNames = make(map[string]bool)
	}
	f.authRouteFunctionNames[name] = true
	if f.authRouteFunctionIDs == nil {
		f.authRouteFunctionIDs = make(map[uintptr]bool)
	}
	if routeFn := f.pyFunctionNodes[name]; routeFn != nil {
		f.authRouteFunctionIDs[routeFn.Id()] = true
	}
	if env != nil {
		if b := env.lookup(name); b.fn != nil && b.fn.node != nil {
			f.authRouteFunctionIDs[b.fn.node.Id()] = true
		}
	}
}

func (f *sourceFile) pyRoutePathLiteral(args *sitter.Node, env *scope) string {
	node := f.pyCallArg(args, 0, "path", "rule", "path_or_route")
	if node == nil {
		return ""
	}
	if lit := f.metadataLiteral(node, env); lit != nil {
		return *lit
	}
	return ""
}

func pyAuthRouteDecoratorMethod(method string) bool {
	switch method {
	case "get", "post", "put", "delete", "patch", "options", "head", "api_route", "route", "websocket":
		return true
	}
	return false
}

func pyAuthRoutePath(route string) bool {
	lower := strings.ToLower(strings.TrimSpace(route))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "/authorize") || strings.Contains(lower, "/consent") ||
		lower == "authorize" || lower == "consent"
}

func (f *sourceFile) pyCallArg(args *sitter.Node, position int, keywordNames ...string) *sitter.Node {
	if args == nil {
		return nil
	}
	var positional []*sitter.Node
	var named *sitter.Node
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" {
			name := f.text(arg.ChildByFieldName("name"))
			for _, wanted := range keywordNames {
				if name == wanted {
					named = arg.ChildByFieldName("value")
				}
			}
			continue
		}
		if arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
			continue
		}
		positional = append(positional, arg)
	}
	if named != nil {
		return named
	}
	if position >= 0 && position < len(positional) {
		return positional[position]
	}
	return nil
}

func (f *sourceFile) pyKeywordTrue(args *sitter.Node, key string) bool {
	val := f.keyword(args, key)
	if val == nil {
		return false
	}
	val = unwrapPyExpr(val)
	return val != nil && val.Kind() == "true"
}

func (f *sourceFile) pyKeywordSameSite(args *sitter.Node, env *scope) bool {
	val := f.keyword(args, "samesite")
	if val == nil {
		val = f.keyword(args, "sameSite")
	}
	if val == nil {
		return false
	}
	lit := f.metadataLiteral(val, env)
	if lit == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(*lit)) {
	case "lax", "strict":
		return true
	}
	return false
}

func samplingCookieMissing(name string, secure, httpOnly, sameSite bool) []string {
	var missing []string
	if !strings.HasPrefix(name, "__Host-") {
		missing = append(missing, "__Host- prefix")
	}
	if !secure {
		missing = append(missing, "Secure")
	}
	if !httpOnly {
		missing = append(missing, "HttpOnly")
	}
	if !sameSite {
		missing = append(missing, "SameSite=Lax|Strict")
	}
	return missing
}

func parseSamplingCookieHeader(raw string) (name string, secure, httpOnly, sameSite bool) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return "", false, false, false
	}
	first := strings.TrimSpace(parts[0])
	if eq := strings.IndexByte(first, '='); eq >= 0 {
		name = strings.TrimSpace(first[:eq])
	} else {
		name = first
	}
	for _, part := range parts[1:] {
		attr := strings.TrimSpace(part)
		switch {
		case strings.EqualFold(attr, "secure"):
			secure = true
		case strings.EqualFold(attr, "httponly"):
			httpOnly = true
		default:
			key, val, ok := strings.Cut(attr, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(key), "samesite") {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "lax", "strict":
				sameSite = true
			}
		}
	}
	return name, secure, httpOnly, sameSite
}
