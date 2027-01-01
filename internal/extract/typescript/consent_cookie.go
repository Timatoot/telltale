package typescript

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

func (f *sourceFile) observeTSAuthRouteCall(n *sitter.Node, env *scope) {
	if n == nil || n.Kind() != "call_expression" {
		return
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	if kind(fn) != "member_expression" {
		return
	}
	method := f.text(fn.ChildByFieldName("property"))
	args := n.ChildByFieldName("arguments")
	if args == nil {
		return
	}
	if method == "route" {
		arg := first(args)
		if arg == nil {
			return
		}
		obj := f.object(f.constantValue(arg))
		pathNode := obj.values["url"]
		if pathNode == nil {
			pathNode = obj.values["path"]
		}
		if pathNode == nil {
			return
		}
		path, ok := f.tsLiteralOrConstString(pathNode, env)
		if !ok || !tsAuthRoutePath(path) {
			return
		}
		for _, key := range []string{"handler", "preHandler", "onRequest", "middleware"} {
			if handler := obj.values[key]; handler != nil {
				f.markTSAuthRouteHandler(handler, env)
			}
		}
		return
	}
	switch method {
	case "get", "post", "put", "delete", "patch", "all", "options", "head", "use":
	default:
		return
	}
	pathNode := first(args)
	if pathNode == nil {
		return
	}
	path, ok := f.tsLiteralOrConstString(pathNode, env)
	if !ok || !tsAuthRoutePath(path) {
		return
	}
	index := 0
	for arg := range children(args) {
		if index > 0 {
			f.markTSAuthRouteHandler(arg, env)
		}
		index++
	}
}

func (f *sourceFile) markTSAuthRouteHandler(expr *sitter.Node, env *scope) {
	id := f.routeHandlerNodeID(expr, env)
	if id == 0 {
		u := unwrapExpr(expr)
		if kind(u) == "array" {
			for item := range children(u) {
				if nested := f.routeHandlerNodeID(item, env); nested != 0 {
					f.markTSAuthRouteHandlerID(nested)
				}
			}
		}
		return
	}
	f.markTSAuthRouteHandlerID(id)
}

func (f *sourceFile) markTSAuthRouteHandlerID(id uintptr) {
	if id == 0 {
		return
	}
	if f.authRouteHandlers == nil {
		f.authRouteHandlers = make(map[uintptr]bool)
	}
	f.authRouteHandlers[id] = true
}

func tsAuthRoutePath(route string) bool {
	lower := strings.ToLower(strings.TrimSpace(route))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "/authorize") || strings.Contains(lower, "/consent") ||
		lower == "authorize" || lower == "consent"
}

func (f *sourceFile) inspectTSConsentCookieCall(n *sitter.Node, env *scope) {
	if n == nil || n.Kind() != "call_expression" {
		return
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	if kind(fn) != "member_expression" {
		return
	}
	method := f.text(fn.ChildByFieldName("property"))
	switch method {
	case "cookie", "setCookie", "setHeader", "header", "set", "append", "addHeader":
	default:
		return
	}
	if len(f.samplingChecks) >= 512 {
		return
	}
	f.samplingChecks = append(f.samplingChecks, func() {
		if !f.tsInAuthRouteHandler(n) {
			return
		}
		if method == "cookie" || method == "setCookie" {
			f.checkTSCookieCall(n, env)
			return
		}
		f.checkTSSetCookieHeaderCall(n, env)
	})
}

func (f *sourceFile) inspectTSConsentCookieAssign(n, left, right *sitter.Node, env *scope) {
	if n == nil || left == nil || right == nil || kind(left) != "subscript_expression" {
		return
	}
	key, ok := f.tsLiteralOrConstString(left.ChildByFieldName("index"), env)
	if !ok || !strings.EqualFold(strings.TrimSpace(key), "set-cookie") {
		return
	}
	if len(f.samplingChecks) >= 512 {
		return
	}
	f.samplingChecks = append(f.samplingChecks, func() {
		if !f.tsInAuthRouteHandler(n) {
			return
		}
		f.checkTSSetCookieHeaderValue(n, right, env)
	})
}

func (f *sourceFile) tsInAuthRouteHandler(n *sitter.Node) bool {
	for cur, depth := n, 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if isFunction(cur) && f.authRouteHandlers[cur.Id()] {
			return true
		}
	}
	return false
}

func (f *sourceFile) checkTSCookieCall(call *sitter.Node, env *scope) {
	args := f.tsCallArgs(call.ChildByFieldName("arguments"))
	if len(args) == 0 {
		return
	}
	name, _ := f.tsLiteralOrConstString(args[0], env)
	var optionsNode *sitter.Node
	if len(args) >= 3 {
		optionsNode = args[2]
	} else if len(args) == 2 && kind(unwrapExpr(f.constantValue(args[1]))) == "object" {
		optionsNode = args[1]
	}
	var obj fields
	if optionsNode != nil {
		obj = f.object(f.constantValue(optionsNode))
	}
	secure := f.tsBoolTrue(obj.values["secure"])
	httpOnly := f.tsBoolTrue(obj.values["httpOnly"]) || f.tsBoolTrue(obj.values["httponly"])
	sameSite := f.tsSameSiteStrictLax(obj.values["sameSite"], env) || f.tsSameSiteStrictLax(obj.values["samesite"], env)
	missing := samplingCookieMissing(name, secure, httpOnly, sameSite)
	if len(missing) == 0 {
		return
	}
	excerpt := name
	if excerpt == "" {
		excerpt = "cookie"
	}
	f.recordCookieIssue(call, "OAuth consent cookie is missing required attributes: "+strings.Join(missing, ", "), excerpt)
}

func (f *sourceFile) checkTSSetCookieHeaderCall(call *sitter.Node, env *scope) {
	args := f.tsCallArgs(call.ChildByFieldName("arguments"))
	if len(args) < 2 {
		return
	}
	header, ok := f.tsLiteralOrConstString(args[0], env)
	if !ok || !strings.EqualFold(strings.TrimSpace(header), "set-cookie") {
		return
	}
	f.checkTSSetCookieHeaderValue(call, args[1], env)
}

func (f *sourceFile) checkTSSetCookieHeaderValue(call, value *sitter.Node, env *scope) {
	if value == nil {
		return
	}
	var raws []string
	u := unwrapExpr(f.constantValue(value))
	if kind(u) == "array" {
		for item := range children(u) {
			if raw, ok := f.tsCookieHeaderRaw(item, env); ok {
				raws = append(raws, raw)
			}
		}
	} else if raw, ok := f.tsCookieHeaderRaw(value, env); ok {
		raws = append(raws, raw)
	}
	for _, raw := range raws {
		name, secure, httpOnly, sameSite := parseSamplingCookieHeader(raw)
		missing := samplingCookieMissing(name, secure, httpOnly, sameSite)
		if len(missing) == 0 {
			continue
		}
		excerpt := name
		if excerpt == "" {
			excerpt = "Set-Cookie"
		}
		f.recordCookieIssue(call, "OAuth consent cookie is missing required attributes: "+strings.Join(missing, ", "), excerpt)
	}
}

func (f *sourceFile) recordCookieIssue(call *sitter.Node, detail, excerpt string) {
	if call == nil {
		return
	}
	f.remaining -= 128 + len(detail) + len(excerpt)
	if f.remaining < 0 {
		return
	}
	f.recordOAuthIssue("TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK", "oauth_consent_cookie_weak", call, detail, excerpt)
}

func (f *sourceFile) tsCallArgs(args *sitter.Node) []*sitter.Node {
	if args == nil {
		return nil
	}
	var out []*sitter.Node
	for arg := range children(args) {
		out = append(out, arg)
	}
	return out
}

func (f *sourceFile) tsLiteralOrConstString(expr *sitter.Node, env *scope) (string, bool) {
	if expr == nil {
		return "", false
	}
	u := unwrapExpr(f.constantValue(expr))
	if lit := f.literal(u); lit != nil {
		return *lit, true
	}
	if kind(u) == "identifier" && env != nil {
		if b, ok := env.lookup(f.text(u)); ok && b.constant != nil {
			if lit := f.literal(unwrapExpr(f.constantValue(b.constant))); lit != nil {
				return *lit, true
			}
		}
	}
	return "", false
}

func (f *sourceFile) tsCookieHeaderRaw(expr *sitter.Node, env *scope) (string, bool) {
	if expr == nil {
		return "", false
	}
	u := unwrapExpr(f.constantValue(expr))
	if kind(u) == "string" || kind(u) == "template_string" {
		if lit := f.literal(u); lit != nil {
			return *lit, true
		}
		raw := f.text(u)
		if len(raw) >= 2 {
			return raw[1 : len(raw)-1], true
		}
		return "", false
	}
	if kind(u) == "identifier" && env != nil {
		if b, ok := env.lookup(f.text(u)); ok && b.constant != nil {
			return f.tsCookieHeaderRaw(b.constant, env)
		}
	}
	return "", false
}

func (f *sourceFile) tsBoolTrue(node *sitter.Node) bool {
	if node == nil {
		return false
	}
	return kind(unwrapExpr(f.constantValue(node))) == "true"
}

func (f *sourceFile) tsSameSiteStrictLax(node *sitter.Node, env *scope) bool {
	if node == nil {
		return false
	}
	lit := f.literal(unwrapExpr(f.constantValue(node)))
	if lit == nil {
		if s, ok := f.tsLiteralOrConstString(node, env); ok {
			lit = &s
		}
	}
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
