package python

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
)

const (
	ipFlagPrivate uint8 = 1 << iota
	ipFlagLoopback
	ipFlagLinkLocal
	ipFlagReserved
	ipFlagMulticast
	ipFlagUnspecified
	ipFlagsAllNonGlobal = ipFlagPrivate | ipFlagLoopback | ipFlagLinkLocal | ipFlagReserved | ipFlagMulticast | ipFlagUnspecified
)

// Recognize a literal hostname allowlist or complete private-IP guard that
// dominates the helper call. Only direct forwarding of the checked identifier
// carries this guard.
func (f *sourceFile) guardedHelperURL(call, arg *sitter.Node, env *scope) facts.URLGuard {
	if arg == nil || arg.Kind() != "identifier" {
		return facts.URLGuardNone
	}
	argName := f.text(arg)
	// Reject if any earlier sibling argument in this call mutates argName
	// (e.g. via walrus operator).
	if args := call.ChildByFieldName("arguments"); args != nil {
		for sib := range children(args) {
			if sib.StartByte() >= arg.StartByte() {
				break
			}
			if f.nodeMutatesIdent(sib, argName, 0) {
				return facts.URLGuardNone
			}
		}
	}
	stmt := call
	for p := call.Parent(); p != nil; p = p.Parent() {
		switch p.Kind() {
		case "await", "parenthesized_expression", "return_statement", "expression_statement":
			stmt = p
		case "assignment":
			if right := p.ChildByFieldName("right"); right != nil && right.Id() == stmt.Id() {
				stmt = p
				continue
			}
			return facts.URLGuardNone
		case "block":
			best := facts.URLGuardNone
			if guard := prevStatement(stmt); guard != nil {
				if g := f.rejectingURLGuard(guard, arg, env); g > best {
					best = g
				}
			}
			if ifStmt := p.Parent(); ifStmt != nil && ifStmt.Kind() == "if_statement" {
				if cons := ifStmt.ChildByFieldName("consequence"); cons != nil && cons.Id() == p.Id() && !f.reassignedBefore(stmt, argName) {
					if g := f.positiveURLGuard(ifStmt, arg, env); g > best {
						best = g
					}
				}
			}
			return best
		default:
			return facts.URLGuardNone
		}
	}
	return facts.URLGuardNone
}

func prevStatement(n *sitter.Node) *sitter.Node {
	for prev, steps := n.PrevNamedSibling(), 0; prev != nil && steps < 8; prev, steps = prev.PrevNamedSibling(), steps+1 {
		if !prev.IsExtra() {
			return prev
		}
	}
	return nil
}

func firstStatement(block *sitter.Node) *sitter.Node {
	if block == nil {
		return nil
	}
	for child := range children(block) {
		if !child.IsExtra() {
			return child
		}
	}
	return nil
}

func isRejectingIf(guard *sitter.Node) bool {
	if guard == nil || guard.Kind() != "if_statement" || guard.ChildByFieldName("alternative") != nil {
		return false
	}
	reject := firstStatement(guard.ChildByFieldName("consequence"))
	return reject != nil && (reject.Kind() == "raise_statement" || reject.Kind() == "return_statement")
}

func (f *sourceFile) rejectingURLGuard(guard, arg *sitter.Node, env *scope) facts.URLGuard {
	if !isRejectingIf(guard) {
		return facts.URLGuardNone
	}
	test := unwrapPyExpr(guard.ChildByFieldName("condition"))
	if test == nil || hasWalrus(test, 0) {
		return facts.URLGuardNone
	}
	if f.rejectsOtherHosts(test, guard, arg, env) {
		return facts.URLGuardAllowlist
	}
	if f.rejectsNonGlobalIP(test, guard, arg, env) {
		return facts.URLGuardIP
	}
	return facts.URLGuardNone
}

func (f *sourceFile) positiveURLGuard(guard, arg *sitter.Node, env *scope) facts.URLGuard {
	test := unwrapPyExpr(guard.ChildByFieldName("condition"))
	if test == nil || hasWalrus(test, 0) {
		return facts.URLGuardNone
	}
	if f.allowsOnlyHosts(test, guard, arg, env) {
		return facts.URLGuardAllowlist
	}
	if f.allowsOnlyGlobalIP(test, guard, arg, env) {
		return facts.URLGuardIP
	}
	return facts.URLGuardNone
}

func unwrapPyExpr(n *sitter.Node) *sitter.Node {
	for depth := 0; depth < 8 && n != nil && n.Kind() == "parenthesized_expression"; depth++ {
		n = firstChild(n)
	}
	return n
}

// Fail closed: returns true if name may be mutated in any statement preceding
// stmt in the same block, or if the scan hits its step/depth cap.
func (f *sourceFile) reassignedBefore(stmt *sitter.Node, name string) bool {
	for prev, steps := stmt.PrevNamedSibling(), 0; prev != nil; prev, steps = prev.PrevNamedSibling(), steps+1 {
		if steps >= 32 {
			return true
		}
		if prev.IsExtra() {
			continue
		}
		if f.nodeMutatesIdent(prev, name, 0) {
			return true
		}
	}
	return false
}

// Fail-closed recursive check for any binding/mutation of name inside n
// (assignments, chained assignments, augmented assignments, walrus, delete,
// loop targets, with/except `as` targets, imports, or local definitions).
func (f *sourceFile) nodeMutatesIdent(n *sitter.Node, name string, depth int) bool {
	if n == nil {
		return false
	}
	if depth > 12 {
		return true
	}
	switch n.Kind() {
	case "assignment", "augmented_assignment":
		if f.targetContainsIdent(n.ChildByFieldName("left"), name, 0) {
			return true
		}
	case "named_expression":
		if f.targetContainsIdent(n.ChildByFieldName("name"), name, 0) {
			return true
		}
	case "delete_statement":
		if f.targetContainsIdent(n, name, 0) {
			return true
		}
	case "for_statement", "for_in_clause":
		if f.targetContainsIdent(n.ChildByFieldName("left"), name, 0) {
			return true
		}
	case "as_pattern":
		if f.targetContainsIdent(n.ChildByFieldName("alias"), name, 0) {
			return true
		}
	case "function_definition", "class_definition":
		if f.text(n.ChildByFieldName("name")) == name {
			return true
		}
		// Nested definitions don't execute inline, so skip recursing into their bodies.
		return false
	case "import_statement", "import_from_statement":
		if f.targetContainsIdent(n, name, 0) {
			return true
		}
	}
	for child := range children(n) {
		if f.nodeMutatesIdent(child, name, depth+1) {
			return true
		}
	}
	return false
}

func (f *sourceFile) targetContainsIdent(n *sitter.Node, name string, depth int) bool {
	if n == nil {
		return false
	}
	if depth > 8 {
		return true
	}
	if n.Kind() == "identifier" {
		return f.text(n) == name
	}
	for child := range children(n) {
		if f.targetContainsIdent(child, name, depth+1) {
			return true
		}
	}
	return false
}

// Fail-closed check for walrus (named_expression) anywhere in n.
func hasWalrus(n *sitter.Node, depth int) bool {
	if n == nil {
		return false
	}
	if depth > 8 {
		return true
	}
	if n.Kind() == "named_expression" {
		return true
	}
	for child := range children(n) {
		if hasWalrus(child, depth+1) {
			return true
		}
	}
	return false
}

// Resolve a callable expression only when its root binding has not been
// reassigned or monkey-patched in the file or enclosing scope.
func (f *sourceFile) resolveStable(fn *sitter.Node, env *scope) string {
	if fn == nil || fn.EndByte()-fn.StartByte() > 1024 {
		return ""
	}
	text := f.text(fn)
	root, _, _ := strings.Cut(text, ".")
	if root == "" || f.isVarMutated(root, env) {
		return ""
	}
	return env.resolve(text)
}

// Walk backward over straight-line assignments or rejecting guard statements
// to find the most recent binding of target before fromStmt, failing closed if
// either target or watchedArg is mutated or non-linear control flow intervenes.
func (f *sourceFile) findPrecedingAssign(fromStmt *sitter.Node, target, watchedArg string, maxSteps int) (*sitter.Node, *sitter.Node) {
	for cur, steps := prevStatement(fromStmt), 0; cur != nil && steps < maxSteps; cur, steps = prevStatement(cur), steps+1 {
		switch cur.Kind() {
		case "expression_statement":
			expr := firstChild(cur)
			if expr == nil || expr.Kind() != "assignment" {
				return nil, nil
			}
			left := expr.ChildByFieldName("left")
			right := expr.ChildByFieldName("right")
			if left == nil || right == nil {
				return nil, nil
			}
			// Reject chained assignments (`a = b = expr`) and walrus expressions on RHS.
			if right.Kind() == "assignment" || hasWalrus(right, 0) {
				return nil, nil
			}
			if f.nodeMutatesIdent(cur, watchedArg, 0) {
				return nil, nil
			}
			if left.Kind() == "identifier" && f.text(left) == target {
				return right, cur
			}
			if f.nodeMutatesIdent(cur, target, 0) {
				return nil, nil
			}
		case "if_statement":
			if !isRejectingIf(cur) || hasWalrus(cur.ChildByFieldName("condition"), 0) {
				return nil, nil
			}
		default:
			return nil, nil
		}
	}
	return nil, nil
}

func (f *sourceFile) rejectsOtherHosts(test, guard, arg *sitter.Node, env *scope) bool {
	return f.matchHostnameComparison(test, guard, arg, env, "!=", "not in")
}

func (f *sourceFile) allowsOnlyHosts(test, guard, arg *sitter.Node, env *scope) bool {
	return f.matchHostnameComparison(test, guard, arg, env, "==", "in")
}

func (f *sourceFile) matchHostnameComparison(test, guard, arg *sitter.Node, env *scope, eqOp, inOp string) bool {
	if test == nil || test.Kind() != "comparison_operator" {
		return false
	}
	host, allowed := firstChild(test), nthChild(test, 1)
	if host == nil || allowed == nil || nthChild(test, 2) != nil {
		return false
	}
	if !f.parseURLHostname(host, guard, arg, env) {
		return false
	}
	op := test.ChildByFieldName("operators")
	if op == nil || !f.allowExpansion(int(allowed.EndByte()-allowed.StartByte())) {
		return false
	}
	switch op.Kind() {
	case eqOp:
		return f.literalHostname(allowed)
	case inOp:
		switch allowed.Kind() {
		case "list", "tuple", "set":
			for item := range children(allowed) {
				if !f.literalHostname(item) {
					return false
				}
			}
			return firstChild(allowed) != nil
		}
	}
	return false
}

func (f *sourceFile) parseURLHostname(node, beforeStmt, arg *sitter.Node, env *scope) bool {
	node = unwrapPyExpr(node)
	if node == nil || node.Kind() != "attribute" || f.text(node.ChildByFieldName("attribute")) != "hostname" {
		return false
	}
	obj := unwrapPyExpr(node.ChildByFieldName("object"))
	if obj == nil {
		return false
	}
	if obj.Kind() == "identifier" {
		rhs, _ := f.findPrecedingAssign(beforeStmt, f.text(obj), f.text(arg), 4)
		obj = unwrapPyExpr(rhs)
	}
	if obj == nil || obj.Kind() != "call" {
		return false
	}
	name := f.resolveStable(obj.ChildByFieldName("function"), env)
	args := obj.ChildByFieldName("arguments")
	value := unwrapPyExpr(firstChild(args))
	return (name == "urllib.parse.urlparse" || name == "urllib.parse.urlsplit") &&
		value != nil && value.Kind() == "identifier" && f.text(value) == f.text(arg) && nthChild(args, 1) == nil
}

func (f *sourceFile) resolveDNSAddr(node, beforeStmt, arg *sitter.Node, env *scope) bool {
	node = unwrapPyExpr(node)
	if node == nil {
		return false
	}
	checkStmt := beforeStmt
	if node.Kind() == "identifier" {
		rhs, stmt := f.findPrecedingAssign(beforeStmt, f.text(node), f.text(arg), 3)
		node = unwrapPyExpr(rhs)
		checkStmt = stmt
	}
	if node == nil || node.Kind() != "call" {
		return false
	}
	if f.resolveStable(node.ChildByFieldName("function"), env) != "socket.gethostbyname" {
		return false
	}
	args := node.ChildByFieldName("arguments")
	hostArg := firstChild(args)
	if hostArg == nil || nthChild(args, 1) != nil {
		return false
	}
	return f.parseURLHostname(hostArg, checkStmt, arg, env)
}

func (f *sourceFile) resolveIPAddress(node, beforeStmt, arg *sitter.Node, env *scope) bool {
	node = unwrapPyExpr(node)
	if node == nil {
		return false
	}
	checkStmt := beforeStmt
	if node.Kind() == "identifier" {
		rhs, stmt := f.findPrecedingAssign(beforeStmt, f.text(node), f.text(arg), 2)
		node = unwrapPyExpr(rhs)
		checkStmt = stmt
	}
	if node == nil || node.Kind() != "call" {
		return false
	}
	if f.resolveStable(node.ChildByFieldName("function"), env) != "ipaddress.ip_address" {
		return false
	}
	args := node.ChildByFieldName("arguments")
	addrArg := firstChild(args)
	if addrArg == nil || nthChild(args, 1) != nil {
		return false
	}
	return f.resolveDNSAddr(addrArg, checkStmt, arg, env)
}

func (f *sourceFile) rejectsNonGlobalIP(test, guard, arg *sitter.Node, env *scope) bool {
	switch test.Kind() {
	case "not_operator":
		inner := unwrapPyExpr(test.ChildByFieldName("argument"))
		return f.isGlobalIPAttr(inner, guard, arg, env)
	case "boolean_operator":
		return f.isNonGlobalOrChain(test, guard, arg, env)
	}
	return false
}

func (f *sourceFile) allowsOnlyGlobalIP(test, guard, arg *sitter.Node, env *scope) bool {
	return f.isGlobalIPAttr(test, guard, arg, env)
}

func (f *sourceFile) isGlobalIPAttr(node, guard, arg *sitter.Node, env *scope) bool {
	if node == nil || node.Kind() != "attribute" || f.text(node.ChildByFieldName("attribute")) != "is_global" {
		return false
	}
	return f.resolveIPAddress(node.ChildByFieldName("object"), guard, arg, env)
}

func (f *sourceFile) isNonGlobalOrChain(test, guard, arg *sitter.Node, env *scope) bool {
	if hasWalrus(test, 0) {
		return false
	}
	var mask uint8
	var ipIdent string
	var visit func(n *sitter.Node, depth int) bool
	visit = func(n *sitter.Node, depth int) bool {
		if n == nil || depth > 12 {
			return false
		}
		n = unwrapPyExpr(n)
		if n == nil {
			return false
		}
		if n.Kind() == "boolean_operator" {
			op := n.ChildByFieldName("operator")
			if op == nil || op.Kind() != "or" {
				return false
			}
			return visit(n.ChildByFieldName("left"), depth+1) && visit(n.ChildByFieldName("right"), depth+1)
		}
		if n.Kind() != "attribute" {
			return true
		}
		attr := f.text(n.ChildByFieldName("attribute"))
		var bit uint8
		switch attr {
		case "is_private":
			bit = ipFlagPrivate
		case "is_loopback":
			bit = ipFlagLoopback
		case "is_link_local":
			bit = ipFlagLinkLocal
		case "is_reserved":
			bit = ipFlagReserved
		case "is_multicast":
			bit = ipFlagMulticast
		case "is_unspecified":
			bit = ipFlagUnspecified
		default:
			return true
		}
		obj := unwrapPyExpr(n.ChildByFieldName("object"))
		if obj == nil || obj.Kind() != "identifier" {
			return false
		}
		name := f.text(obj)
		if ipIdent == "" {
			if !f.resolveIPAddress(obj, guard, arg, env) {
				return false
			}
			ipIdent = name
		} else if name != ipIdent {
			return false
		}
		mask |= bit
		return true
	}
	return visit(test, 0) && mask == ipFlagsAllNonGlobal
}

func (f *sourceFile) literalHostname(node *sitter.Node) bool {
	host := f.literal(node)
	if host == nil || *host == "" {
		return false
	}
	for _, r := range *host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == ':':
		default:
			return false
		}
	}
	return true
}

func (f *sourceFile) keywordBool(args *sitter.Node, name string) (val, present, literal bool) {
	if args == nil {
		return false, false, false
	}
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" || f.text(arg.ChildByFieldName("name")) != name {
			continue
		}
		value := unwrapPyExpr(arg.ChildByFieldName("value"))
		if value == nil {
			return false, true, false
		}
		switch value.Kind() {
		case "true":
			return true, true, true
		case "false":
			return false, true, true
		default:
			return false, true, false
		}
	}
	return false, false, false
}

func (f *sourceFile) httpClientValue(expr *sitter.Node, env *scope) (string, bool) {
	expr = unwrapPyExpr(expr)
	if expr == nil {
		return "", false
	}
	if expr.Kind() == "identifier" {
		b := env.lookup(f.text(expr))
		return b.httpClient, b.httpFollowRedir
	}
	if expr.Kind() == "attribute" {
		b := f.serverField(expr, env)
		return b.httpClient, b.httpFollowRedir
	}
	if expr.Kind() != "call" {
		return "", false
	}
	fn := expr.ChildByFieldName("function")
	if fn == nil || fn.EndByte()-fn.StartByte() > 256 {
		return "", false
	}
	resolved := env.resolve(f.text(fn))
	args := expr.ChildByFieldName("arguments")
	switch resolved {
	case "httpx.Client", "httpx.AsyncClient":
		val, present, lit := f.keywordBool(args, "follow_redirects")
		return "httpx", present && (!lit || val)
	case "requests.Session":
		return "requests", true
	case "aiohttp.ClientSession":
		return "aiohttp", true
	case "curl_cffi.requests.Session", "curl_cffi.requests.AsyncSession":
		return "curl_cffi", true
	case "urllib3.PoolManager", "urllib3.ProxyManager":
		return "urllib3", true
	}
	return "", false
}

func (f *sourceFile) httpClientType(typeNode *sitter.Node, env *scope) string {
	return f.httpClientTypeDepth(typeNode, env, 0)
}

func (f *sourceFile) httpClientTypeDepth(typeNode *sitter.Node, env *scope, depth int) string {
	if typeNode == nil || depth > 4 || typeNode.EndByte()-typeNode.StartByte() > 256 {
		return ""
	}
	if typeNode.Kind() == "type" {
		typeNode = firstChild(typeNode)
	}
	typeNode = unwrapPyExpr(typeNode)
	if typeNode == nil {
		return ""
	}
	switch typeNode.Kind() {
	case "binary_operator":
		// Handle `httpx.Client | None` / `None | httpx.Client`.
		left := f.httpClientTypeDepth(typeNode.ChildByFieldName("left"), env, depth+1)
		right := f.httpClientTypeDepth(typeNode.ChildByFieldName("right"), env, depth+1)
		if left != "" && right == "" {
			return left
		}
		if right != "" && left == "" {
			return right
		}
		return ""
	case "generic_type", "subscript":
		// Handle `Optional[httpx.Client]` / `Union[httpx.Client, None]`.
		base := firstChild(typeNode)
		if base == nil {
			return ""
		}
		baseText := strings.TrimSpace(f.text(base))
		resolvedBase := env.resolve(baseText)
		if baseText == "Optional" || baseText == "Union" ||
			resolvedBase == "typing.Optional" || resolvedBase == "typing.Union" ||
			resolvedBase == "typing_extensions.Optional" || resolvedBase == "typing_extensions.Union" {
			var found string
			for child := range children(typeNode) {
				if child.Id() == base.Id() {
					continue
				}
				if child.Kind() == "type_parameter" {
					for tp := range children(child) {
						if k := f.httpClientTypeDepth(tp, env, depth+1); k != "" {
							if found != "" && found != k {
								return ""
							}
							found = k
						}
					}
					continue
				}
				if k := f.httpClientTypeDepth(child, env, depth+1); k != "" {
					if found != "" && found != k {
						return ""
					}
					found = k
				}
			}
			return found
		}
		return ""
	}
	resolved := env.resolve(strings.TrimSpace(f.text(typeNode)))
	switch resolved {
	case "httpx.Client", "httpx.AsyncClient":
		return "httpx"
	case "requests.Session":
		return "requests"
	case "aiohttp.ClientSession":
		return "aiohttp"
	case "curl_cffi.requests.Session", "curl_cffi.requests.AsyncSession":
		return "curl_cffi"
	case "urllib3.PoolManager", "urllib3.ProxyManager":
		return "urllib3"
	}
	return ""
}

// ssrfFollowsRedirects reports whether an ssrf-url HTTP call follows redirects
// (matching internal/opengrep/rules/python/ssrf_redirect_taint.yaml semantics).
// Fails closed (returns true) for unrecognized receivers so IP-guarded callers
// do not silently drop SSRF-REDIRECT-BYPASS findings.
func (f *sourceFile) ssrfFollowsRedirects(call *sitter.Node, callee string, env *scope) bool {
	if call == nil {
		return true
	}
	args := call.ChildByFieldName("arguments")
	fn := call.ChildByFieldName("function")
	var clientKind string
	var ctorFollows bool
	switch {
	case strings.HasPrefix(callee, "http.client."), strings.HasPrefix(callee, "pycurl."):
		return false
	case callee == "urllib.request.urlopen" || callee == "urllib.request.urlretrieve":
		return true
	case callee == "urllib3.HTTPConnectionPool" || callee == "urllib3.HTTPSConnectionPool":
		return false
	case strings.HasPrefix(callee, "httpx."):
		clientKind = "httpx"
		if fn != nil && fn.Kind() == "attribute" {
			if _, follow := f.httpClientValue(fn.ChildByFieldName("object"), env); follow {
				ctorFollows = true
			}
		}
	case strings.HasPrefix(callee, "urllib3."):
		clientKind = "urllib3"
	case strings.HasPrefix(callee, "requests.") || strings.HasPrefix(callee, "curl_cffi.requests.") || strings.HasPrefix(callee, "aiohttp."):
		clientKind = "requests"
	default:
		if fn != nil && fn.Kind() == "attribute" {
			clientKind, ctorFollows = f.httpClientValue(fn.ChildByFieldName("object"), env)
		}
	}
	switch clientKind {
	case "httpx":
		if val, present, lit := f.keywordBool(args, "follow_redirects"); present {
			return !lit || val
		}
		return ctorFollows
	case "urllib3":
		if val, present, lit := f.keywordBool(args, "redirect"); present && lit && !val {
			return false
		}
		return true
	case "requests", "aiohttp", "curl_cffi":
		if val, present, lit := f.keywordBool(args, "allow_redirects"); present && lit && !val {
			return false
		}
		return true
	default:
		// Fail closed for untracked receivers (e.g. async __aenter__ sessions,
		// page.goto, or helper-returned clients) unless an explicit redirect
		// opt-out keyword is present.
		if val, present, lit := f.keywordBool(args, "allow_redirects"); present && lit && !val {
			return false
		}
		if val, present, lit := f.keywordBool(args, "follow_redirects"); present && lit && !val {
			return false
		}
		if val, present, lit := f.keywordBool(args, "redirect"); present && lit && !val {
			return false
		}
		return true
	}
}
