package typescript

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
)

const (
	blockV4Loopback uint16 = 1 << iota
	blockV4Ten
	blockV4OneSevenTwo
	blockV4OneNineTwo
	blockV4LinkLocal
	blockV4Unspecified
	blockV6Loopback
	blockV6ULA
	blockV6LinkLocal
	blockV6Unspecified

	blockListIPv4All = blockV4Loopback | blockV4Ten | blockV4OneSevenTwo | blockV4OneNineTwo | blockV4LinkLocal | blockV4Unspecified
	blockListIPv6All = blockV6Loopback | blockV6ULA | blockV6LinkLocal | blockV6Unspecified
)

type blockListEntry struct {
	bit     uint16
	endByte uint
	blockID uintptr
}

type urlGuard struct {
	kind              facts.URLGuard
	name              string
	allowlist, parsed *sitter.Node
	ipVar, dnsVar     *sitter.Node
	blockList         *sitter.Node
	requireIPv6       bool
	guardBlockID      uintptr
	guardStartByte    uint
}

func precedingStatement(n *sitter.Node) *sitter.Node {
	for prev, steps := n.PrevNamedSibling(), 0; prev != nil && steps < 8; prev, steps = prev.PrevNamedSibling(), steps+1 {
		if !prev.IsExtra() {
			return prev
		}
	}
	return nil
}

func followingStatement(n *sitter.Node) *sitter.Node {
	for next, steps := n.NextNamedSibling(), 0; next != nil && steps < 8; next, steps = next.NextNamedSibling(), steps+1 {
		if !next.IsExtra() {
			return next
		}
	}
	return nil
}

func isRejectingTSIf(guard *sitter.Node) bool {
	if kind(guard) != "if_statement" || guard.ChildByFieldName("alternative") != nil {
		return false
	}
	reject := guard.ChildByFieldName("consequence")
	if kind(reject) == "statement_block" {
		reject = first(reject)
	}
	return kind(reject) == "return_statement" || kind(reject) == "throw_statement"
}

// A rejecting sibling or enclosing positive check must dominate the call.
// Follow only wrappers that evaluate the call directly, and never a surrounding
// expression or unrelated branch.
func (f *sourceFile) helperURLGuard(call *sitter.Node, env *scope) urlGuard {
	stmt := call
	for depth := 0; depth < 8; depth++ {
		parent := stmt.Parent()
		switch kind(parent) {
		case "await_expression", "parenthesized_expression", "return_statement", "expression_statement":
			stmt = parent
		case "variable_declarator":
			if val := parent.ChildByFieldName("value"); val != nil && val.Id() == stmt.Id() {
				stmt = parent
				continue
			}
			return urlGuard{}
		case "lexical_declaration", "variable_declaration":
			if first(parent) != nil && first(parent).Id() == stmt.Id() {
				stmt = parent
				continue
			}
			return urlGuard{}
		case "assignment_expression":
			if right := parent.ChildByFieldName("right"); right != nil && right.Id() == stmt.Id() {
				stmt = parent
				continue
			}
			return urlGuard{}
		case "statement_block":
			best := f.rejectingURLGuard(precedingStatement(stmt), parent.Id(), env)
			if ifStmt := parent.Parent(); kind(ifStmt) == "if_statement" {
				if cons := ifStmt.ChildByFieldName("consequence"); cons != nil && cons.Id() == parent.Id() {
					guardBlockID := uintptr(0)
					if gp := ifStmt.Parent(); gp != nil {
						guardBlockID = gp.Id()
					}
					if pos := f.positiveURLGuard(ifStmt, guardBlockID, env); pos.kind > best.kind && !f.tsReassignedBefore(stmt, pos.name) {
						best = pos
					}
				}
			}
			return best
		case "if_statement":
			if cons := parent.ChildByFieldName("consequence"); cons != nil && cons.Id() == stmt.Id() {
				guardBlockID := uintptr(0)
				if gp := parent.Parent(); gp != nil {
					guardBlockID = gp.Id()
				}
				return f.positiveURLGuard(parent, guardBlockID, env)
			}
			return urlGuard{}
		default:
			return urlGuard{}
		}
	}
	return urlGuard{}
}

// Fail closed: returns true if name may be mutated in any statement preceding
// stmt in the same block, or if the scan hits its step/depth cap.
func (f *sourceFile) tsReassignedBefore(stmt *sitter.Node, name string) bool {
	if name == "" {
		return false
	}
	for prev, steps := stmt.PrevNamedSibling(), 0; prev != nil; prev, steps = prev.PrevNamedSibling(), steps+1 {
		if steps >= 32 {
			return true
		}
		if prev.IsExtra() {
			continue
		}
		if f.tsNodeWritesIdent(prev, name, 0) {
			return true
		}
	}
	return false
}

// Fail-closed recursive check for any write/binding to name inside n
// (assignments, destructuring assignments, update expressions, variable
// declarations, for..in/of targets, catch parameters).
func (f *sourceFile) tsNodeWritesIdent(n *sitter.Node, name string, depth int) bool {
	if n == nil {
		return false
	}
	if depth > 12 {
		return true
	}
	switch n.Kind() {
	case "assignment_expression", "augmented_assignment_expression":
		if f.tsPatternContainsIdent(n.ChildByFieldName("left"), name, 0) {
			return true
		}
	case "update_expression":
		if f.tsPatternContainsIdent(n.ChildByFieldName("argument"), name, 0) {
			return true
		}
	case "variable_declarator":
		if f.tsPatternContainsIdent(n.ChildByFieldName("name"), name, 0) {
			return true
		}
	case "for_in_statement":
		if f.tsPatternContainsIdent(n.ChildByFieldName("left"), name, 0) {
			return true
		}
	case "catch_clause":
		if f.tsPatternContainsIdent(n.ChildByFieldName("parameter"), name, 0) {
			return true
		}
	case "function_declaration", "generator_function_declaration", "class_declaration":
		if nm := n.ChildByFieldName("name"); kind(nm) == "identifier" && f.text(nm) == name {
			return true
		}
		return false
	case "function_expression", "generator_function", "arrow_function", "class":
		// Nested function/class expressions don't execute inline.
		return false
	}
	for child := range children(n) {
		if f.tsNodeWritesIdent(child, name, depth+1) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsPatternContainsIdent(n *sitter.Node, name string, depth int) bool {
	if n == nil {
		return false
	}
	if depth > 8 {
		return true
	}
	n = unwrapExpr(n)
	switch kind(n) {
	case "identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier":
		return f.text(n) == name
	case "pair", "pair_pattern":
		return f.tsPatternContainsIdent(n.ChildByFieldName("value"), name, depth+1)
	case "assignment_pattern", "object_assignment_pattern":
		return f.tsPatternContainsIdent(n.ChildByFieldName("left"), name, depth+1)
	case "member_expression", "subscript_expression":
		// Property writes like `obj.prop = x` don't reassign `obj` itself.
		return false
	}
	for child := range children(n) {
		if f.tsPatternContainsIdent(child, name, depth+1) {
			return true
		}
	}
	return false
}

// Check that no statement strictly between fromStmt and toStmt (exclusive)
// and neither guard's condition nor intervening expressions mutate targetName.
func (f *sourceFile) tsMutatedBetween(fromStmt, toStmt *sitter.Node, name string) bool {
	if fromStmt == nil || toStmt == nil || name == "" {
		return true
	}
	if f.tsNodeWritesIdent(toStmt.ChildByFieldName("condition"), name, 0) {
		return true
	}
	cur := precedingStatement(toStmt)
	for steps := 0; cur != nil && cur.Id() != fromStmt.Id(); cur, steps = precedingStatement(cur), steps+1 {
		if steps >= 8 || f.tsNodeWritesIdent(cur, name, 0) {
			return true
		}
	}
	return cur == nil
}

func (f *sourceFile) rejectingURLGuard(guard *sitter.Node, guardBlockID uintptr, env *scope) urlGuard {
	if !isRejectingTSIf(guard) {
		return urlGuard{}
	}
	test := unwrapExpr(guard.ChildByFieldName("condition"))
	var g urlGuard
	if cand := f.matchHostnameGuardTest(test, guard, env, false); cand.kind != facts.URLGuardNone {
		g = cand
	} else if cand := f.matchIPAddrGuard(test, guard, env, false); cand.kind != facts.URLGuardNone {
		g = cand
	} else {
		g = f.matchBlockListGuard(test, guard, env, false)
	}
	if g.kind == facts.URLGuardNone || f.tsNodeWritesIdent(test, g.name, 0) {
		return urlGuard{}
	}
	g.guardBlockID = guardBlockID
	g.guardStartByte = guard.StartByte()
	return g
}

func (f *sourceFile) positiveURLGuard(guard *sitter.Node, guardBlockID uintptr, env *scope) urlGuard {
	if kind(guard) != "if_statement" {
		return urlGuard{}
	}
	test := unwrapExpr(guard.ChildByFieldName("condition"))
	var g urlGuard
	if cand := f.matchHostnameGuardTest(test, guard, env, true); cand.kind != facts.URLGuardNone {
		g = cand
	} else if cand := f.matchIPAddrGuard(test, guard, env, true); cand.kind != facts.URLGuardNone {
		g = cand
	} else {
		g = f.matchBlockListGuard(test, guard, env, true)
	}
	if g.kind == facts.URLGuardNone || f.tsNodeWritesIdent(test, g.name, 0) {
		return urlGuard{}
	}
	g.guardBlockID = guardBlockID
	g.guardStartByte = guard.StartByte()
	return g
}

func (f *sourceFile) matchHostnameGuardTest(test, guard *sitter.Node, env *scope, positive bool) urlGuard {
	eqOp := "!=="
	if positive {
		eqOp = "==="
	}
	switch kind(test) {
	case "binary_expression":
		if kind(test.ChildByFieldName("operator")) == eqOp {
			left, right := test.ChildByFieldName("left"), test.ChildByFieldName("right")
			if f.literalHostname(right) {
				g := f.hostnameGuard(left, guard, env)
				if g.name != "" {
					g.kind = facts.URLGuardAllowlist
				}
				return g
			}
			if f.literalHostname(left) {
				g := f.hostnameGuard(right, guard, env)
				if g.name != "" {
					g.kind = facts.URLGuardAllowlist
				}
				return g
			}
		}
	case "unary_expression":
		if positive || kind(test.ChildByFieldName("operator")) != "!" {
			break
		}
		return f.matchAllowlistIncludes(unwrapExpr(test.ChildByFieldName("argument")), guard, env)
	case "call_expression":
		if positive {
			return f.matchAllowlistIncludes(test, guard, env)
		}
	}
	return urlGuard{}
}

func (f *sourceFile) matchAllowlistIncludes(call, guard *sitter.Node, env *scope) urlGuard {
	if kind(call) != "call_expression" || call.ChildByFieldName("optional_chain") != nil {
		return urlGuard{}
	}
	fn := call.ChildByFieldName("function")
	if kind(fn) == "member_expression" && f.text(fn.ChildByFieldName("property")) == "includes" &&
		fn.ChildByFieldName("optional_chain") == nil {
		out := f.hostnameGuard(onlyArgument(call.ChildByFieldName("arguments")), guard, env)
		if out.name != "" {
			out.kind = facts.URLGuardAllowlist
			out.allowlist = fn.ChildByFieldName("object")
		}
		return out
	}
	return urlGuard{}
}

func isConstDecl(stmt *sitter.Node) bool {
	return kind(stmt) == "lexical_declaration" && stmt.ChildCount() > 0 && kind(stmt.Child(0)) == "const"
}

// Walk backward over straight-line const declarations or rejecting if guards to
// locate the single-declarator const declaration of targetName.
func (f *sourceFile) findPrecedingConstDecl(beforeStmt *sitter.Node, targetName string, maxSteps int) (*sitter.Node, *sitter.Node) {
	for cur, steps := precedingStatement(beforeStmt), 0; cur != nil && steps < maxSteps; cur, steps = precedingStatement(cur), steps+1 {
		switch kind(cur) {
		case "lexical_declaration":
			decl := first(cur)
			if !isConstDecl(cur) || kind(decl) != "variable_declarator" || nth(cur, 1) != nil {
				return nil, nil
			}
			lhs := decl.ChildByFieldName("name")
			if kind(lhs) == "identifier" && f.text(lhs) == targetName {
				return decl, cur
			}
		case "if_statement":
			if !isRejectingTSIf(cur) {
				return nil, nil
			}
		default:
			return nil, nil
		}
	}
	return nil, nil
}

func (f *sourceFile) hostnameGuard(host, guard *sitter.Node, env *scope) urlGuard {
	host = unwrapExpr(host)
	if kind(host) != "member_expression" || f.text(host.ChildByFieldName("property")) != "hostname" ||
		host.ChildByFieldName("optional_chain") != nil {
		return urlGuard{}
	}
	parsed := unwrapExpr(host.ChildByFieldName("object"))
	build := parsed
	var parsedStmt *sitter.Node
	if kind(parsed) == "identifier" {
		// The const parse must precede the guard without intervening mutations
		// so the checked URL and the forwarded value cannot diverge.
		decl, stmt := f.findPrecedingConstDecl(guard, f.text(parsed), 3)
		if decl == nil {
			return urlGuard{}
		}
		parsedStmt = stmt
		build = f.constantValue(parsed)
		value := unwrapExpr(decl.ChildByFieldName("value"))
		if build == nil || value == nil || build.Id() != value.Id() {
			return urlGuard{}
		}
	}
	if kind(build) != "new_expression" {
		return urlGuard{}
	}
	ctor := unwrapExpr(build.ChildByFieldName("constructor"))
	if kind(ctor) != "identifier" || f.text(ctor) != "URL" {
		return urlGuard{}
	}
	if b, shadowed := env.lookup("URL"); shadowed && b.qualified != "node:url.URL" && b.qualified != "url.URL" {
		return urlGuard{}
	}
	arg := unwrapExpr(onlyArgument(build.ChildByFieldName("arguments")))
	if kind(arg) != "identifier" {
		return urlGuard{}
	}
	argName := f.text(arg)
	if parsedStmt != nil && f.tsMutatedBetween(parsedStmt, guard, argName) {
		return urlGuard{}
	}
	return urlGuard{name: argName, parsed: parsed}
}

func (f *sourceFile) matchIPAddrGuard(test, guard *sitter.Node, env *scope, positive bool) urlGuard {
	if kind(test) != "binary_expression" {
		return urlGuard{}
	}
	wantOp := "!=="
	if positive {
		wantOp = "==="
	}
	if kind(test.ChildByFieldName("operator")) != wantOp {
		return urlGuard{}
	}
	left, right := unwrapExpr(test.ChildByFieldName("left")), unwrapExpr(test.ChildByFieldName("right"))
	var rangeCall *sitter.Node
	if lit := f.literal(right); lit != nil && *lit == "unicast" {
		rangeCall = left
	} else if lit := f.literal(left); lit != nil && *lit == "unicast" {
		rangeCall = right
	} else {
		return urlGuard{}
	}
	if kind(rangeCall) != "call_expression" || rangeCall.ChildByFieldName("optional_chain") != nil ||
		first(rangeCall.ChildByFieldName("arguments")) != nil {
		return urlGuard{}
	}
	rangeFn := unwrapExpr(rangeCall.ChildByFieldName("function"))
	if kind(rangeFn) != "member_expression" || f.text(rangeFn.ChildByFieldName("property")) != "range" ||
		rangeFn.ChildByFieldName("optional_chain") != nil {
		return urlGuard{}
	}
	ipObj := unwrapExpr(rangeFn.ChildByFieldName("object"))
	var ipVar *sitter.Node
	parseCall := ipObj
	dnsBefore := guard
	if kind(ipObj) == "identifier" {
		decl, declStmt := f.findPrecedingConstDecl(guard, f.text(ipObj), 2)
		if decl == nil {
			return urlGuard{}
		}
		parseCall = unwrapExpr(decl.ChildByFieldName("value"))
		ipVar = ipObj
		dnsBefore = declStmt
	}
	if kind(parseCall) != "call_expression" || parseCall.ChildByFieldName("optional_chain") != nil {
		return urlGuard{}
	}
	parseCallee := f.calleeName(parseCall.ChildByFieldName("function"), env, 0)
	if parseCallee != "ipaddr.js.parse" && parseCallee != "ipaddr.js.process" {
		return urlGuard{}
	}
	addrArg := unwrapExpr(onlyArgument(parseCall.ChildByFieldName("arguments")))
	hostGuard, _, ok := f.matchDNSLookup(addrArg, dnsBefore, guard, env)
	if !ok {
		return urlGuard{}
	}
	hostGuard.kind = facts.URLGuardIP
	hostGuard.ipVar = ipVar
	return hostGuard
}

type dnsLookupInfo struct {
	ipv4Only      bool
	familyIdent   string
	dnsObjIdent   string
	declStartByte uint
}

func (f *sourceFile) matchBlockListGuard(test, guard *sitter.Node, env *scope, positive bool) urlGuard {
	checkCall := test
	if positive {
		if kind(test) != "unary_expression" || kind(test.ChildByFieldName("operator")) != "!" {
			return urlGuard{}
		}
		checkCall = unwrapExpr(test.ChildByFieldName("argument"))
	}
	if kind(checkCall) != "call_expression" || checkCall.ChildByFieldName("optional_chain") != nil {
		return urlGuard{}
	}
	fn := unwrapExpr(checkCall.ChildByFieldName("function"))
	if kind(fn) != "member_expression" || f.text(fn.ChildByFieldName("property")) != "check" ||
		fn.ChildByFieldName("optional_chain") != nil {
		return urlGuard{}
	}
	blockObj := unwrapExpr(fn.ChildByFieldName("object"))
	ctor := f.resolveExpr(blockObj, env)
	if kind(ctor) != "new_expression" || f.calleeName(ctor.ChildByFieldName("constructor"), env, 0) != "node:net.BlockList" {
		return urlGuard{}
	}
	args := checkCall.ChildByFieldName("arguments")
	if args == nil || nth(args, 2) != nil {
		return urlGuard{}
	}
	rawAddrArg := first(args)
	rawTypeArg := nth(args, 1)
	if rawAddrArg == nil || kind(rawAddrArg) == "spread_element" || kind(rawTypeArg) == "spread_element" {
		return urlGuard{}
	}
	addrArg := unwrapExpr(rawAddrArg)
	typeArg := unwrapExpr(rawTypeArg)
	hostGuard, lookup, ok := f.matchDNSLookup(addrArg, guard, guard, env)
	if !ok {
		return urlGuard{}
	}
	if lookup.ipv4Only {
		if typeArg != nil {
			if lit := f.literal(f.resolveExpr(typeArg, env)); lit != nil {
				if *lit != "ipv4" {
					return urlGuard{}
				}
			} else if !f.isBlockListFamilyDispatch(typeArg, addrArg, lookup, env) {
				return urlGuard{}
			}
		}
	} else {
		// In Node.js net.BlockList.check(address[, type]), omitted `type` defaults
		// to "ipv4" and returns false for all IPv6 addresses. Require an explicit
		// IPv4/IPv6 family dispatch for dual-stack dns.lookup results.
		if typeArg == nil || !f.isBlockListFamilyDispatch(typeArg, addrArg, lookup, env) {
			return urlGuard{}
		}
	}
	hostGuard.kind = facts.URLGuardIP
	hostGuard.blockList = blockObj
	hostGuard.requireIPv6 = !lookup.ipv4Only
	return hostGuard
}

func (f *sourceFile) isBlockListFamilyDispatch(typeArg, addrArg *sitter.Node, lookup dnsLookupInfo, env *scope) bool {
	expr := unwrapExpr(typeArg)
	if kind(expr) == "identifier" {
		resolved := f.resolveExpr(expr, env)
		if resolved == nil || resolved.StartByte() < lookup.declStartByte {
			return false
		}
		expr = resolved
	}
	if kind(expr) != "ternary_expression" {
		return false
	}
	consLit := f.literal(f.resolveExpr(expr.ChildByFieldName("consequence"), env))
	altLit := f.literal(f.resolveExpr(expr.ChildByFieldName("alternative"), env))
	if consLit == nil || altLit == nil {
		return false
	}
	var trueMeansV6 bool
	switch {
	case *consLit == "ipv6" && *altLit == "ipv4":
		trueMeansV6 = true
	case *consLit == "ipv4" && *altLit == "ipv6":
		trueMeansV6 = false
	default:
		return false
	}
	cond := unwrapExpr(expr.ChildByFieldName("condition"))
	if kind(cond) == "unary_expression" && kind(cond.ChildByFieldName("operator")) == "!" {
		trueMeansV6 = !trueMeansV6
		cond = unwrapExpr(cond.ChildByFieldName("argument"))
	}
	switch kind(cond) {
	case "binary_expression":
		op := f.text(cond.ChildByFieldName("operator"))
		var negated bool
		switch op {
		case "===", "==":
		case "!==", "!=":
			negated = true
		default:
			return false
		}
		left := unwrapExpr(cond.ChildByFieldName("left"))
		right := unwrapExpr(cond.ChildByFieldName("right"))
		var lhs, num *sitter.Node
		switch {
		case kind(right) == "number":
			lhs, num = left, right
		case kind(left) == "number":
			lhs, num = right, left
		default:
			return false
		}
		var numMeansV6 bool
		switch f.text(num) {
		case "6":
			numMeansV6 = true
		case "4":
			numMeansV6 = false
		default:
			return false
		}
		if negated {
			numMeansV6 = !numMeansV6
		}
		if numMeansV6 != trueMeansV6 {
			return false
		}
		return f.isLookupFamilyExpr(lhs, lookup) || f.isNetIsIPCall(lhs, addrArg, env)
	case "call_expression":
		if cond.ChildByFieldName("optional_chain") != nil {
			return false
		}
		arg := unwrapExpr(onlyArgument(cond.ChildByFieldName("arguments")))
		if !f.sameDNSAddrExpr(arg, addrArg) {
			return false
		}
		switch f.calleeName(cond.ChildByFieldName("function"), env, 0) {
		case "node:net.isIPv6":
			return trueMeansV6
		case "node:net.isIPv4":
			return !trueMeansV6
		default:
			return false
		}
	default:
		return false
	}
}

func (f *sourceFile) isLookupFamilyExpr(n *sitter.Node, lookup dnsLookupInfo) bool {
	n = unwrapExpr(n)
	if lookup.familyIdent != "" && kind(n) == "identifier" && f.text(n) == lookup.familyIdent {
		return true
	}
	if lookup.dnsObjIdent != "" && kind(n) == "member_expression" && n.ChildByFieldName("optional_chain") == nil &&
		f.text(n.ChildByFieldName("property")) == "family" {
		obj := unwrapExpr(n.ChildByFieldName("object"))
		return kind(obj) == "identifier" && f.text(obj) == lookup.dnsObjIdent
	}
	return false
}

func (f *sourceFile) isNetIsIPCall(n, addrArg *sitter.Node, env *scope) bool {
	n = unwrapExpr(n)
	if kind(n) != "call_expression" || n.ChildByFieldName("optional_chain") != nil {
		return false
	}
	if f.calleeName(n.ChildByFieldName("function"), env, 0) != "node:net.isIP" {
		return false
	}
	return f.sameDNSAddrExpr(unwrapExpr(onlyArgument(n.ChildByFieldName("arguments"))), addrArg)
}

func (f *sourceFile) sameDNSAddrExpr(a, b *sitter.Node) bool {
	a, b = unwrapExpr(a), unwrapExpr(b)
	if a == nil || b == nil || kind(a) != kind(b) {
		return false
	}
	switch kind(a) {
	case "identifier":
		return f.text(a) == f.text(b)
	case "member_expression":
		if a.ChildByFieldName("optional_chain") != nil || b.ChildByFieldName("optional_chain") != nil {
			return false
		}
		if f.text(a.ChildByFieldName("property")) != f.text(b.ChildByFieldName("property")) {
			return false
		}
		ao, bo := unwrapExpr(a.ChildByFieldName("object")), unwrapExpr(b.ChildByFieldName("object"))
		return kind(ao) == "identifier" && kind(bo) == "identifier" && f.text(ao) == f.text(bo)
	default:
		return false
	}
}

// matchDNSLookup verifies that addrExpr comes from an immediately preceding
// `const { address[: addr] } = await dns.lookup(parsed.hostname, ...)` (or
// `const res = await dns.lookup(...); res.address`) using node:dns/promises.
func (f *sourceFile) matchDNSLookup(addrExpr, beforeStmt, guardStmt *sitter.Node, env *scope) (urlGuard, dnsLookupInfo, bool) {
	addrExpr = unwrapExpr(addrExpr)
	var lookupIdent string
	var dnsVar *sitter.Node
	var expectDestructured bool
	switch kind(addrExpr) {
	case "identifier":
		lookupIdent = f.text(addrExpr)
		expectDestructured = true
	case "member_expression":
		if addrExpr.ChildByFieldName("optional_chain") != nil || f.text(addrExpr.ChildByFieldName("property")) != "address" {
			return urlGuard{}, dnsLookupInfo{}, false
		}
		obj := unwrapExpr(addrExpr.ChildByFieldName("object"))
		if kind(obj) != "identifier" {
			return urlGuard{}, dnsLookupInfo{}, false
		}
		lookupIdent = f.text(obj)
		dnsVar = obj
	default:
		return urlGuard{}, dnsLookupInfo{}, false
	}

	var decl, declStmt *sitter.Node
	for cur, steps := precedingStatement(beforeStmt), 0; cur != nil && steps < 3; cur, steps = precedingStatement(cur), steps+1 {
		if kind(cur) == "if_statement" {
			if !isRejectingTSIf(cur) {
				return urlGuard{}, dnsLookupInfo{}, false
			}
			continue
		}
		if !isConstDecl(cur) {
			return urlGuard{}, dnsLookupInfo{}, false
		}
		d := first(cur)
		if kind(d) != "variable_declarator" || nth(cur, 1) != nil {
			return urlGuard{}, dnsLookupInfo{}, false
		}
		lhs := d.ChildByFieldName("name")
		if expectDestructured {
			if f.objectPatternBindsKey(lhs, "address", lookupIdent) {
				decl, declStmt = d, cur
				break
			}
		} else if kind(lhs) == "identifier" && f.text(lhs) == lookupIdent {
			decl, declStmt = d, cur
			break
		}
	}
	if decl == nil {
		return urlGuard{}, dnsLookupInfo{}, false
	}

	val := unwrapExpr(decl.ChildByFieldName("value"))
	if kind(val) != "await_expression" {
		return urlGuard{}, dnsLookupInfo{}, false
	}
	call := unwrapExpr(first(val))
	if kind(call) != "call_expression" || call.ChildByFieldName("optional_chain") != nil {
		return urlGuard{}, dnsLookupInfo{}, false
	}
	if f.calleeName(call.ChildByFieldName("function"), env, 0) != "node:dns/promises.lookup" {
		return urlGuard{}, dnsLookupInfo{}, false
	}
	args := call.ChildByFieldName("arguments")
	hostArg := first(args)
	if hostArg == nil {
		return urlGuard{}, dnsLookupInfo{}, false
	}
	hostGuard := f.hostnameGuard(hostArg, declStmt, env)
	if hostGuard.name == "" {
		return urlGuard{}, dnsLookupInfo{}, false
	}
	// Ensure neither the dns.lookup call nor any statement between declStmt
	// and guardStmt mutates the checked URL identifier (or lookupIdent).
	if f.tsNodeWritesIdent(declStmt, hostGuard.name, 0) || f.tsMutatedBetween(declStmt, guardStmt, hostGuard.name) {
		return urlGuard{}, dnsLookupInfo{}, false
	}
	if !expectDestructured && f.tsMutatedBetween(declStmt, guardStmt, lookupIdent) {
		return urlGuard{}, dnsLookupInfo{}, false
	}
	hostGuard.dnsVar = dnsVar
	info := dnsLookupInfo{declStartByte: declStmt.StartByte()}
	if expectDestructured {
		if famIdent := f.objectPatternBoundIdent(decl.ChildByFieldName("name"), "family"); famIdent != "" &&
			!f.tsMutatedBetween(declStmt, guardStmt, famIdent) {
			info.familyIdent = famIdent
		}
	} else {
		info.dnsObjIdent = lookupIdent
	}
	// Require inline object literal `{ family: 4 }` so a mutated options object
	// cannot disable the IPv6 blocklist requirement.
	if optsNode := unwrapExpr(nth(args, 1)); kind(optsNode) == "object" {
		opts := f.object(optsNode)
		if fam := unwrapExpr(opts.values["family"]); kind(fam) == "number" && f.text(fam) == "4" {
			info.ipv4Only = true
		}
	}
	return hostGuard, info, true
}

func (f *sourceFile) objectPatternBoundIdent(pat *sitter.Node, key string) string {
	if kind(pat) != "object_pattern" {
		return ""
	}
	for field := range children(pat) {
		switch kind(field) {
		case "shorthand_property_identifier_pattern":
			if f.text(field) == key {
				return key
			}
		case "pair_pattern":
			k := field.ChildByFieldName("key")
			v := field.ChildByFieldName("value")
			var kName string
			switch kind(k) {
			case "property_identifier", "shorthand_property_identifier_pattern":
				kName = f.text(k)
			case "string":
				if lit := f.literal(k); lit != nil {
					kName = *lit
				}
			}
			if kName == key && kind(v) == "identifier" {
				return f.text(v)
			}
		}
	}
	return ""
}

func (f *sourceFile) objectPatternBindsKey(pat *sitter.Node, key, local string) bool {
	if kind(pat) != "object_pattern" {
		return false
	}
	for field := range children(pat) {
		switch kind(field) {
		case "shorthand_property_identifier_pattern":
			if f.text(field) == key && key == local {
				return true
			}
		case "pair_pattern":
			k := field.ChildByFieldName("key")
			v := field.ChildByFieldName("value")
			var kName string
			switch kind(k) {
			case "property_identifier", "shorthand_property_identifier_pattern":
				kName = f.text(k)
			case "string":
				if lit := f.literal(k); lit != nil {
					kName = *lit
				}
			}
			if kName == key && kind(v) == "identifier" && f.text(v) == local {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) resolveExpr(n *sitter.Node, env *scope) *sitter.Node {
	for depth := 0; depth < maxConstDepth && n != nil; depth++ {
		n = unwrapExpr(n)
		if v := f.constantValue(n); v != nil && v.Id() != n.Id() {
			n = v
			continue
		}
		if kind(n) == "identifier" {
			if b, ok := env.lookup(f.text(n)); ok && !b.mutable && b.constant != nil {
				n = b.constant
				continue
			}
		}
		break
	}
	return unwrapExpr(n)
}

func (f *sourceFile) observeBlockListCall(call, obj *sitter.Node, method string, args *sitter.Node, env *scope) {
	// Only accept unconditional straight-line addSubnet/addAddress statements
	// directly inside the program root or a statement block (not inside
	// conditional/loop branches or uncalled expressions).
	stmt := call.Parent()
	if kind(stmt) != "expression_statement" {
		return
	}
	container := stmt.Parent()
	if kind(container) != "program" && kind(container) != "statement_block" {
		return
	}
	if kind(container) == "statement_block" {
		switch kind(container.Parent()) {
		case "if_statement", "else_clause", "for_statement", "for_in_statement", "while_statement", "do_statement", "switch_case", "switch_default", "catch_clause":
			return
		}
	}
	ctor := f.resolveExpr(obj, env)
	if kind(ctor) != "new_expression" || f.calleeName(ctor.ChildByFieldName("constructor"), env, 0) != "node:net.BlockList" {
		return
	}
	addr := f.literal(f.resolveExpr(first(args), env))
	if addr == nil {
		return
	}
	var bit uint16
	switch method {
	case "addAddress":
		fam := "ipv4"
		if arg1 := nth(args, 1); arg1 != nil {
			if lit := f.literal(f.resolveExpr(arg1, env)); lit != nil {
				fam = *lit
			} else {
				return
			}
		}
		switch {
		case *addr == "0.0.0.0" && fam == "ipv4":
			bit = blockV4Unspecified
		case *addr == "::1" && fam == "ipv6":
			bit = blockV6Loopback
		case *addr == "::" && fam == "ipv6":
			bit = blockV6Unspecified
		}
	case "addSubnet":
		prefixNode := f.resolveExpr(nth(args, 1), env)
		if prefixNode == nil {
			return
		}
		prefix := f.text(prefixNode)
		fam := "ipv4"
		if arg2 := nth(args, 2); arg2 != nil {
			if lit := f.literal(f.resolveExpr(arg2, env)); lit != nil {
				fam = *lit
			} else {
				return
			}
		}
		switch fam {
		case "ipv4":
			switch *addr + "/" + prefix {
			case "127.0.0.0/8":
				bit = blockV4Loopback
			case "10.0.0.0/8":
				bit = blockV4Ten
			case "172.16.0.0/12":
				bit = blockV4OneSevenTwo
			case "192.168.0.0/16":
				bit = blockV4OneNineTwo
			case "169.254.0.0/16":
				bit = blockV4LinkLocal
			case "0.0.0.0/8", "0.0.0.0/32":
				bit = blockV4Unspecified
			}
		case "ipv6":
			switch *addr + "/" + prefix {
			case "::1/128":
				bit = blockV6Loopback
			case "::/128":
				bit = blockV6Unspecified
			case "fc00::/7":
				bit = blockV6ULA
			case "fe80::/10":
				bit = blockV6LinkLocal
			}
		}
	}
	if bit != 0 {
		if f.blockLists == nil {
			f.blockLists = make(map[uintptr][]blockListEntry)
		}
		f.blockLists[ctor.Id()] = append(f.blockLists[ctor.Id()], blockListEntry{
			bit:     bit,
			endByte: stmt.EndByte(),
			blockID: container.Id(),
		})
	}
}

func (g urlGuard) matches(f *sourceFile, arg *sitter.Node) bool {
	if g.kind == facts.URLGuardNone || g.name == "" {
		return false
	}
	arg = unwrapExpr(arg)
	return (kind(arg) == "identifier" || kind(arg) == "shorthand_property_identifier") && f.text(arg) == g.name
}

func (g urlGuard) matchesCallArg(f *sourceFile, call, arg *sitter.Node) bool {
	if !g.matches(f, arg) {
		return false
	}
	// Reject if any earlier sibling argument in the same call mutates g.name.
	if args := call.ChildByFieldName("arguments"); args != nil {
		for sib := range children(args) {
			if sib.StartByte() >= arg.StartByte() {
				break
			}
			if f.tsNodeWritesIdent(sib, g.name, 0) {
				return false
			}
		}
	}
	return true
}

func (g urlGuard) proven(f *sourceFile) bool {
	if g.kind == facts.URLGuardNone {
		return false
	}
	if kind(f.constantValue(g.parsed)) != "new_expression" {
		return false
	}
	if g.ipVar != nil && kind(f.constantValue(g.ipVar)) != "call_expression" {
		return false
	}
	if g.dnsVar != nil && kind(f.constantValue(g.dnsVar)) != "await_expression" {
		return false
	}
	if g.blockList != nil {
		ctor := f.constantValue(g.blockList)
		if kind(ctor) != "new_expression" {
			return false
		}
		var mask uint16
		for _, entry := range f.blockLists[ctor.Id()] {
			if (entry.blockID == f.programID || (g.guardBlockID != 0 && entry.blockID == g.guardBlockID)) &&
				entry.endByte <= g.guardStartByte {
				mask |= entry.bit
			}
		}
		if mask&blockListIPv4All != blockListIPv4All {
			return false
		}
		if g.requireIPv6 && mask&blockListIPv6All != blockListIPv6All {
			return false
		}
	}
	if g.allowlist == nil {
		return true
	}
	list := f.constantValue(g.allowlist)
	if kind(list) != "array" || list.EndByte()-list.StartByte() > 4096 || first(list) == nil {
		return false
	}
	for host := range children(list) {
		if !f.literalHostname(host) {
			return false
		}
	}
	return true
}

func (f *sourceFile) literalHostname(n *sitter.Node) bool {
	if n == nil || n.EndByte()-n.StartByte() > 1024 {
		return false
	}
	value := f.literal(n)
	if value == nil || *value == "" {
		return false
	}
	for _, r := range *value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == ':':
		default:
			return false
		}
	}
	return true
}

func (f *sourceFile) tsOptionRedirectDisabled(optsNode *sitter.Node, env *scope) (disabled, overridden bool, ref *sitter.Node) {
	if optsNode == nil {
		return false, false, nil
	}
	raw := unwrapExpr(optsNode)
	resolved := f.resolveExpr(raw, env)
	if kind(resolved) != "object" {
		return false, false, nil
	}
	if raw.Id() != resolved.Id() {
		ref = raw
	}
	opts := f.object(resolved)
	val, ok := opts.values["redirect"]
	if !ok {
		return false, false, nil
	}
	if lit := f.literal(f.resolveExpr(val, env)); lit != nil && (*lit == "manual" || *lit == "error") {
		return true, true, ref
	}
	return false, true, nil
}

func (f *sourceFile) tsOptionZero(optsNode *sitter.Node, key string, env *scope) (isZero, present bool, ref *sitter.Node) {
	if optsNode == nil {
		return false, false, nil
	}
	raw := unwrapExpr(optsNode)
	resolved := f.resolveExpr(raw, env)
	if kind(resolved) != "object" {
		return false, false, nil
	}
	if raw.Id() != resolved.Id() {
		ref = raw
	}
	opts := f.object(resolved)
	val, ok := opts.values[key]
	if !ok {
		return false, false, nil
	}
	if f.text(f.resolveExpr(val, env)) == "0" {
		return true, true, ref
	}
	return false, true, nil
}

func (f *sourceFile) tsOptionFalse(optsNode *sitter.Node, key string, env *scope) (isFalse, present bool, ref *sitter.Node) {
	if optsNode == nil {
		return false, false, nil
	}
	raw := unwrapExpr(optsNode)
	resolved := f.resolveExpr(raw, env)
	if kind(resolved) != "object" {
		return false, false, nil
	}
	if raw.Id() != resolved.Id() {
		ref = raw
	}
	opts := f.object(resolved)
	val, ok := opts.values[key]
	if !ok {
		return false, false, nil
	}
	if kind(f.resolveExpr(val, env)) == "false" {
		return true, true, ref
	}
	return false, true, nil
}

func (f *sourceFile) httpFactoryCall(n *sitter.Node, env *scope) *sitter.Node {
	call := unwrapExpr(n)
	if kind(call) != "call_expression" {
		return nil
	}
	switch f.calleeName(call.ChildByFieldName("function"), env, 0) {
	case "axios.create", "ky.create", "ky.extend", "ofetch.create", "ofetch.ofetch.create", "ofetch.$fetch.create", "got.extend", "got.got.extend":
		return call
	default:
		return nil
	}
}

func (f *sourceFile) factoryInitCall(fn *sitter.Node, env *scope) (*sitter.Node, *sitter.Node) {
	fn = unwrapExpr(fn)
	target := fn
	if kind(fn) == "member_expression" {
		target = unwrapExpr(fn.ChildByFieldName("object"))
	}
	if kind(target) == "member_expression" && kind(unwrapExpr(target.ChildByFieldName("object"))) == "this" {
		prop := f.text(target.ChildByFieldName("property"))
		b := env.lookupField(prop)
		if !b.mutable && b.httpFactory != nil {
			return b.httpFactory, nil
		}
	}
	if resolved := f.resolveExpr(target, env); kind(resolved) == "call_expression" {
		var ref *sitter.Node
		if target.Id() != resolved.Id() {
			ref = target
		}
		return resolved, ref
	}
	return nil, nil
}

// Check the final `.redirects(...)` call in a superagent chain or subsequent
// straight-line statements so `.redirects(0).redirects(5)` fails closed.
func (f *sourceFile) superagentRedirectsZero(call *sitter.Node, env *scope) bool {
	seen := false
	lastZero := false
	for cur, depth := call.Parent(), 0; cur != nil && depth < 8; cur, depth = cur.Parent(), depth+1 {
		if kind(cur) == "member_expression" {
			if f.text(cur.ChildByFieldName("property")) == "redirects" && kind(cur.Parent()) == "call_expression" {
				seen = true
				arg := onlyArgument(cur.Parent().ChildByFieldName("arguments"))
				lastZero = arg != nil && f.text(f.resolveExpr(arg, env)) == "0"
			}
			continue
		}
		if kind(cur) == "call_expression" {
			continue
		}
		break
	}
	if decl := call.Parent(); kind(decl) == "variable_declarator" {
		lhs := decl.ChildByFieldName("name")
		if kind(lhs) == "identifier" {
			reqName := f.text(lhs)
			if stmt := decl.Parent(); kind(stmt) == "lexical_declaration" || kind(stmt) == "variable_declaration" {
				for next, steps := followingStatement(stmt), 0; next != nil && steps < 4; next, steps = followingStatement(next), steps+1 {
					if kind(next) != "expression_statement" {
						break
					}
					expr := unwrapExpr(first(next))
					if kind(expr) != "call_expression" {
						break
					}
					nextFn := unwrapExpr(expr.ChildByFieldName("function"))
					if kind(nextFn) != "member_expression" || kind(unwrapExpr(nextFn.ChildByFieldName("object"))) != "identifier" ||
						f.text(unwrapExpr(nextFn.ChildByFieldName("object"))) != reqName {
						break
					}
					if f.text(nextFn.ChildByFieldName("property")) == "redirects" {
						seen = true
						arg := onlyArgument(expr.ChildByFieldName("arguments"))
						lastZero = arg != nil && f.text(f.resolveExpr(arg, env)) == "0"
					}
				}
			}
		}
	}
	return seen && lastZero
}

func (f *sourceFile) axiosConfigNode(fn *sitter.Node, arg0, arg1, arg2 *sitter.Node, env *scope) *sitter.Node {
	fn = unwrapExpr(fn)
	if kind(fn) == "member_expression" {
		switch f.text(fn.ChildByFieldName("property")) {
		case "post", "put", "patch":
			return arg2
		case "get", "delete", "head", "options":
			return arg1
		case "request":
			return arg0
		}
	}
	if arg0 != nil && kind(f.resolveExpr(arg0, env)) == "object" {
		return arg0
	}
	return arg1
}

// ssrfFollowsRedirects reports whether an ssrf-url HTTP call follows redirects
// (matching internal/opengrep/rules/typescript/ssrf_redirect_taint.yaml semantics).
// Fails closed (returns true) for unrecognized receivers. Returns any non-inline
// option/factory identifier nodes relied upon for a `false` classification so
// post-walk mutation checks can invalidate them if mutated.
func (f *sourceFile) ssrfFollowsRedirects(call, fn *sitter.Node, callee string, env *scope) (bool, []*sitter.Node) {
	if call == nil {
		return true, nil
	}
	args := call.ChildByFieldName("arguments")
	arg0, arg1, arg2 := first(args), nth(args, 1), nth(args, 2)
	collect := func(refs ...*sitter.Node) []*sitter.Node {
		var out []*sitter.Node
		for _, r := range refs {
			if r != nil {
				out = append(out, r)
			}
		}
		return out
	}

	switch {
	case strings.HasPrefix(callee, "node:http."), strings.HasPrefix(callee, "node:https."), strings.HasPrefix(callee, "node:http2."):
		return false, nil
	case callee == "undici.request":
		if arg1 == nil {
			return false, nil
		}
		raw := unwrapExpr(arg1)
		resolved := f.resolveExpr(raw, env)
		if kind(resolved) != "object" {
			return true, nil
		}
		var ref *sitter.Node
		if raw.Id() != resolved.Id() {
			ref = raw
		}
		opts := f.object(resolved)
		if val, ok := opts.values["maxRedirections"]; ok {
			if f.text(f.resolveExpr(val, env)) == "0" {
				return false, collect(ref)
			}
			return true, nil
		}
		if !opts.complete {
			return true, nil
		}
		return false, collect(ref)
	case callee == "fetch" || callee == "globalThis.fetch" || callee == "node-fetch" || callee == "undici.fetch" ||
		callee == "ky" || strings.HasPrefix(callee, "ky.") ||
		callee == "ofetch" || strings.HasPrefix(callee, "ofetch.") || callee == "$fetch":
		if disabled, _, ref := f.tsOptionRedirectDisabled(arg1, env); disabled {
			return false, collect(ref)
		}
		if req := unwrapExpr(arg0); kind(req) == "new_expression" && f.text(unwrapExpr(req.ChildByFieldName("constructor"))) == "Request" {
			if disabled, _, ref := f.tsOptionRedirectDisabled(nth(req.ChildByFieldName("arguments"), 1), env); disabled {
				return false, collect(ref)
			}
		}
		return true, nil
	case callee == "axios" || strings.HasPrefix(callee, "axios."):
		cfg := f.axiosConfigNode(fn, arg0, arg1, arg2, env)
		if isZero, present, ref := f.tsOptionZero(cfg, "maxRedirects", env); present {
			return !isZero, collect(ref)
		}
		return true, nil
	case callee == "got" || strings.HasPrefix(callee, "got."):
		for _, opt := range []*sitter.Node{arg0, arg1} {
			if isFalse, present, ref := f.tsOptionFalse(opt, "followRedirect", env); present {
				return !isFalse, collect(ref)
			}
		}
		return true, nil
	case callee == "superagent" || strings.HasPrefix(callee, "superagent."):
		return !f.superagentRedirectsZero(call, env), nil
	}

	if init, factoryRef := f.factoryInitCall(fn, env); init != nil {
		initCallee := f.calleeName(init.ChildByFieldName("function"), env, 0)
		initOpts := first(init.ChildByFieldName("arguments"))
		switch initCallee {
		case "axios.create":
			cfg := f.axiosConfigNode(fn, arg0, arg1, arg2, env)
			if isZero, present, ref := f.tsOptionZero(cfg, "maxRedirects", env); present {
				return !isZero, collect(ref)
			}
			isZero, _, ref := f.tsOptionZero(initOpts, "maxRedirects", env)
			return !isZero, collect(factoryRef, ref)
		case "ky.create", "ky.extend", "ofetch.create", "ofetch.ofetch.create", "ofetch.$fetch.create":
			if disabled, overridden, ref := f.tsOptionRedirectDisabled(arg1, env); overridden {
				return !disabled, collect(ref)
			}
			disabled, _, ref := f.tsOptionRedirectDisabled(initOpts, env)
			return !disabled, collect(factoryRef, ref)
		case "got.extend", "got.got.extend":
			for _, opt := range []*sitter.Node{arg0, arg1} {
				if isFalse, present, ref := f.tsOptionFalse(opt, "followRedirect", env); present {
					return !isFalse, collect(ref)
				}
			}
			isFalse, _, ref := f.tsOptionFalse(initOpts, "followRedirect", env)
			return !isFalse, collect(factoryRef, ref)
		}
	}
	// Fail closed for unrecognized receivers (e.g. let/var factory instances,
	// imported singletons, browser page.goto).
	return true, nil
}
