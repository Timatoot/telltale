package typescript

import (
	"context"
	"sort"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const tsContractMaxDepth = 32

type tsContractProof struct {
	readOnlySafe       bool
	nonDestructive     bool
	idempotentInit     bool
	unreachableNetwork bool
	requirements       []facts.ContractRequirement
}

type tsImportRef struct {
	module string
	member string
}

type tsImportTables struct {
	names map[string]tsImportRef
}

type tsScopeDefs struct {
	defs    map[string][]*sitter.Node
	mutated map[string]bool
}

func newTSScopeDefs() *tsScopeDefs {
	return &tsScopeDefs{defs: make(map[string][]*sitter.Node), mutated: make(map[string]bool)}
}

func (s *tsScopeDefs) addDef(name string, rhs *sitter.Node) {
	if name == "" {
		return
	}
	if rhs == nil {
		s.mutated[name] = true
		return
	}
	s.defs[name] = append(s.defs[name], rhs)
	if len(s.defs[name]) > 1 {
		s.mutated[name] = true
	}
}

func (s *tsScopeDefs) markMutated(name string) {
	if name != "" {
		s.mutated[name] = true
	}
}

func (s *tsScopeDefs) single(name string) (*sitter.Node, bool) {
	if s == nil || name == "" || s.mutated[name] {
		return nil, false
	}
	defs := s.defs[name]
	if len(defs) != 1 || defs[0] == nil {
		return nil, false
	}
	return defs[0], true
}

type tsFnCtx struct {
	fn     *sitter.Node
	body   *sitter.Node
	params map[string]int
	defs   *tsScopeDefs
}

type tsContractAnalyzer struct {
	f       *sourceFile
	imports tsImportTables
	module  *tsScopeDefs
}

func (f *sourceFile) indexContractProvenance(ctx context.Context, root *sitter.Node) string {
	f.contractProofs = make(map[uintptr]*tsContractProof)
	f.contractCallArgs = make(map[uintptr][]facts.ContractArg)
	a := &tsContractAnalyzer{f: f}
	a.imports = tsImportTables{names: make(map[string]tsImportRef)}
	a.collectImports(ctx, root, 0)
	a.module = newTSScopeDefs()
	a.collectModuleDefs(ctx, root, 0)
	a.collectFunctions(ctx, root, 0)
	if ctx.Err() != nil {
		return "timeout"
	}
	return ""
}

func tsNormalizeModule(name string) string {
	name = strings.TrimPrefix(name, "node:")
	switch name {
	case "fs/promises":
		return "fs"
	case "fs":
		return "fs"
	case "path", "path/posix", "path/win32":
		return "path"
	case "crypto":
		return "crypto"
	case "os":
		return "os"
	case "child_process":
		return "child_process"
	case "vm":
		return "vm"
	case "url":
		return "url"
	}
	return name
}

func (a *tsContractAnalyzer) collectImports(ctx context.Context, n *sitter.Node, depth int) {
	if n == nil || depth > tsContractMaxDepth || ctx.Err() != nil {
		return
	}
	if n.Kind() == "import_statement" {
		source := n.ChildByFieldName("source")
		if source == nil {
			for child := range children(n) {
				if kind(child) == "string" {
					source = child
				}
			}
		}
		if lit := a.f.literal(source); lit != nil {
			mod := tsNormalizeModule(*lit)
			clause := first(n)
			if kind(clause) == "import_clause" {
				for item := range children(clause) {
					switch item.Kind() {
					case "identifier":
						a.imports.names[a.f.text(item)] = tsImportRef{module: mod}
					case "namespace_import":
						if id := first(item); id != nil && id.Kind() == "identifier" {
							a.imports.names[a.f.text(id)] = tsImportRef{module: mod}
						} else if id := item.ChildByFieldName("name"); id != nil {
							a.imports.names[a.f.text(id)] = tsImportRef{module: mod}
						} else {
							for child := range children(item) {
								if child.Kind() == "identifier" {
									a.imports.names[a.f.text(child)] = tsImportRef{module: mod}
								}
							}
						}
					case "named_imports":
						for spec := range children(item) {
							if spec.Kind() != "import_specifier" {
								continue
							}
							name := spec.ChildByFieldName("name")
							local := spec.ChildByFieldName("alias")
							if local == nil {
								local = name
							}
							orig := a.f.text(name)
							localName := a.f.text(local)
							if orig == "" || localName == "" {
								continue
							}
							if orig == "promises" {
								a.imports.names[localName] = tsImportRef{module: mod}
							} else {
								a.imports.names[localName] = tsImportRef{module: mod, member: orig}
							}
						}
					}
				}
			}
		}
	}
	if n.Kind() == "variable_declarator" {
		value, name := n.ChildByFieldName("value"), n.ChildByFieldName("name")
		if call := tsUnwrap(a.f, value); call != nil && call.Kind() == "call_expression" {
			if a.f.text(call.ChildByFieldName("function")) == "require" {
				args := tsCallArgs(call)
				if len(args) == 1 {
					if lit := a.f.literal(tsUnwrap(a.f, args[0])); lit != nil {
						a.bindRequirePattern(name, tsNormalizeModule(*lit))
					}
				}
			}
		}
	}
	for child := range children(n) {
		a.collectImports(ctx, child, depth+1)
	}
}

func (a *tsContractAnalyzer) bindRequirePattern(name *sitter.Node, mod string) {
	if name == nil {
		return
	}
	switch name.Kind() {
	case "identifier":
		a.imports.names[a.f.text(name)] = tsImportRef{module: mod}
	case "object_pattern":
		for field := range children(name) {
			var key, local string
			switch field.Kind() {
			case "shorthand_property_identifier_pattern":
				key = a.f.text(field)
				local = key
			case "pair_pattern":
				k := field.ChildByFieldName("key")
				if kind(k) == "property_identifier" {
					key = a.f.text(k)
				} else if lit := a.f.literal(k); lit != nil {
					key = *lit
				}
				val := field.ChildByFieldName("value")
				if kind(val) == "identifier" {
					local = a.f.text(val)
				}
			case "object_assignment_pattern":
				key = a.f.text(field.ChildByFieldName("left"))
				local = key
			}
			if key == "" || local == "" {
				continue
			}
			if key == "promises" {
				a.imports.names[local] = tsImportRef{module: mod}
			} else {
				a.imports.names[local] = tsImportRef{module: mod, member: key}
			}
		}
	}
}

func (a *tsContractAnalyzer) collectModuleDefs(ctx context.Context, root *sitter.Node, depth int) {
	if root == nil || ctx.Err() != nil {
		return
	}
	var walk func(*sitter.Node, int)
	walk = func(n *sitter.Node, d int) {
		if n == nil || d > tsContractMaxDepth || ctx.Err() != nil {
			return
		}
		if d > 0 && (isFunction(n) || n.Kind() == "class_declaration" || n.Kind() == "class") {
			return
		}
		switch n.Kind() {
		case "variable_declarator":
			a.recordTSTargetDefs(a.module, n.ChildByFieldName("name"), n.ChildByFieldName("value"))
		case "assignment_expression":
			a.markTSTargets(a.module, n.ChildByFieldName("left"))
		case "augmented_assignment_expression":
			a.markTSTargets(a.module, n.ChildByFieldName("left"))
		case "for_in_statement":
			a.markTSTargets(a.module, n.ChildByFieldName("left"))
		}
		for child := range children(n) {
			walk(child, d+1)
		}
	}
	for child := range children(root) {
		walk(child, depth+1)
	}
}

func (a *tsContractAnalyzer) recordTSTargetDefs(scope *tsScopeDefs, name, value *sitter.Node) {
	if name == nil {
		return
	}
	if name.Kind() == "identifier" {
		scope.addDef(a.f.text(name), value)
		return
	}
	a.markTSTargets(scope, name)
}

func (a *tsContractAnalyzer) markTSTargets(scope *tsScopeDefs, n *sitter.Node) {
	if n == nil {
		return
	}
	if n.Kind() == "identifier" {
		scope.markMutated(a.f.text(n))
		return
	}
	for child := range children(n) {
		a.markTSTargets(scope, child)
	}
}

func (a *tsContractAnalyzer) collectFunctions(ctx context.Context, n *sitter.Node, depth int) {
	if n == nil || depth > maxDepth || ctx.Err() != nil {
		return
	}
	if isFunction(n) {
		a.analyzeFunction(ctx, n)
	}
	for child := range children(n) {
		a.collectFunctions(ctx, child, depth+1)
	}
}

func (a *tsContractAnalyzer) collectParams(fn *sitter.Node, ctxFn *tsFnCtx) {
	var params []*sitter.Node
	if single := fn.ChildByFieldName("parameter"); single != nil {
		params = append(params, single)
	} else if list := fn.ChildByFieldName("parameters"); list != nil {
		for p := range children(list) {
			params = append(params, p)
		}
	}
	pos := 0
	for _, formal := range params {
		pos++
		pattern := formal
		if kind(pattern) == "required_parameter" || kind(pattern) == "optional_parameter" {
			pattern = pattern.ChildByFieldName("pattern")
		}
		if kind(pattern) == "assignment_pattern" {
			pattern = pattern.ChildByFieldName("left")
		}
		if kind(pattern) == "rest_pattern" {
			pattern = first(pattern)
		}
		a.collectParamNames(pattern, pos, ctxFn)
	}
}

func (a *tsContractAnalyzer) collectParamNames(pattern *sitter.Node, pos int, ctxFn *tsFnCtx) {
	if pattern == nil {
		return
	}
	switch pattern.Kind() {
	case "identifier":
		name := a.f.text(pattern)
		if name != "" {
			ctxFn.params[name] = pos
		}
	case "object_pattern":
		for field := range children(pattern) {
			switch field.Kind() {
			case "shorthand_property_identifier_pattern":
				name := a.f.text(field)
				ctxFn.params[name] = pos
			case "pair_pattern":
				local := field.ChildByFieldName("value")
				if kind(local) == "assignment_pattern" {
					local = local.ChildByFieldName("left")
				}
				a.collectParamNames(local, pos, ctxFn)
			case "object_assignment_pattern":
				a.collectParamNames(field.ChildByFieldName("left"), pos, ctxFn)
			case "rest_pattern":
				a.collectParamNames(first(field), pos, ctxFn)
			}
		}
	case "array_pattern":
		for field := range children(pattern) {
			if field.Kind() == "rest_pattern" {
				a.collectParamNames(first(field), pos, ctxFn)
			} else {
				a.collectParamNames(field, pos, ctxFn)
			}
		}
	case "assignment_pattern":
		a.collectParamNames(pattern.ChildByFieldName("left"), pos, ctxFn)
	}
}

func (a *tsContractAnalyzer) analyzeFunction(ctx context.Context, fn *sitter.Node) {
	body := fn.ChildByFieldName("body")
	if body == nil {
		return
	}
	ctxFn := &tsFnCtx{fn: fn, body: body, params: make(map[string]int), defs: newTSScopeDefs()}
	a.collectParams(fn, ctxFn)
	a.collectFunctionDefs(ctx, body, ctxFn.defs, 0)
	var calls []*sitter.Node
	a.collectFunctionCalls(ctx, body, &calls, 0)
	sort.Slice(calls, func(i, j int) bool { return calls[i].StartByte() < calls[j].StartByte() })

	rootCleanup := make(map[string][]*sitter.Node)
	a.collectFinallyCleanup(ctxFn, body, rootCleanup, 0)
	digestVars := a.findDigestVars(ctxFn)
	contentAddressedVars := a.findContentAddressedVars(ctxFn, digestVars)
	exclusiveCreates, nonExclusive := a.findExclusiveCreates(ctxFn, calls)
	initVars := make(map[string][]uint)

	for _, call := range calls {
		if ctx.Err() != nil {
			return
		}
		proof := &tsContractProof{}
		callee, receiver := a.callTarget(call)
		hits := a.f.hits[call.Id()]

		if args := a.classifyCallArgs(ctxFn, call); len(args) > 0 {
			a.f.contractCallArgs[call.Id()] = args
		}

		if a.hasFSContractHit(hits) {
			if roots, ok := a.tempTargetRoots(ctxFn, a.fsCallTargets(callee, receiver, call)); ok {
				proof.nonDestructive = true
				if a.rootsCleanedInEnclosingTry(roots, rootCleanup, call) {
					proof.readOnlySafe = true
				}
			}
		}

		if a.hasFSWriteHit(hits) {
			if target, ok := a.idempotentMkdirTarget(call, callee); ok {
				if !a.exprDependsOnParam(ctxFn, target, 0, make(map[string]bool)) {
					proof.idempotentInit = true
					proof.nonDestructive = true
					if name := a.localVarIdent(ctxFn, target); name != "" {
						initVars[name] = append(initVars[name], call.StartByte())
					}
				}
			}
			if name, ok := a.chmodVarName(ctxFn, call, callee); ok && name != "" {
				if !ctxFn.defs.mutated[name] && !hasTSParam(ctxFn, name) {
					for _, pos := range initVars[name] {
						if pos < call.StartByte() {
							proof.idempotentInit = true
							proof.nonDestructive = true
							break
						}
					}
				}
			}
		}

		if a.hasFSDeleteHit(hits) && a.inCatch(call) {
			if name := a.deleteTargetVar(call, callee, receiver); name != "" && !nonExclusive[name] {
				if a.isLocalPathVar(ctxFn, name) && len(exclusiveCreates[name]) > 0 {
					if a.createBeforeCatch(exclusiveCreates[name], call) {
						proof.nonDestructive = true
					}
				}
			}
		}
		if a.hasFSOverwriteHit(hits) {
			if src, dst, ok := a.renameArgs(callee, receiver, call); ok {
				srcName := a.pathVarName(src)
				if srcName != "" && !nonExclusive[srcName] && len(exclusiveCreates[srcName]) > 0 && a.isLocalPathVar(ctxFn, srcName) {
					if dstName := a.pathVarName(dst); dstName != "" && !ctxFn.defs.mutated[dstName] && contentAddressedVars[dstName] {
						proof.nonDestructive = true
					}
				}
			}
		}

		a.analyzeSubprocessCall(ctxFn, call, callee, proof)

		if a.hasNetworkHit(hits) {
			if req, ok := a.networkGuardRequirement(ctxFn, call); ok {
				proof.requirements = append(proof.requirements, req)
			}
		}

		if proof.readOnlySafe || proof.nonDestructive || proof.idempotentInit || proof.unreachableNetwork || len(proof.requirements) > 0 {
			a.f.contractProofs[call.Id()] = proof
		}
	}
}

func (a *tsContractAnalyzer) collectFunctionDefs(ctx context.Context, n *sitter.Node, scope *tsScopeDefs, depth int) {
	if n == nil || depth > maxDepth || ctx.Err() != nil {
		return
	}
	if depth > 0 && (isFunction(n) || n.Kind() == "class_declaration" || n.Kind() == "class") {
		return
	}
	switch n.Kind() {
	case "variable_declarator":
		a.recordTSTargetDefs(scope, n.ChildByFieldName("name"), n.ChildByFieldName("value"))
	case "assignment_expression":
		a.markTSTargets(scope, n.ChildByFieldName("left"))
	case "augmented_assignment_expression":
		a.markTSTargets(scope, n.ChildByFieldName("left"))
	case "update_expression":
		a.markTSTargets(scope, n.ChildByFieldName("argument"))
	case "for_in_statement":
		a.markTSTargets(scope, n.ChildByFieldName("left"))
	}
	for child := range children(n) {
		a.collectFunctionDefs(ctx, child, scope, depth+1)
	}
}

func (a *tsContractAnalyzer) collectFunctionCalls(ctx context.Context, n *sitter.Node, calls *[]*sitter.Node, depth int) {
	if n == nil || depth > maxDepth || ctx.Err() != nil {
		return
	}
	if depth > 0 && (isFunction(n) || n.Kind() == "class_declaration" || n.Kind() == "class") {
		return
	}
	if n.Kind() == "call_expression" {
		*calls = append(*calls, n)
	}
	if n.Kind() == "new_expression" {
		*calls = append(*calls, n)
	}
	for child := range children(n) {
		a.collectFunctionCalls(ctx, child, calls, depth+1)
	}
}

func (a *tsContractAnalyzer) collectFinallyCleanup(ctxFn *tsFnCtx, n *sitter.Node, roots map[string][]*sitter.Node, depth int) {
	if n == nil || depth > maxDepth {
		return
	}
	if depth > 0 && (isFunction(n) || n.Kind() == "class_declaration" || n.Kind() == "class") {
		return
	}
	if n.Kind() == "finally_clause" {
		tryNode := n.Parent()
		if tryNode != nil && tryNode.Kind() == "try_statement" && a.unconditionalCleanupTry(tryNode) {
			body := n.ChildByFieldName("body")
			if body == nil {
				body = first(n)
			}
			for stmt := range children(body) {
				if stmt.Kind() != "expression_statement" {
					continue
				}
				call := tsUnwrap(a.f, first(stmt))
				if call == nil || call.Kind() != "call_expression" {
					continue
				}
				callee, _ := a.callTarget(call)
				if callee != "fs.rm" && callee != "fs.rmSync" {
					continue
				}
				args := tsCallArgs(call)
				if len(args) < 2 {
					continue
				}
				target := tsUnwrap(a.f, args[0])
				if target == nil || target.Kind() != "identifier" {
					continue
				}
				name := a.f.text(target)
				opts := tsUnwrap(a.f, args[1])
				if !a.tsObjectBoolTrue(opts, "recursive") {
					continue
				}
				if _, isRoot := a.directTempRoot(ctxFn, name); isRoot {
					roots[name] = appendTryNode(roots[name], tryNode)
				}
			}
		}
	}
	for child := range children(n) {
		a.collectFinallyCleanup(ctxFn, child, roots, depth+1)
	}
}

func appendTryNode(nodes []*sitter.Node, n *sitter.Node) []*sitter.Node {
	if n == nil {
		return nodes
	}
	for _, existing := range nodes {
		if existing != nil && existing.Id() == n.Id() {
			return nodes
		}
	}
	return append(nodes, n)
}

func (a *tsContractAnalyzer) unconditionalCleanupTry(tryNode *sitter.Node) bool {
	for cur, depth := tryNode.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if isFunction(cur) || cur.Kind() == "class_declaration" || cur.Kind() == "class" {
			break
		}
		switch cur.Kind() {
		case "if_statement", "for_statement", "for_in_statement", "while_statement",
			"do_statement", "switch_statement", "ternary_expression", "conditional_expression":
			return false
		}
	}
	return true
}

func (a *tsContractAnalyzer) tempTargetRoots(ctxFn *tsFnCtx, targets []*sitter.Node) ([]string, bool) {
	if len(targets) == 0 {
		return nil, false
	}
	roots := make([]string, 0, len(targets))
	for _, target := range targets {
		root, ok := a.tempRootOfExpr(ctxFn, target, 0, make(map[string]bool))
		if !ok {
			return nil, false
		}
		roots = append(roots, root)
	}
	return roots, true
}

func (a *tsContractAnalyzer) rootsCleanedInEnclosingTry(roots []string, cleanup map[string][]*sitter.Node, call *sitter.Node) bool {
	if len(roots) == 0 || call == nil {
		return false
	}
	for _, root := range roots {
		cleaned := false
		for _, tryNode := range cleanup[root] {
			if tryNode != nil && call.StartByte() >= tryNode.StartByte() && call.EndByte() <= tryNode.EndByte() {
				cleaned = true
				break
			}
		}
		if !cleaned {
			return false
		}
	}
	return true
}

func (a *tsContractAnalyzer) directTempRoot(ctxFn *tsFnCtx, name string) (string, bool) {
	if hasTSParam(ctxFn, name) || ctxFn.defs.mutated[name] {
		return "", false
	}
	rhs, ok := ctxFn.defs.single(name)
	if !ok {
		return "", false
	}
	if a.isMkdtempCall(tsUnwrap(a.f, rhs)) {
		return name, true
	}
	return "", false
}

func (a *tsContractAnalyzer) isMkdtempCall(n *sitter.Node) bool {
	if n == nil || n.Kind() != "call_expression" {
		return false
	}
	callee := a.resolveModuleExpr(n.ChildByFieldName("function"))
	return callee == "fs.mkdtemp" || callee == "fs.mkdtempSync"
}

func tsUnwrap(f *sourceFile, n *sitter.Node) *sitter.Node {
	for depth := 0; n != nil && depth < tsContractMaxDepth; depth++ {
		u := unwrapExpr(n)
		if u != nil && u.Kind() == "await_expression" {
			n = first(u)
			continue
		}
		if u == n || u == nil {
			return u
		}
		n = u
	}
	return n
}

func (a *tsContractAnalyzer) resolveModuleExpr(n *sitter.Node) string {
	return a.resolveModuleExprDepth(n, 0)
}

func (a *tsContractAnalyzer) resolveModuleExprDepth(n *sitter.Node, depth int) string {
	if n == nil || depth > tsContractMaxDepth {
		return ""
	}
	n = tsUnwrap(a.f, n)
	switch n.Kind() {
	case "identifier":
		name := a.f.text(n)
		if ref, ok := a.imports.names[name]; ok {
			if ref.member == "" {
				return ref.module
			}
			return ref.module + "." + ref.member
		}
		if a.module != nil {
			if rhs, ok := a.module.single(name); ok {
				if resolved := a.resolveModuleExprDepth(rhs, depth+1); resolved != "" {
					return resolved
				}
			}
		}
		return ""
	case "member_expression":
		base := a.resolveModuleExprDepth(n.ChildByFieldName("object"), depth+1)
		if base == "" {
			return ""
		}
		prop := a.f.text(n.ChildByFieldName("property"))
		if prop == "" {
			return ""
		}
		full := base + "." + prop
		full = strings.Replace(full, ".promises.", ".", 1)
		if strings.HasPrefix(full, "fs.promises.") {
			full = "fs." + strings.TrimPrefix(full, "fs.promises.")
		}
		return full
	case "call_expression":
		if a.f.text(n.ChildByFieldName("function")) == "require" {
			args := tsCallArgs(n)
			if len(args) == 1 {
				if lit := a.f.literal(tsUnwrap(a.f, args[0])); lit != nil {
					return tsNormalizeModule(*lit)
				}
			}
		}
	}
	return ""
}

func (a *tsContractAnalyzer) callTarget(call *sitter.Node) (string, *sitter.Node) {
	fn := call.ChildByFieldName("function")
	if fn == nil {
		if kind(call) == "new_expression" {
			fn = call.ChildByFieldName("constructor")
		}
	}
	if fn == nil {
		return "", nil
	}
	callee := a.resolveModuleExpr(fn)
	var receiver *sitter.Node
	if kind(fn) == "member_expression" {
		receiver = fn.ChildByFieldName("object")
	}
	return callee, receiver
}

func hasTSParam(ctxFn *tsFnCtx, name string) bool {
	_, ok := ctxFn.params[name]
	return ok
}

func (a *tsContractAnalyzer) localVarIdent(ctxFn *tsFnCtx, n *sitter.Node) string {
	n = tsUnwrap(a.f, n)
	if n == nil || n.Kind() != "identifier" {
		return ""
	}
	name := a.f.text(n)
	if hasTSParam(ctxFn, name) || ctxFn.defs.mutated[name] {
		return ""
	}
	if _, ok := ctxFn.defs.single(name); ok {
		return name
	}
	return ""
}

func (a *tsContractAnalyzer) tempRootOfExpr(ctxFn *tsFnCtx, n *sitter.Node, depth int, seen map[string]bool) (string, bool) {
	if n == nil || depth > tsContractMaxDepth {
		return "", false
	}
	n = tsUnwrap(a.f, n)
	switch n.Kind() {
	case "identifier":
		name := a.f.text(n)
		if hasTSParam(ctxFn, name) || ctxFn.defs.mutated[name] || seen["l:"+name] {
			return "", false
		}
		seen["l:"+name] = true
		defer delete(seen, "l:"+name)
		rhs, ok := ctxFn.defs.single(name)
		if !ok {
			return "", false
		}
		if a.isMkdtempCall(tsUnwrap(a.f, rhs)) {
			return name, true
		}
		return a.tempRootOfExpr(ctxFn, rhs, depth+1, seen)
	case "call_expression":
		callee := a.resolveModuleExpr(n.ChildByFieldName("function"))
		if callee != "path.join" && callee != "path.resolve" {
			return "", false
		}
		args := tsCallArgs(n)
		if len(args) < 2 {
			return "", false
		}
		for _, arg := range args {
			if kind(arg) == "spread_element" || kind(arg) == "object" {
				return "", false
			}
		}
		base, ok := a.tempRootOfExpr(ctxFn, args[0], depth+1, seen)
		if !ok {
			return "", false
		}
		for _, arg := range args[1:] {
			lit := a.f.literal(tsUnwrap(a.f, arg))
			if lit == nil || !facts.ContractSafeTempSegment(*lit) {
				return "", false
			}
		}
		return base, true
	}
	return "", false
}

func (a *tsContractAnalyzer) hasFSContractHit(hits []indexedHit) bool {
	for _, h := range hits {
		switch h.match.RuleID {
		case "fs-write", "fs-delete", "fs-overwrite":
			return true
		}
	}
	return false
}

func (a *tsContractAnalyzer) hasFSWriteHit(hits []indexedHit) bool {
	for _, h := range hits {
		if h.match.RuleID == "fs-write" {
			return true
		}
	}
	return false
}

func (a *tsContractAnalyzer) hasFSDeleteHit(hits []indexedHit) bool {
	for _, h := range hits {
		if h.match.RuleID == "fs-delete" {
			return true
		}
	}
	return false
}

func (a *tsContractAnalyzer) hasFSOverwriteHit(hits []indexedHit) bool {
	for _, h := range hits {
		if h.match.RuleID == "fs-overwrite" {
			return true
		}
	}
	return false
}

func (a *tsContractAnalyzer) hasNetworkHit(hits []indexedHit) bool {
	for _, h := range hits {
		if h.match.RuleID == "network" {
			return true
		}
	}
	return false
}

func (a *tsContractAnalyzer) fsCallTargets(callee string, receiver *sitter.Node, call *sitter.Node) []*sitter.Node {
	args := tsCallArgs(call)
	switch callee {
	case "fs.copyFile", "fs.copyFileSync", "fs.cp", "fs.cpSync", "fs.rename", "fs.renameSync":
		var targets []*sitter.Node
		for i := 0; i < len(args) && i < 2; i++ {
			targets = append(targets, args[i])
		}
		return targets
	case "fs.writeFile", "fs.writeFileSync", "fs.appendFile", "fs.appendFileSync",
		"fs.open", "fs.openSync", "fs.unlink", "fs.unlinkSync", "fs.rm", "fs.rmSync",
		"fs.mkdir", "fs.mkdirSync", "fs.chmod", "fs.chmodSync", "fs.createWriteStream",
		"fs.truncate", "fs.truncateSync":
		if len(args) > 0 {
			return []*sitter.Node{args[0]}
		}
	default:
		if receiver != nil && callee == "" {
			return nil
		}
	}
	return nil
}

func (a *tsContractAnalyzer) idempotentMkdirTarget(call *sitter.Node, callee string) (*sitter.Node, bool) {
	if callee != "fs.mkdir" && callee != "fs.mkdirSync" {
		return nil, false
	}
	args := tsCallArgs(call)
	if len(args) < 2 {
		return nil, false
	}
	opts := tsUnwrap(a.f, args[1])
	if !a.tsObjectBoolTrue(opts, "recursive") {
		return nil, false
	}
	return tsUnwrap(a.f, args[0]), true
}

func (a *tsContractAnalyzer) chmodVarName(ctxFn *tsFnCtx, call *sitter.Node, callee string) (string, bool) {
	if callee != "fs.chmod" && callee != "fs.chmodSync" {
		return "", false
	}
	args := tsCallArgs(call)
	if len(args) == 0 {
		return "", false
	}
	target := tsUnwrap(a.f, args[0])
	if target == nil || target.Kind() != "identifier" {
		return "", false
	}
	name := a.f.text(target)
	if hasTSParam(ctxFn, name) {
		return "", false
	}
	return name, true
}

func (a *tsContractAnalyzer) inCatch(call *sitter.Node) bool {
	for cur, depth := call.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if isFunction(cur) || cur.Kind() == "class_declaration" {
			return false
		}
		if cur.Kind() == "catch_clause" {
			return true
		}
	}
	return false
}

func (a *tsContractAnalyzer) deleteTargetVar(call *sitter.Node, callee string, receiver *sitter.Node) string {
	if callee != "fs.rm" && callee != "fs.rmSync" && callee != "fs.unlink" && callee != "fs.unlinkSync" {
		return ""
	}
	args := tsCallArgs(call)
	if len(args) == 0 {
		return ""
	}
	return a.pathVarName(args[0])
}

func (a *tsContractAnalyzer) pathVarName(n *sitter.Node) string {
	n = tsUnwrap(a.f, n)
	if n == nil || n.Kind() != "identifier" {
		return ""
	}
	return a.f.text(n)
}

func (a *tsContractAnalyzer) isLocalPathVar(ctxFn *tsFnCtx, name string) bool {
	if name == "" || hasTSParam(ctxFn, name) || ctxFn.defs.mutated[name] {
		return false
	}
	_, ok := ctxFn.defs.single(name)
	return ok
}

func (a *tsContractAnalyzer) createBeforeCatch(creates []uint, deleteCall *sitter.Node) bool {
	var catchClause *sitter.Node
	for cur, depth := deleteCall.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if isFunction(cur) {
			break
		}
		if cur.Kind() == "catch_clause" {
			catchClause = cur
			break
		}
	}
	if catchClause == nil {
		return false
	}
	tryNode := catchClause.Parent()
	if tryNode == nil || tryNode.Kind() != "try_statement" {
		return false
	}
	tryBody := tryNode.ChildByFieldName("body")
	for _, pos := range creates {
		if a.createAtTryStart(pos, tryNode, tryBody) {
			return true
		}
	}
	return false
}

func (a *tsContractAnalyzer) createAtTryStart(pos uint, tryNode, tryBody *sitter.Node) bool {
	if pos < tryNode.StartByte() {
		return true
	}
	if tryBody == nil || pos < tryBody.StartByte() || pos > tryBody.EndByte() {
		return false
	}
	var stmt *sitter.Node
	for child := range children(tryBody) {
		if pos >= child.StartByte() && pos <= child.EndByte() {
			stmt = child
			break
		}
	}
	if stmt == nil {
		return false
	}
	firstStmt := first(tryBody)
	return firstStmt != nil && firstStmt.Id() == stmt.Id()
}

func (a *tsContractAnalyzer) findExclusiveCreates(ctxFn *tsFnCtx, calls []*sitter.Node) (map[string][]uint, map[string]bool) {
	creates := make(map[string][]uint)
	nonExclusive := make(map[string]bool)
	for _, call := range calls {
		callee, receiver := a.callTarget(call)
		hits := a.f.hits[call.Id()]
		name, exclusive, ok := a.exclusiveCreate(call, callee)
		if ok {
			if !hasTSParam(ctxFn, name) && !ctxFn.defs.mutated[name] {
				if _, local := ctxFn.defs.single(name); local {
					if exclusive {
						creates[name] = append(creates[name], call.StartByte())
					} else {
						nonExclusive[name] = true
					}
				}
			}
			continue
		}
		if a.hasFSWriteHit(hits) || a.hasFSOverwriteHit(hits) {
			if callee == "fs.rename" || callee == "fs.renameSync" {
				continue
			}
			for _, target := range a.fsCallTargets(callee, receiver, call) {
				if name := a.pathVarName(target); name != "" {
					nonExclusive[name] = true
				}
			}
		}
	}
	return creates, nonExclusive
}

func (a *tsContractAnalyzer) exclusiveCreate(call *sitter.Node, callee string) (string, bool, bool) {
	if callee != "fs.open" && callee != "fs.openSync" && callee != "fs.writeFile" &&
		callee != "fs.writeFileSync" && callee != "fs.appendFile" && callee != "fs.appendFileSync" {
		return "", false, false
	}
	args := tsCallArgs(call)
	if len(args) < 1 {
		return "", false, false
	}
	name := a.pathVarName(args[0])
	if name == "" {
		return "", false, false
	}
	switch callee {
	case "fs.open", "fs.openSync":
		if len(args) < 2 {
			return name, false, true
		}
		lit := a.f.literal(tsUnwrap(a.f, args[1]))
		if lit == nil {
			return name, false, true
		}
		return name, tsExclusiveFlag(*lit), true
	case "fs.writeFile", "fs.writeFileSync":
		for _, arg := range args[2:] {
			if a.tsObjectStringIn(arg, "flag", tsExclusiveFlag) {
				return name, true, true
			}
		}
		return name, false, true
	case "fs.appendFile", "fs.appendFileSync":
		for _, arg := range args[2:] {
			if a.tsObjectStringIn(arg, "flag", tsExclusiveFlag) {
				return name, true, true
			}
		}
		return name, false, true
	}
	return "", false, false
}

func tsExclusiveFlag(flag string) bool {
	switch flag {
	case "wx", "ax", "wx+", "ax+":
		return true
	}
	return false
}

func (a *tsContractAnalyzer) findDigestVars(ctxFn *tsFnCtx) map[string]bool {
	out := make(map[string]bool)
	for name := range ctxFn.defs.defs {
		if ctxFn.defs.mutated[name] || hasTSParam(ctxFn, name) {
			continue
		}
		rhs, ok := ctxFn.defs.single(name)
		if !ok {
			continue
		}
		if a.isHashHexdigestExpr(rhs, 0) {
			out[name] = true
		}
	}
	return out
}

func (a *tsContractAnalyzer) isHashHexdigestExpr(n *sitter.Node, depth int) bool {
	if n == nil || depth > tsContractMaxDepth {
		return false
	}
	n = tsUnwrap(a.f, n)
	if n.Kind() != "call_expression" {
		return false
	}
	fn := n.ChildByFieldName("function")
	if kind(fn) != "member_expression" || a.f.text(fn.ChildByFieldName("property")) != "digest" {
		return false
	}
	hasHex := false
	for _, arg := range tsCallArgs(n) {
		if lit := a.f.literal(tsUnwrap(a.f, arg)); lit != nil && *lit == "hex" {
			hasHex = true
		}
	}
	if !hasHex {
		return false
	}
	cur := tsUnwrap(a.f, fn.ChildByFieldName("object"))
	for d := 0; d < 8 && cur != nil && cur.Kind() == "call_expression"; d++ {
		curFn := cur.ChildByFieldName("function")
		if kind(curFn) == "member_expression" && a.f.text(curFn.ChildByFieldName("property")) == "update" {
			cur = tsUnwrap(a.f, curFn.ChildByFieldName("object"))
			continue
		}
		callee := a.resolveModuleExpr(curFn)
		return callee == "crypto.createHash"
	}
	return false
}

func (a *tsContractAnalyzer) findContentAddressedVars(ctxFn *tsFnCtx, digestVars map[string]bool) map[string]bool {
	out := make(map[string]bool)
	for name := range ctxFn.defs.defs {
		if ctxFn.defs.mutated[name] || hasTSParam(ctxFn, name) {
			continue
		}
		rhs, ok := ctxFn.defs.single(name)
		if !ok {
			continue
		}
		if a.isContentAddressedExpr(ctxFn, rhs, digestVars, 0) {
			out[name] = true
		}
	}
	return out
}

func (a *tsContractAnalyzer) isContentAddressedExpr(ctxFn *tsFnCtx, n *sitter.Node, digestVars map[string]bool, depth int) bool {
	if n == nil || depth > tsContractMaxDepth {
		return false
	}
	n = tsUnwrap(a.f, n)
	if n.Kind() != "call_expression" {
		return false
	}
	callee := a.resolveModuleExpr(n.ChildByFieldName("function"))
	if callee != "path.join" && callee != "path.resolve" {
		return false
	}
	args := tsCallArgs(n)
	if len(args) < 2 {
		return false
	}
	if a.exprDependsOnParam(ctxFn, args[0], 0, make(map[string]bool)) {
		return false
	}
	hasDigest := false
	for _, arg := range args[1:] {
		arg = tsUnwrap(a.f, arg)
		if arg != nil && arg.Kind() == "identifier" {
			name := a.f.text(arg)
			if digestVars[name] && !ctxFn.defs.mutated[name] && !hasTSParam(ctxFn, name) {
				hasDigest = true
				continue
			}
		}
		if lit := a.f.literal(arg); lit != nil && facts.ContractSafeTempSegment(*lit) {
			continue
		}
		return false
	}
	return hasDigest
}

func (a *tsContractAnalyzer) renameArgs(callee string, receiver *sitter.Node, call *sitter.Node) (*sitter.Node, *sitter.Node, bool) {
	if callee != "fs.rename" && callee != "fs.renameSync" {
		return nil, nil, false
	}
	args := tsCallArgs(call)
	if len(args) < 2 {
		return nil, nil, false
	}
	return args[0], args[1], true
}

func (a *tsContractAnalyzer) analyzeSubprocessCall(ctxFn *tsFnCtx, call *sitter.Node, callee string, proof *tsContractProof) {
	switch callee {
	case "child_process.execFile", "child_process.execFileSync", "child_process.spawn", "child_process.spawnSync":
	default:
		return
	}
	args := tsCallArgs(call)
	if len(args) == 0 {
		return
	}
	// Never apply when shell execution is enabled or unknown.
	for _, arg := range args {
		if kind(tsUnwrap(a.f, arg)) != "object" {
			continue
		}
		if val := a.tsObjectProperty(arg, "shell"); val != nil {
			val = tsUnwrap(a.f, val)
			if kind(val) == "false" {
				continue
			}
			if kind(val) == "true" {
				return
			}
			// Boolean literal check above; any non-literal shell value rejects.
			if kind(val) != "identifier" || a.f.text(val) != "false" {
				return
			}
		}
	}
	// Helper pattern spawn(args[0], args.slice(1)) with a formal argv param.
	if a.tsWholeArgvParamPattern(ctxFn, args, proof) {
		return
	}
	// Helper AppleScript pattern spawn('osascript', ['-e', script]).
	if req, ok := a.tsOsascriptParamPattern(ctxFn, args); ok {
		proof.requirements = append(proof.requirements, req)
		return
	}
	var elems []facts.ContractArgvElement
	elems = append(elems, a.tsArgvElement(ctxFn, args[0]))
	if len(args) >= 2 {
		arr := tsUnwrap(a.f, args[1])
		if arr == nil {
			return
		}
		switch arr.Kind() {
		case "array":
			for _, item := range tsArrayElements(arr) {
				if kind(item) == "spread_element" {
					return
				}
				elems = append(elems, a.tsArgvElement(ctxFn, item))
			}
		case "object":
			// Options object with an omitted argv list.
		default:
			if isFunction(arr) {
				// Callback argument with an omitted argv list.
				break
			}
			return
		}
	}
	if facts.ContractArgvReadOnly(elems) {
		proof.readOnlySafe = true
		proof.nonDestructive = true
	}
}

func (a *tsContractAnalyzer) tsWholeArgvParamPattern(ctxFn *tsFnCtx, args []*sitter.Node, proof *tsContractProof) bool {
	if len(args) < 2 {
		return false
	}
	first := tsUnwrap(a.f, args[0])
	if first == nil || first.Kind() != "subscript_expression" {
		return false
	}
	obj := tsUnwrap(a.f, first.ChildByFieldName("object"))
	idx := tsUnwrap(a.f, first.ChildByFieldName("index"))
	if obj == nil || obj.Kind() != "identifier" || idx == nil {
		return false
	}
	if a.f.text(idx) != "0" {
		return false
	}
	name := a.f.text(obj)
	pos, ok := ctxFn.params[name]
	if !ok {
		return false
	}
	second := tsUnwrap(a.f, args[1])
	if second == nil || second.Kind() != "call_expression" {
		return false
	}
	fn := second.ChildByFieldName("function")
	if kind(fn) != "member_expression" || a.f.text(fn.ChildByFieldName("property")) != "slice" {
		return false
	}
	recv := tsUnwrap(a.f, fn.ChildByFieldName("object"))
	if recv == nil || recv.Kind() != "identifier" || a.f.text(recv) != name {
		return false
	}
	sliceArgs := tsCallArgs(second)
	if len(sliceArgs) != 1 || a.f.text(tsUnwrap(a.f, sliceArgs[0])) != "1" {
		return false
	}
	proof.requirements = append(proof.requirements, facts.ContractRequirement{
		Slot: facts.Slot{Position: pos}, ReadOnlyArgv: true,
	})
	return true
}

func (a *tsContractAnalyzer) tsOsascriptParamPattern(ctxFn *tsFnCtx, args []*sitter.Node) (facts.ContractRequirement, bool) {
	if len(args) < 2 {
		return facts.ContractRequirement{}, false
	}
	cmd := a.f.literal(tsUnwrap(a.f, args[0]))
	if cmd == nil || *cmd != "osascript" {
		return facts.ContractRequirement{}, false
	}
	arr := tsUnwrap(a.f, args[1])
	if arr == nil || arr.Kind() != "array" {
		return facts.ContractRequirement{}, false
	}
	items := tsArrayElements(arr)
	if len(items) != 2 {
		return facts.ContractRequirement{}, false
	}
	flag := a.f.literal(tsUnwrap(a.f, items[0]))
	if flag == nil || *flag != "-e" {
		return facts.ContractRequirement{}, false
	}
	script := tsUnwrap(a.f, items[1])
	if script == nil || script.Kind() != "identifier" {
		return facts.ContractRequirement{}, false
	}
	if pos, ok := ctxFn.params[a.f.text(script)]; ok {
		return facts.ContractRequirement{Slot: facts.Slot{Position: pos}, ReadOnlyOsascript: true}, true
	}
	return facts.ContractRequirement{}, false
}

func (a *tsContractAnalyzer) tsArgvElement(ctxFn *tsFnCtx, n *sitter.Node) facts.ContractArgvElement {
	n = tsUnwrap(a.f, n)
	if n == nil {
		return facts.ContractArgvElement{}
	}
	if lit := a.f.literal(n); lit != nil {
		return facts.ContractArgvElement{Literal: *lit, IsLiteral: true}
	}
	if n.Kind() == "identifier" {
		if rhs, ok := ctxFn.defs.single(a.f.text(n)); ok {
			if lit := a.f.literal(tsUnwrap(a.f, rhs)); lit != nil {
				return facts.ContractArgvElement{Literal: *lit, IsLiteral: true}
			}
		}
	}
	return facts.ContractArgvElement{}
}

func (a *tsContractAnalyzer) classifyCallArgs(ctxFn *tsFnCtx, call *sitter.Node) []facts.ContractArg {
	var out []facts.ContractArg
	pos := 0
	for _, arg := range tsCallArgs(call) {
		pos++
		if kind(arg) == "spread_element" {
			continue
		}
		proof := facts.ContractArg{Position: pos}
		if a.isReadOnlyArgvExpr(ctxFn, arg) {
			proof.ReadOnlyArgv = true
		}
		if lit := a.f.literal(tsUnwrap(a.f, arg)); lit != nil && facts.ContractAppleScriptReadOnly(*lit) {
			proof.ReadOnlyOsascript = true
		}
		if a.exprIsLocalPath(ctxFn, arg, 0, make(map[string]bool)) {
			proof.LocalPath = true
		}
		if proof.ReadOnlyArgv || proof.ReadOnlyOsascript || proof.LocalPath {
			out = append(out, proof)
		}
	}
	return out
}

func (a *tsContractAnalyzer) isReadOnlyArgvExpr(ctxFn *tsFnCtx, expr *sitter.Node) bool {
	expr = tsUnwrap(a.f, expr)
	if expr == nil {
		return false
	}
	if expr.Kind() == "identifier" {
		rhs, ok := ctxFn.defs.single(a.f.text(expr))
		if !ok {
			return false
		}
		expr = tsUnwrap(a.f, rhs)
	}
	if expr.Kind() != "array" {
		return false
	}
	var elems []facts.ContractArgvElement
	for _, item := range tsArrayElements(expr) {
		if kind(item) == "spread_element" {
			return false
		}
		elems = append(elems, a.tsArgvElement(ctxFn, item))
	}
	return facts.ContractArgvReadOnly(elems)
}

func (a *tsContractAnalyzer) exprIsLocalPath(ctxFn *tsFnCtx, expr *sitter.Node, depth int, seen map[string]bool) bool {
	if expr == nil || depth > tsContractMaxDepth {
		return false
	}
	expr = tsUnwrap(a.f, expr)
	switch expr.Kind() {
	case "string", "template_string":
		lit := a.f.literal(expr)
		return lit != nil && facts.ContractStringLocalPath(*lit)
	case "identifier":
		name := a.f.text(expr)
		if name == "__dirname" || name == "__filename" {
			return true
		}
		if hasTSParam(ctxFn, name) {
			return false
		}
		if seen["l:"+name] || ctxFn.defs.mutated[name] {
			return false
		}
		if rhs, ok := ctxFn.defs.single(name); ok {
			seen["l:"+name] = true
			defer delete(seen, "l:"+name)
			return a.exprIsLocalPath(ctxFn, rhs, depth+1, seen)
		}
		if seen["m:"+name] || a.module.mutated[name] {
			return false
		}
		if rhs, ok := a.module.single(name); ok {
			seen["m:"+name] = true
			defer delete(seen, "m:"+name)
			return a.exprIsLocalPath(ctxFn, rhs, depth+1, seen)
		}
		return false
	case "call_expression":
		callee := a.resolveModuleExpr(expr.ChildByFieldName("function"))
		switch callee {
		case "path.join", "path.resolve":
			args := tsCallArgs(expr)
			if len(args) < 1 {
				// path.resolve() / path.join() resolve the current working
				// directory, a local filesystem path.
				return callee == "path.resolve" || callee == "path.join"
			}
			for _, arg := range args {
				if kind(arg) == "spread_element" || kind(arg) == "object" {
					return false
				}
			}
			if !a.exprIsLocalPathBase(ctxFn, args[0], depth+1, seen) {
				return false
			}
			for _, arg := range args[1:] {
				if !a.isLocalPathComponent(ctxFn, arg, depth+1, seen) {
					return false
				}
			}
			return true
		case "path.basename":
			return true
		}
		if expr.ChildByFieldName("function") != nil {
			text := a.f.text(expr.ChildByFieldName("function"))
			if text == "process.cwd" {
				return true
			}
		}
	case "member_expression":
		// process.cwd() is handled in call form; handle bare path vars via defs.
	}
	return false
}

func (a *tsContractAnalyzer) exprIsLocalPathBase(ctxFn *tsFnCtx, expr *sitter.Node, depth int, seen map[string]bool) bool {
	if expr == nil || depth > tsContractMaxDepth {
		return false
	}
	expr = tsUnwrap(a.f, expr)
	switch expr.Kind() {
	case "string", "template_string":
		lit := a.f.literal(expr)
		return lit != nil && facts.ContractStringLocalPath(*lit)
	case "identifier":
		name := a.f.text(expr)
		if name == "__dirname" || name == "__filename" {
			return true
		}
		if hasTSParam(ctxFn, name) {
			return false
		}
		if seen["l:"+name] || ctxFn.defs.mutated[name] {
			return false
		}
		if rhs, ok := ctxFn.defs.single(name); ok {
			seen["l:"+name] = true
			defer delete(seen, "l:"+name)
			return a.exprIsLocalPathBase(ctxFn, rhs, depth+1, seen)
		}
		if seen["m:"+name] || a.module.mutated[name] {
			return false
		}
		if rhs, ok := a.module.single(name); ok {
			seen["m:"+name] = true
			defer delete(seen, "m:"+name)
			return a.exprIsLocalPathBase(ctxFn, rhs, depth+1, seen)
		}
		return false
	case "call_expression":
		callee := a.resolveModuleExpr(expr.ChildByFieldName("function"))
		if callee == "path.join" || callee == "path.resolve" {
			return a.exprIsLocalPath(ctxFn, expr, depth+1, seen)
		}
		fnText := a.f.text(expr.ChildByFieldName("function"))
		return fnText == "process.cwd"
	case "member_expression":
		return false
	}
	return a.exprIsLocalPath(ctxFn, expr, depth+1, seen)
}

func (a *tsContractAnalyzer) isLocalPathComponent(ctxFn *tsFnCtx, expr *sitter.Node, depth int, seen map[string]bool) bool {
	if expr == nil || depth > tsContractMaxDepth {
		return false
	}
	expr = tsUnwrap(a.f, expr)
	switch expr.Kind() {
	case "string", "template_string":
		lit := a.f.literal(expr)
		return lit != nil && facts.ContractStringLocalPath(*lit)
	case "call_expression":
		return a.resolveModuleExpr(expr.ChildByFieldName("function")) == "path.basename"
	}
	return false
}

func (a *tsContractAnalyzer) exprDependsOnParam(ctxFn *tsFnCtx, n *sitter.Node, depth int, seen map[string]bool) bool {
	if n == nil || depth > tsContractMaxDepth {
		return true
	}
	n = tsUnwrap(a.f, n)
	if n.Kind() == "identifier" {
		name := a.f.text(n)
		if hasTSParam(ctxFn, name) {
			return true
		}
		if seen["l:"+name] || ctxFn.defs.mutated[name] {
			return false
		}
		if rhs, ok := ctxFn.defs.single(name); ok {
			seen["l:"+name] = true
			defer delete(seen, "l:"+name)
			return a.exprDependsOnParam(ctxFn, rhs, depth+1, seen)
		}
		if seen["m:"+name] || a.module.mutated[name] {
			return false
		}
		if rhs, ok := a.module.single(name); ok {
			seen["m:"+name] = true
			defer delete(seen, "m:"+name)
			return a.exprDependsOnParam(ctxFn, rhs, depth+1, seen)
		}
		return false
	}
	for child := range children(n) {
		if a.exprDependsOnParam(ctxFn, child, depth+1, seen) {
			return true
		}
	}
	return false
}

func (a *tsContractAnalyzer) networkGuardRequirement(ctxFn *tsFnCtx, call *sitter.Node) (facts.ContractRequirement, bool) {
	args := tsCallArgs(call)
	if len(args) == 0 {
		return facts.ContractRequirement{}, false
	}
	urlArg := tsUnwrap(a.f, args[0])
	if urlArg == nil || urlArg.Kind() != "identifier" {
		return facts.ContractRequirement{}, false
	}
	urlName := a.f.text(urlArg)
	if !hasTSParam(ctxFn, urlName) {
		return facts.ContractRequirement{}, false
	}
	for cur, depth := call.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if isFunction(cur) || cur.Kind() == "class_declaration" {
			break
		}
		if cur.Kind() != "if_statement" {
			continue
		}
		consequence := cur.ChildByFieldName("consequence")
		if consequence == nil || call.StartByte() < consequence.StartByte() || call.EndByte() > consequence.EndByte() {
			continue
		}
		cond := cur.ChildByFieldName("condition")
		if name, ok := a.tsRemoteGuard(cond, ctxFn, 0); ok && name == urlName {
			return facts.ContractRequirement{Slot: facts.Slot{Position: ctxFn.params[urlName]}, LocalPath: true}, true
		}
	}
	return facts.ContractRequirement{}, false
}

func (a *tsContractAnalyzer) tsRemoteGuard(cond *sitter.Node, ctxFn *tsFnCtx, depth int) (string, bool) {
	if cond == nil || depth > tsContractMaxDepth {
		return "", false
	}
	cond = tsUnwrap(a.f, cond)
	if cond.Kind() == "binary_expression" {
		op := a.f.text(cond.ChildByFieldName("operator"))
		left := cond.ChildByFieldName("left")
		right := cond.ChildByFieldName("right")
		switch op {
		case "||":
			ln, lok := a.tsRemoteGuard(left, ctxFn, depth+1)
			rn, rok := a.tsRemoteGuard(right, ctxFn, depth+1)
			if lok && rok && ln == rn {
				return ln, true
			}
		case "&&":
			if ln, lok := a.tsRemoteGuard(left, ctxFn, depth+1); lok {
				return ln, true
			}
			if rn, rok := a.tsRemoteGuard(right, ctxFn, depth+1); rok {
				return rn, true
			}
		}
		return "", false
	}
	if cond.Kind() != "call_expression" {
		return "", false
	}
	fn := cond.ChildByFieldName("function")
	if kind(fn) != "member_expression" || a.f.text(fn.ChildByFieldName("property")) != "startsWith" {
		return "", false
	}
	obj := tsUnwrap(a.f, fn.ChildByFieldName("object"))
	if obj == nil || obj.Kind() != "identifier" || !hasTSParam(ctxFn, a.f.text(obj)) {
		return "", false
	}
	args := tsCallArgs(cond)
	if len(args) != 1 {
		return "", false
	}
	lit := a.f.literal(tsUnwrap(a.f, args[0]))
	if lit != nil && (*lit == "http://" || *lit == "https://") {
		return a.f.text(obj), true
	}
	return "", false
}

// --- small AST utilities -------------------------------------------------

func tsCallArgs(call *sitter.Node) []*sitter.Node {
	var out []*sitter.Node
	if call == nil {
		return out
	}
	args := call.ChildByFieldName("arguments")
	for arg := range children(args) {
		out = append(out, arg)
	}
	return out
}

func tsArrayElements(arr *sitter.Node) []*sitter.Node {
	var out []*sitter.Node
	for item := range children(arr) {
		out = append(out, item)
	}
	return out
}

func (a *tsContractAnalyzer) tsObjectProperty(obj *sitter.Node, name string) *sitter.Node {
	if obj == nil || obj.Kind() != "object" || name == "" {
		return nil
	}
	for field := range children(obj) {
		if field.Kind() != "pair" {
			continue
		}
		key := field.ChildByFieldName("key")
		var keyName string
		switch kind(key) {
		case "property_identifier", "private_property_identifier":
			keyName = a.f.text(key)
		case "string":
			if lit := a.f.literal(key); lit != nil {
				keyName = *lit
			}
		case "shorthand_property_identifier":
			keyName = a.f.text(key)
		}
		if keyName == name {
			return field.ChildByFieldName("value")
		}
	}
	return nil
}

func (a *tsContractAnalyzer) tsObjectBoolTrue(obj *sitter.Node, name string) bool {
	val := a.tsObjectProperty(obj, name)
	if val == nil {
		return false
	}
	return kind(tsUnwrap(a.f, val)) == "true"
}

func (a *tsContractAnalyzer) tsObjectStringIn(obj *sitter.Node, name string, pred func(string) bool) bool {
	val := a.tsObjectProperty(obj, name)
	if val == nil {
		return false
	}
	lit := a.f.literal(tsUnwrap(a.f, val))
	return lit != nil && pred(*lit)
}

func (f *sourceFile) contractProofFor(call *sitter.Node) (*tsContractProof, []facts.ContractRequirement) {
	if call == nil || f.contractProofs == nil {
		return nil, nil
	}
	proof := f.contractProofs[call.Id()]
	if proof == nil {
		return nil, nil
	}
	return proof, proof.requirements
}

func applyTSContractProofToHit(hit *opengrep.SinkMatch, proof *tsContractProof) {
	if proof == nil {
		return
	}
	hit.ContractReadOnlySafe = hit.ContractReadOnlySafe || proof.readOnlySafe
	hit.ContractNonDestructive = hit.ContractNonDestructive || proof.nonDestructive
	hit.ContractIdempotentInit = hit.ContractIdempotentInit || proof.idempotentInit
	hit.ContractUnreachableNetwork = hit.ContractUnreachableNetwork || proof.unreachableNetwork
}
