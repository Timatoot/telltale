package python

import (
	"context"
	"sort"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const contractMaxDepth = 32

type contractCallProof struct {
	readOnlySafe       bool
	nonDestructive     bool
	idempotentInit     bool
	unreachableNetwork bool
	requirements       []facts.ContractRequirement
}

type pyImportTables struct {
	modules map[string]string // local alias -> module path
	symbols map[string]string // local alias -> qualified module.symbol
}

type pyScopeDefs struct {
	defs    map[string][]*sitter.Node
	mutated map[string]bool
}

func newPyScopeDefs() *pyScopeDefs {
	return &pyScopeDefs{defs: make(map[string][]*sitter.Node), mutated: make(map[string]bool)}
}

func (s *pyScopeDefs) addDef(name string, rhs *sitter.Node) {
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

func (s *pyScopeDefs) markMutated(name string) {
	if name != "" {
		s.mutated[name] = true
	}
}

func (s *pyScopeDefs) single(name string) (*sitter.Node, bool) {
	if s == nil || name == "" || s.mutated[name] {
		return nil, false
	}
	defs := s.defs[name]
	if len(defs) != 1 || defs[0] == nil {
		return nil, false
	}
	return defs[0], true
}

type pyFnCtx struct {
	fn         *sitter.Node
	body       *sitter.Node
	params     map[string]int
	paramOrder []string
	defs       *pyScopeDefs
}

type pyContractAnalyzer struct {
	f       *sourceFile
	imports pyImportTables
	module  *pyScopeDefs
}

func (f *sourceFile) indexContractProvenance(ctx context.Context, root *sitter.Node) string {
	f.contractProofs = make(map[uintptr]*contractCallProof)
	f.contractCallArgs = make(map[uintptr][]facts.ContractArg)
	a := &pyContractAnalyzer{f: f}
	a.imports = pyImportTables{modules: make(map[string]string), symbols: make(map[string]string)}
	a.collectImports(ctx, root, 0)
	a.module = newPyScopeDefs()
	a.collectModuleDefs(ctx, root, 0)
	a.collectFunctions(ctx, root, 0)
	if ctx.Err() != nil {
		return "timeout"
	}
	return ""
}

func (a *pyContractAnalyzer) collectImports(ctx context.Context, n *sitter.Node, depth int) {
	if n == nil || depth > contractMaxDepth || ctx.Err() != nil {
		return
	}
	switch n.Kind() {
	case "import_statement":
		for child := range children(n) {
			switch child.Kind() {
			case "dotted_name":
				name := a.f.text(child)
				local := name
				if dot := strings.IndexByte(name, '.'); dot > 0 {
					local = name[:dot]
				}
				if local != "" {
					a.imports.modules[local] = local
				}
			case "aliased_import":
				name := a.f.text(child.ChildByFieldName("name"))
				alias := a.f.text(child.ChildByFieldName("alias"))
				if alias != "" && name != "" {
					a.imports.modules[alias] = name
				}
			}
		}
	case "import_from_statement":
		module := a.f.text(n.ChildByFieldName("module_name"))
		if module != "" {
			for child := range children(n) {
				if child.StartByte() == n.ChildByFieldName("module_name").StartByte() {
					continue
				}
				switch child.Kind() {
				case "dotted_name":
					name := a.f.text(child)
					a.imports.symbols[name] = module + "." + name
				case "aliased_import":
					name := a.f.text(child.ChildByFieldName("name"))
					alias := a.f.text(child.ChildByFieldName("alias"))
					if alias != "" && name != "" {
						a.imports.symbols[alias] = module + "." + name
					}
				}
			}
		}
	}
	for child := range children(n) {
		a.collectImports(ctx, child, depth+1)
	}
}

func (a *pyContractAnalyzer) collectModuleDefs(ctx context.Context, root *sitter.Node, depth int) {
	if root == nil || ctx.Err() != nil {
		return
	}
	var walk func(*sitter.Node, int)
	walk = func(n *sitter.Node, d int) {
		if n == nil || d > contractMaxDepth || ctx.Err() != nil {
			return
		}
		switch n.Kind() {
		case "function_definition", "lambda", "class_definition":
			return
		case "assignment":
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			a.recordPyTargetDefs(a.module, left, right)
		case "augmented_assignment":
			a.markPyTargets(a.module, n.ChildByFieldName("left"))
		case "delete_statement":
			for child := range children(n) {
				a.markPyTargets(a.module, child)
			}
		case "for_statement":
			a.markPyTargets(a.module, n.ChildByFieldName("left"))
		}
		for child := range children(n) {
			walk(child, d+1)
		}
	}
	for child := range children(root) {
		walk(child, depth+1)
	}
}

func (a *pyContractAnalyzer) recordPyTargetDefs(scope *pyScopeDefs, left, right *sitter.Node) {
	if left == nil {
		return
	}
	if left.Kind() == "identifier" {
		scope.addDef(a.f.text(left), right)
		return
	}
	a.markPyTargets(scope, left)
}

func (a *pyContractAnalyzer) markPyTargets(scope *pyScopeDefs, n *sitter.Node) {
	if n == nil {
		return
	}
	if n.Kind() == "identifier" {
		scope.markMutated(a.f.text(n))
		return
	}
	for child := range children(n) {
		a.markPyTargets(scope, child)
	}
}

func (a *pyContractAnalyzer) collectFunctions(ctx context.Context, n *sitter.Node, depth int) {
	if n == nil || depth > maxDepth || ctx.Err() != nil {
		return
	}
	if n.Kind() == "function_definition" {
		a.analyzeFunction(ctx, n)
	}
	for child := range children(n) {
		a.collectFunctions(ctx, child, depth+1)
	}
}

func (a *pyContractAnalyzer) analyzeFunction(ctx context.Context, fn *sitter.Node) {
	body := fn.ChildByFieldName("body")
	if body == nil {
		return
	}
	ctxFn := &pyFnCtx{fn: fn, body: body, params: make(map[string]int), defs: newPyScopeDefs()}
	if params := fn.ChildByFieldName("parameters"); params != nil {
		pos := 0
		for param := range children(params) {
			nameNode := parameterName(param)
			if nameNode == nil {
				continue
			}
			pos++
			name := a.f.text(nameNode)
			ctxFn.params[name] = pos
			ctxFn.paramOrder = append(ctxFn.paramOrder, name)
		}
	}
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
		proof := &contractCallProof{}
		callee := a.resolveCallee(call.ChildByFieldName("function"))
		method, receiver := a.callMethodReceiver(call)
		hits := a.f.callSinks[call.Id()]

		// Argument proofs for a one-hop helper edge.
		if args := a.classifyCallArgs(ctxFn, call); len(args) > 0 {
			a.f.contractCallArgs[call.Id()] = args
		}

		// 1. Owned ephemeral mkdtemp scratch. Every target of the FS call must
		// resolve to a temp root, and read-only safety additionally requires
		// each root to be cleaned up in an unconditional finally enclosing call.
		if a.hasFSContractHit(hits) {
			if roots, ok := a.tempTargetRoots(ctxFn, a.fsCallTargets(callee, method, call)); ok {
				proof.nonDestructive = true
				if a.rootsCleanedInEnclosingTry(roots, rootCleanup, call) {
					proof.readOnlySafe = true
				}
			}
		}

		// 3. Idempotent directory initialization and chmod on the exact same
		// local variable initialized earlier in this function.
		if a.hasFSWriteHit(hits) {
			if target, ok := a.idempotentMkdirTarget(call, callee, method, receiver); ok {
				if !a.exprDependsOnParam(ctxFn, target, 0, make(map[string]bool)) {
					proof.idempotentInit = true
					proof.nonDestructive = true
					if name := a.localVarIdent(ctxFn, target); name != "" {
						initVars[name] = append(initVars[name], call.StartByte())
					}
				}
			}
			if targetName, chmodCall := a.chmodVarName(call, callee, method, receiver); chmodCall && targetName != "" {
				if !ctxFn.defs.mutated[targetName] && !hasPyParam(ctxFn, targetName) {
					for _, pos := range initVars[targetName] {
						if pos < call.StartByte() {
							proof.idempotentInit = true
							proof.nonDestructive = true
							break
						}
					}
				}
			}
		}

		// 2. Exclusive-create partial cleanup in except and content-addressed
		// atomic rename.
		if a.hasFSDeleteHit(hits) && a.deleteInExcept(call) {
			if name := a.deleteTargetVar(call, callee, method, receiver); name != "" && !nonExclusive[name] {
				if a.isLocalPathVar(ctxFn, name) && len(exclusiveCreates[name]) > 0 {
					if a.createBeforeExcept(exclusiveCreates[name], call) {
						proof.nonDestructive = true
					}
				}
			}
		}
		if a.hasFSOverwriteHit(hits) {
			if src, dst, ok := a.renameArgs(callee, method, receiver, call); ok {
				srcName := a.pathVarName(src)
				if srcName != "" && !nonExclusive[srcName] && len(exclusiveCreates[srcName]) > 0 && a.isLocalPathVar(ctxFn, srcName) {
					if dstName := a.pathVarName(dst); dstName != "" && !ctxFn.defs.mutated[dstName] && contentAddressedVars[dstName] {
						proof.nonDestructive = true
					}
				}
			}
		}

		// 4. Read-only subprocess probes and helper argument requirements.
		a.analyzeSubprocessCall(ctxFn, call, callee, proof)

		// 5. Unreachable http(s)-guarded helper network branch.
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

func (a *pyContractAnalyzer) collectFunctionDefs(ctx context.Context, n *sitter.Node, scope *pyScopeDefs, depth int) {
	if n == nil || depth > maxDepth || ctx.Err() != nil {
		return
	}
	if depth > 0 {
		switch n.Kind() {
		case "function_definition", "lambda", "class_definition":
			return
		}
	}
	switch n.Kind() {
	case "assignment":
		a.recordPyTargetDefs(scope, n.ChildByFieldName("left"), n.ChildByFieldName("right"))
	case "augmented_assignment":
		a.markPyTargets(scope, n.ChildByFieldName("left"))
	case "delete_statement":
		for child := range children(n) {
			a.markPyTargets(scope, child)
		}
	case "for_statement":
		a.markPyTargets(scope, n.ChildByFieldName("left"))
	case "as_pattern":
		if n.Parent() != nil && n.Parent().Kind() == "with_item" {
			target := n.ChildByFieldName("alias")
			if target != nil && target.Kind() == "as_pattern_target" {
				target = firstChild(target)
			}
			a.markPyTargets(scope, target)
		}
	case "named_expression":
		a.markPyTargets(scope, n.ChildByFieldName("name"))
	}
	for child := range children(n) {
		a.collectFunctionDefs(ctx, child, scope, depth+1)
	}
}

func (a *pyContractAnalyzer) collectFunctionCalls(ctx context.Context, n *sitter.Node, calls *[]*sitter.Node, depth int) {
	if n == nil || depth > maxDepth || ctx.Err() != nil {
		return
	}
	if depth > 0 {
		switch n.Kind() {
		case "function_definition", "lambda", "class_definition":
			return
		}
	}
	if n.Kind() == "call" {
		*calls = append(*calls, n)
	}
	for child := range children(n) {
		a.collectFunctionCalls(ctx, child, calls, depth+1)
	}
}

func (a *pyContractAnalyzer) collectFinallyCleanup(ctxFn *pyFnCtx, n *sitter.Node, roots map[string][]*sitter.Node, depth int) {
	if n == nil || depth > maxDepth {
		return
	}
	if depth > 0 {
		switch n.Kind() {
		case "function_definition", "lambda", "class_definition":
			return
		}
	}
	if n.Kind() == "finally_clause" {
		tryNode := n.Parent()
		if tryNode != nil && tryNode.Kind() == "try_statement" && a.unconditionalCleanupTry(ctxFn, tryNode) {
			for child := range children(n) {
				if child.Kind() == "block" {
					for stmt := range children(child) {
						if stmt.Kind() != "expression_statement" {
							continue
						}
						call := firstChild(stmt)
						if call == nil || call.Kind() != "call" {
							continue
						}
						if a.resolveCallee(call.ChildByFieldName("function")) != "shutil.rmtree" {
							continue
						}
						args := call.ChildByFieldName("arguments")
						arg := firstPositionalArg(args)
						if arg == nil || arg.Kind() != "identifier" {
							continue
						}
						name := a.f.text(arg)
						if _, ok := ctxFn.defs.single(name); ok {
							if _, isRoot := a.directTempRoot(ctxFn, name); isRoot {
								roots[name] = appendTryNode(roots[name], tryNode)
							}
						}
					}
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

func (a *pyContractAnalyzer) unconditionalCleanupTry(ctxFn *pyFnCtx, tryNode *sitter.Node) bool {
	for cur, depth := tryNode.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if ctxFn != nil && ctxFn.fn != nil && cur.Id() == ctxFn.fn.Id() {
			break
		}
		switch cur.Kind() {
		case "if_statement", "for_statement", "while_statement", "conditional_expression",
			"function_definition", "lambda", "class_definition":
			return false
		}
	}
	return true
}

func (a *pyContractAnalyzer) tempTargetRoots(ctxFn *pyFnCtx, targets []*sitter.Node) ([]string, bool) {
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

func (a *pyContractAnalyzer) rootsCleanedInEnclosingTry(roots []string, cleanup map[string][]*sitter.Node, call *sitter.Node) bool {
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

func (a *pyContractAnalyzer) directTempRoot(ctxFn *pyFnCtx, name string) (string, bool) {
	if hasPyParam(ctxFn, name) || ctxFn.defs.mutated[name] {
		return "", false
	}
	rhs, ok := ctxFn.defs.single(name)
	if !ok {
		return "", false
	}
	if a.isMkdtempCall(pyUnwrap(a.f, rhs)) {
		return name, true
	}
	return "", false
}

func (a *pyContractAnalyzer) resolveCallee(n *sitter.Node) string {
	if n == nil {
		return ""
	}
	n = pyUnwrap(a.f, n)
	switch n.Kind() {
	case "identifier":
		name := a.f.text(n)
		if q := a.imports.symbols[name]; q != "" {
			return q
		}
		if q := a.imports.modules[name]; q != "" {
			return q
		}
		return name
	case "attribute":
		base := a.resolveCallee(n.ChildByFieldName("object"))
		attr := a.f.text(n.ChildByFieldName("attribute"))
		if base != "" && attr != "" {
			return base + "." + attr
		}
	}
	return ""
}

func (a *pyContractAnalyzer) callMethodReceiver(call *sitter.Node) (string, *sitter.Node) {
	fn := call.ChildByFieldName("function")
	if fn == nil || fn.Kind() != "attribute" {
		return "", nil
	}
	receiver := fn.ChildByFieldName("object")
	if receiver == nil {
		return "", nil
	}
	if receiver.Kind() == "identifier" {
		name := a.f.text(receiver)
		if a.imports.modules[name] != "" || a.imports.symbols[name] != "" {
			return "", nil
		}
	}
	return a.f.text(fn.ChildByFieldName("attribute")), receiver
}

func pyUnwrap(f *sourceFile, n *sitter.Node) *sitter.Node {
	for depth := 0; n != nil && depth < contractMaxDepth; depth++ {
		switch n.Kind() {
		case "parenthesized_expression", "await":
			n = firstChild(n)
		default:
			return n
		}
	}
	return n
}

func (a *pyContractAnalyzer) isMkdtempCall(n *sitter.Node) bool {
	if n == nil || n.Kind() != "call" {
		return false
	}
	return a.resolveCallee(n.ChildByFieldName("function")) == "tempfile.mkdtemp"
}

func hasPyParam(ctxFn *pyFnCtx, name string) bool {
	_, ok := ctxFn.params[name]
	return ok
}

func (a *pyContractAnalyzer) localVarIdent(ctxFn *pyFnCtx, n *sitter.Node) string {
	n = pyUnwrap(a.f, n)
	if n == nil {
		return ""
	}
	switch n.Kind() {
	case "identifier":
		name := a.f.text(n)
		if hasPyParam(ctxFn, name) || ctxFn.defs.mutated[name] {
			return ""
		}
		if _, ok := ctxFn.defs.single(name); ok {
			return name
		}
	case "call":
		if a.resolveCallee(n.ChildByFieldName("function")) == "pathlib.Path" {
			args := n.ChildByFieldName("arguments")
			if arg := firstPositionalArg(args); arg != nil {
				return a.localVarIdent(ctxFn, arg)
			}
		}
	}
	return ""
}

func (a *pyContractAnalyzer) tempRootOfExpr(ctxFn *pyFnCtx, n *sitter.Node, depth int, seen map[string]bool) (string, bool) {
	if n == nil || depth > contractMaxDepth {
		return "", false
	}
	n = pyUnwrap(a.f, n)
	switch n.Kind() {
	case "identifier":
		name := a.f.text(n)
		if hasPyParam(ctxFn, name) || ctxFn.defs.mutated[name] || seen["l:"+name] {
			return "", false
		}
		seen["l:"+name] = true
		defer delete(seen, "l:"+name)
		rhs, ok := ctxFn.defs.single(name)
		if !ok {
			return "", false
		}
		if a.isMkdtempCall(pyUnwrap(a.f, rhs)) {
			return name, true
		}
		return a.tempRootOfExpr(ctxFn, rhs, depth+1, seen)
	case "call":
		callee := a.resolveCallee(n.ChildByFieldName("function"))
		if callee == "os.path.join" {
			args := callArgNodes(n)
			if len(args) < 2 {
				return "", false
			}
			for _, arg := range args {
				if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
					return "", false
				}
			}
			base, ok := a.tempRootOfExpr(ctxFn, args[0], depth+1, seen)
			if !ok {
				return "", false
			}
			for _, arg := range args[1:] {
				lit := a.f.literal(arg)
				if lit == nil || !facts.ContractSafeTempSegment(*lit) {
					return "", false
				}
			}
			return base, true
		}
		if callee == "pathlib.Path" {
			args := callArgNodes(n)
			if len(args) != 1 || args[0].Kind() == "keyword_argument" {
				return "", false
			}
			return a.tempRootOfExpr(ctxFn, args[0], depth+1, seen)
		}
	case "binary_operator":
		op := a.f.text(n.ChildByFieldName("operator"))
		if op != "/" {
			return "", false
		}
		right := n.ChildByFieldName("right")
		lit := a.f.literal(right)
		if lit == nil || !facts.ContractSafeTempSegment(*lit) {
			return "", false
		}
		return a.tempRootOfExpr(ctxFn, n.ChildByFieldName("left"), depth+1, seen)
	}
	return "", false
}

func (a *pyContractAnalyzer) hasFSContractHit(hits []indexedSink) bool {
	for _, h := range hits {
		switch h.match.RuleID {
		case "fs-write", "fs-delete", "fs-overwrite":
			return true
		}
	}
	return false
}

func (a *pyContractAnalyzer) hasFSWriteHit(hits []indexedSink) bool {
	for _, h := range hits {
		if h.match.RuleID == "fs-write" {
			return true
		}
	}
	return false
}

func (a *pyContractAnalyzer) hasFSDeleteHit(hits []indexedSink) bool {
	for _, h := range hits {
		if h.match.RuleID == "fs-delete" {
			return true
		}
	}
	return false
}

func (a *pyContractAnalyzer) hasFSOverwriteHit(hits []indexedSink) bool {
	for _, h := range hits {
		if h.match.RuleID == "fs-overwrite" {
			return true
		}
	}
	return false
}

func (a *pyContractAnalyzer) hasNetworkHit(hits []indexedSink) bool {
	for _, h := range hits {
		if h.match.RuleID == "network" {
			return true
		}
	}
	return false
}

func (a *pyContractAnalyzer) fsCallTargets(callee, method string, call *sitter.Node) []*sitter.Node {
	args := call.ChildByFieldName("arguments")
	for arg := range children(args) {
		if arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
			return nil
		}
	}
	var targets []*sitter.Node
	multiTarget := func() []*sitter.Node {
		positionals := positionalArgNodes(args)
		var out []*sitter.Node
		for i := 0; i < len(positionals) && i < 2; i++ {
			out = append(out, positionals[i])
		}
		return out
	}
	switch callee {
	case "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move",
		"os.rename", "os.replace":
		targets = multiTarget()
	case "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree", "os.mkdir", "os.makedirs",
		"os.chmod", "os.open", "open", "io.open":
		if arg := firstPositionalArg(args); arg != nil {
			targets = append(targets, arg)
		}
	default:
		if method == "rename" || method == "replace" {
			fn := call.ChildByFieldName("function")
			if fn != nil && fn.Kind() == "attribute" {
				if receiver := fn.ChildByFieldName("object"); receiver != nil {
					targets = append(targets, receiver)
				}
			}
			positionals := positionalArgNodes(args)
			if len(positionals) > 0 {
				targets = append(targets, positionals[0])
			}
		} else if method != "" {
			fn := call.ChildByFieldName("function")
			if fn != nil && fn.Kind() == "attribute" {
				if receiver := fn.ChildByFieldName("object"); receiver != nil {
					targets = append(targets, receiver)
				}
			}
			_ = callee
		}
	}
	return targets
}

func (a *pyContractAnalyzer) idempotentMkdirTarget(call *sitter.Node, callee, method string, receiver *sitter.Node) (*sitter.Node, bool) {
	existOK := pyKeywordValue(a.f, call.ChildByFieldName("arguments"), "exist_ok")
	if existOK == nil || !isPyTrue(existOK) {
		return nil, false
	}
	if callee == "os.makedirs" {
		return firstPositionalArg(call.ChildByFieldName("arguments")), true
	}
	if method == "mkdir" && receiver != nil && receiver.Kind() != "attribute" {
		return receiver, true
	}
	return nil, false
}

func (a *pyContractAnalyzer) chmodVarName(call *sitter.Node, callee, method string, receiver *sitter.Node) (string, bool) {
	var target *sitter.Node
	switch {
	case callee == "os.chmod":
		target = firstPositionalArg(call.ChildByFieldName("arguments"))
	case method == "chmod":
		target = receiver
	default:
		return "", false
	}
	if target == nil {
		return "", false
	}
	target = pyUnwrap(a.f, target)
	if target.Kind() != "identifier" {
		return "", false
	}
	return a.f.text(target), true
}

func (a *pyContractAnalyzer) deleteInExcept(call *sitter.Node) bool {
	for cur, depth := call.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if cur.Kind() == "function_definition" || cur.Kind() == "lambda" || cur.Kind() == "class_definition" {
			return false
		}
		if cur.Kind() == "except_clause" {
			return true
		}
	}
	return false
}

func (a *pyContractAnalyzer) deleteTargetVar(call *sitter.Node, callee, method string, receiver *sitter.Node) string {
	var target *sitter.Node
	switch callee {
	case "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree":
		target = firstPositionalArg(call.ChildByFieldName("arguments"))
	}
	if target == nil && method == "unlink" {
		target = receiver
	}
	return a.pathVarName(target)
}

func (a *pyContractAnalyzer) pathVarName(n *sitter.Node) string {
	n = pyUnwrap(a.f, n)
	if n == nil {
		return ""
	}
	switch n.Kind() {
	case "identifier":
		return a.f.text(n)
	case "call":
		if a.resolveCallee(n.ChildByFieldName("function")) == "pathlib.Path" {
			return a.pathVarName(firstPositionalArg(n.ChildByFieldName("arguments")))
		}
	}
	return ""
}

func (a *pyContractAnalyzer) isLocalPathVar(ctxFn *pyFnCtx, name string) bool {
	if name == "" || hasPyParam(ctxFn, name) || ctxFn.defs.mutated[name] {
		return false
	}
	_, ok := ctxFn.defs.single(name)
	return ok
}

func (a *pyContractAnalyzer) createBeforeExcept(creates []uint, deleteCall *sitter.Node) bool {
	exceptClause := (*sitter.Node)(nil)
	for cur, depth := deleteCall.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if cur.Kind() == "function_definition" || cur.Kind() == "lambda" {
			break
		}
		if cur.Kind() == "except_clause" {
			exceptClause = cur
			break
		}
	}
	if exceptClause == nil {
		return false
	}
	tryNode := exceptClause.Parent()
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

func (a *pyContractAnalyzer) createAtTryStart(pos uint, tryNode, tryBody *sitter.Node) bool {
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
	return firstChild(tryBody) != nil && firstChild(tryBody).Id() == stmt.Id()
}

func (a *pyContractAnalyzer) findExclusiveCreates(ctxFn *pyFnCtx, calls []*sitter.Node) (map[string][]uint, map[string]bool) {
	creates := make(map[string][]uint)
	nonExclusive := make(map[string]bool)
	for _, call := range calls {
		hits := a.f.callSinks[call.Id()]
		callee := a.resolveCallee(call.ChildByFieldName("function"))
		method, receiver := a.callMethodReceiver(call)
		name, mode, ok := a.exclusiveOpen(call, callee, method, receiver)
		if ok {
			if !hasPyParam(ctxFn, name) && !ctxFn.defs.mutated[name] {
				if _, local := ctxFn.defs.single(name); local {
					if pyExclusiveMode(mode) {
						creates[name] = append(creates[name], call.StartByte())
					} else {
						nonExclusive[name] = true
					}
				}
			}
			continue
		}
		if a.hasFSWriteHit(hits) || a.hasFSOverwriteHit(hits) {
			for _, target := range a.fsCallTargets(callee, method, call) {
				if name := a.pathVarName(target); name != "" {
					if callee == "os.rename" || callee == "os.replace" || method == "rename" || method == "replace" {
						continue
					}
					nonExclusive[name] = true
				}
			}
		}
	}
	return creates, nonExclusive
}

func (a *pyContractAnalyzer) exclusiveOpen(call *sitter.Node, callee, method string, receiver *sitter.Node) (string, string, bool) {
	args := call.ChildByFieldName("arguments")
	switch {
	case callee == "open" || callee == "io.open":
		pathArg := firstPositionalArg(args)
		modeNode := pyKeywordValue(a.f, args, "mode")
		positionals := positionalArgNodes(args)
		if modeNode == nil && len(positionals) >= 2 {
			modeNode = positionals[1]
		}
		if pathArg == nil || modeNode == nil {
			return "", "", false
		}
		lit := a.f.literal(modeNode)
		if lit == nil {
			return "", "", false
		}
		name := a.pathVarName(pathArg)
		return name, *lit, name != ""
	case method == "open" && receiver != nil:
		modeNode := pyKeywordValue(a.f, args, "mode")
		if modeNode == nil {
			modeNode = firstPositionalArg(args)
		}
		if modeNode == nil {
			return "", "", false
		}
		lit := a.f.literal(modeNode)
		if lit == nil {
			return "", "", false
		}
		name := a.pathVarName(receiver)
		return name, *lit, name != ""
	}
	return "", "", false
}

func pyExclusiveMode(mode string) bool {
	switch mode {
	case "x", "xb", "xt", "x+", "xb+", "x+b", "xt+", "x+t":
		return true
	}
	return false
}

func (a *pyContractAnalyzer) findDigestVars(ctxFn *pyFnCtx) map[string]bool {
	out := make(map[string]bool)
	for name := range ctxFn.defs.defs {
		if ctxFn.defs.mutated[name] || hasPyParam(ctxFn, name) {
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

func (a *pyContractAnalyzer) isHashHexdigestExpr(n *sitter.Node, depth int) bool {
	if n == nil || depth > contractMaxDepth {
		return false
	}
	n = pyUnwrap(a.f, n)
	if n.Kind() != "call" {
		return false
	}
	fn := n.ChildByFieldName("function")
	if fn == nil || fn.Kind() != "attribute" || a.f.text(fn.ChildByFieldName("attribute")) != "hexdigest" {
		return false
	}
	obj := pyUnwrap(a.f, fn.ChildByFieldName("object"))
	if obj == nil || obj.Kind() != "call" {
		return false
	}
	base := a.resolveCallee(obj.ChildByFieldName("function"))
	return strings.HasPrefix(base, "hashlib.")
}

func (a *pyContractAnalyzer) findContentAddressedVars(ctxFn *pyFnCtx, digestVars map[string]bool) map[string]bool {
	out := make(map[string]bool)
	for name := range ctxFn.defs.defs {
		if ctxFn.defs.mutated[name] || hasPyParam(ctxFn, name) {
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

func (a *pyContractAnalyzer) isContentAddressedExpr(ctxFn *pyFnCtx, n *sitter.Node, digestVars map[string]bool, depth int) bool {
	if n == nil || depth > contractMaxDepth {
		return false
	}
	n = pyUnwrap(a.f, n)
	switch n.Kind() {
	case "call":
		if a.resolveCallee(n.ChildByFieldName("function")) != "os.path.join" {
			return false
		}
		args := positionalArgNodes(n.ChildByFieldName("arguments"))
		if len(args) < 2 || len(args) != len(callArgNodes(n)) {
			return false
		}
		if a.exprDependsOnParam(ctxFn, args[0], 0, make(map[string]bool)) {
			return false
		}
		hasDigest := false
		for _, arg := range args[1:] {
			if id := pyUnwrap(a.f, arg); id != nil && id.Kind() == "identifier" {
				name := a.f.text(id)
				if digestVars[name] && !ctxFn.defs.mutated[name] && !hasPyParam(ctxFn, name) {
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
	case "binary_operator":
		if a.f.text(n.ChildByFieldName("operator")) != "/" {
			return false
		}
		if a.exprDependsOnParam(ctxFn, n.ChildByFieldName("left"), 0, make(map[string]bool)) {
			return false
		}
		right := pyUnwrap(a.f, n.ChildByFieldName("right"))
		if right != nil && right.Kind() == "identifier" {
			name := a.f.text(right)
			return digestVars[name] && !ctxFn.defs.mutated[name] && !hasPyParam(ctxFn, name)
		}
	}
	return false
}

func (a *pyContractAnalyzer) renameArgs(callee, method string, receiver *sitter.Node, call *sitter.Node) (*sitter.Node, *sitter.Node, bool) {
	args := call.ChildByFieldName("arguments")
	positionals := positionalArgNodes(args)
	switch callee {
	case "os.rename", "os.replace":
		if len(positionals) < 2 {
			return nil, nil, false
		}
		return positionals[0], positionals[1], true
	}
	switch method {
	case "rename", "replace":
		if receiver == nil || len(positionals) < 1 {
			return nil, nil, false
		}
		return receiver, positionals[0], true
	}
	return nil, nil, false
}

func (a *pyContractAnalyzer) analyzeSubprocessCall(ctxFn *pyFnCtx, call *sitter.Node, callee string, proof *contractCallProof) {
	switch callee {
	case "asyncio.create_subprocess_exec":
		if a.shellKeywordRejected(call) {
			return
		}
		var elems []facts.ContractArgvElement
		for _, arg := range callArgNodes(call) {
			if arg.Kind() == "keyword_argument" {
				continue
			}
			if arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
				return
			}
			elems = append(elems, a.argvElement(ctxFn, arg))
		}
		if facts.ContractArgvReadOnly(elems) {
			proof.readOnlySafe = true
			proof.nonDestructive = true
		}
		return
	case "subprocess.run", "subprocess.Popen", "subprocess.check_output":
	default:
		return
	}
	if a.shellKeywordRejected(call) {
		return
	}
	args := call.ChildByFieldName("arguments")
	argv := firstPositionalArg(args)
	if argv == nil {
		argv = pyKeywordValue(a.f, args, "args")
	}
	if argv == nil {
		return
	}
	argv = pyUnwrap(a.f, argv)
	// A helper forwarding its formal parameter as the whole argv list needs a
	// one-hop caller proof.
	if argv.Kind() == "identifier" {
		name := a.f.text(argv)
		if pos, ok := ctxFn.params[name]; ok {
			proof.requirements = append(proof.requirements, facts.ContractRequirement{
				Slot: facts.Slot{Position: pos}, ReadOnlyArgv: true,
			})
			return
		}
	}
	list := argv
	if list.Kind() == "identifier" {
		if rhs, ok := ctxFn.defs.single(a.f.text(list)); ok {
			list = pyUnwrap(a.f, rhs)
		}
	}
	if list.Kind() != "list" && list.Kind() != "tuple" {
		return
	}
	items := listElements(list)
	for _, item := range items {
		if item.Kind() == "list_splat" || item.Kind() == "dictionary_splat" {
			return
		}
	}
	// AppleScript helper shape: ['osascript', '-e', <formal param>].
	if len(items) == 3 {
		s0 := a.f.literal(items[0])
		s1 := a.f.literal(items[1])
		arg2 := pyUnwrap(a.f, items[2])
		if s0 != nil && *s0 == "osascript" && s1 != nil && *s1 == "-e" && arg2 != nil && arg2.Kind() == "identifier" {
			if pos, ok := ctxFn.params[a.f.text(arg2)]; ok {
				proof.requirements = append(proof.requirements, facts.ContractRequirement{
					Slot: facts.Slot{Position: pos}, ReadOnlyOsascript: true,
				})
				return
			}
		}
	}
	var elems []facts.ContractArgvElement
	for _, item := range items {
		elems = append(elems, a.argvElement(ctxFn, item))
	}
	if facts.ContractArgvReadOnly(elems) {
		proof.readOnlySafe = true
		proof.nonDestructive = true
	}
}

func (a *pyContractAnalyzer) shellKeywordRejected(call *sitter.Node) bool {
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return false
	}
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" {
			continue
		}
		if a.f.text(arg.ChildByFieldName("name")) != "shell" {
			continue
		}
		val := pyUnwrap(a.f, arg.ChildByFieldName("value"))
		if val == nil {
			return true
		}
		if val.Kind() == "false" {
			return false
		}
		if val.Kind() == "integer" && a.f.text(val) == "0" {
			return false
		}
		return true
	}
	return false
}

func (a *pyContractAnalyzer) argvElement(ctxFn *pyFnCtx, n *sitter.Node) facts.ContractArgvElement {
	n = pyUnwrap(a.f, n)
	if n == nil {
		return facts.ContractArgvElement{}
	}
	if lit := a.f.literal(n); lit != nil {
		return facts.ContractArgvElement{Literal: *lit, IsLiteral: true}
	}
	if n.Kind() == "identifier" {
		if rhs, ok := ctxFn.defs.single(a.f.text(n)); ok {
			if lit := a.f.literal(pyUnwrap(a.f, rhs)); lit != nil {
				return facts.ContractArgvElement{Literal: *lit, IsLiteral: true}
			}
		}
	}
	return facts.ContractArgvElement{}
}

func (a *pyContractAnalyzer) classifyCallArgs(ctxFn *pyFnCtx, call *sitter.Node) []facts.ContractArg {
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return nil
	}
	var out []facts.ContractArg
	pos := 0
	for arg := range children(args) {
		kind := arg.Kind()
		if kind == "list_splat" || kind == "dictionary_splat" {
			continue
		}
		keyword := ""
		expr := arg
		if kind == "keyword_argument" {
			keyword = a.f.text(arg.ChildByFieldName("name"))
			expr = arg.ChildByFieldName("value")
		} else {
			pos++
		}
		proof := facts.ContractArg{Position: pos, Keyword: keyword}
		if a.isReadOnlyArgvExpr(ctxFn, expr) {
			proof.ReadOnlyArgv = true
		}
		if lit := a.f.literal(pyUnwrap(a.f, expr)); lit != nil && facts.ContractAppleScriptReadOnly(*lit) {
			proof.ReadOnlyOsascript = true
		}
		if a.exprIsLocalPath(ctxFn, expr, 0, make(map[string]bool)) {
			proof.LocalPath = true
		}
		if proof.ReadOnlyArgv || proof.ReadOnlyOsascript || proof.LocalPath {
			out = append(out, proof)
		}
	}
	return out
}

func (a *pyContractAnalyzer) isReadOnlyArgvExpr(ctxFn *pyFnCtx, expr *sitter.Node) bool {
	expr = pyUnwrap(a.f, expr)
	if expr == nil {
		return false
	}
	if expr.Kind() == "identifier" {
		rhs, ok := ctxFn.defs.single(a.f.text(expr))
		if !ok {
			return false
		}
		expr = pyUnwrap(a.f, rhs)
	}
	if expr.Kind() != "list" && expr.Kind() != "tuple" {
		return false
	}
	var elems []facts.ContractArgvElement
	for _, item := range listElements(expr) {
		if item.Kind() == "list_splat" || item.Kind() == "dictionary_splat" {
			return false
		}
		elems = append(elems, a.argvElement(ctxFn, item))
	}
	return facts.ContractArgvReadOnly(elems)
}

func (a *pyContractAnalyzer) exprIsLocalPath(ctxFn *pyFnCtx, expr *sitter.Node, depth int, seen map[string]bool) bool {
	if expr == nil || depth > contractMaxDepth {
		return false
	}
	expr = pyUnwrap(a.f, expr)
	switch expr.Kind() {
	case "string":
		lit := a.f.literal(expr)
		return lit != nil && facts.ContractStringLocalPath(*lit)
	case "identifier":
		name := a.f.text(expr)
		if hasPyParam(ctxFn, name) {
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
	case "call":
		callee := a.resolveCallee(expr.ChildByFieldName("function"))
		switch callee {
		case "str":
			args := positionalArgNodes(expr.ChildByFieldName("arguments"))
			if len(args) == 1 && len(callArgNodes(expr)) == 1 {
				return a.exprIsLocalPath(ctxFn, args[0], depth+1, seen)
			}
		case "pathlib.Path":
			return true
		case "os.path.join":
			args := callArgNodes(expr)
			if len(args) < 2 {
				return false
			}
			for _, arg := range args {
				if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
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
		}
	case "binary_operator":
		if a.f.text(expr.ChildByFieldName("operator")) != "/" {
			return false
		}
		if !a.exprIsLocalPathBase(ctxFn, expr.ChildByFieldName("left"), depth+1, seen) {
			return false
		}
		return a.isLocalPathComponent(ctxFn, expr.ChildByFieldName("right"), depth+1, seen)
	}
	return false
}

func (a *pyContractAnalyzer) exprIsLocalPathBase(ctxFn *pyFnCtx, expr *sitter.Node, depth int, seen map[string]bool) bool {
	if expr == nil || depth > contractMaxDepth {
		return false
	}
	expr = pyUnwrap(a.f, expr)
	switch expr.Kind() {
	case "string":
		lit := a.f.literal(expr)
		return lit != nil && facts.ContractStringLocalPath(*lit)
	case "identifier":
		name := a.f.text(expr)
		if hasPyParam(ctxFn, name) {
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
	case "call":
		callee := a.resolveCallee(expr.ChildByFieldName("function"))
		if callee == "pathlib.Path" {
			return true
		}
		return false
	case "binary_operator":
		if a.f.text(expr.ChildByFieldName("operator")) == "/" {
			return a.exprIsLocalPath(ctxFn, expr, depth+1, seen)
		}
	}
	return a.exprIsLocalPath(ctxFn, expr, depth+1, seen)
}

func (a *pyContractAnalyzer) isLocalPathComponent(ctxFn *pyFnCtx, expr *sitter.Node, depth int, seen map[string]bool) bool {
	if expr == nil || depth > contractMaxDepth {
		return false
	}
	expr = pyUnwrap(a.f, expr)
	switch expr.Kind() {
	case "string":
		lit := a.f.literal(expr)
		return lit != nil && facts.ContractStringLocalPath(*lit)
	case "attribute":
		if a.f.text(expr.ChildByFieldName("attribute")) != "name" {
			return false
		}
		obj := pyUnwrap(a.f, expr.ChildByFieldName("object"))
		return obj != nil && obj.Kind() == "call" && a.resolveCallee(obj.ChildByFieldName("function")) == "pathlib.Path"
	case "call":
		return a.resolveCallee(expr.ChildByFieldName("function")) == "os.path.basename"
	}
	return false
}

func (a *pyContractAnalyzer) exprDependsOnParam(ctxFn *pyFnCtx, n *sitter.Node, depth int, seen map[string]bool) bool {
	if n == nil || depth > contractMaxDepth {
		return true
	}
	n = pyUnwrap(a.f, n)
	if n.Kind() == "identifier" {
		name := a.f.text(n)
		if hasPyParam(ctxFn, name) {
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

func (a *pyContractAnalyzer) networkGuardRequirement(ctxFn *pyFnCtx, call *sitter.Node) (facts.ContractRequirement, bool) {
	args := call.ChildByFieldName("arguments")
	urlArg := firstPositionalArg(args)
	if urlArg == nil {
		urlArg = pyKeywordValue(a.f, args, "url")
	}
	urlArg = pyUnwrap(a.f, urlArg)
	if urlArg == nil || urlArg.Kind() != "identifier" {
		return facts.ContractRequirement{}, false
	}
	urlName := a.f.text(urlArg)
	if !hasPyParam(ctxFn, urlName) {
		return facts.ContractRequirement{}, false
	}
	for cur, depth := call.Parent(), 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if cur.Kind() == "function_definition" || cur.Kind() == "lambda" || cur.Kind() == "class_definition" {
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
		if name, ok := a.pyRemoteGuard(cond, ctxFn, 0); ok && name == urlName {
			return facts.ContractRequirement{Slot: facts.Slot{Position: ctxFn.params[urlName]}, LocalPath: true}, true
		}
	}
	return facts.ContractRequirement{}, false
}

func (a *pyContractAnalyzer) pyRemoteGuard(cond *sitter.Node, ctxFn *pyFnCtx, depth int) (string, bool) {
	if cond == nil || depth > contractMaxDepth {
		return "", false
	}
	cond = pyUnwrap(a.f, cond)
	switch cond.Kind() {
	case "boolean_operator":
		op := a.f.text(cond.ChildByFieldName("operator"))
		left := cond.ChildByFieldName("left")
		right := cond.ChildByFieldName("right")
		switch op {
		case "or":
			ln, lok := a.pyRemoteGuard(left, ctxFn, depth+1)
			rn, rok := a.pyRemoteGuard(right, ctxFn, depth+1)
			if lok && rok && ln == rn {
				return ln, true
			}
		case "and":
			if ln, lok := a.pyRemoteGuard(left, ctxFn, depth+1); lok {
				return ln, true
			}
			if rn, rok := a.pyRemoteGuard(right, ctxFn, depth+1); rok {
				return rn, true
			}
		}
	case "call":
		fn := cond.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "attribute" {
			return "", false
		}
		if a.f.text(fn.ChildByFieldName("attribute")) != "startswith" {
			return "", false
		}
		obj := pyUnwrap(a.f, fn.ChildByFieldName("object"))
		if obj == nil || obj.Kind() != "identifier" || !hasPyParam(ctxFn, a.f.text(obj)) {
			return "", false
		}
		arg := firstPositionalArg(cond.ChildByFieldName("arguments"))
		lit := a.f.literal(arg)
		if lit != nil && (*lit == "http://" || *lit == "https://") {
			return a.f.text(obj), true
		}
	case "comparison_operator":
		// urlparse(P).scheme in ('http', 'https') or == 'http'/'https', with an
		// explicit operator token and no chained comparison.
		var parts []*sitter.Node
		for i := uint(0); i < cond.ChildCount(); i++ {
			part := cond.Child(i)
			if part == nil || part.Kind() == "comment" || part.IsExtra() {
				continue
			}
			parts = append(parts, part)
		}
		if len(parts) != 3 {
			return "", false
		}
		opKind := parts[1].Kind()
		if opKind != "in" && opKind != "==" {
			return "", false
		}
		left := pyUnwrap(a.f, parts[0])
		if left == nil || left.Kind() != "attribute" || a.f.text(left.ChildByFieldName("attribute")) != "scheme" {
			return "", false
		}
		obj := pyUnwrap(a.f, left.ChildByFieldName("object"))
		if obj == nil || obj.Kind() != "call" {
			return "", false
		}
		callee := a.resolveCallee(obj.ChildByFieldName("function"))
		if callee != "urllib.parse.urlparse" && callee != "urlparse" {
			return "", false
		}
		param := firstPositionalArg(obj.ChildByFieldName("arguments"))
		if param == nil || param.Kind() != "identifier" || !hasPyParam(ctxFn, a.f.text(param)) {
			return "", false
		}
		right := pyUnwrap(a.f, parts[2])
		switch opKind {
		case "in":
			if right == nil {
				return "", false
			}
			switch right.Kind() {
			case "tuple", "list", "set":
			default:
				return "", false
			}
			elems := listElements(right)
			if len(elems) == 0 {
				return "", false
			}
			for _, elem := range elems {
				lit := a.f.literal(pyUnwrap(a.f, elem))
				if lit == nil || (*lit != "http" && *lit != "https") {
					return "", false
				}
			}
			return a.f.text(param), true
		case "==":
			lit := a.f.literal(right)
			if lit != nil && (*lit == "http" || *lit == "https") {
				return a.f.text(param), true
			}
		}
	}
	return "", false
}

// --- small AST utilities -------------------------------------------------

func callArgNodes(call *sitter.Node) []*sitter.Node {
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

func listElements(list *sitter.Node) []*sitter.Node {
	var out []*sitter.Node
	for item := range children(list) {
		if item.Kind() == "comment" {
			continue
		}
		out = append(out, item)
	}
	return out
}

func positionalArgNodes(args *sitter.Node) []*sitter.Node {
	var out []*sitter.Node
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
			continue
		}
		out = append(out, arg)
	}
	return out
}

func firstPositionalArg(args *sitter.Node) *sitter.Node {
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
			continue
		}
		return arg
	}
	return nil
}

func pyKeywordValue(f *sourceFile, args *sitter.Node, name string) *sitter.Node {
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" && f.text(arg.ChildByFieldName("name")) == name {
			return arg.ChildByFieldName("value")
		}
	}
	return nil
}

func isPyTrue(n *sitter.Node) bool {
	return n != nil && n.Kind() == "true"
}

// ApplyContractProof merges structural provenance onto a match and returns the
// helper requirements that must be validated at a one-hop caller.
func (f *sourceFile) contractProofFor(call *sitter.Node) (*contractCallProof, []facts.ContractRequirement) {
	if call == nil || f.contractProofs == nil {
		return nil, nil
	}
	proof := f.contractProofs[call.Id()]
	if proof == nil {
		return nil, nil
	}
	return proof, proof.requirements
}

func applyContractProofToHit(hit *opengrep.SinkMatch, proof *contractCallProof) {
	if proof == nil {
		return
	}
	hit.ContractReadOnlySafe = hit.ContractReadOnlySafe || proof.readOnlySafe
	hit.ContractNonDestructive = hit.ContractNonDestructive || proof.nonDestructive
	hit.ContractIdempotentInit = hit.ContractIdempotentInit || proof.idempotentInit
	hit.ContractUnreachableNetwork = hit.ContractUnreachableNetwork || proof.unreachableNetwork
}
