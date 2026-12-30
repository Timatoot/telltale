package python

import (
	"cmp"
	"context"
	"path"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

// Index module filenames from the snapshot manifest. Import resolution never
// consults Python, sys.path, the live checkout or installed packages.
func snapshotModules(files []string) map[string]string {
	modules := make(map[string]string, len(files))
	for _, file := range files {
		stem, ok := strings.CutSuffix(file, ".py")
		if !ok || strings.Contains(stem, ".") {
			continue
		}
		stem = strings.TrimSuffix(stem, "/__init__")
		modules[strings.ReplaceAll(stem, "/", ".")] = file
	}
	return modules
}

func (f *sourceFile) moduleName(module string, siblingFallback bool) string {
	dir := path.Dir(f.path)
	if dir == "." {
		dir = ""
	}
	tail := strings.TrimLeft(module, ".")
	if len(tail) == len(module) {
		if _, ok := f.modules[module]; ok {
			return module
		}
		if module != "" {
			if _, ok := f.modules["src."+module]; ok {
				return "src." + module
			}
		}
		if !siblingFallback {
			return ""
		}
	} else {
		// One leading dot refers to the containing directory.
		for up := len(module) - len(tail) - 1; up > 0; up-- {
			if dir == "" {
				return ""
			}
			dir = path.Dir(dir)
			if dir == "." {
				dir = ""
			}
		}
	}
	if module != "" && tail == "" && dir == "" {
		return "__init__" // The snapshot root may itself be a Python package.
	}
	if strings.Contains(dir, ".") {
		return ""
	}
	if dir != "" {
		pkg := strings.ReplaceAll(dir, "/", ".")
		if tail == "" {
			tail = pkg
		} else {
			tail = pkg + "." + tail
		}
	}
	if _, ok := f.modules[tail]; ok {
		return tail
	}
	return ""
}

// Tree-sitter node IDs are confined to this file's parse. Only the Go
// summaries (and symbolic imports) survive into the module link.
func (f *sourceFile) graph(fn *sitter.Node) *facts.FunctionSummary {
	id := fn.ChildByFieldName("body").Id()
	g := f.graphs[id]
	if g == nil {
		g = &facts.FunctionSummary{Path: f.path, Name: f.text(fn.ChildByFieldName("name"))}
		f.graphs[id] = g
		f.locations[*f.location(fn)] = g
	}
	return g
}

type helperReference struct {
	graph         *facts.FunctionSummary
	edge          facts.CallEdge
	root, suffix  string
	instanceClass classRef
	methodName    string
	scope         *scope
	bound         *binding
	dynamic       bool
}

func (f *sourceFile) isVarMutated(name string, env *scope) bool {
	for s := env; s != nil; s = s.parent {
		if _, ok := s.names[name]; ok {
			if s.parent == nil {
				return f.unstable[name]
			}
			return s.writes[name]
		}
	}
	return f.unstable[name]
}

func (f *sourceFile) classInstanceValue(n *sitter.Node, env *scope) classRef {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = onlyChild(n)
	}
	if n == nil {
		return classRef{}
	}
	switch n.Kind() {
	case "identifier":
		name := f.text(n)
		if f.isVarMutated(name, env) {
			return classRef{}
		}
		return env.lookup(name).instanceClass
	case "attribute":
		if b := f.serverField(n, env); b.instanceClass.local != nil || b.instanceClass.imported.file != "" {
			return b.instanceClass
		}
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.EndByte()-fn.StartByte() > 1024 {
			return classRef{}
		}
		switch fn.Kind() {
		case "identifier":
			name := f.text(fn)
			if f.isVarMutated(name, env) {
				return classRef{}
			}
			b := env.lookup(name)
			if b.class != nil {
				return classRef{local: b.class}
			}
			if b.imported.file != "" {
				return classRef{imported: b.imported}
			}
		case "attribute":
			if sym := f.moduleAttrSymbol(fn.ChildByFieldName("object"), f.text(fn.ChildByFieldName("attribute")), env); sym.file != "" {
				return classRef{imported: sym}
			}
		}
	}
	return classRef{}
}

func (f *sourceFile) classTypeRef(n *sitter.Node, env *scope, depth int) classRef {
	if n == nil || depth > maxDepth || n.EndByte()-n.StartByte() > 1024 {
		return classRef{}
	}
	switch n.Kind() {
	case "type", "parenthesized_expression":
		return f.classTypeRef(onlyChild(n), env, depth+1)
	case "identifier":
		name := f.text(n)
		if f.isVarMutated(name, env) {
			return classRef{}
		}
		b := env.lookup(name)
		if b.class != nil {
			return classRef{local: b.class}
		}
		if b.imported.file != "" {
			return classRef{imported: b.imported}
		}
	case "attribute":
		if sym := f.moduleAttrSymbol(n.ChildByFieldName("object"), f.text(n.ChildByFieldName("attribute")), env); sym.file != "" {
			return classRef{imported: sym}
		}
	case "generic_type", "subscript":
		var head *sitter.Node
		var items []*sitter.Node
		if n.Kind() == "generic_type" {
			head = n.NamedChild(0)
			for item := range children(n.NamedChild(1)) {
				items = append(items, item)
			}
		} else {
			head = n.ChildByFieldName("value")
			for item := range children(n) {
				if head != nil && item.StartByte() == head.StartByte() {
					continue
				}
				items = append(items, item)
			}
		}
		if head == nil {
			return classRef{}
		}
		switch env.resolve(f.text(head)) {
		case "typing.Optional", "typing_extensions.Optional", "typing.Annotated", "typing_extensions.Annotated":
			if len(items) > 0 {
				return f.classTypeRef(items[0], env, depth+1)
			}
		case "typing.Union", "typing_extensions.Union":
			if len(items) == 2 {
				if isNoneType(items[0]) {
					return f.classTypeRef(items[1], env, depth+1)
				}
				if isNoneType(items[1]) {
					return f.classTypeRef(items[0], env, depth+1)
				}
			}
		}
	case "binary_operator":
		if op := n.ChildByFieldName("operator"); op != nil && f.text(op) == "|" {
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if isNoneType(left) {
				return f.classTypeRef(right, env, depth+1)
			}
			if isNoneType(right) {
				return f.classTypeRef(left, env, depth+1)
			}
		}
	}
	return classRef{}
}

func (f *sourceFile) sourceSlot(n *sitter.Node, env *scope, owner *facts.FunctionSummary) facts.Slot {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = firstChild(n)
	}
	if n == nil || owner == nil {
		return facts.Slot{}
	}
	switch n.Kind() {
	case "identifier":
		b := env.lookup(f.text(n))
		if b.owner == owner {
			return b.slot
		}
	case "subscript":
		b := env.lookup(f.text(n.ChildByFieldName("value")))
		if b.owner == owner && b.slot.Position != 0 && b.slot.Field == "" {
			if key := f.literal(n.ChildByFieldName("subscript")); key != nil {
				return facts.Slot{Position: b.slot.Position, Field: *key}
			}
		}
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" && f.text(fn.ChildByFieldName("attribute")) == "get" {
			obj := fn.ChildByFieldName("object")
			if obj != nil && obj.Kind() == "identifier" {
				b := env.lookup(f.text(obj))
				if b.owner == owner && b.slot.Position != 0 && b.slot.Field == "" {
					if first := firstChild(n.ChildByFieldName("arguments")); first != nil &&
						first.Kind() != "keyword_argument" && first.Kind() != "dictionary_splat" && first.Kind() != "list_splat" {
						if key := f.literal(first); key != nil {
							return facts.Slot{Position: b.slot.Position, Field: *key}
						}
					}
				}
			}
		}
	}
	return facts.Slot{}
}

func (f *sourceFile) observeHelper(call *sitter.Node, env *scope, state walkState) bool {
	graph := f.graphs[state.body]
	if graph == nil {
		return true
	}
	callee := call.ChildByFieldName("function")
	ref := helperReference{graph: graph, scope: env, edge: facts.CallEdge{Span: *f.location(call), ContractArgs: f.contractCallArgs[call.Id()]}}
	switch callee.Kind() {
	case "identifier":
		if !f.allowExpansion(int(callee.EndByte() - callee.StartByte())) {
			return false
		}
		ref.root = f.text(callee)
		if b, ok := env.names[ref.root]; ok {
			ref.bound = &b
		}
	case "attribute":
		if !f.allowExpansion(int(callee.EndByte() - callee.StartByte())) {
			return false
		}
		obj := callee.ChildByFieldName("object")
		attr := f.text(callee.ChildByFieldName("attribute"))
		if inst := f.classInstanceValue(obj, env); inst.local != nil || inst.imported.file != "" {
			ref.instanceClass = inst
			ref.methodName = attr
		} else {
			name := f.text(callee)
			ref.root, ref.suffix, _ = strings.Cut(name, ".")
			if b, ok := env.names[ref.root]; ok {
				ref.bound = &b
			}
		}
	case "subscript", "call":
		ref.dynamic = true
	default:
		return true
	}
	owner := graph
	if state.low.body != 0 {
		owner = f.graphs[state.low.body]
	}
	pos := 0
arguments:
	for arg := range children(call.ChildByFieldName("arguments")) {
		pos++
		kw := ""
		switch arg.Kind() {
		case "keyword_argument":
			kw = f.text(arg.ChildByFieldName("name"))
			arg = arg.ChildByFieldName("value")
		case "dictionary_splat", "list_splat":
			// Unknown arity can shift or replace every remaining binding.
			ref.edge.Args = nil
			break arguments
		}
		from := f.sourceSlot(arg, env, owner)
		if from.Position != 0 {
			ref.edge.Args = append(ref.edge.Args, facts.Forward{
				From: from, To: facts.Slot{Position: pos}, Keyword: kw,
				URLGuard: f.guardedHelperURL(call, arg, env),
			})
		}
	}
	if !f.allowExpansion(16 + len(ref.edge.Args)*16) {
		return false
	}
	f.helperRefs = append(f.helperRefs, ref)
	return true
}

func (f *sourceFile) resolveHelpers(ctx context.Context) bool {
	for _, ref := range f.helperRefs {
		if ctx.Err() != nil {
			return false
		}
		edge := ref.edge
		if ref.instanceClass.local != nil || ref.instanceClass.imported.file != "" {
			if ref.instanceClass.local != nil {
				if method := ref.instanceClass.local.methods[ref.methodName]; method != nil {
					edge.Local = method.body.graph
					edge.Class = ref.instanceClass.local.name
					edge.Export = ref.methodName
				}
			} else {
				edge.File = ref.instanceClass.imported.file
				edge.Class = ref.instanceClass.imported.name
				edge.Export = ref.methodName
				if edge.File != f.path {
					edge.LimitModule = edge.File
				}
			}
			if edge.Local != nil || edge.File != "" {
				ref.graph.Edges = append(ref.graph.Edges, edge)
			}
			continue
		}
		b := binding{}
		if ref.bound != nil {
			b = *ref.bound
		} else {
			if _, local := ref.scope.names[ref.root]; local {
				continue
			}
			b = ref.scope.parent.lookup(ref.root)
		}
		switch {
		case ref.suffix == "" && b.fn != nil:
			edge.Local = f.graph(b.fn.node)
		case ref.suffix != "" && b.receiver != nil:
			if !strings.Contains(ref.suffix, ".") {
				if method := b.receiver.methods[ref.suffix]; method != nil {
					edge.Local = f.graph(method)
				}
				if edge.Local == nil {
					edge.LimitModule = f.path
				}
			}
		case ref.suffix != "" && !strings.Contains(ref.suffix, ".") && b.class != nil && !f.isVarMutated(ref.root, ref.scope):
			if method := b.class.staticMethods[ref.suffix]; method != nil {
				edge.Local = method.body.graph
				edge.Class = b.class.name
				edge.Export = ref.suffix
				edge.Static = true
			}
		case ref.suffix != "" && !strings.Contains(ref.suffix, ".") && b.instanceClass.local != nil && !f.isVarMutated(ref.root, ref.scope):
			if method := b.instanceClass.local.methods[ref.suffix]; method != nil {
				edge.Local = method.body.graph
				edge.Class = b.instanceClass.local.name
				edge.Export = ref.suffix
			}
		case ref.suffix != "" && !strings.Contains(ref.suffix, ".") && b.instanceClass.imported.file != "" && !f.isVarMutated(ref.root, ref.scope):
			edge.File = b.instanceClass.imported.file
			edge.Class = b.instanceClass.imported.name
			edge.Export = ref.suffix
			if edge.File != f.path {
				edge.LimitModule = edge.File
			}
		case b.qualified != "" && b.qualified != serverInstance:
			if !f.allowExpansion(len(b.qualified) + len(ref.suffix)) {
				return false
			}
			qualified := b.qualified
			if ref.suffix != "" {
				qualified += "." + ref.suffix
			}
			for dot := strings.LastIndexByte(qualified, '.'); dot >= 0; dot = strings.LastIndexByte(qualified[:dot], '.') {
				if !f.allowExpansion(dot + 1) {
					return false
				}
				prefix := qualified[:dot]
				if strings.TrimLeft(prefix, ".") == "" {
					prefix = qualified[:dot+1]
				}
				if mod := f.moduleName(prefix, true); mod != "" {
					edge.File = f.modules[mod]
					remainder := qualified[dot+1:]
					if cls, meth, ok := strings.Cut(remainder, "."); ok && !strings.Contains(meth, ".") {
						edge.Class, edge.Export, edge.Static = cls, meth, true
					} else {
						edge.Export = remainder
					}
					if edge.File != f.path {
						edge.LimitModule = mod
					}
					break
				}
				if dot == 0 || strings.TrimLeft(qualified[:dot], ".") == "" {
					break
				}
			}
		case ref.dynamic || (ref.bound != nil && len(edge.Args) > 0 && b.qualified == "" && b.fn == nil):
			edge.LimitModule = f.path
		}
		if edge.Local != nil || edge.File != "" || edge.LimitModule != "" {
			ref.graph.Edges = append(ref.graph.Edges, edge)
		}
	}
	return true
}

func (f *moduleSummary) propagate(ctx context.Context, modules map[string]*moduleSummary, result *Result, g *facts.FunctionSummary, s facts.Surface, params map[string]bool, dispatchArgPos int) {
	if g == nil {
		return
	}
	s.EntryParam = func(slot facts.Slot) string {
		param := g.Params[slot.Position-1].Name
		// Only the dispatch dictionary's fields denote public tool inputs.
		// For an ordinary Python formal, its own name is the MCP parameter.
		if dispatchArgPos > 0 {
			if slot.Position != dispatchArgPos {
				return ""
			}
			param = slot.Field
		}
		if s.Branch != nil && s.ToolID == "" {
			if slot.Position != 1 {
				return ""
			}
			param = "uri"
		}
		if params[param] {
			return param
		}
		return ""
	}
	startMatches := len(result.Matches)
	start := len(result.CrossFileHelperCalls)
	facts.Propagate(ctx, g, s, func(file, class, name string, static bool) *facts.FunctionSummary {
		if class != "" {
			return resolveClassMethod(modules, symbol{file, class}, name, static)
		}
		if fn := resolveHandler(modules, symbol{file, name}); fn != nil {
			return fn.body.graph
		}
		if cls := resolveExport(modules, symbol{file, name}, false).class; cls != nil {
			if init := cls.methods["__init__"]; init != nil {
				return init.body.graph
			}
		}
		return nil
	}, result, &f.remaining)
	f.joinInterfile(ctx, modules, result, startMatches, g, s, params, dispatchArgPos)
	slices.SortFunc(result.CrossFileHelperCalls[start:], func(a, b model.HelperCall) int { return cmp.Compare(a.CalleeModule, b.CalleeModule) })
}

func (f *moduleSummary) joinInterfile(ctx context.Context, modules map[string]*moduleSummary, result *Result, startMatches int, g *facts.FunctionSummary, s facts.Surface, params map[string]bool, dispatchArgPos int) {
	ownerMod := modules[g.Path]
	if ownerMod == nil {
		return
	}
	lookup := g
	branch := s.Branch
	if dispatchArgPos > 0 {
		if owner := ownerMod.branchOwners[g]; owner != nil {
			lookup = owner
			loc := s.Location
			branch = &loc
		}
	}
	cands := ownerMod.interfile[lookup]
	if len(cands) == 0 {
		return
	}
	type dedupKey struct {
		rule, reason, param string
		span                model.Location
	}
	seen := make(map[dedupKey]bool, len(result.Matches)-startMatches)
	for _, m := range result.Matches[startMatches:] {
		seen[dedupKey{m.RuleID, m.GuardReason, m.TaintedParameter, m.Span}] = true
	}
	for _, cand := range cands {
		if ctx.Err() != nil {
			return
		}
		sinkMod := modules[cand.match.Span.Path]
		if sinkMod == nil {
			continue
		}
		enriched, ok := sinkMod.enrichedSinks[sinkKey{cand.match.RuleID, cand.match.Span}]
		if !ok {
			continue
		}
		if branch != nil {
			inBranch := false
			for _, sp := range cand.spans {
				if facts.Encloses(*branch, sp.loc) {
					inBranch = true
					break
				}
			}
			if !inBranch {
				continue
			}
		}
		var param string
		switch {
		case dispatchArgPos > 0:
			if cand.paramPos != dispatchArgPos {
				continue
			}
			var key string
			ambiguous := false
			for _, sp := range cand.spans {
				if (branch != nil && !facts.Encloses(*branch, sp.loc)) || sp.argKey == "" {
					continue
				}
				if key != "" && key != sp.argKey {
					ambiguous = true
					break
				}
				key = sp.argKey
			}
			if ambiguous {
				continue
			}
			param = key
		case s.Branch != nil && s.ToolID == "":
			if cand.paramPos != 1 {
				continue
			}
			param = "uri"
		default:
			if cand.paramPos < 1 || cand.paramPos > len(lookup.Params) {
				continue
			}
			param = lookup.Params[cand.paramPos-1].Name
		}
		if !params[param] {
			continue
		}
		ruleID := cand.match.RuleID
		if ruleID == "ssrf-url" || ruleID == "ssrf-redirect-bypass" {
			guard := interfileURLGuard(modules, lookup, cand, branch, dispatchArgPos, param)
			switch ruleID {
			case "ssrf-redirect-bypass":
				if guard == facts.URLGuardAllowlist {
					continue
				}
			case "ssrf-url":
				switch guard {
				case facts.URLGuardAllowlist:
					continue
				case facts.URLGuardIP:
					if !enriched.followsRedirect {
						continue
					}
					ruleID = "ssrf-redirect-bypass"
				}
			}
		}
		key := dedupKey{ruleID, cand.match.GuardReason, param, cand.match.Span}
		if seen[key] {
			continue
		}
		seen[key] = true
		if !f.allowExpansion(256 + len(enriched.callee) + len(s.ID) + len(param) + len(cand.match.TaintTrace)*64) {
			return
		}
		m := cand.match
		m.RuleID = ruleID
		m.NormalizedCallee, m.CallSpan = enriched.callee, enriched.callSpan
		m.BinaryHint = enriched.binaryHint
		m.TaintedParameter = param
		m.ToolID, m.SurfaceID, m.HandlerSpan = s.ToolID, s.ID, s.Location
		m.InterfileAttributed = true
		result.Matches = append(result.Matches, m)
	}
}

// Compute the effective URLGuard along an interfile trace. Within any single
// function, take the minimum (weakest) guard across all edges matching the
// trace so an unguarded call cannot be hidden by a sibling guarded call.
// Across distinct functions in the trace chain, take the maximum guard.
func interfileURLGuard(modules map[string]*moduleSummary, entry *facts.FunctionSummary, cand interfileCandidate, branch *model.Location, dispatchArgPos int, param string) facts.URLGuard {
	fnGuard := func(fn *facts.FunctionSummary, spans []model.Location, filterParam bool) facts.URLGuard {
		matched := false
		weakest := facts.URLGuardAllowlist
		for i := range fn.Edges {
			edge := &fn.Edges[i]
			if filterParam && branch != nil && !facts.Encloses(*branch, edge.Span) {
				continue
			}
			matchedSpan := false
			for _, loc := range spans {
				if facts.Encloses(edge.Span, loc) {
					matchedSpan = true
					break
				}
			}
			if !matchedSpan {
				continue
			}
			edgeMatched := false
			edgeWeakest := facts.URLGuardAllowlist
			for _, arg := range edge.Args {
				if filterParam {
					if arg.From.Position != cand.paramPos {
						continue
					}
					if dispatchArgPos > 0 {
						if arg.From.Field != param {
							continue
						}
					} else if arg.From.Field != "" {
						continue
					}
				}
				edgeMatched = true
				if arg.URLGuard < edgeWeakest {
					edgeWeakest = arg.URLGuard
				}
			}
			if edgeMatched {
				matched = true
				if edgeWeakest < weakest {
					weakest = edgeWeakest
				}
			}
		}
		if !matched {
			return facts.URLGuardNone
		}
		return weakest
	}

	entrySpans := make([]model.Location, 0, len(cand.spans))
	for _, sp := range cand.spans {
		entrySpans = append(entrySpans, sp.loc)
	}
	best := fnGuard(entry, entrySpans, true)
	if len(cand.match.TaintTrace) <= 1 || best == facts.URLGuardAllowlist {
		return best
	}

	// Check intermediate helper functions touched by the interfile trace.
	byFn := make(map[*facts.FunctionSummary][]model.Location)
	for _, loc := range cand.match.TaintTrace[1:] {
		mod := modules[loc.Path]
		if mod == nil {
			continue
		}
		// Pick the innermost function enclosing loc.
		var owner *facts.FunctionSummary
		var ownerLoc model.Location
		for fnLoc, fn := range mod.locations {
			if fn == entry || !facts.Encloses(fnLoc, loc) {
				continue
			}
			if owner == nil || facts.Encloses(ownerLoc, fnLoc) {
				owner = fn
				ownerLoc = fnLoc
			}
		}
		if owner != nil {
			byFn[owner] = append(byFn[owner], loc)
		}
	}
	for fn, spans := range byFn {
		if g := fnGuard(fn, spans, false); g > best {
			best = g
		}
	}
	return best
}
