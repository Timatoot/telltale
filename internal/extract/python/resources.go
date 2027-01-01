package python

import (
	"context"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

// Unlike lowServer's tool branch index, this summary survives CST teardown.
type resourceDispatch struct {
	branches        facts.ResourceBranches
	pendingBranches []pendingResourceBranch
	readers         int
	hasListing      bool
}

type resourceRegistration struct {
	fact         model.ResourceFact
	imported     symbol
	listed       *resourceDispatch
	listedServer serverInstanceKey
	provisional  bool
	readerOnly   bool
	pendingName  *constExpr
	pendingURI   *constExpr
}

type parsedResourceEntry struct {
	location    model.Location
	name        *string
	pendingName *constExpr
	uri         *string
	pendingURI  *constExpr
}

type listedFunctionResourceImport struct {
	localFn     *functionSummary
	ref         symbol
	location    *model.Location
	serverKey   serverInstanceKey
	provisional bool
	loop        bool
}

type pendingReadResource struct {
	localFn     *functionSummary
	ref         symbol
	location    *model.Location
	serverKey   serverInstanceKey
	provisional bool
}

func (f *sourceFile) looksLikeResourceListing(seq *sitter.Node, env *scope) bool {
	for depth := 0; seq != nil && seq.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		seq = firstChild(seq)
	}
	if seq == nil || (seq.Kind() != "list" && seq.Kind() != "tuple") {
		return false
	}
	for entry := range children(seq) {
		if entry.Kind() != "call" {
			continue
		}
		ctor := env.resolve(f.text(entry.ChildByFieldName("function")))
		if ctor == "mcp.types.Resource" || ctor == "mcp.types.ResourceTemplate" {
			return true
		}
	}
	return false
}

func (f *sourceFile) parseResourceEntries(seq *sitter.Node, env *scope) []parsedResourceEntry {
	for depth := 0; seq != nil && seq.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		seq = firstChild(seq)
	}
	if seq == nil || (seq.Kind() != "list" && seq.Kind() != "tuple") {
		return nil
	}
	var entries []parsedResourceEntry
	for entry := range children(seq) {
		if entry.Kind() != "call" {
			continue
		}
		ctor := env.resolve(f.text(entry.ChildByFieldName("function")))
		if ctor != "mcp.types.Resource" && ctor != "mcp.types.ResourceTemplate" {
			continue
		}
		args := entry.ChildByFieldName("arguments")
		var uriNode *sitter.Node
		var uri *string
		var pendingURI *constExpr
		if ctor == "mcp.types.Resource" {
			uriNode = f.keyword(args, "uri")
			uri, pendingURI = f.resourceURIExpr(uriNode, env)
		} else {
			uriNode = f.keyword(args, "uriTemplate")
			uri = f.metadataLiteral(uriNode, env)
			if uri == nil && uriNode != nil {
				pendingURI = f.buildConstExpr(uriNode, env)
			}
		}
		nameNode := f.keyword(args, "name")
		name := f.metadataLiteral(nameNode, env)
		var pendingName *constExpr
		if name == nil && nameNode != nil {
			pendingName = f.buildConstExpr(nameNode, env)
		}
		entries = append(entries, parsedResourceEntry{
			location:    *f.location(entry),
			name:        name,
			pendingName: pendingName,
			uri:         uri,
			pendingURI:  pendingURI,
		})
	}
	return entries
}

func (f *sourceFile) recordFunctionResourceListing(def *functionDef, stmt *sitter.Node, env *scope) {
	if def == nil || stmt == nil || f.remaining < 0 {
		return
	}
	expr := firstChild(stmt)
	if expr == nil || !f.looksLikeResourceListing(expr, env) {
		return
	}
	if entries := f.parseResourceEntries(expr, env); len(entries) > 0 {
		def.resourceListings = append(def.resourceListings, entries...)
	}
}

func (f *moduleSummary) prepareImperativeResources(ctx context.Context, modules map[string]*moduleSummary, globalResources map[serverInstanceKey]*resourceDispatch, result *Result) bool {
	if len(f.listedFunctionResources) == 0 && len(f.pendingReadResources) == 0 {
		return true
	}
	if globalResources == nil {
		return false
	}
	ensureDispatch := func(key serverInstanceKey) *resourceDispatch {
		rd := globalResources[key]
		if rd == nil {
			rd = new(resourceDispatch)
			globalResources[key] = rd
		}
		return rd
	}
	for _, item := range f.listedFunctionResources {
		if ctx.Err() != nil {
			return false
		}
		fn := item.localFn
		targetMod := f
		if fn == nil && (item.ref.file != "" || item.ref.name != "") {
			fn = resolveHandler(modules, item.ref)
			if fn != nil {
				targetMod = nil
				if fn.location != nil {
					targetMod = modules[fn.location.Path]
				}
				if targetMod == nil {
					targetMod = modules[item.ref.file]
				}
			}
		}
		if fn == nil || targetMod == nil || len(fn.resourceListings) == 0 {
			if item.location != nil {
				listingGap(&result.UnresolvedRegistrations, item.location, "unresolved_resource")
			}
			continue
		}
		rd := ensureDispatch(item.serverKey)
		rd.hasListing = true
		for _, entry := range fn.resourceListings {
			if !f.allowExpansion(128 + len(f.path)) {
				return false
			}
			name := entry.name
			if name == nil && entry.pendingName != nil {
				name = targetMod.evalConstString(modules, entry.pendingName)
			}
			uri := entry.uri
			if uri == nil && entry.pendingURI != nil {
				uri = targetMod.evalConstString(modules, entry.pendingURI)
			}
			loc := entry.location
			r := f.resourceIDs.New(model.LangPython, f.path, name, uri, &loc, true)
			if uri == nil {
				locCopy := loc
				listingGap(&result.UnresolvedRegistrations, &locCopy, "unresolved_resource")
			}
			f.resources = append(f.resources, resourceRegistration{fact: r, listedServer: item.serverKey})
			f.materializedResources = true
		}
	}
	for _, item := range f.pendingReadResources {
		if ctx.Err() != nil {
			return false
		}
		fn := item.localFn
		targetMod := f
		if fn == nil && (item.ref.file != "" || item.ref.name != "") {
			fn = resolveHandler(modules, item.ref)
			if fn != nil {
				targetMod = nil
				if fn.location != nil {
					targetMod = modules[fn.location.Path]
				}
				if targetMod == nil {
					targetMod = modules[item.ref.file]
				}
			}
		}
		if fn == nil || targetMod == nil {
			if item.location != nil {
				listingGap(&result.UnresolvedRegistrations, item.location, "unresolved_resource")
			}
			continue
		}
		rd := ensureDispatch(item.serverKey)
		if fn.router != nil {
			for _, branch := range fn.router.branches {
				if branch.paramPos != 1 {
					continue
				}
				var name *string
				if branch.name != nil {
					name = branch.name
				} else if branch.expr != nil {
					name = targetMod.evalConstString(modules, branch.expr)
				}
				if name == nil || *name == "" {
					continue
				}
				rd.branches.Add(*name, branch.prefix, branch.location)
			}
		}
		hasListing := rd.hasListing
		if !hasListing {
			for _, reg := range f.resources {
				if reg.listedServer == item.serverKey && reg.fact.URITemplate != "" {
					hasListing = true
					break
				}
			}
		}
		if hasListing {
			continue
		}
		if fn.location == nil || !f.allowExpansion(128+len(f.path)) {
			return f.remaining >= 0
		}
		loc := *fn.location
		r := f.resourceIDs.New(model.LangPython, f.path, nil, nil, &loc, true)
		f.resources = append(f.resources, resourceRegistration{fact: r, listedServer: item.serverKey, listed: rd, readerOnly: true})
		f.materializedResources = true
	}
	return f.remaining >= 0
}

func (f *sourceFile) recordResourceFull(site *sitter.Node, fn *functionDef, name, uri *string, pendingName, pendingURI *constExpr, imported symbol, listed *resourceDispatch, listedServer serverInstanceKey, provisional, readerOnly, loop bool) bool {
	if !f.allowRegistration() {
		return false
	}
	loc := f.location(site)
	if loop {
		name, uri = nil, nil
		pendingName, pendingURI = nil, nil
	}
	if (uri == nil || *uri == "") && pendingURI == nil {
		f.registrationGap(site, "unresolved_resource")
	}
	if fn != nil {
		loc = f.location(fn.node)
	}
	r := f.resourceIDs.New(model.LangPython, f.path, name, uri, loc, listed != nil || listedServer != (serverInstanceKey{}))
	if !f.allowExpansion(len(r.ResourceID) + len(r.Parameters)*32) {
		return false
	}
	if fn != nil && !f.setResourceParameterTypes(&r, fn.params) {
		return false
	}
	f.resources = append(f.resources, resourceRegistration{
		fact: r, imported: imported, listed: listed, listedServer: listedServer,
		provisional: provisional, readerOnly: readerOnly,
		pendingName: pendingName, pendingURI: pendingURI,
	})
	return true
}

func (f *moduleSummary) setResourceParameterTypes(r *model.ResourceFact, params []model.Parameter) bool {
	for _, param := range params {
		if param.DeclaredType == "" || param.TypeUncertain {
			continue
		}
		if _, found := slices.BinarySearch(r.Parameters, param.Name); !found {
			continue
		}
		if !f.allowExpansion(32 + len(param.Name) + len(param.DeclaredType)) {
			return false
		}
		if r.ParameterTypes == nil {
			r.ParameterTypes = make(map[string]string)
		}
		r.ParameterTypes[param.Name] = param.DeclaredType
	}
	return true
}

func (f *sourceFile) addResource(call *sitter.Node, env *scope, loop bool) bool {
	callee := call.ChildByFieldName("function")
	args := call.ChildByFieldName("arguments")
	var factoryRef *sitter.Node
	factory := callee.Kind() == "call"
	if factory {
		factoryRef = firstChild(args)
		args = callee.ChildByFieldName("arguments")
		callee = callee.ChildByFieldName("function")
	}
	if callee.Kind() != "attribute" {
		return true
	}
	method := f.text(callee.ChildByFieldName("attribute"))
	if (factory && method != "resource") || (!factory && method != "add_resource" && method != "add_html_resource" && method != "resource") {
		return true
	}
	receiver := f.serverValue(callee.ChildByFieldName("object"), env)
	appsRecv := receiver.appsExt
	deferred := !appsRecv && receiver.qualified != serverInstance && receiver.low == nil && receiver.origin.kind != originNone
	if !appsRecv && receiver.qualified != serverInstance && !deferred {
		return true
	}
	if method == "add_html_resource" {
		uriNode := f.keyword(args, "uri")
		if uriNode == nil {
			if first := firstChild(args); first != nil && first.Kind() != "keyword_argument" && first.Kind() != "dictionary_splat" && first.Kind() != "list_splat" {
				uriNode = first
			}
		}
		var uri *string
		var pendingURI *constExpr
		if uriNode != nil {
			uri, pendingURI = f.resourceURIExpr(uriNode, env)
		}
		nameNode := f.keyword(args, "name")
		name := f.metadataLiteral(nameNode, env)
		var pendingName *constExpr
		if name == nil && nameNode != nil {
			pendingName = f.buildConstExpr(nameNode, env)
		}
		if deferred {
			savedRes := f.resources
			savedReg := f.registrations
			f.resources = nil
			f.registrations = nil
			ok := f.recordResourceFull(call, nil, name, uri, pendingName, pendingURI, symbol{}, nil, serverInstanceKey{}, false, false, loop)
			staged := f.resources
			f.resources = savedRes
			f.registrations = savedReg
			if !ok {
				return false
			}
			for _, r := range staged {
				f.deferredResources = append(f.deferredResources, deferredResourceReg{origin: receiver.origin, reg: r})
			}
			return true
		}
		return f.recordResourceFull(call, nil, name, uri, pendingName, pendingURI, symbol{}, nil, serverInstanceKey{}, false, false, loop)
	}
	if !factory && method == "resource" {
		if isDecoratorOrFactoryCall(call) {
			return true
		}
		if !f.allowRegistration() {
			return false
		}
		f.registrationGap(call, "unresolved_resource")
		return true
	}
	first := firstChild(args)
	if !factory {
		if descriptor := f.keyword(args, "resource"); descriptor != nil {
			first = descriptor
		}
	}
	// Support inline SDK resource objects and FunctionResource.from_function.
	descriptor := false
	if !factory && first != nil && first.Kind() == "call" {
		ctor := env.resolve(f.text(first.ChildByFieldName("function")))
		if strings.HasPrefix(ctor, "fastmcp.") || strings.HasPrefix(ctor, "mcp.") {
			typ := strings.TrimSuffix(ctor, ".from_function")
			switch typ[strings.LastIndexByte(typ, '.')+1:] {
			case "FunctionResource", "TextResource", "FileResource", "Resource":
				args = first.ChildByFieldName("arguments")
				first = firstChild(args)
				descriptor = true
			}
		}
	}
	nameNode := f.keyword(args, "name")
	name := f.metadataLiteral(nameNode, env)
	uriNode := f.keyword(args, "uri")
	var uri *string
	var pendingURI *constExpr
	if uriNode != nil {
		uri, pendingURI = f.resourceURIExpr(uriNode, env)
	}
	ref := factoryRef
	if !factory {
		ref = f.keyword(args, "fn")
		if ref == nil {
			ref = f.keyword(args, "handler")
		}
	}
	if first != nil && first.Kind() != "keyword_argument" && first.Kind() != "dictionary_splat" && first.Kind() != "list_splat" {
		second := nthChild(args, 1)
		hasSecondPos := second != nil && second.Kind() != "keyword_argument" && second.Kind() != "dictionary_splat" && second.Kind() != "list_splat"
		if uriNode == nil {
			firstURI, firstPending := f.resourceURIExpr(first, env)
			if firstURI != nil || (firstPending != nil && (ref != nil || hasSecondPos || first.Kind() == "call")) {
				uri, pendingURI = firstURI, firstPending
				if !factory && ref == nil && hasSecondPos {
					ref = second
				}
			} else if !factory && ref == nil {
				ref = first
			}
		} else if !factory && ref == nil {
			ref = first
		}
	}
	var pendingName *constExpr
	if name == nil && nameNode != nil {
		pendingName = f.buildConstExpr(nameNode, env)
	}
	fn, imported := f.handler(ref, env)
	if fn != nil && name == nil && pendingName == nil && nameNode == nil {
		name = new(f.text(fn.node.ChildByFieldName("name")))
	}
	if deferred {
		savedRes := f.resources
		savedReg := f.registrations
		f.resources = nil
		f.registrations = nil
		ok := f.recordResourceFull(call, fn, name, uri, pendingName, pendingURI, imported, nil, serverInstanceKey{}, false, false, loop)
		staged := f.resources
		f.resources = savedRes
		f.registrations = savedReg
		if !ok {
			return false
		}
		for _, r := range staged {
			f.deferredResources = append(f.deferredResources, deferredResourceReg{origin: receiver.origin, reg: r})
		}
		return true
	}
	if (uri != nil || pendingURI != nil) && fn == nil && imported.name == "" && (!descriptor || ref != nil) {
		f.registrationGap(call, "unresolved_resource")
	}
	return f.recordResourceFull(call, fn, name, uri, pendingName, pendingURI, imported, nil, serverInstanceKey{}, false, false, loop)
}

func (f *sourceFile) resourceURIExpr(n *sitter.Node, env *scope) (*string, *constExpr) {
	if n != nil && n.Kind() == "call" && env.resolve(f.text(n.ChildByFieldName("function"))) == "pydantic.AnyUrl" {
		if arg := onlyChild(n.ChildByFieldName("arguments")); arg != nil {
			n = arg
		}
	}
	if s := f.metadataLiteral(n, env); s != nil {
		return s, nil
	}
	return nil, f.buildConstExpr(n, env)
}

func (f *sourceFile) resourceReturn(stmt *sitter.Node, env *scope, state walkState) bool {
	seq := firstChild(stmt)
	if seq == nil || (seq.Kind() != "list" && seq.Kind() != "tuple") {
		return f.recordResourceFull(stmt, nil, nil, nil, nil, nil, symbol{}, state.low.server.resources, state.low.server.key, state.low.server.provisional, false, state.loop)
	}
	for entry := range children(seq) {
		var name, uri *string
		var pendingName, pendingURI *constExpr
		if entry.Kind() == "call" {
			ctor := env.resolve(f.text(entry.ChildByFieldName("function")))
			args := entry.ChildByFieldName("arguments")
			var uriNode *sitter.Node
			switch ctor {
			case "mcp.types.Resource":
				uriNode = f.keyword(args, "uri")
				uri, pendingURI = f.resourceURIExpr(uriNode, env)
			case "mcp.types.ResourceTemplate":
				uriNode = f.keyword(args, "uriTemplate")
				uri = f.metadataLiteral(uriNode, env)
				if uri == nil && uriNode != nil {
					pendingURI = f.buildConstExpr(uriNode, env)
				}
			}
			if ctor == "mcp.types.Resource" || ctor == "mcp.types.ResourceTemplate" {
				nameNode := f.keyword(args, "name")
				name = f.metadataLiteral(nameNode, env)
				if name == nil && nameNode != nil {
					pendingName = f.buildConstExpr(nameNode, env)
				}
			}
		}
		if !f.recordResourceFull(entry, nil, name, uri, pendingName, pendingURI, symbol{}, state.low.server.resources, state.low.server.key, state.low.server.provisional, false, state.loop) {
			return false
		}
	}
	return true
}

func (f *sourceFile) resourceBranch(clause, body *sitter.Node, h lowHandler, env *scope) {
	if clause.Kind() == "case_clause" {
		if v, expr := f.dispatchCaseValue(clause, h, env); v != nil {
			h.server.resources.branches.Add(*v, false, f.location(body))
		} else if expr != nil {
			h.server.resources.pendingBranches = append(h.server.resources.pendingBranches, pendingResourceBranch{
				expr: expr, prefix: false, location: f.location(body),
			})
		}
		return
	}
	parent := clause.Parent()
	if clause.Kind() == "elif_clause" {
		parent = parent.Parent()
	}
	if parent.Id() != h.body {
		return
	}
	cond := clause.ChildByFieldName("condition")
	if cond == nil {
		return
	}
	var receiver, value *sitter.Node
	prefix := false
	switch cond.Kind() {
	case "comparison_operator":
		if cond.ChildCount() != 3 || cond.Child(1).Kind() != "==" {
			return
		}
		receiver, value = cond.Child(0), cond.Child(2)
		if f.isDispatchParam(value, h, env) {
			receiver, value = value, receiver
		}
	case "call":
		attr := cond.ChildByFieldName("function")
		arg := onlyChild(cond.ChildByFieldName("arguments"))
		if attr.Kind() != "attribute" || f.text(attr.ChildByFieldName("attribute")) != "startswith" || arg == nil {
			return
		}
		receiver, value, prefix = attr.ChildByFieldName("object"), arg, true
	default:
		return
	}
	if !f.isDispatchParam(receiver, h, env) {
		return
	}
	if v := f.metadataLiteral(value, env); v != nil {
		h.server.resources.branches.Add(*v, prefix, f.location(body))
	} else if expr := f.buildConstExpr(value, env); expr != nil {
		h.server.resources.pendingBranches = append(h.server.resources.pendingBranches, pendingResourceBranch{
			expr: expr, prefix: prefix, location: f.location(body),
		})
	}
}

func (s *scope) hasName(name string) bool {
	for ; s != nil; s = s.parent {
		if _, ok := s.names[name]; ok {
			return true
		}
	}
	return false
}

func (f *sourceFile) finishResourceCoverage() bool {
	for _, fn := range f.resourceReaders {
		h := f.lowHandlers[fn.Id()]
		if (h.list && !f.resourceLists[h.body]) || (!h.list && !h.server.resources.hasListing) {
			if !f.recordResourceFull(fn, nil, nil, nil, nil, nil, symbol{}, h.server.resources, h.server.key, h.server.provisional, !h.list, false) {
				return false
			}
		}
	}
	return true
}

func (f *moduleSummary) linkResources(ctx context.Context, modules map[string]*moduleSummary, globalResources map[serverInstanceKey]*resourceDispatch, result *Result) bool {
	for _, reg := range f.resources {
		if ctx.Err() != nil {
			return false
		}
		r := reg.fact
		var handler *model.Location
		rd := globalResources[reg.listedServer]
		if rd == nil {
			rd = reg.listed
		}
		switch {
		case reg.imported.name != "":
			if fn := resolveHandler(modules, reg.imported); fn != nil {
				handler = fn.location
				if !f.setResourceParameterTypes(&r, fn.params) {
					return false
				}
			}
		case rd != nil && r.URITemplate != "":
			if rd.readers == 1 {
				handler = rd.branches.Lookup(r.URITemplate, &f.remaining)
			}
		default:
			handler = r.SourceLocation
		}
		if handler == nil {
			result.UnresolvedRegistrations = append(result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: f.path, Line: r.SourceLocation.StartLine, Reason: "unresolved_resource",
			})
		} else {
			r.SourceLocation = handler
			params := make(map[string]bool, len(r.Parameters))
			for _, key := range r.Parameters {
				params[key] = true
			}
			var branch *model.Location
			if rd != nil {
				branch = handler
			}
			if mod := modules[handler.Path]; mod != nil {
				s := facts.Surface{ID: r.ResourceID, Name: r.Name, Location: *handler, Branch: branch, ResourceURI: branch != nil}
				f.propagate(ctx, modules, result, mod.locations[*handler], s, params, 0)
			}
		}
		result.Resources = append(result.Resources, r)
	}
	return f.remaining >= 0
}
