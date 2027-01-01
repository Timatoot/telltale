package python

import (
	"context"
	"maps"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

// These associations live only while the file's tree is open. The inventory
// is emitted in registration order, independently of the handlers' locations.
type walkState struct {
	loop       bool
	staticLoop *staticLoopCtx
	moduleLoop *moduleLoopCtx
	keyLoop    *keyDictLoopCtx
	classLoop  *classInstanceLoopCtx
	body       uintptr
	low        lowHandler
	factory    *functionDef
}

type lowServer struct {
	key                   serverInstanceKey
	provisional           bool
	constructorWired      bool
	origin                serverOrigin
	branches              map[string]*sitter.Node
	pendingBranches       []pendingLowBranch
	dispatchers           int
	callFnID              uint64
	callRef               serverRef
	listWires             []lowListWire
	readWires             []lowReadWire
	resources             *resourceDispatch
	promptBranches        map[string]promptBranch
	pendingPromptBranches []pendingPromptBranch
	promptReaders         int
	promptReader          *promptReaderSummary
}

type serverRef struct {
	localFnID uint64
	imported  symbol
}

type lowListWire struct {
	ref      serverRef
	location model.Location
	method   string
	loop     bool
	before   int
}

type lowReadWire struct {
	ref      serverRef
	location model.Location
}

type pendingLowBranch struct {
	expr *constExpr
	body *sitter.Node
}

type lowHandler struct {
	server     *lowServer
	resource   bool
	list       bool
	prompt     bool
	promptList bool
	promptGet  bool
	param      string
	body       uintptr
	loop       bool
}

type listedTool struct {
	index       int
	server      serverInstanceKey
	provisional bool
}

type handlerUse struct {
	index int
	body  uintptr
}

type functionDef struct {
	id               uint64
	node             *sitter.Node
	params           []model.Parameter
	annotation       serverKind
	inferred         serverKind
	sawReturn        bool
	listings         []*toolListExpr
	resourceListings []parsedResourceEntry
}

func (d *functionDef) observeReturn(kind serverKind) {
	if !d.sawReturn {
		d.inferred, d.sawReturn = kind, true
	} else if d.inferred != kind {
		d.inferred = unknownServer
	}
}

func (d *functionDef) returnKind() serverKind {
	if d.annotation != unknownServer {
		return d.annotation
	}
	return d.inferred
}

// Resolve annotation imports where the signature is defined. A later add_tool
// call can be in another scope or follow a reassignment of the import.
func (f *sourceFile) function(fn *sitter.Node, env *scope) *functionDef {
	def := &functionDef{id: f.fnID(fn), node: fn}
	for param := range children(fn.ChildByFieldName("parameters")) {
		if ident := parameterName(param); ident != nil {
			if f.isContextParam(param, env) {
				continue
			}
			def.params = append(def.params, f.parameter(f.text(ident), param, env))
		}
	}
	return def
}

func (f *sourceFile) deferFastTool(site, span *sitter.Node, fn *functionDef, imported symbol, args *sitter.Node, env *scope, loop bool, origin serverOrigin, fallbackGap string, hoisted bool, classHandler ...*classMethodRef) bool {
	savedTools := f.tools
	savedReg := f.registrations
	savedHandlers := f.handlers
	f.tools = nil
	f.registrations = nil
	f.handlers = nil
	ok := f.registerFunction(site, span, fn, imported, args, env, loop, origin, hoisted, classHandler...)
	stagedTools := f.tools
	stagedHandlers := f.handlers
	f.tools = savedTools
	f.registrations = savedReg
	f.handlers = savedHandlers
	if !ok {
		return false
	}
	var bodyID uintptr
	if len(stagedHandlers) > 0 {
		bodyID = stagedHandlers[0].body
	}
	for _, t := range stagedTools {
		f.deferredTools = append(f.deferredTools, deferredToolReg{
			origin:        origin,
			fallbackGap:   fallbackGap,
			site:          *f.location(site),
			reg:           t,
			handlerBodyID: bodyID,
		})
	}
	return true
}

func (f *sourceFile) deferWrapperTool(site, span *sitter.Node, fn *functionDef, imported symbol, args *sitter.Node, env *scope, loop bool, origin serverOrigin, method string) bool {
	savedTools := f.tools
	savedReg := f.registrations
	savedHandlers := f.handlers
	f.tools = nil
	f.registrations = nil
	f.handlers = nil
	ok := f.registerFunction(site, span, fn, imported, args, env, loop, origin, false)
	stagedTools := f.tools
	stagedHandlers := f.handlers
	f.tools = savedTools
	f.registrations = savedReg
	f.handlers = savedHandlers
	if !ok {
		return false
	}
	var bodyID uintptr
	if len(stagedHandlers) > 0 {
		bodyID = stagedHandlers[0].body
	}
	for _, t := range stagedTools {
		f.deferredWrapperTools = append(f.deferredWrapperTools, deferredWrapperTool{
			origin:        origin,
			method:        method,
			site:          *f.location(site),
			reg:           t,
			handlerBodyID: bodyID,
		})
	}
	return true
}

func isLowLevelDecoratorMethod(method string) bool {
	switch method {
	case "list_resources", "list_resource_templates", "read_resource", "list_tools", "call_tool", "list_prompts", "get_prompt":
		return true
	}
	return false
}

func (f *sourceFile) decoratorFunction(fn *sitter.Node, env *scope) *functionDef {
	def := f.function(fn, env)
	if fn == nil || fn.Parent() == nil || fn.Parent().Kind() != "decorated_definition" || env == nil {
		return def
	}
	if env.classSummary == nil && env.parent != nil {
		return def
	}
	if env.classSummary == nil {
		return def
	}
	parent := fn.Parent()
	kind := f.methodDecoratorKind(parent, env)
	if kind == "staticmethod" {
		return def
	}
	if kind == "" && f.methodClass(fn) == nil {
		return def
	}
	first := firstChild(fn.ChildByFieldName("parameters"))
	if first == nil {
		return def
	}
	ident := parameterName(first)
	if ident == nil || len(def.params) == 0 || def.params[0].Name != f.text(ident) {
		return def
	}
	def.params = def.params[1:]
	return def
}

func (f *sourceFile) decorator(dec *sitter.Node, env *scope, loop bool) bool {
	def := dec.Parent()
	fn := def.ChildByFieldName("definition")
	expr := firstChild(dec)
	if fn == nil || fn.Kind() != "function_definition" || expr == nil {
		return true
	}
	if expr.Kind() == "attribute" {
		method0 := f.text(expr.ChildByFieldName("attribute"))
		if method0 == "mcp_tool" {
			obj0 := expr.ChildByFieldName("object")
			if obj0 != nil && f.receiverIsKnownServer(obj0, env) {
				return f.registerFunction(dec, def, f.decoratorFunction(fn, env), symbol{}, nil, env, loop, f.serverValue(obj0, env).origin, false)
			}
			return true
		}
		if method0 == "tool" && f.isTrustedImportedServer(expr.ChildByFieldName("object"), env) {
			return f.registerFunction(dec, def, f.decoratorFunction(fn, env), symbol{}, nil, env, loop, f.serverValue(expr.ChildByFieldName("object"), env).origin, false)
		}
	}
	if expr.Kind() == "identifier" {
		if f.isBareToolDecorator(f.text(expr), env, dec) {
			return f.registerFunction(dec, def, f.decoratorFunction(fn, env), symbol{}, nil, env, loop, serverOrigin{}, false)
		}
		return true
	}
	if expr.Kind() == "call" {
		callee0 := expr.ChildByFieldName("function")
		if callee0 != nil && callee0.Kind() == "identifier" {
			if handled, ok := f.tryStageFactoryDecorator(dec, fn, callee0, expr.ChildByFieldName("arguments"), env, loop); handled {
				return ok
			}
			if f.isBareToolDecorator(f.text(callee0), env, dec) {
				return f.registerFunction(dec, def, f.decoratorFunction(fn, env), symbol{}, expr.ChildByFieldName("arguments"), env, loop, serverOrigin{}, false)
			}
			return true
		}
		if callee0 != nil && callee0.Kind() == "attribute" {
			m0 := f.text(callee0.ChildByFieldName("attribute"))
			if m0 != "tool" && m0 != "mcp_tool" {
				if handled, ok := f.tryStageFactoryDecorator(dec, fn, callee0, expr.ChildByFieldName("arguments"), env, loop); handled {
					return ok
				}
			}
			if m0 == "mcp_tool" {
				obj0 := callee0.ChildByFieldName("object")
				if obj0 != nil && f.receiverIsKnownServer(obj0, env) {
					return f.registerFunction(dec, def, f.decoratorFunction(fn, env), symbol{}, expr.ChildByFieldName("arguments"), env, loop, f.serverValue(obj0, env).origin, false)
				}
				return true
			}
			if m0 == "tool" && f.isTrustedImportedServer(callee0.ChildByFieldName("object"), env) {
				return f.registerFunction(dec, def, f.decoratorFunction(fn, env), symbol{}, expr.ChildByFieldName("arguments"), env, loop, f.serverValue(callee0.ChildByFieldName("object"), env).origin, false)
			}
		}
	}
	if expr.Kind() == "attribute" {
		receiver := f.serverValue(expr.ChildByFieldName("object"), env)
		method := f.text(expr.ChildByFieldName("attribute"))
		if method == "prompt" {
			ok, handled := f.recordPromptDecorator(dec, fn, nil, env, loop, receiver, expr.ChildByFieldName("object"))
			if handled {
				return ok
			}
		}
		if method == "tool" {
			if receiver.qualified == serverInstance {
				return f.registerFunction(dec, def, f.decoratorFunction(fn, env), symbol{}, nil, env, loop, receiver.origin, false)
			}
			if receiver.low == nil && receiver.origin.kind != originNone {
				return f.deferFastTool(dec, def, f.decoratorFunction(fn, env), symbol{}, nil, env, loop, receiver.origin, "", false)
			}
		}
		if receiver.low == nil && receiver.qualified != serverInstance && method != "resource" && !isLowLevelDecoratorMethod(method) {
			if receiver.origin.wrapper != nil {
				if receiver.origin.wrapper.toolMethod(method) {
					return f.deferWrapperTool(dec, def, f.decoratorFunction(fn, env), symbol{}, nil, env, loop, receiver.origin, method)
				}
				return true
			}
			if receiver.origin.kind != originNone {
				return f.deferWrapperTool(dec, def, f.decoratorFunction(fn, env), symbol{}, nil, env, loop, receiver.origin, method)
			}
		}
		return true
	}
	if expr.Kind() != "call" {
		return true
	}
	attr := expr.ChildByFieldName("function")
	if attr.Kind() != "attribute" {
		return true
	}
	receiver := f.serverValue(attr.ChildByFieldName("object"), env)
	method := f.text(attr.ChildByFieldName("attribute"))
	if method == "prompt" {
		ok, handled := f.recordPromptDecorator(dec, fn, expr.ChildByFieldName("arguments"), env, loop, receiver, attr.ChildByFieldName("object"))
		if handled {
			return ok
		}
	}
	if method == "tool" {
		if receiver.qualified == serverInstance {
			return f.registerFunction(dec, def, f.decoratorFunction(fn, env), symbol{}, expr.ChildByFieldName("arguments"), env, loop, receiver.origin, false)
		}
		if receiver.low == nil && receiver.origin.kind != originNone {
			return f.deferFastTool(dec, def, f.decoratorFunction(fn, env), symbol{}, expr.ChildByFieldName("arguments"), env, loop, receiver.origin, "", false)
		}
		return true
	}
	trustedImported := f.isTrustedImportedServer(attr.ChildByFieldName("object"), env)
	if method == "resource" && (receiver.qualified == serverInstance || trustedImported || (receiver.low == nil && receiver.origin.kind != originNone)) {
		args := expr.ChildByFieldName("arguments")
		uriNode := f.keyword(args, "uri")
		if uriNode == nil {
			uriNode = firstChild(args)
		}
		nameNode := f.keyword(args, "name")
		name := f.metadataLiteral(nameNode, env)
		var pendingName, pendingURI *constExpr
		if name == nil && nameNode != nil {
			pendingName = f.buildConstExpr(nameNode, env)
		}
		if name == nil && pendingName == nil && nameNode == nil {
			name = new(f.text(fn.ChildByFieldName("name")))
		}
		uri := f.metadataLiteral(uriNode, env)
		if uri == nil && uriNode != nil {
			pendingURI = f.buildConstExpr(uriNode, env)
		}
		if receiver.qualified == serverInstance || trustedImported {
			return f.recordResourceFull(dec, f.decoratorFunction(fn, env), name, uri, pendingName, pendingURI, symbol{}, nil, serverInstanceKey{}, false, false, loop)
		}
		savedRes := f.resources
		savedReg := f.registrations
		f.resources = nil
		f.registrations = nil
		ok := f.recordResourceFull(dec, f.decoratorFunction(fn, env), name, uri, pendingName, pendingURI, symbol{}, nil, serverInstanceKey{}, false, false, loop)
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
	if receiver.low == nil && receiver.qualified != serverInstance && !isLowLevelDecoratorMethod(method) {
		if receiver.origin.wrapper != nil {
			if receiver.origin.wrapper.toolMethod(method) {
				return f.deferWrapperTool(dec, def, f.decoratorFunction(fn, env), symbol{}, expr.ChildByFieldName("arguments"), env, loop, receiver.origin, method)
			}
			return true
		}
		if receiver.origin.kind != originNone {
			return f.deferWrapperTool(dec, def, f.decoratorFunction(fn, env), symbol{}, expr.ChildByFieldName("arguments"), env, loop, receiver.origin, method)
		}
	}
	srv := receiver.low
	if srv == nil && receiver.qualified != serverInstance && receiver.origin.kind != originNone {
		switch method {
		case "list_resources", "list_resource_templates", "read_resource", "list_tools", "call_tool", "list_prompts", "get_prompt":
			srv = f.provisionalServer(receiver.origin)
		}
	}
	if srv == nil {
		return true
	}
	h := lowHandler{server: srv, body: fn.ChildByFieldName("body").Id(), loop: loop}
	switch method {
	case "list_resources", "list_resource_templates":
		h.resource, h.list = true, true
		h.server.resources.hasListing = true
		f.resourceReaders = append(f.resourceReaders, fn)
	case "read_resource":
		h.resource = true
		h.server.resources.readers++
		if param := firstChild(fn.ChildByFieldName("parameters")); param != nil {
			h.param = f.text(parameterName(param))
		}
		f.resourceReaders = append(f.resourceReaders, fn)
	case "list_tools":
		h.list = true
	case "call_tool":
		h.server.dispatchers++
		h.server.callFnID = f.fnID(fn)
		if param := firstChild(fn.ChildByFieldName("parameters")); param != nil {
			h.param = f.text(parameterName(param))
		}
	case "list_prompts":
		h.prompt, h.promptList = true, true
	case "get_prompt":
		h.prompt, h.promptGet = true, true
		h.server.promptReaders++
		if param := firstChild(fn.ChildByFieldName("parameters")); param != nil {
			h.param = f.text(parameterName(param))
		}
		if h.server.promptReader == nil {
			h.server.promptReader = &promptReaderSummary{
				location:  *f.location(fn),
				templates: f.collectPromptTemplatesFromFunction(fn, env),
				bodyID:    h.body,
			}
		}
	default:
		return true
	}
	f.lowHandlers[fn.Id()] = h
	return true
}

func (f *sourceFile) addTool(call *sitter.Node, env *scope, state walkState) bool {
	if f.inDictKeyHelper(call) {
		return true
	}
	if f.isWrapperReturnCall(call) {
		return true
	}
	if f.matchClassToolRegister(call, env, state) {
		return f.remaining >= 0
	}
	loop := state.loop
	callee := call.ChildByFieldName("function")
	args := call.ChildByFieldName("arguments")
	var ref *sitter.Node
	factory := callee.Kind() == "call"
	if factory {
		ref = f.keyword(args, "fn")
		if ref == nil {
			ref = firstChild(args)
		}
		args = callee.ChildByFieldName("arguments")
		callee = callee.ChildByFieldName("function")
	}
	if callee.Kind() != "attribute" {
		return true
	}
	method := f.text(callee.ChildByFieldName("attribute"))
	switch method {
	case "tool":
	case "add_tool":
		if factory {
			return true
		}
	default:
		return true
	}
	if root, ok := f.enclosingFactoryRoot(call); ok {
		return f.recordFactoryGapCandidate(call, root)
	}
	receiver := f.serverValue(callee.ChildByFieldName("object"), env)
	deferred := receiver.qualified != serverInstance && receiver.low == nil && receiver.origin.kind != originNone
	if receiver.qualified != serverInstance && !deferred {
		if method == "add_tool" && receiver.low == nil && f.sdkLine != 0 {
			f.allowExpansion(64 + len(f.path))
			f.registrationGap(call, "unresolved_server_receiver")
		}
		return f.remaining >= 0
	}
	if !factory {
		ref = f.keyword(args, "fn")
		if method == "tool" && isDecoratorOrFactoryCall(call) {
			return true
		}
		if ref == nil {
			ref = firstChild(args)
		}
	}
	if f.isWrapperTemplateHandler(call, ref, env) {
		return true
	}
	if loop && state.staticLoop != nil {
		if loopReg := f.matchStaticLoopAddTool(call, ref, args, state.staticLoop); loopReg != nil {
			if deferred {
				fallbackGap := ""
				if method == "add_tool" && f.sdkLine != 0 {
					fallbackGap = "unresolved_server_receiver"
				}
				f.deferredLoops = append(f.deferredLoops, deferredLoopReg{
					origin:      receiver.origin,
					fallbackGap: fallbackGap,
					loop:        *loopReg,
				})
			} else {
				if receiver.origin.kind == originConcrete && receiver.origin.instance != (serverInstanceKey{}) {
					loopReg.serverKey = receiver.origin.instance
				}
				f.pendingLoops = append(f.pendingLoops, *loopReg)
			}
			return f.remaining >= 0
		}
	}
	fn, imported, classHandler := f.resolveHandlerTarget(ref, env)
	span := call
	if fn != nil {
		span = fn.node
	}
	hoisted := false
	if fn == nil && imported.file == "" && classHandler == nil {
		if sym, ok := f.hoistedFunctionRef(ref, env); ok {
			imported = sym
			hoisted = true
		}
	}
	if deferred {
		fallbackGap := ""
		if method == "add_tool" && f.sdkLine != 0 {
			fallbackGap = "unresolved_server_receiver"
		}
		return f.deferFastTool(call, span, fn, imported, args, env, loop, receiver.origin, fallbackGap, hoisted, classHandler)
	}
	return f.registerFunction(call, span, fn, imported, args, env, loop, receiver.origin, hoisted, classHandler)
}

func (f *sourceFile) hoistedFunctionRef(ref *sitter.Node, env *scope) (symbol, bool) {
	for depth := 0; ref != nil && ref.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		ref = firstChild(ref)
	}
	if ref == nil || ref.Kind() != "identifier" {
		return symbol{}, false
	}
	name := f.text(ref)
	if f.unstable[name] {
		return symbol{}, false
	}
	for s := env; s != nil; s = s.parent {
		if _, bound := s.names[name]; bound {
			return symbol{}, false
		}
		if s.parent != nil {
			if _, local := s.writes[name]; local {
				return symbol{}, false
			}
			continue
		}
		if reassigned, ok := s.writes[name]; ok && !reassigned {
			return symbol{file: f.path, name: name}, true
		}
		return symbol{}, false
	}
	return symbol{}, false
}

func (f *sourceFile) wiredHandlerRef(ref *sitter.Node, env *scope) (serverRef, bool) {
	if ref == nil {
		return serverRef{}, false
	}
	for depth := 0; ref != nil && ref.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		ref = firstChild(ref)
	}
	if ref == nil {
		return serverRef{}, false
	}
	if fn, imported := f.handler(ref, env); fn != nil {
		return serverRef{localFnID: fn.id}, true
	} else if imported.file != "" && imported.name != "" {
		return serverRef{imported: imported}, true
	}
	if ref.Kind() == "attribute" {
		if sym := f.moduleAttrSymbol(ref.ChildByFieldName("object"), f.text(ref.ChildByFieldName("attribute")), env); sym.file != "" && sym.name != "" {
			return serverRef{imported: sym}, true
		}
	}
	if ref.Kind() == "identifier" {
		name := f.text(ref)
		if !f.unstable[name] {
			for s := env; s != nil; s = s.parent {
				if s.parent == nil {
					if reassigned, ok := s.writes[name]; ok && !reassigned {
						return serverRef{imported: symbol{file: f.path, name: name}}, true
					}
				} else if _, local := s.names[name]; local {
					break
				}
			}
		}
	}
	return serverRef{}, false
}

// handleImperativeLowDecorator recognizes server.list_tools()(handler) and
// server.call_tool()(handler) expression wiring on a tracked low-level Server.
func (f *sourceFile) handleImperativeLowDecorator(call *sitter.Node, env *scope, loop bool) bool {
	if call == nil || call.Kind() != "call" {
		return true
	}
	decoratorCall := call.ChildByFieldName("function")
	if decoratorCall == nil || decoratorCall.Kind() != "call" {
		return true
	}
	attr := decoratorCall.ChildByFieldName("function")
	if attr == nil || attr.Kind() != "attribute" {
		return true
	}
	method := f.text(attr.ChildByFieldName("attribute"))
	if !isLowLevelDecoratorMethod(method) {
		return true
	}
	receiver := f.serverValue(attr.ChildByFieldName("object"), env)
	if receiver.qualified == serverInstance {
		return true
	}
	srv := receiver.low
	if srv == nil && receiver.origin.kind != originNone {
		srv = f.provisionalServer(receiver.origin)
	}
	if srv == nil {
		return true
	}
	args := call.ChildByFieldName("arguments")
	var refNode *sitter.Node
	count := 0
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
			return true
		}
		count++
		if count > 1 {
			return true
		}
		refNode = arg
	}
	if refNode == nil {
		return true
	}
	if !f.allowExpansion(64 + len(method) + len(f.path)) {
		return false
	}
	ref, ok := f.wiredHandlerRef(refNode, env)
	loc := *f.location(call)
	switch method {
	case "list_tools", "list_resources", "list_resource_templates":
		if !ok {
			reason := "dynamic_listing"
			if method != "list_tools" {
				reason = "unresolved_resource"
			}
			f.registrationGap(call, reason)
			return f.remaining >= 0
		}
		if method != "list_tools" {
			srv.resources.hasListing = true
		}
		srv.listWires = append(srv.listWires, lowListWire{ref: ref, location: loc, method: method, loop: loop, before: len(f.tools)})
	case "call_tool":
		srv.dispatchers++
		if ok {
			if ref.localFnID != 0 {
				srv.callFnID = ref.localFnID
			} else {
				srv.callRef = ref
			}
		}
	case "read_resource":
		if !ok {
			f.registrationGap(call, "unresolved_resource")
			return f.remaining >= 0
		}
		srv.resources.readers++
		srv.readWires = append(srv.readWires, lowReadWire{ref: ref, location: loc})
	}
	return true
}

func (f *sourceFile) looksLikeToolListing(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > maxConstDepth {
		return false
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "list", "tuple", "expression_list":
		for child := range children(n) {
			if child.Kind() == "list_splat" {
				if f.looksLikeToolListing(firstChild(child), env, depth+1) {
					return true
				}
				continue
			}
			if f.looksLikeToolListing(child, env, depth+1) {
				return true
			}
		}
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil && env.resolve(f.text(fn)) == "mcp.types.Tool" {
			return true
		}
		if _, ok := f.parseJSONManifestLoad(n, env); ok {
			return true
		}
		_, ok := f.toolListHelperSymbol(n, env)
		return ok
	case "subscript":
		if key := f.metadataLiteral(n.ChildByFieldName("subscript"), env); key != nil && *key == "tools" {
			base := n.ChildByFieldName("value")
			if base != nil && (base.Kind() == "call" || base.Kind() == "identifier") {
				return f.looksLikeToolListing(base, env, depth+1)
			}
		}
		return false
	case "dictionary":
		return f.descriptorFromManifestDict(n, env) != nil
	case "identifier":
		b := f.lookupListing(env, f.text(n))
		return b.tool != nil || b.toolList != nil || b.imported.file != ""
	case "attribute":
		b := f.listedBinding(n, env)
		return b.imported.file != ""
	case "binary_operator":
		op := n.ChildByFieldName("operator")
		if op != nil && f.text(op) == "+" {
			return f.looksLikeToolListing(n.ChildByFieldName("left"), env, depth+1) ||
				f.looksLikeToolListing(n.ChildByFieldName("right"), env, depth+1)
		}
	}
	return false
}

func (f *sourceFile) recordFunctionListing(def *functionDef, stmt *sitter.Node, env *scope) {
	if def == nil || stmt == nil || f.remaining < 0 {
		return
	}
	expr := firstChild(stmt)
	if expr == nil || !f.looksLikeToolListing(expr, env, 0) {
		return
	}
	if list := f.buildToolListExpr(expr, env, 0); list != nil {
		def.listings = append(def.listings, list)
	}
}

func isDecoratorOrFactoryCall(call *sitter.Node) bool {
	if parent := call.Parent(); parent != nil {
		if parent.Kind() == "decorator" {
			return true
		}
		if parent.Kind() == "call" {
			if fn := parent.ChildByFieldName("function"); fn != nil && fn.Id() == call.Id() {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) registrationName(site, args *sitter.Node) *sitter.Node {
	if name := f.keyword(args, "name"); name != nil {
		return name
	}
	if site.Kind() == "decorator" || site.ChildByFieldName("function").Kind() == "call" {
		for arg := range children(args) {
			if arg.Kind() != "keyword_argument" {
				return arg
			}
		}
		return nil
	}
	// add_tool takes the callable first. A second positional argument or an
	// unpacked argument can supply the public name.
	if site.Kind() == "call" {
		haveHandler := false
		for arg := range children(args) {
			switch arg.Kind() {
			case "keyword_argument":
				continue
			case "dictionary_splat", "list_splat":
				return arg
			}
			if haveHandler {
				return arg
			}
			haveHandler = true
		}
	}
	return nil
}

func (f *sourceFile) registrationDescription(site, args *sitter.Node) *sitter.Node {
	if desc := f.keyword(args, "description"); desc != nil {
		return desc
	}
	if site.Kind() == "call" && site.ChildByFieldName("function").Kind() != "call" {
		pos := 0
		for arg := range children(args) {
			switch arg.Kind() {
			case "keyword_argument":
				continue
			case "dictionary_splat", "list_splat":
				return arg
			}
			pos++
			if pos == 3 {
				return arg
			}
		}
	}
	return keywordSplat(args)
}

// Charge fixed registration bookkeeping and repeated path bytes against the
// per-file expansion limit, including entries that only emit coverage gaps.
func (f *sourceFile) allowRegistration() bool {
	const recordBytes = 256
	return f.allowExpansion(recordBytes + len(f.path))
}

func (f *sourceFile) registerFunction(site, span *sitter.Node, fn *functionDef, imported symbol, args *sitter.Node, env *scope, loop bool, server serverOrigin, hoisted bool, classHandler ...*classMethodRef) bool {
	var classTarget *classMethodRef
	if len(classHandler) > 0 {
		classTarget = classHandler[0]
	}
	var name *string
	reason := ""
	if !f.allowRegistration() {
		return false
	}
	switch {
	case fn != nil:
		if !f.allowExpansion(int(fn.node.EndByte() - fn.node.StartByte())) {
			return false
		}
		defaultName := f.text(fn.node.ChildByFieldName("name"))
		name = &defaultName
	case classTarget != nil:
		if classTarget.method == "" {
			reason = "unresolved_handler"
		}
	case imported.name == "":
		reason = "unresolved_handler"
	}
	helperRef, helperCandidate := summaryRef{}, false
	if !loop {
		helperRef, helperCandidate = f.kwargsHelperCallRef(args, env)
	}
	var pendingHelper *pendingKwargsHelper
	var explicit *sitter.Node
	var explicitDescNode *sitter.Node
	if helperCandidate {
		pendingHelper = &pendingKwargsHelper{ref: helperRef, site: *f.location(site)}
		if nameNode := f.registrationName(site, args); nameNode != nil && nameNode.Kind() != "dictionary_splat" && nameNode.Kind() != "list_splat" {
			pendingHelper.explicitName = true
			if nameNode.Kind() != "none" {
				explicit = nameNode
			}
		}
		if descNode := f.registrationDescription(site, args); descNode != nil && descNode.Kind() != "dictionary_splat" && descNode.Kind() != "list_splat" {
			pendingHelper.explicitDesc = true
			explicitDescNode = descNode
		}
		pendingHelper.explicitTitle, pendingHelper.explicitAnnotations, pendingHelper.explicitHints, pendingHelper.explicitHint = f.kwargsExplicitFlags(args)
	} else {
		explicit = f.registrationName(site, args)
	}
	hasName := explicit != nil && explicit.Kind() != "none"
	var pendingName *constExpr
	if hasName {
		name = f.metadataLiteral(explicit, env)
		if name == nil {
			pendingName = f.buildConstExpr(explicit, env)
			if pendingName == nil {
				reason = "computed_name"
			}
		}
	}
	if loop {
		name, pendingName, reason = nil, nil, "loop_registration"
	}
	tool := f.newTool(name, site, span, reason)
	outputSchema := f.keyword(args, "output_schema")
	if outputSchema == nil {
		outputSchema = f.keyword(args, "outputSchema")
	}
	tool.RawOutputSchema = f.captureRawJSONSchema(outputSchema)
	tool.pendingName = pendingName
	tool.localHoisted = hoisted
	if classTarget != nil {
		copyRef := *classTarget
		tool.classHandler = &copyRef
	}
	if server.kind == originConcrete && server.instance != (serverInstanceKey{}) {
		tool.serverKey = server.instance
	}
	if site.Kind() == "call" && fn != nil {
		tool.DeclarationLocation = f.location(site)
	}
	tool.imported = imported
	tool.inheritName = !hasName && !loop && pendingName == nil
	tool.ParametersIncomplete = fn == nil
	if pendingHelper != nil {
		switch {
		case pendingHelper.explicitDesc:
			desc := explicitDescNode
			if desc != nil && desc.Kind() == "none" {
				desc = nil
			}
			tool.inheritDoc = desc == nil
			if desc == nil && fn != nil {
				desc = docstring(fn.node)
			}
			if desc != nil || fn != nil {
				tool.DeclaredDescription, tool.DescriptionResolved = f.toolDescription(&tool, desc, env)
			} else if imported.name == "" && classTarget == nil {
				tool.gaps = append(tool.gaps, "description")
			}
		case fn != nil:
			pendingHelper.hasFallbackDoc = true
			if doc := docstring(fn.node); doc != nil {
				probe := registration{}
				pendingHelper.fallbackDoc, pendingHelper.fallbackDocResolved = f.toolDescription(&probe, doc, env)
				pendingHelper.fallbackDocVisible = probe.DescriptionVisibleNUL
				pendingHelper.fallbackDocGap = slices.Contains(probe.gaps, "description")
			} else {
				pendingHelper.fallbackDocResolved = true
			}
		case imported.name == "" && classTarget == nil:
			pendingHelper.noHandler = true
		default:
			tool.inheritDoc = true
		}
		if pendingHelper.explicitTitle || pendingHelper.explicitAnnotations || pendingHelper.explicitHints {
			tool.Annotations, tool.DeclaredTitle, tool.TitleOpaque, tool.AnnotationTitleOpaque = f.readHintsIgnoringSplat(&tool, args, env)
		}
		tool.pendingKwargsHelper = pendingHelper
	} else {
		desc := f.registrationDescription(site, args)
		if desc != nil && desc.Kind() == "none" {
			desc = nil
		}
		tool.inheritDoc = desc == nil
		if desc == nil && fn != nil {
			desc = docstring(fn.node)
		}
		if desc != nil || fn != nil {
			tool.DeclaredDescription, tool.DescriptionResolved = f.toolDescription(&tool, desc, env)
		} else if imported.name == "" && classTarget == nil {
			tool.gaps = append(tool.gaps, "description")
		}
		tool.Annotations, tool.DeclaredTitle, tool.TitleOpaque, tool.AnnotationTitleOpaque = f.readHints(&tool, args, env)
	}
	if fn != nil {
		tool.Parameters = slices.Clone(fn.params)
		tool.parameterGaps()
		f.handlers = append(f.handlers, handlerUse{len(f.tools), fn.node.ChildByFieldName("body").Id()})
	}
	f.tools = append(f.tools, tool)
	return true
}

func (f *sourceFile) newTool(name *string, site, span *sitter.Node, reason string) registration {
	tool := registration{name: name}
	if name != nil {
		tool.Name = *name
	}
	if reason != "" {
		f.registrationGap(site, reason)
	}
	tool.SourceLocation = f.location(span)
	return tool
}

func (f *sourceFile) registrationGap(n *sitter.Node, reason string) {
	gap := model.UnresolvedRegistration{
		Path: f.path, Line: int(n.StartPosition().Row) + 1, Reason: reason,
	}
	if f.activeProvKey != (serverInstanceKey{}) {
		if f.provisionalGaps == nil {
			f.provisionalGaps = make(map[serverInstanceKey][]model.UnresolvedRegistration)
		}
		f.provisionalGaps[f.activeProvKey] = append(f.provisionalGaps[f.activeProvKey], gap)
		return
	}
	f.registrations = append(f.registrations, gap)
}

func (f *sourceFile) location(n *sitter.Node) *model.Location {
	start, end := n.StartPosition(), n.EndPosition()
	return &model.Location{Path: f.path, StartLine: int(start.Row) + 1, StartColumn: int(start.Column) + 1,
		EndLine: int(end.Row) + 1, EndColumn: int(end.Column) + 1}
}

// Only returned descriptors advertise tools. Calls elsewhere in the listing
// function (logging, temporaries, nested functions) do not declare entries.
func (f *sourceFile) listReturn(n *sitter.Node, env *scope, state walkState) bool {
	if state.low.server != nil && state.low.server.provisional {
		prev := f.activeProvKey
		f.activeProvKey = state.low.server.key
		defer func() { f.activeProvKey = prev }()
	}
	seq := firstChild(n)
	for depth := 0; seq != nil && seq.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		seq = firstChild(seq)
	}
	if seq != nil && seq.Kind() == "identifier" {
		key := state.low.body
		if key == 0 {
			key = state.body
		}
		if builds := f.lowListBuilds[key]; builds != nil {
			if expr := builds[f.text(seq)]; expr != nil {
				if !f.allowRegistration() {
					return false
				}
				f.listedExprs = append(f.listedExprs, listedExprImport{
					expr: expr, location: f.location(n), serverKey: state.low.server.key, provisional: state.low.server.provisional, loop: state.loop, before: len(f.tools),
				})
				return f.remaining >= 0
			}
		}
	}
	if !f.isSimpleInlineListReturn(seq, env) {
		if !f.allowRegistration() {
			return false
		}
		if expr := f.buildToolListExpr(seq, env, 0); expr != nil {
			f.listedExprs = append(f.listedExprs, listedExprImport{
				expr: expr, location: f.location(n), serverKey: state.low.server.key, provisional: state.low.server.provisional, loop: state.loop, before: len(f.tools),
			})
			return f.remaining >= 0
		}
		f.registrationGap(n, "dynamic_listing")
		return true
	}
	for entry := range children(seq) {
		if !f.allowRegistration() {
			return false
		}
		desc := f.parseToolCall(entry, env)
		var site *model.Location
		if desc != nil {
			site = desc.location
		} else {
			b := f.listedBinding(entry, env)
			desc = b.tool
			if desc == nil && b.imported.file != "" {
				f.listedImports = append(f.listedImports, listedImport{
					ref: b.imported, location: f.location(entry), serverKey: state.low.server.key, provisional: state.low.server.provisional, loop: state.loop, before: len(f.tools),
				})
				continue
			}
			if desc != nil {
				site = f.location(entry)
			}
		}
		if desc == nil {
			f.registrationGap(entry, "dynamic_listing")
			continue
		}
		if !f.allowExpansion(desc.metadataBytes) {
			return false
		}
		var gaps []model.UnresolvedRegistration
		tool := desc.registration(site, state.loop, &gaps)
		for _, g := range gaps {
			if f.activeProvKey != (serverInstanceKey{}) {
				if f.provisionalGaps == nil {
					f.provisionalGaps = make(map[serverInstanceKey][]model.UnresolvedRegistration)
				}
				f.provisionalGaps[f.activeProvKey] = append(f.provisionalGaps[f.activeProvKey], g)
			} else {
				f.registrations = append(f.registrations, g)
			}
		}
		tool.listedServer = state.low.server.key
		tool.provisional = state.low.server.provisional
		if tool.name != nil || tool.pendingName != nil {
			f.listings = append(f.listings, listedTool{len(f.tools), state.low.server.key, state.low.server.provisional})
		}
		f.tools = append(f.tools, tool)
	}
	return true
}

func (f *sourceFile) parseToolCall(call *sitter.Node, env *scope) *toolDescriptor {
	if call == nil || call.Kind() != "call" || env.resolve(f.text(call.ChildByFieldName("function"))) != "mcp.types.Tool" {
		return nil
	}
	args := call.ChildByFieldName("arguments")
	nameNode := f.keyword(args, "name")
	name := f.metadataLiteral(nameNode, env)
	var pendingName *constExpr
	if name == nil && nameNode != nil {
		pendingName = f.buildConstExpr(nameNode, env)
	}
	tool := registration{name: name}
	desc := f.keyword(args, "description")
	if desc == nil {
		desc = keywordSplat(args)
	} else if desc.Kind() == "none" {
		desc = nil
	}
	tool.DeclaredDescription, tool.DescriptionResolved = f.toolDescription(&tool, desc, env)
	tool.Annotations, tool.DeclaredTitle, tool.TitleOpaque, tool.AnnotationTitleOpaque = f.readHints(&tool, args, env)
	schema := f.keyword(args, "inputSchema")
	if schema == nil {
		schema = keywordSplat(args)
	}
	tool.Parameters, tool.ParametersIncomplete = f.schemaParameters(&tool, schema, env)
	outputSchema := f.keyword(args, "outputSchema")
	if outputSchema == nil {
		outputSchema = f.keyword(args, "output_schema")
	}
	d := &toolDescriptor{
		name: tool.name, declaredDescription: tool.DeclaredDescription, descriptionResolved: tool.DescriptionResolved,
		descriptionVisibleNUL: tool.DescriptionVisibleNUL,
		annotations:           tool.Annotations, declaredTitle: tool.DeclaredTitle, titleOpaque: tool.TitleOpaque,
		annotationTitleOpaque: tool.AnnotationTitleOpaque, parameters: tool.Parameters,
		parametersIncomplete: tool.ParametersIncomplete, rawInputSchema: f.captureRawJSONSchema(schema),
		rawOutputSchema: f.captureRawJSONSchema(outputSchema), gaps: tool.gaps, schemaGap: tool.ParametersIncomplete,
		location:    f.location(call),
		pendingName: pendingName, pendingDesc: tool.pendingDesc, pendingTitle: tool.pendingTitle, pendingAnnTitle: tool.pendingAnnTitle,
	}
	if d.name == nil && d.pendingName == nil {
		d.nameReason = "computed_name"
	}
	for _, value := range []*string{d.name, d.declaredDescription, d.declaredTitle, d.annotations.Title} {
		if value != nil {
			d.metadataBytes += len(*value)
		}
	}
	for _, p := range d.parameters {
		d.metadataBytes += 64 + len(p.Name) + len(p.DeclaredType)
		if p.Description != nil {
			d.metadataBytes += len(*p.Description)
		}
	}
	for _, gap := range d.gaps {
		d.metadataBytes += 16 + len(gap)
	}
	return d
}

func (f *sourceFile) bindToolAssignment(b *binding, assignment, value *sitter.Node, env *scope, name string) bool {
	if value == nil || value.Kind() != "call" || env.writes[name] {
		return true
	}
	module := env.parent == nil && moduleStatement(assignment.Parent())
	block := assignment.Parent().Parent()
	local := block.Kind() == "block" && block.Parent().Kind() == "function_definition"
	if !module && !local {
		return true
	}
	if desc := f.parseToolCall(value, env); desc != nil {
		b.tool, b.export = desc, module
		return f.allowRegistration() && f.allowExpansion(desc.metadataBytes)
	}
	return true
}

func (f *sourceFile) listedBinding(entry *sitter.Node, env *scope) binding {
	switch entry.Kind() {
	case "identifier":
		return f.lookupListing(env, f.text(entry))
	case "attribute":
		obj := f.text(entry.ChildByFieldName("object"))
		root, rest, dotted := strings.Cut(obj, ".")
		if mod := f.lookupListing(env, root).qualified; mod != "" {
			if !f.allowExpansion(len(mod) + len(rest)) {
				return binding{}
			}
			if dotted {
				mod += "." + rest
			}
			return binding{imported: f.symbol(mod, f.text(entry.ChildByFieldName("attribute")))}
		}
	}
	return binding{}
}

func (f *sourceFile) lookupListing(s *scope, name string) binding {
	for ; s != nil; s = s.parent {
		reassigned, local := s.writes[name]
		if reassigned {
			return binding{}
		}
		if b, ok := s.names[name]; ok {
			return b
		}
		if local {
			if s.parent == nil {
				// The callback can reference a module descriptor declared later.
				return binding{imported: symbol{file: f.path, name: name}}
			}
			return binding{}
		}
	}
	return binding{}
}

// An opaque expression or dictionary expansion does not establish the set
// of parameter names. Only compare a complete literal set with live metadata.
func (f *sourceFile) literalKeys(dict *sitter.Node) (map[string]*sitter.Node, bool) {
	if dict.Kind() != "dictionary" {
		return nil, false
	}
	keys := make(map[string]*sitter.Node)
	complete := true
	for pair := range children(dict) {
		key := f.literal(pair.ChildByFieldName("key"))
		if pair.Kind() != "pair" || key == nil {
			// A later expansion or computed key can override earlier entries.
			clear(keys)
			complete = false
			continue
		}
		keys[*key] = pair.ChildByFieldName("value")
	}
	return keys, complete
}

func (f *sourceFile) schemaParameters(tool *registration, schema *sitter.Node, env *scope) ([]model.Parameter, bool) {
	if schema == nil {
		return nil, true
	}
	fields, complete := f.literalKeys(schema)
	incomplete := !complete || fields["$ref"] != nil || fields["allOf"] != nil || fields["oneOf"] != nil || fields["anyOf"] != nil
	properties := fields["properties"]
	if properties == nil {
		return nil, incomplete
	}
	props, allNames := f.literalKeys(properties)
	var params []model.Parameter
	for _, key := range slices.Sorted(maps.Keys(props)) {
		spec := props[key]
		p := model.Parameter{Name: key}
		if spec.Kind() == "dictionary" {
			specFields, specComplete := f.literalKeys(spec)
			if typ := f.literal(specFields["type"]); typ != nil {
				p.DeclaredType = *typ
			}
			desc := specFields["description"]
			switch {
			case desc != nil && desc.Kind() == "none":
				p.DescriptionResolved = true
			case desc != nil:
				p.Description, p.DescriptionResolved = f.description(tool, "param:"+key+".description", desc, env)
			case !specComplete || specFields["$ref"] != nil:
				tool.gaps = append(tool.gaps, "param:"+key+".description")
			default:
				p.DescriptionResolved = true
			}
		} else {
			tool.gaps = append(tool.gaps, "param:"+key+".description")
		}
		params = append(params, p)
	}
	return params, incomplete || !allNames
}

func (f *sourceFile) enterBlock(body *sitter.Node, state walkState, env *scope) (walkState, *scope) {
	parent := body.Parent()
	if parent.Kind() == "function_definition" {
		h := f.lowHandlers[parent.Id()]
		return walkState{body: body.Id(), low: h, loop: h.loop, factory: state.factory}, env
	}
	h := state.low
	if h.server == nil {
		consequence := parent.ChildByFieldName("consequence")
		if consequence != nil && consequence.Id() == body.Id() {
			f.observePyRouterBranch(parent, body, env, state)
		}
		return state, env
	}
	if h.list {
		return state, env
	}
	consequence := parent.ChildByFieldName("consequence")
	if consequence == nil || consequence.Id() != body.Id() {
		return state, env
	}
	if h.promptList {
		return state, env
	}
	if h.promptGet {
		if name, expr := f.dispatchName(parent, h, env); name != nil || expr != nil {
			templates := f.collectPromptTemplatesFromBlock(body, env)
			if name != nil {
				if h.server.promptBranches == nil {
					h.server.promptBranches = make(map[string]promptBranch)
				}
				branch := promptBranch{location: f.location(body), templates: templates, bodyID: h.body}
				if _, dup := h.server.promptBranches[*name]; dup {
					h.server.promptBranches[*name] = promptBranch{}
				} else {
					h.server.promptBranches[*name] = branch
				}
			} else if expr != nil {
				h.server.pendingPromptBranches = append(h.server.pendingPromptBranches, pendingPromptBranch{
					expr:   expr,
					branch: promptBranch{location: f.location(body), templates: templates, bodyID: h.body},
				})
			}
		}
		return state, env
	}
	if h.resource {
		f.resourceBranch(parent, body, h, env)
		f.locations[*f.location(body)] = f.graphs[state.body]
		return state, &scope{parent: env, names: make(map[string]binding)}
	}
	if name, expr := f.dispatchName(parent, h, env); name != nil || expr != nil {
		if name != nil {
			h.server.recordBranch(*name, body)
		} else {
			h.server.pendingBranches = append(h.server.pendingBranches, pendingLowBranch{expr: expr, body: body})
		}
		if owner := f.graphs[state.body]; owner != nil {
			branch := &facts.FunctionSummary{Path: f.path, Name: owner.Name, Params: owner.Params}
			f.graphs[body.Id()] = branch
			if f.branchOwners == nil {
				f.branchOwners = make(map[*facts.FunctionSummary]*facts.FunctionSummary)
			}
			f.branchOwners[branch] = owner
		}
		state.body = body.Id()
		return state, &scope{parent: env, names: make(map[string]binding)}
	}
	return state, env
}

func (f *sourceFile) isDispatchParam(receiver *sitter.Node, h lowHandler, env *scope) bool {
	if receiver == nil {
		return false
	}
	if receiver.Kind() == "call" && f.text(receiver.ChildByFieldName("function")) == "str" && !env.hasName("str") {
		arg := onlyChild(receiver.ChildByFieldName("arguments"))
		if arg == nil {
			return false
		}
		receiver = arg
	}
	return receiver != nil && receiver.Kind() == "identifier" && env.lookup(f.text(receiver)).dispatch == h.server
}

func (f *sourceFile) dispatchCaseValue(clause *sitter.Node, h lowHandler, env *scope) (*string, *constExpr) {
	parent := clause.Parent()
	match := parent.Parent()
	// Exact arity also excludes guards, tuple subjects and sequence patterns.
	if match.Kind() != "match_statement" || match.ChildCount() != 4 || clause.ChildCount() != 4 {
		return nil, nil
	}
	if !isDispatchContainer(match.Parent(), h.body) || !f.isDispatchParam(match.ChildByFieldName("subject"), h, env) {
		return nil, nil
	}
	value := firstChild(firstChild(clause))
	if value == nil {
		return nil, nil
	}
	if value.Kind() == "dotted_name" {
		ce := f.dottedConstExpr(value, env)
		if ce == nil {
			return nil, nil
		}
		if !exprHasImport(ce) {
			if s := evalLocalConstString(ce, &f.remaining, 0); s != nil {
				return s, nil
			}
		}
		return nil, ce
	}
	if s := f.metadataLiteral(value, env); s != nil {
		return s, nil
	}
	return nil, f.buildConstExpr(value, env)
}

// Attribute only direct literal/constant branches on the dispatch argument. Guarded
// patterns and opaque lookups retain the listing and an unresolved_dispatch gap.
func (f *sourceFile) dispatchName(clause *sitter.Node, h lowHandler, env *scope) (*string, *constExpr) {
	var arg, value *sitter.Node
	parent := clause.Parent()
	switch clause.Kind() {
	case "if_statement", "elif_clause":
		if clause.Kind() == "elif_clause" {
			parent = parent.Parent()
		}
		cond := clause.ChildByFieldName("condition")
		if cond.Kind() != "comparison_operator" || cond.ChildCount() != 3 || cond.Child(1).Kind() != "==" {
			return nil, nil
		}
		arg, value = cond.Child(0), cond.Child(2)
		if f.isDispatchParam(value, h, env) {
			arg, value = value, arg
		}
	case "case_clause":
		return f.dispatchCaseValue(clause, h, env)
	default:
		return nil, nil
	}
	if !isDispatchContainer(parent, h.body) || !f.isDispatchParam(arg, h, env) {
		return nil, nil
	}
	if s := f.metadataLiteral(value, env); s != nil {
		return s, nil
	}
	return nil, f.buildConstExpr(value, env)
}

func (s *lowServer) recordBranch(name string, body *sitter.Node) {
	if _, duplicate := s.branches[name]; duplicate {
		s.branches[name] = nil
	} else {
		s.branches[name] = body
	}
}

func (f *sourceFile) finishHandlers(ctx context.Context) bool {
	f.bindRouterLocalFns()
	if f.dispatches == nil {
		f.dispatches = make(map[serverInstanceKey]*dispatchSummary)
	}
	if f.resourceDispatches == nil {
		f.resourceDispatches = make(map[serverInstanceKey]*resourceDispatch)
	}
	if f.provisionalLows == nil {
		f.provisionalLows = make(map[serverInstanceKey]*provisionalLowSummary)
	}
	var lowKeys []uintptr
	for k := range f.lowInstances {
		lowKeys = append(lowKeys, k)
	}
	slices.SortFunc(lowKeys, func(a, b uintptr) int {
		return cmpInstanceKey(f.lowInstances[a].key, f.lowInstances[b].key)
	})
	for _, k := range lowKeys {
		server := f.lowInstances[k]
		if ctx.Err() != nil {
			return false
		}
		summary := &dispatchSummary{dispatchers: server.dispatchers}
		if server.dispatchers == 1 {
			if server.callFnID != 0 {
				if def := f.fnDefsByID[server.callFnID]; def != nil {
					summary.callRouter = f.buildLocalFunctionSummary(def)
				}
			} else if server.callRef.imported.file != "" || server.callRef.imported.name != "" {
				summary.callRef = server.callRef.imported
			}
		}
		if len(server.branches) != 0 {
			summary.branches = make(map[string]dispatchBranch, len(server.branches))
		}
		for _, name := range slices.Sorted(maps.Keys(server.branches)) {
			body := server.branches[name]
			if ctx.Err() != nil || !f.allowExpansion(64+len(name)+len(f.path)) {
				return false
			}
			if body != nil {
				summary.branches[name] = dispatchBranch{location: f.location(body), body: f.bodySummary(body.Id())}
			}
		}
		for _, pb := range server.pendingBranches {
			if ctx.Err() != nil || !f.allowExpansion(64+len(f.path)) {
				return false
			}
			if pb.body != nil {
				summary.pendingBranches = append(summary.pendingBranches, pendingBranch{
					expr: pb.expr, location: f.location(pb.body), body: f.bodySummary(pb.body.Id()),
				})
			}
		}
		var prov *provisionalLowSummary
		var promptDisp *promptDispatch
		if server.promptReaders > 0 || len(server.promptBranches) > 0 || len(server.pendingPromptBranches) > 0 || server.promptReader != nil {
			for name, branch := range server.promptBranches {
				if branch.bodyID != 0 {
					branch.body = f.bodySummary(branch.bodyID)
					server.promptBranches[name] = branch
				}
			}
			for i := range server.pendingPromptBranches {
				if id := server.pendingPromptBranches[i].branch.bodyID; id != 0 {
					server.pendingPromptBranches[i].branch.body = f.bodySummary(id)
				}
			}
			reader := server.promptReader
			if reader != nil && reader.bodyID != 0 {
				copied := *reader
				copied.body = f.bodySummary(copied.bodyID)
				reader = &copied
			}
			promptDisp = &promptDispatch{
				readers:         server.promptReaders,
				branches:        server.promptBranches,
				pendingBranches: server.pendingPromptBranches,
				reader:          reader,
			}
		}
		if server.provisional {
			prov = &provisionalLowSummary{
				key:              server.key,
				origin:           server.origin,
				dispatch:         summary,
				resourceDispatch: server.resources,
				promptDispatch:   promptDisp,
				registrations:    f.provisionalGaps[server.key],
			}
			f.provisionalLows[server.key] = prov
		} else {
			f.dispatches[server.key] = summary
			f.resourceDispatches[server.key] = server.resources
			if promptDisp != nil {
				f.promptDispatches[server.key] = promptDisp
			}
		}
		for _, w := range server.listWires {
			loc := w.location
			var localFn *functionSummary
			if w.ref.localFnID != 0 {
				if def := f.fnDefsByID[w.ref.localFnID]; def != nil {
					localFn = f.buildLocalFunctionSummary(def)
				}
			}
			if w.method == "list_tools" {
				lf := listedFunctionImport{
					localFn:     localFn,
					ref:         w.ref.imported,
					location:    &loc,
					serverKey:   server.key,
					provisional: server.provisional,
					loop:        w.loop,
					before:      w.before,
				}
				if prov != nil {
					prov.listedFunctions = append(prov.listedFunctions, lf)
				} else {
					f.listedFunctions = append(f.listedFunctions, lf)
				}
				continue
			}
			rf := listedFunctionResourceImport{
				localFn:     localFn,
				ref:         w.ref.imported,
				location:    &loc,
				serverKey:   server.key,
				provisional: server.provisional,
				loop:        w.loop,
			}
			if prov != nil {
				prov.listedFunctionResources = append(prov.listedFunctionResources, rf)
			} else {
				f.listedFunctionResources = append(f.listedFunctionResources, rf)
			}
		}
		for _, w := range server.readWires {
			loc := w.location
			var localFn *functionSummary
			if w.ref.localFnID != 0 {
				if def := f.fnDefsByID[w.ref.localFnID]; def != nil {
					localFn = f.buildLocalFunctionSummary(def)
				}
			}
			pr := pendingReadResource{
				localFn:     localFn,
				ref:         w.ref.imported,
				location:    &loc,
				serverKey:   server.key,
				provisional: server.provisional,
			}
			if prov != nil {
				prov.pendingReadResources = append(prov.pendingReadResources, pr)
			} else {
				f.pendingReadResources = append(f.pendingReadResources, pr)
			}
		}
	}
	for i := range f.prompts {
		if f.prompts[i].bodyID != 0 {
			f.prompts[i].body = f.bodySummary(f.prompts[i].bodyID)
		}
	}
	for i := range f.deferredPrompts {
		if id := f.deferredPrompts[i].reg.bodyID; id != 0 {
			f.deferredPrompts[i].reg.body = f.bodySummary(id)
		}
	}
	for _, h := range f.handlers {
		if ctx.Err() != nil {
			return false
		}
		f.tools[h.index].body = f.bodySummary(h.body)
	}
	for i := range f.deferredTools {
		if ctx.Err() != nil {
			return false
		}
		if id := f.deferredTools[i].handlerBodyID; id != 0 {
			f.deferredTools[i].reg.body = f.bodySummary(id)
		}
	}
	for i := range f.deferredWrapperTools {
		if ctx.Err() != nil {
			return false
		}
		if id := f.deferredWrapperTools[i].handlerBodyID; id != 0 {
			f.deferredWrapperTools[i].reg.body = f.bodySummary(id)
		}
	}
	// Partition provisional low-level tools, listedImports, and resources into provisionalLows.
	var concreteTools []registration
	provToolCounts := make(map[serverInstanceKey]int)
	for _, t := range f.tools {
		if t.provisional {
			if prov := f.provisionalLows[t.listedServer]; prov != nil {
				prov.tools = append(prov.tools, t)
				provToolCounts[t.listedServer]++
			}
		} else {
			concreteTools = append(concreteTools, t)
		}
	}
	f.tools = concreteTools
	for _, prov := range f.provisionalLows {
		for i := range prov.listedFunctions {
			prov.listedFunctions[i].before = len(prov.tools)
		}
	}

	var concreteListed []listedImport
	for _, li := range f.listedImports {
		if li.provisional {
			if prov := f.provisionalLows[li.serverKey]; prov != nil {
				li.before = len(prov.tools)
				prov.listedImports = append(prov.listedImports, li)
			}
		} else {
			li.before = min(li.before, len(concreteTools))
			concreteListed = append(concreteListed, li)
		}
	}
	f.listedImports = concreteListed

	var concreteListedExprs []listedExprImport
	for _, le := range f.listedExprs {
		if le.provisional {
			if prov := f.provisionalLows[le.serverKey]; prov != nil {
				le.before = len(prov.tools)
				prov.listedExprs = append(prov.listedExprs, le)
			}
		} else {
			le.before = min(le.before, len(concreteTools))
			concreteListedExprs = append(concreteListedExprs, le)
		}
	}
	f.listedExprs = concreteListedExprs

	var concreteListedFns []listedFunctionImport
	for _, lf := range f.listedFunctions {
		if lf.provisional {
			if prov := f.provisionalLows[lf.serverKey]; prov != nil {
				lf.before = len(prov.tools)
				prov.listedFunctions = append(prov.listedFunctions, lf)
			}
		} else {
			lf.before = min(lf.before, len(concreteTools))
			concreteListedFns = append(concreteListedFns, lf)
		}
	}
	f.listedFunctions = concreteListedFns

	var concreteRes []resourceRegistration
	for _, r := range f.resources {
		if r.provisional {
			if prov := f.provisionalLows[r.listedServer]; prov != nil {
				prov.resources = append(prov.resources, r)
			}
		} else {
			concreteRes = append(concreteRes, r)
		}
	}
	f.resources = concreteRes
	return true
}

// Index writes before extracting metadata so rebindings invalidate earlier
// uses. Tool descriptor variables also track writes within their own scope.
func (f *sourceFile) indexWrites(ctx context.Context, n *sitter.Node, seen map[string]bool, depth int, module bool) string {
	if depth > maxDepth {
		return "depth_exceeded"
	}
	if ctx.Err() != nil {
		return "timeout"
	}
	record := func(name string) {
		_, repeated := seen[name]
		if repeated && module {
			f.unstable[name] = true
		}
		seen[name] = repeated
	}
	switch n.Kind() {
	case "class_definition", "function_definition":
		record(f.text(n.ChildByFieldName("name")))
		fallthrough
	case "lambda":
		module = false
		seen = make(map[string]bool)
		f.localWrites[n.Id()] = seen
		if n.Kind() == "function_definition" || n.Kind() == "lambda" {
			for param := range children(n.ChildByFieldName("parameters")) {
				if ident := parameterName(param); ident != nil {
					seen[f.text(ident)] = false
				}
			}
		}
	case "as_pattern":
		if alias := n.ChildByFieldName("alias"); alias != nil {
			record(f.text(alias))
		}
	case "global_statement":
		for name := range children(n) {
			ident := f.text(name)
			f.unstable[ident], seen[ident] = true, true
			if f.pyGlobalNames == nil {
				f.pyGlobalNames = make(map[string]bool)
			}
			f.pyGlobalNames[ident] = true
		}
	case "nonlocal_statement":
		for name := range children(n) {
			ident := f.text(name)
			// Enclosing scopes may still have writes ahead in this walk.
			for outer := n.Parent(); outer != nil; outer = outer.Parent() {
				if outer.Kind() == "function_definition" {
					f.localWrites[outer.Id()][ident] = true
				}
			}
		}
	case "assignment", "augmented_assignment", "for_statement", "named_expression":
		f.recordMethodWrite(n.ChildByFieldName("left"))
		target := n.ChildByFieldName("left")
		if target == nil {
			target = n.ChildByFieldName("name")
		}
		if target != nil && target.Kind() == "subscript" {
			if base := serverFieldRootNode(target); base != nil {
				f.recordMethodWrite(base)
			}
		}
		f.observeSettingsHostMutation(n, target)
		f.eachTarget(target, record, 0)
		if module && n.Kind() == "assignment" {
			f.observeStaticDictAssignment(n, target)
		} else if module && target != nil && target.Kind() == "identifier" {
			if st := f.filteredStaticStates[f.text(target)]; st != nil {
				st.invalid = true
				f.invalidateFilteredStatic(f.text(target))
			}
		}
		if target != nil && (target.Kind() == "subscript" || target.Kind() == "attribute") {
			if root := f.rootIdentifier(target); root != "" {
				if _, local := seen[root]; module || !local {
					f.unstable[root] = true
					f.invalidateFilteredStatic(root)
				} else {
					seen[root] = true
				}
			}
		}
	case "delete_statement":
		for target := range children(n) {
			f.recordMethodWrite(target)
			if target.Kind() == "subscript" {
				if base := serverFieldRootNode(target); base != nil {
					f.recordMethodWrite(base)
				}
			}
			f.eachTarget(target, record, 0)
			if target.Kind() == "subscript" || target.Kind() == "attribute" {
				if root := f.rootIdentifier(target); root != "" {
					if _, local := seen[root]; module || !local {
						f.unstable[root] = true
						f.invalidateFilteredStatic(root)
					} else {
						seen[root] = true
					}
				}
			}
		}
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" {
			switch f.text(fn.ChildByFieldName("attribute")) {
			case "update", "pop", "popitem", "clear", "setdefault", "append", "extend", "insert", "remove":
				if base := serverFieldRootNode(fn.ChildByFieldName("object")); base != nil {
					f.recordMethodWrite(base)
				}
				if root := f.rootIdentifier(fn.ChildByFieldName("object")); root != "" {
					if _, local := seen[root]; module || !local {
						f.unstable[root] = true
						f.invalidateFilteredStatic(root)
					} else {
						seen[root] = true
					}
				}
			}
		} else if fn != nil && fn.Kind() == "identifier" {
			switch f.text(fn) {
			case "setattr", "delattr":
				if arg := firstChild(n.ChildByFieldName("arguments")); arg != nil {
					if root := f.rootIdentifier(arg); root != "" {
						if _, local := seen[root]; module || !local {
							f.unstable[root] = true
							f.invalidateFilteredStatic(root)
						} else {
							seen[root] = true
						}
					}
				}
			}
		}
	case "import_statement", "import_from_statement":
		f.recordSDKImport(n)
		for item := range children(n) {
			if mod := n.ChildByFieldName("module_name"); mod != nil && mod.Id() == item.Id() {
				continue
			}
			if item.Kind() == "aliased_import" {
				record(f.text(item.ChildByFieldName("alias")))
			} else if item.Kind() == "dotted_name" {
				first, _, _ := strings.Cut(f.text(item), ".")
				record(first)
			}
		}
	}
	for child := range children(n) {
		if reason := f.indexWrites(ctx, child, seen, depth+1, module); reason != "" {
			return reason
		}
	}
	return ""
}

func (f *sourceFile) finalizeFilteredStatic() {
	for name, st := range f.filteredStaticStates {
		if st == nil || st.invalid || !st.filterAssigned || f.unstable[name] {
			delete(f.filteredStatic, name)
		}
	}
}

func (f *sourceFile) invalidateFilteredStatic(name string) {
	delete(f.filteredStatic, name)
	if st := f.filteredStaticStates[name]; st != nil {
		st.invalid = true
	}
}

func (f *sourceFile) observeStaticDictAssignment(n, target *sitter.Node) {
	if n == nil || target == nil || target.Kind() != "identifier" {
		return
	}
	name := f.text(target)
	st := f.filteredStaticStates[name]
	right := n.ChildByFieldName("right")
	if st == nil {
		if !f.unstable[name] && f.isStaticDictCandidate(right) {
			f.filteredStaticStates[name] = &filteredStaticState{dictAssigned: true}
		}
		return
	}
	if st.invalid || st.filterAssigned {
		st.invalid = true
		f.invalidateFilteredStatic(name)
		return
	}
	if st.dictAssigned && right != nil && right.Kind() == "call" && f.isFilterCallOn(right, name) {
		delete(f.unstable, name)
		st.filterAssigned = true
		f.filteredStatic[name] = true
		return
	}
	st.invalid = true
	f.invalidateFilteredStatic(name)
}

func (f *sourceFile) isFilterCallOn(call *sitter.Node, name string) bool {
	if call == nil || call.Kind() != "call" || name == "" {
		return false
	}
	fn := call.ChildByFieldName("function")
	if fn == nil || (fn.Kind() != "identifier" && fn.Kind() != "attribute") {
		return false
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return false
	}
	found := false
	for arg := range children(args) {
		if arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
			return false
		}
		val := arg
		if arg.Kind() == "keyword_argument" {
			val = arg.ChildByFieldName("value")
		}
		if val != nil && val.Kind() == "identifier" && f.text(val) == name {
			found = true
		}
	}
	return found
}

func (f *sourceFile) isStaticDictCandidate(n *sitter.Node) bool {
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil || n.Kind() != "dictionary" || n.NamedChildCount() == 0 || n.NamedChildCount() > maxStaticListItems {
		return false
	}
	for item := range children(n) {
		if item.Kind() != "pair" {
			return false
		}
		val := item.ChildByFieldName("value")
		if val == nil {
			return false
		}
		switch val.Kind() {
		case "call", "identifier", "attribute":
		default:
			return false
		}
	}
	return true
}

func serverFieldRootNode(n *sitter.Node) *sitter.Node {
	for d := 0; n != nil && d < maxDepth; d++ {
		switch n.Kind() {
		case "subscript":
			n = n.ChildByFieldName("value")
		case "attribute":
			obj := n.ChildByFieldName("object")
			if obj != nil && obj.Kind() == "identifier" {
				return n
			}
			n = obj
		default:
			return nil
		}
	}
	return nil
}

func (f *sourceFile) eachTarget(n *sitter.Node, record func(string), depth int) {
	if n == nil || depth > maxDepth {
		return
	}
	switch n.Kind() {
	case "identifier":
		record(f.text(n))
	case "pattern_list", "list_pattern", "tuple_pattern", "list_splat_pattern":
		for child := range children(n) {
			f.eachTarget(child, record, depth+1)
		}
	}
}

func (f *sourceFile) metadataLiteral(n *sitter.Node, env *scope) *string {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	if n.Kind() == "identifier" {
		b := env.lookup(f.text(n))
		if b.constant != nil {
			f.allowExpansion(len(*b.constant))
			return b.constant
		}
		if b.constVal != nil && !exprHasImport(b.constVal) {
			return evalLocalConstString(b.constVal, &f.remaining, 0)
		}
		return nil
	}
	if s := f.literal(n); s != nil {
		return s
	}
	switch n.Kind() {
	case "attribute", "subscript", "call":
		ce := f.buildConstExpr(n, env)
		if ce != nil && !exprHasImport(ce) {
			return evalLocalConstString(ce, &f.remaining, 0)
		}
	}
	return nil
}

func (f *sourceFile) toolDescription(t *registration, n *sitter.Node, env *scope) (*string, bool) {
	if n == nil {
		return nil, true
	}
	v := f.metadataLiteral(n, env)
	if v == nil {
		if ce := f.buildConstExpr(n, env); ce != nil {
			t.pendingDesc = ce
			return nil, false
		}
		t.gaps = append(t.gaps, "description")
	}
	if v != nil && strings.ContainsRune(*v, 0) && hasVisibleNullEscape(f.text(n)) {
		t.DescriptionVisibleNUL = true
	}
	return v, v != nil
}

// hasVisibleNullEscape recognizes a source-level escape that decodeEscapes
// resolves to U+0000, so static metadata inspection can distinguish it from a
// raw NUL byte (which the parser rejects before extraction).
func hasVisibleNullEscape(raw string) bool {
	for i := 0; i < len(raw); {
		if raw[i] != '\\' {
			i++
			continue
		}
		if i+1 >= len(raw) {
			return false
		}
		switch raw[i+1] {
		case '\\', '\'', '"':
			i += 2
		case 'x':
			if i+3 < len(raw) && raw[i+2] == '0' && raw[i+3] == '0' {
				return true
			}
			i += 2
		case 'u':
			if i+5 < len(raw) && raw[i+2:i+6] == "0000" {
				return true
			}
			i += 2
		case 'U':
			if i+9 < len(raw) && raw[i+2:i+10] == "00000000" {
				return true
			}
			i += 2
		default:
			i += 2
		}
	}
	return false
}

// Index ordinary instance methods before visiting their bodies, including
// methods declared after setup_tools. Decorated descriptors are opaque.
func (f *sourceFile) methodDecoratorKind(decorated *sitter.Node, env *scope) string {
	if decorated == nil || decorated.Kind() != "decorated_definition" {
		return ""
	}
	def := decorated.ChildByFieldName("definition")
	if def == nil || def.Kind() != "function_definition" {
		return ""
	}
	builtin := func(txt, name string) bool {
		if f.isVarMutated(txt, env) {
			return false
		}
		return (txt == name && (!env.isBound(txt) || env.resolve(txt) == "builtins."+name)) ||
			env.resolve(txt) == "builtins."+name
	}
	access := ""
	hasProperty := false
	hasOverride := false
	for child := range children(decorated) {
		if child.Kind() != "decorator" {
			continue
		}
		expr := firstChild(child)
		if expr == nil {
			return ""
		}
		if expr.Kind() == "call" {
			if f.isStackedToolDecorator(expr, env) {
				continue
			}
			return ""
		}
		txt := f.text(expr)
		resolved := env.resolve(txt)
		switch {
		case builtin(txt, "staticmethod"):
			if access != "" && access != "staticmethod" {
				return ""
			}
			access = "staticmethod"
		case builtin(txt, "classmethod"):
			if access != "" && access != "classmethod" {
				return ""
			}
			access = "classmethod"
		case builtin(txt, "property"):
			hasProperty = true
		case resolved == "typing.override" || resolved == "typing_extensions.override" ||
			(txt == "override" && !env.isBound("override")):
			hasOverride = true
		default:
			if f.isStackedToolDecorator(expr, env) {
				continue
			}
			return ""
		}
	}
	if access != "" {
		if hasProperty {
			return ""
		}
		return access
	}
	if hasProperty {
		return "property"
	}
	if hasOverride {
		return "override"
	}
	return ""
}

func (f *sourceFile) isStackedToolDecorator(expr *sitter.Node, env *scope) bool {
	for d := 0; expr != nil && expr.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		expr = firstChild(expr)
	}
	if expr == nil {
		return false
	}
	if expr.Kind() == "call" {
		callee := expr.ChildByFieldName("function")
		if _, ok := f.decoratorFactoryCallRef(callee, env); ok {
			return true
		}
		return f.isStackedToolDecorator(callee, env)
	}
	if _, ok := f.decoratorFactoryCallRef(expr, env); ok {
		return true
	}
	return f.isToolDecoratorExpr(expr, env)
}

func (f *sourceFile) indexMethods(class *sitter.Node, env *scope) (map[string]*sitter.Node, map[string]*sitter.Node) {
	methods := make(map[string]*sitter.Node)
	staticMethods := make(map[string]*sitter.Node)
	for stmt := range children(class.ChildByFieldName("body")) {
		var fn *sitter.Node
		isStaticOrClass := false
		name := stmt.ChildByFieldName("name")
		switch stmt.Kind() {
		case "function_definition":
			fn = stmt
		case "decorated_definition":
			def := stmt.ChildByFieldName("definition")
			if def != nil {
				name = def.ChildByFieldName("name")
				if kind := f.methodDecoratorKind(stmt, env); kind != "" {
					fn = def
					isStaticOrClass = kind == "staticmethod" || kind == "classmethod"
				}
			}
		case "expression_statement":
			if expr := firstChild(stmt); expr != nil {
				name = expr.ChildByFieldName("left")
			}
		}
		if name != nil {
			mName := f.text(name)
			methods[mName] = fn
			if isStaticOrClass {
				staticMethods[mName] = fn
			} else {
				delete(staticMethods, mName)
			}
		}
	}
	for name := range f.methodWrites[class.Id()] {
		methods[name] = nil
		delete(staticMethods, name)
	}
	return methods, staticMethods
}

func (f *sourceFile) serverField(n *sitter.Node, env *scope) binding {
	obj := n.ChildByFieldName("object")
	if obj == nil || obj.Kind() != "identifier" {
		return binding{}
	}
	receiver := env.lookup(f.text(obj))
	name := f.text(n.ChildByFieldName("attribute"))
	if b, written := receiver.receiverFields[name]; written {
		return b
	}
	return receiver.receiverBase[name]
}

func (f *sourceFile) setServerField(target *sitter.Node, env *scope, b binding) {
	obj := target.ChildByFieldName("object")
	if obj != nil && obj.Kind() == "identifier" {
		if fields := env.lookup(f.text(obj)).receiverFields; fields != nil {
			fields[f.text(target.ChildByFieldName("attribute"))] = b
		}
	}
}

func (f *sourceFile) fieldAssignment(n *sitter.Node, env *scope) binding {
	if right := n.ChildByFieldName("right"); right != nil {
		b := f.serverValue(right, env)
		if inst := f.classInstanceValue(right, env); inst.local != nil || inst.imported.file != "" {
			b.instanceClass = inst
		}
		if kind, follow := f.httpClientValue(right, env); kind != "" {
			b.httpClient, b.httpFollowRedir = kind, follow
		}
		return b
	}
	b := f.serverBinding(f.serverType(n.ChildByFieldName("type"), env), n, env)
	if inst := f.classTypeRef(n.ChildByFieldName("type"), env, 0); inst.local != nil || inst.imported.file != "" {
		b.instanceClass = inst
	}
	if kind := f.httpClientType(n.ChildByFieldName("type"), env); kind != "" {
		b.httpClient, b.httpFollowRedir = kind, true
	}
	return b
}

// Instance methods can use class declarations and straight-line initializer
// writes even when the method is declared before __init__ in the source.
func (f *sourceFile) indexServerFields(class *sitter.Node, env *scope) map[string]binding {
	clsID := f.classID(class)
	env.initialFields = make(map[string]binding)
	var initializer *sitter.Node
	for stmt := range children(class.ChildByFieldName("body")) {
		switch stmt.Kind() {
		case "expression_statement":
			assignment := firstChild(stmt)
			if assignment != nil && assignment.Kind() == "assignment" {
				left := assignment.ChildByFieldName("left")
				if left.Kind() == "identifier" {
					propName := f.text(left)
					b := f.fieldAssignment(assignment, env)
					if f.classFieldWrites[class.Id()][propName] {
						b.instanceClass = classRef{}
					}
					if b.serverKind() == unknownServer && b.origin.kind != originNone {
						f.fieldAssignEdges = append(f.fieldAssignEdges, fieldAssignEdge{classID: clsID, field: propName, origin: b.origin})
						b.origin = serverOrigin{kind: originClassField, classID: clsID, field: propName}
					}
					env.initialFields[propName] = b
				}
			}
		case "function_definition", "decorated_definition":
			fn := stmt
			if stmt.Kind() == "decorated_definition" {
				fn = stmt.ChildByFieldName("definition")
			}
			if f.text(fn.ChildByFieldName("name")) == "__init__" && f.methodClass(fn) != nil {
				initializer = fn
			}
		}
	}
	if initializer == nil {
		return env.initialFields
	}
	ctorFnID := f.fnID(initializer)
	f.classCtors[clsID] = ctorFnID
	f.recordFunctionParams(ctorFnID, initializer, true)
	params := initializer.ChildByFieldName("parameters")
	first := firstChild(params)
	if first == nil || parameterName(first) == nil {
		return env.initialFields
	}
	initEnv := &scope{parent: env, names: make(map[string]binding)}
	fields := maps.Clone(env.initialFields)
	paramPos := 0
	for param := range children(params) {
		switch param.Kind() {
		case "positional_separator", "keyword_separator":
			continue
		}
		if name := parameterName(param); name != nil {
			ident := f.text(name)
			if param.Id() == first.Id() {
				initEnv.names[ident] = binding{receiverFields: fields}
				continue
			}
			paramType := param.ChildByFieldName("type")
			pb := f.serverBinding(f.serverType(paramType, env), param, env)
			if pb.serverKind() == unknownServer {
				if ref := f.serverTypeSymbol(paramType, env, 0); ref.file != "" {
					pb.origin = serverOrigin{kind: originImport, ref: ref}
				} else {
					pb.origin = serverOrigin{kind: originParam, fnID: ctorFnID, paramIdx: paramPos}
				}
			}
			if inst := f.classTypeRef(param.ChildByFieldName("type"), env, 0); inst.local != nil || inst.imported.file != "" {
				pb.instanceClass = inst
			}
			if kind := f.httpClientType(param.ChildByFieldName("type"), env); kind != "" {
				pb.httpClient, pb.httpFollowRedir = kind, true
			}
			initEnv.names[ident] = pb
			paramPos++
		}
	}
	initEnv.names[f.text(parameterName(first))] = binding{receiverFields: fields}
	for stmt := range children(initializer.ChildByFieldName("body")) {
		if stmt.Kind() == "expression_statement" {
			n := firstChild(stmt)
			switch n.Kind() {
			case "assignment", "augmented_assignment":
				left := n.ChildByFieldName("left")
				b := f.fieldAssignment(n, initEnv)
				if n.Kind() == "augmented_assignment" {
					b = binding{}
				}
				if left.Kind() == "identifier" {
					initEnv.names[f.text(left)] = b
				} else {
					if left.Kind() == "attribute" {
						obj := left.ChildByFieldName("object")
						attrName := f.text(left.ChildByFieldName("attribute"))
						if obj != nil && obj.Kind() == "identifier" && f.text(obj) == f.text(parameterName(first)) {
							if n.Kind() == "assignment" && !f.classFieldWrites[class.Id()][attrName] {
								if dict, ok := f.classInstanceDictValue(n.ChildByFieldName("right"), initEnv); ok {
									b.instanceDict = dict
									if cls := env.classSummary; cls != nil {
										cls.instanceDictFields[attrName] = dict
									}
								}
							}
							if f.classFieldWrites[class.Id()][attrName] {
								b.instanceClass = classRef{}
							}
							if b.serverKind() == unknownServer && b.origin.kind != originNone {
								f.fieldAssignEdges = append(f.fieldAssignEdges, fieldAssignEdge{classID: clsID, field: attrName, origin: b.origin})
								b.origin = serverOrigin{kind: originClassField, classID: clsID, field: attrName}
							}
						}
					}
					f.setServerField(left, initEnv, b)
				}
			}
		} else if stmt.Kind() == "delete_statement" {
			for target := range children(stmt) {
				f.setServerField(target, initEnv, binding{})
			}
		}
	}
	return fields
}

func (f *sourceFile) handler(ref *sitter.Node, env *scope) (*functionDef, symbol) {
	fn, imported, _ := f.resolveHandlerTarget(ref, env)
	return fn, imported
}

func (f *sourceFile) resolveHandlerTarget(ref *sitter.Node, env *scope) (*functionDef, symbol, *classMethodRef) {
	for depth := 0; ref != nil && ref.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		ref = firstChild(ref)
	}
	if ref == nil {
		return nil, symbol{}, nil
	}
	switch ref.Kind() {
	case "identifier":
		b := env.lookup(f.text(ref))
		return b.fn, b.imported, nil
	case "attribute":
		objNode := ref.ChildByFieldName("object")
		obj, method := f.text(objNode), f.text(ref.ChildByFieldName("attribute"))
		if class := env.lookup(obj).receiver; class != nil {
			node := class.methods[method]
			if node == nil {
				return nil, symbol{}, nil
			}
			if !f.allowExpansion(int(node.EndByte() - node.StartByte())) {
				return nil, symbol{}, nil
			}
			// Resolve the signature at class scope, outside the registering method.
			fn := f.function(node, class)
			if first := firstChild(node.ChildByFieldName("parameters")); first != nil && len(fn.params) > 0 &&
				fn.params[0].Name == f.text(parameterName(first)) {
				fn.params = fn.params[1:]
			}
			return fn, symbol{}, nil
		}
		if inst := f.classInstanceValue(objNode, env); inst.local != nil || inst.imported.file != "" {
			return nil, symbol{}, &classMethodRef{class: inst, method: method}
		}
		return nil, f.symbol(env.resolve(obj), method), nil
	}
	return nil, symbol{}, nil
}

func (f *sourceFile) classBases(classNode *sitter.Node, env *scope) []classRef {
	var refs []classRef
	for base := range children(classNode.ChildByFieldName("superclasses")) {
		if len(refs) >= 8 || !f.allowExpansion(32) {
			break
		}
		n := base
		for d := 0; n != nil && (n.Kind() == "parenthesized_expression" || n.Kind() == "type") && d < maxDepth; d++ {
			n = onlyChild(n)
		}
		if n == nil {
			continue
		}
		if n.Kind() == "subscript" {
			n = n.ChildByFieldName("value")
		} else if n.Kind() == "generic_type" {
			n = n.NamedChild(0)
		}
		if n == nil {
			continue
		}
		ref := f.classTypeRef(n, env, 0)
		if ref.local != nil || ref.imported.file != "" {
			refs = append(refs, ref)
		}
	}
	return refs
}

func (f *sourceFile) classConstAttrs(classNode *sitter.Node, env *scope) map[string]string {
	out := make(map[string]string)
	seen := make(map[string]bool)
	duplicates := make(map[string]bool)
	for stmt := range children(classNode.ChildByFieldName("body")) {
		if stmt.Kind() != "expression_statement" {
			continue
		}
		assignment := firstChild(stmt)
		if assignment == nil || assignment.Kind() != "assignment" {
			continue
		}
		left := assignment.ChildByFieldName("left")
		if left == nil || left.Kind() != "identifier" {
			continue
		}
		name := f.text(left)
		if seen[name] {
			duplicates[name] = true
			delete(out, name)
			continue
		}
		seen[name] = true
		if val := f.metadataLiteral(assignment.ChildByFieldName("right"), env); val != nil {
			out[name] = *val
		}
	}
	for name := range f.methodWrites[classNode.Id()] {
		delete(out, name)
	}
	for name := range f.classFieldWrites[classNode.Id()] {
		delete(out, name)
	}
	return out
}

func (f *sourceFile) classMethodSummary(node *sitter.Node, cls *classSummary, name string, env *scope) (*functionSummary, uintptr) {
	if node == nil || cls == nil {
		return nil, 0
	}
	kind := ""
	if node.Parent() != nil && node.Parent().Kind() == "decorated_definition" {
		kind = f.methodDecoratorKind(node.Parent(), env)
	}
	def := f.function(node, env)
	if kind != "staticmethod" && len(def.params) > 0 {
		def.params = def.params[1:]
	}
	doc := f.literal(docstring(node))
	fs := &functionSummary{
		id:          f.fnID(node),
		name:        name,
		location:    f.location(node),
		params:      def.params,
		doc:         doc,
		docResolved: docstring(node) == nil || doc != nil,
	}
	g := f.graph(node)
	g.Class = cls.name
	fs.body = bodySummary{graph: g}
	fs.metadataBytes = len(name) + len(f.path)
	if doc != nil {
		fs.metadataBytes += len(*doc)
	}
	for _, p := range fs.params {
		fs.metadataBytes += 64 + len(p.Name) + len(p.DeclaredType)
		if p.Description != nil {
			fs.metadataBytes += len(*p.Description)
		}
	}
	var bodyID uintptr
	if body := node.ChildByFieldName("body"); body != nil {
		bodyID = body.Id()
	}
	return fs, bodyID
}

func (f *sourceFile) finalizeClassMethods() {
	for _, pending := range f.pendingClassMethods {
		if pending.fn != nil && pending.bodyID != 0 {
			pending.fn.body = f.bodySummary(pending.bodyID)
		}
	}
}

func (f *sourceFile) methodEffectiveParams(node *sitter.Node, env *scope) int {
	kind := ""
	if node.Parent() != nil && node.Parent().Kind() == "decorated_definition" {
		kind = f.methodDecoratorKind(node.Parent(), env)
	}
	count := 0
	for param := range children(node.ChildByFieldName("parameters")) {
		switch param.Kind() {
		case "positional_separator", "keyword_separator":
			continue
		}
		if parameterName(param) != nil {
			count++
		}
	}
	if kind != "staticmethod" && count > 0 {
		count--
	}
	return count
}

func methodReturnExpr(node *sitter.Node) *sitter.Node {
	body := node.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	var ret *sitter.Node
	first := true
	for stmt := range children(body) {
		if first && stmt.Kind() == "expression_statement" {
			first = false
			if doc := docstring(node); doc != nil {
				continue
			}
		}
		first = false
		switch stmt.Kind() {
		case "pass_statement":
			continue
		case "return_statement":
			if ret != nil {
				return nil
			}
			ret = firstChild(stmt)
		default:
			return nil
		}
	}
	return ret
}

func (f *sourceFile) classConstMethodValue(node *sitter.Node, cls *classSummary, env *scope) (string, bool) {
	if node == nil || cls == nil || f.methodEffectiveParams(node, env) != 0 {
		return "", false
	}
	ret := methodReturnExpr(node)
	if ret == nil {
		return "", false
	}
	if s := f.metadataLiteral(ret, env); s != nil {
		return *s, true
	}
	if ret.Kind() == "attribute" {
		obj := ret.ChildByFieldName("object")
		if obj != nil && obj.Kind() == "identifier" && f.text(obj) == "self" {
			if val, ok := cls.constAttrs[f.text(ret.ChildByFieldName("attribute"))]; ok {
				return val, true
			}
		}
	}
	return "", false
}

func (f *sourceFile) classConstSchemaSummary(node *sitter.Node, env *scope) *classSchemaSummary {
	if node == nil || f.methodEffectiveParams(node, env) != 0 {
		return nil
	}
	ret := methodReturnExpr(node)
	for d := 0; ret != nil && ret.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		ret = firstChild(ret)
	}
	if ret == nil || ret.Kind() != "dictionary" {
		return nil
	}
	var temp registration
	params, incomplete := f.schemaParameters(&temp, ret, env)
	return &classSchemaSummary{
		parameters:           params,
		parametersIncomplete: incomplete,
		rawInputSchema:       f.captureRawJSONSchema(ret),
		gaps:                 slices.Clone(temp.gaps),
	}
}

func (f *sourceFile) classInstanceDictValue(n *sitter.Node, env *scope) (map[string]classRef, bool) {
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil || n.Kind() != "dictionary" || n.NamedChildCount() == 0 || n.NamedChildCount() > maxStaticListItems {
		return nil, false
	}
	out := make(map[string]classRef)
	for item := range children(n) {
		if item.Kind() != "pair" || !f.allowExpansion(16) {
			return nil, false
		}
		key := f.metadataLiteral(item.ChildByFieldName("key"), env)
		if key == nil {
			return nil, false
		}
		if _, dup := out[*key]; dup {
			return nil, false
		}
		ref := f.classInstanceValue(item.ChildByFieldName("value"), env)
		if ref.local == nil && ref.imported.file == "" {
			return nil, false
		}
		out[*key] = ref
	}
	return out, true
}

func (f *sourceFile) classInstanceDictOf(expr *sitter.Node, env *scope) map[string]classRef {
	for d := 0; expr != nil && expr.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		expr = firstChild(expr)
	}
	if expr == nil {
		return nil
	}
	switch expr.Kind() {
	case "identifier":
		return env.lookup(f.text(expr)).instanceDict
	case "attribute":
		if b := f.serverField(expr, env); len(b.instanceDict) > 0 {
			return b.instanceDict
		}
		obj := expr.ChildByFieldName("object")
		if obj != nil && obj.Kind() == "identifier" {
			if recv := env.lookup(f.text(obj)).receiver; recv != nil && recv.classSummary != nil {
				return recv.classSummary.instanceDictFields[f.text(expr.ChildByFieldName("attribute"))]
			}
		}
	}
	return nil
}

func (f *sourceFile) matchClassInstanceLoop(forNode *sitter.Node, env *scope) *classInstanceLoopCtx {
	if forNode == nil || forNode.Kind() != "for_statement" {
		return nil
	}
	left := forNode.ChildByFieldName("left")
	right := forNode.ChildByFieldName("right")
	if left == nil || right == nil {
		return nil
	}
	if left.Kind() != "pattern_list" && left.Kind() != "tuple_pattern" && left.Kind() != "list_pattern" {
		return nil
	}
	p0, p1 := nthChild(left, 0), nthChild(left, 1)
	if p0 == nil || p1 == nil || nthChild(left, 2) != nil || p0.Kind() != "identifier" || p1.Kind() != "identifier" {
		return nil
	}
	if right.Kind() != "call" {
		return nil
	}
	fn := right.ChildByFieldName("function")
	if fn == nil || fn.Kind() != "attribute" || f.text(fn.ChildByFieldName("attribute")) != "items" ||
		firstChild(right.ChildByFieldName("arguments")) != nil {
		return nil
	}
	entries := f.classInstanceDictOf(fn.ChildByFieldName("object"), env)
	if len(entries) == 0 {
		return nil
	}
	return &classInstanceLoopCtx{
		keyVar:  f.text(p0),
		valVar:  f.text(p1),
		entries: entries,
	}
}

func (f *sourceFile) narrowClassLoop(cond *sitter.Node, env *scope, state walkState) *classLoopNarrow {
	if cond == nil || state.classLoop == nil {
		return nil
	}
	for d := 0; cond != nil && cond.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		cond = firstChild(cond)
	}
	if cond == nil || cond.Kind() != "comparison_operator" || cond.ChildCount() != 3 || cond.Child(1).Kind() != "==" {
		return nil
	}
	left, right := cond.Child(0), cond.Child(2)
	var keyVal *string
	switch {
	case left != nil && left.Kind() == "identifier" && f.text(left) == state.classLoop.keyVar:
		keyVal = f.metadataLiteral(right, env)
	case right != nil && right.Kind() == "identifier" && f.text(right) == state.classLoop.keyVar:
		keyVal = f.metadataLiteral(left, env)
	}
	if keyVal == nil {
		return nil
	}
	ref, ok := state.classLoop.entries[*keyVal]
	if !ok {
		return nil
	}
	return &classLoopNarrow{key: *keyVal, classRef: ref}
}

// An instance field can shadow a method regardless of the order in which
// the constructor and registration method appear in the class body.
func (f *sourceFile) recordMethodWrite(target *sitter.Node) {
	if target == nil || target.Kind() != "attribute" {
		return
	}
	for fn := target.Parent(); fn != nil; fn = fn.Parent() {
		if fn.Kind() != "function_definition" {
			continue
		}
		class := f.methodClass(fn)
		if class == nil {
			class = f.classMethodClass(fn)
		}
		receiver := firstChild(fn.ChildByFieldName("parameters"))
		if class != nil && receiver != nil && f.text(parameterName(receiver)) == f.text(target.ChildByFieldName("object")) {
			attr := f.text(target.ChildByFieldName("attribute"))
			if f.methodWrites[class.Id()] == nil {
				f.methodWrites[class.Id()] = make(map[string]bool)
			}
			f.methodWrites[class.Id()][attr] = true
			inInit := f.text(fn.ChildByFieldName("name")) == "__init__"
			fnBody := fn.ChildByFieldName("body")
			straightLine := inInit && fnBody != nil && target.Parent() != nil && target.Parent().Kind() == "assignment" &&
				target.Parent().Parent() != nil && target.Parent().Parent().Kind() == "expression_statement" &&
				target.Parent().Parent().Parent() != nil && target.Parent().Parent().Parent().Id() == fnBody.Id()
			markMutated := !straightLine
			if straightLine {
				if f.initFieldSeen[class.Id()] == nil {
					f.initFieldSeen[class.Id()] = make(map[string]bool)
				}
				if f.initFieldSeen[class.Id()][attr] {
					markMutated = true
				}
				f.initFieldSeen[class.Id()][attr] = true
			}
			if markMutated {
				if f.classFieldWrites[class.Id()] == nil {
					f.classFieldWrites[class.Id()] = make(map[string]bool)
				}
				f.classFieldWrites[class.Id()][attr] = true
			}
		}
		return
	}
}
