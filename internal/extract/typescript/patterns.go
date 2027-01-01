package typescript

import (
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

type dispatchKey struct {
	instance serverInstanceKey
	name     string
}

type registration struct {
	call             *sitter.Node
	owner            *sitter.Node
	wrapperOwnerFnID uint64
	method           string
	instance         serverInstanceKey
	request          role
	handler          binding
	gap              string
	deferred         bool
	deferredGap      string
	origin           serverOrigin
	expectedRole     role
	fallbackGap      string
	hasResourceList  bool
	hasPromptList    bool
	isReadResource   bool
	loopSpec         *loopRegSpec
	loopList         *sitter.Node
}

type factoryReturn struct {
	definingScope      *scope
	hoistedConstructor *sitter.Node
	annotation         role
	inferred           role
	sawReturn          bool
}

// Only analyze a single return of a direct constructor before the normal walk
// has seen the function's local bindings. Check the body shape once at hoist time.
func hoistedConstructor(fn *sitter.Node) *sitter.Node {
	if first(fn.ChildByFieldName("parameters")) != nil {
		return nil
	}
	stmt := onlyArgument(fn.ChildByFieldName("body"))
	if kind(stmt) != "return_statement" {
		return nil
	}
	value := unwrapExpr(first(stmt))
	if kind(value) != "new_expression" {
		return nil
	}
	expr := value.ChildByFieldName("constructor")
	if kind(expr) == "identifier" || (kind(expr) == "member_expression" && kind(expr.ChildByFieldName("object")) == "identifier") {
		return expr
	}
	return nil
}

func (f *sourceFile) startFactory(fn *sitter.Node, env *scope) {
	f.remaining -= 32
	f.recordWrapperReturnType(fn, env)
	res := f.resolveTypeAnnotation(fn.ChildByFieldName("return_type"), env)
	f.factories[fn.Id()] = factoryReturn{annotation: res.ctor}
	if r := roleFromCtor(res.ctor); r != unknown {
		f.fnDeclaredRoles[f.fnID(fn)] = r
	} else if res.imported.file != "" {
		if f.fnDeclaredTypeRefs == nil {
			f.fnDeclaredTypeRefs = make(map[uint64]importRef)
		}
		f.remaining -= 48
		f.fnDeclaredTypeRefs[f.fnID(fn)] = res.imported
	}
}

func roleFromCtor(ctor role) role {
	switch ctor {
	case constructor:
		return server
	case lowConstructor:
		return lowServer
	case fastConstructor:
		return fastServer
	default:
		return unknown
	}
}

func (f *sourceFile) factoryReturnValue(fn, value *sitter.Node, env *scope) {
	f.noteFactoryTableReturn(fn, value, env)
	id := f.fnID(fn)
	valBinding := f.value(value, env)
	if !f.fnReturnConflict[id] {
		var retOrigin serverOrigin
		switch {
		case valBinding.role == server || valBinding.role == lowServer || valBinding.role == fastServer:
			retOrigin = serverOrigin{kind: originConcrete, role: valBinding.role}
		case valBinding.origin.kind == originConcrete || valBinding.origin.kind == originImport || valBinding.origin.kind == originFactoryCall:
			retOrigin = valBinding.origin
		}
		if retOrigin.kind == originNone {
			if _, exists := f.fnReturnOrigins[id]; exists {
				delete(f.fnReturnOrigins, id)
				f.fnReturnConflict[id] = true
			}
		} else if prev, exists := f.fnReturnOrigins[id]; !exists {
			f.fnReturnOrigins[id] = retOrigin
		} else if prev.kind != retOrigin.kind || prev.role != retOrigin.role || prev.ref != retOrigin.ref || prev.localFnID != retOrigin.localFnID {
			delete(f.fnReturnOrigins, id)
			f.fnReturnConflict[id] = true
		}
	}

	summary := f.factories[fn.Id()]
	if summary.annotation != unknown {
		return
	}
	var ctor role
	switch valBinding.role {
	case server:
		ctor = constructor
	case lowServer:
		ctor = lowConstructor
	case fastServer:
		ctor = fastConstructor
	}
	if !summary.sawReturn {
		summary.inferred, summary.sawReturn = ctor, true
	} else if summary.inferred != ctor {
		summary.inferred = unknown
	}
	f.factories[fn.Id()] = summary
	if id := f.fnID(fn); id != 0 {
		conflict := f.fnClosureConflict[id]
		if valBinding.handler != nil && !f.mutatedFns[valBinding.handler.Id()] {
			closureID := f.fnID(valBinding.handler)
			if closureID != id && !conflict {
				if prev, ok := f.fnReturnedClosures[id]; ok {
					if prev != closureID {
						delete(f.fnReturnedClosures, id)
						if f.fnClosureConflict == nil {
							f.fnClosureConflict = make(map[uint64]bool)
						}
						f.fnClosureConflict[id] = true
					}
				} else {
					if f.fnReturnedClosures == nil {
						f.fnReturnedClosures = make(map[uint64]uint64)
					}
					f.fnReturnedClosures[id] = closureID
				}
			}
		} else if ok := f.fnReturnedClosures[id]; ok != 0 && !conflict {
			delete(f.fnReturnedClosures, id)
			if f.fnClosureConflict == nil {
				f.fnClosureConflict = make(map[uint64]bool)
			}
			f.fnClosureConflict[id] = true
		}
	}
}

func (f *sourceFile) factoryRole(fn *sitter.Node) role {
	if fn == nil {
		return unknown
	}
	summary := f.factories[fn.Id()]
	if summary.annotation != unknown {
		return summary.annotation
	}
	if env := summary.definingScope; env != nil {
		// A hoisted declaration can be called before its body is visited.
		retEnv := env
		if fn.ChildByFieldName("type_parameters") != nil {
			retEnv = &scope{parent: env}
			f.shadowTypeParameters(fn, retEnv)
		}
		if ctor := f.typeAnnotationRole(fn.ChildByFieldName("return_type"), retEnv); ctor != unknown {
			return ctor
		}
		return f.reference(summary.hoistedConstructor, env).role
	}
	return summary.inferred
}

func registrationReceiver(method string, receiver role) bool {
	switch receiver {
	case server:
		return method == "registerTool" || method == "tool" || method == "registerResource" || method == "resource" ||
			method == "prompt" || method == "registerPrompt"
	case fastServer:
		return method == "addTool" || method == "addResource" || method == "addResourceTemplate"
	case lowServer:
		return method == "setRequestHandler"
	}
	return false
}

func (f *sourceFile) boundRegistration(fn, arg *sitter.Node, env *scope, depth int) binding {
	method := unwrapExpr(fn.ChildByFieldName("object"))
	if kind(method) != "member_expression" || arg == nil {
		return binding{}
	}
	obj := unwrapExpr(method.ChildByFieldName("object"))
	name := f.text(method.ChildByFieldName("property"))
	if kind(obj) == "this" && kind(unwrapExpr(arg)) == "this" {
		return binding{handler: env.lookupField(name).handler}
	}
	receiver := f.valueDepth(obj, env, depth+1)
	if !registrationReceiver(name, receiver.role) {
		return binding{}
	}
	bound := f.valueDepth(arg, env, depth+1)
	if receiver.instance != (serverInstanceKey{}) && receiver.instance == bound.instance && receiver.role == bound.role {
		return binding{boundRole: receiver.role, instance: receiver.instance, boundMethod: name}
	}
	return binding{}
}

func requestRoleForMethod(method string) role {
	switch method {
	case "tools/list":
		return listSchema
	case "tools/call":
		return callSchema
	case "resources/list":
		return listResourcesSchema
	case "resources/read":
		return readResourceSchema
	case "resources/templates/list":
		return listTemplatesSchema
	case "prompts/list":
		return listPromptsSchema
	case "prompts/get":
		return getPromptSchema
	default:
		return unknown
	}
}

func (f *sourceFile) setRequestHandlerRole(arg *sitter.Node) role {
	if s := f.constString(arg); s != nil {
		return requestRoleForMethod(*s)
	}
	arg = unwrapExpr(arg)
	if kind(arg) != "call_expression" {
		return unknown
	}
	fn := unwrapExpr(arg.ChildByFieldName("function"))
	if kind(fn) != "member_expression" || f.text(fn.ChildByFieldName("property")) != "object" {
		return unknown
	}
	receiver := unwrapExpr(fn.ChildByFieldName("object"))
	if kind(receiver) != "identifier" || f.text(receiver) != "z" {
		return unknown
	}
	cfg := unwrapExpr(onlyArgument(arg.ChildByFieldName("arguments")))
	if kind(cfg) != "object" {
		return unknown
	}
	method := f.object(cfg).values["method"]
	if method == nil {
		return unknown
	}
	if s := f.constString(method); s != nil {
		return requestRoleForMethod(*s)
	}
	lit := unwrapExpr(method)
	if kind(lit) != "call_expression" {
		return unknown
	}
	litFn := unwrapExpr(lit.ChildByFieldName("function"))
	if kind(litFn) != "member_expression" || f.text(litFn.ChildByFieldName("property")) != "literal" {
		return unknown
	}
	if s := f.constString(onlyArgument(lit.ChildByFieldName("arguments"))); s != nil {
		return requestRoleForMethod(*s)
	}
	return unknown
}

func (f *sourceFile) registrationCall(call *sitter.Node, env *scope, owner *sitter.Node) {
	fn := unwrapExpr(call.ChildByFieldName("function"))
	var method string
	var receiver binding
	switch kind(fn) {
	case "identifier":
		receiver, _ = env.lookup(f.text(fn))
		method = receiver.boundMethod
		receiver.role = receiver.boundRole
	case "member_expression":
		method = f.text(fn.ChildByFieldName("property"))
	default:
		return
	}
	switch method {
	case "registerTool", "tool", "addTool", "setRequestHandler", "registerResource", "resource", "addResource", "addResourceTemplate",
		"prompt", "registerPrompt":
	default:
		return
	}
	if kind(fn) == "member_expression" {
		receiver = f.value(fn.ChildByFieldName("object"), env)
	}
	recognized := registrationReceiver(method, receiver.role)
	if !recognized && method == "tool" && receiver.instanceClass.local != nil {
		cls := receiver.instanceClass.local
		if _, ok := cls.methods["tool"]; ok && cls.mcpTied {
			recognized = true
		}
	}
	fast := recognized && receiver.role == fastServer
	low := recognized && receiver.role == lowServer
	args := call.ChildByFieldName("arguments")
	if kind(args) != "arguments" {
		return
	}
	reg := registration{call: call, owner: owner, method: method, instance: receiver.instance}
	if method == "setRequestHandler" {
		reg.request = f.value(first(args), env).role
		if reg.request == unknown && (receiver.role == lowServer || receiver.role == server) {
			reg.request = f.setRequestHandlerRole(first(args))
		}
	}
	if low && (reg.request == listResourcesSchema || reg.request == listTemplatesSchema) {
		f.resourceLists[receiver.instance] = true
	}
	if low && reg.request == listPromptsSchema {
		f.promptLists[receiver.instance] = true
	}
	canDefer := !recognized && receiver.origin.kind != originNone &&
		(method == "registerTool" || method == "tool" || method == "addTool" || resourceMethod(method) || promptMethod(method) ||
			(method == "setRequestHandler" && (reg.request == listSchema || reg.request == callSchema || resourceRequest(reg.request) || promptRequest(reg.request))))
	if canDefer {
		reg.deferred = true
		reg.origin = receiver.origin
		switch method {
		case "setRequestHandler":
			reg.expectedRole = lowServer
			reg.hasResourceList = reg.request == listResourcesSchema || reg.request == listTemplatesSchema
			reg.hasPromptList = reg.request == listPromptsSchema
			reg.isReadResource = reg.request == readResourceSchema
			if reg.request == listSchema || resourceRequest(reg.request) || promptRequest(reg.request) {
				reg.fallbackGap = "unresolved_listing"
			}
		case "addTool", "addResource", "addResourceTemplate":
			reg.expectedRole = fastServer
			if method == "addTool" && f.sdkLine != 0 {
				reg.fallbackGap = "unresolved_server_receiver"
			}
		default:
			reg.expectedRole = server
			if method == "registerTool" || method == "registerPrompt" {
				reg.fallbackGap = "unresolved_server_receiver"
			}
		}
		fast = reg.expectedRole == fastServer
		low = reg.expectedRole == lowServer
	}
	switch {
	case !recognized && !canDefer:
		switch {
		case (method == "registerTool" || method == "addTool" || method == "registerPrompt" || method == "prompt") &&
			receiver.role != server && receiver.role != fastServer && receiver.role != lowServer:
			reg.gap = "unresolved_server_receiver"
		case reg.request == listSchema || resourceRequest(reg.request) || promptRequest(reg.request):
			reg.gap = "unresolved_listing"
		default:
			return
		}
	case f.inRegistrationLoop(call):
		if spec, listNode := f.matchStaticLoopReg(call, method); spec != nil {
			reg.loopSpec = spec
			reg.loopList = listNode
		} else if canDefer {
			reg.deferredGap = "loop_registration"
		} else {
			reg.gap = "loop_registration"
		}
	default:
		var handler *sitter.Node
		count := 0
		for arg := range children(args) {
			if kind(arg) == "spread_element" {
				if canDefer {
					reg.deferredGap = "spread_arguments"
				} else {
					reg.gap = "spread_arguments"
				}
				break
			}
			count++
			if !low || count == 2 {
				handler = arg
			}
		}
		if fast {
			descriptor := unwrapExpr(first(args))
			field := "execute"
			switch {
			case method == "addTool" && f.constString(first(args)) != nil:
				for arg := range children(args) {
					handler = arg
				}
			case method != "addTool":
				field = "load"
				if b := f.reference(descriptor, env); b.constant != nil && b.constant.EndByte() <= call.StartByte() {
					descriptor = f.constantValue(b.constant)
				}
				if descriptor != nil {
					f.remaining -= int(descriptor.EndByte() - descriptor.StartByte())
				}
				handler = f.object(descriptor).values[field]
			default:
				handler = f.object(descriptor).values[field]
			}
			// A named descriptor's callback is bound in the descriptor's
			// lexical scope. Resolve inline functions from their own nodes.
			if method != "addTool" && kind(unwrapExpr(first(args))) == "identifier" && !isFunction(handler) {
				handler = nil
			}
		}
		reg.handler = f.value(handler, env)
		if reg.handler.handler == nil && reg.handler.ref.file == "" && reg.handler.handlerObj == nil {
			if callback := inlineWrapperCallback(handler); callback != nil {
				reg.handler = f.value(callback, env)
			}
		}
	}
	f.remaining -= 32
	f.registrations = append(f.registrations, reg)
}

func (f *sourceFile) functionParameterNames(fn *sitter.Node) map[string]bool {
	out := make(map[string]bool)
	if fn == nil {
		return out
	}
	if params := fn.ChildByFieldName("parameters"); params != nil {
		for param := range children(params) {
			f.collectPatternNames(param, out, 0)
		}
	} else if param := fn.ChildByFieldName("parameter"); param != nil {
		f.collectPatternNames(param, out, 0)
	}
	return out
}

// boundRegisterToolReceiver recognizes `receiver.registerTool.bind(receiver)`.
func (f *sourceFile) boundRegisterToolReceiver(n *sitter.Node) string {
	n = unwrapExpr(n)
	if kind(n) != "call_expression" {
		return ""
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	if kind(fn) != "member_expression" || f.text(fn.ChildByFieldName("property")) != "bind" {
		return ""
	}
	target := unwrapExpr(fn.ChildByFieldName("object"))
	if kind(target) != "member_expression" || f.text(target.ChildByFieldName("property")) != "registerTool" {
		return ""
	}
	recv := unwrapExpr(target.ChildByFieldName("object"))
	if kind(recv) != "identifier" {
		return ""
	}
	arg := unwrapExpr(first(n.ChildByFieldName("arguments")))
	if kind(arg) != "identifier" || f.text(arg) != f.text(recv) {
		return ""
	}
	return f.text(recv)
}

// Pass-through registration decorators bind the original SDK method, wrap it
// with a forwarded name parameter, and reassign `server.registerTool = wrapped`.
// The synthetic registration on `orig(name, ...)` is a decorator artifact.
func (f *sourceFile) detectRegistrationMonkeyPatches() {
	for _, fn := range f.functionNodes {
		if f.remaining < 0 {
			return
		}
		body := fn.ChildByFieldName("body")
		if kind(body) != "statement_block" {
			continue
		}
		origByReceiver := make(map[string]map[string]bool)
		wrappers := make(map[string]*sitter.Node)
		type reassignment struct {
			receiver    string
			wrapperName string
			wrapperNode *sitter.Node
		}
		var reassignments []reassignment
		for stmt := range children(body) {
			switch stmt.Kind() {
			case "lexical_declaration":
				if kind(stmt.ChildByFieldName("kind")) != "const" {
					continue
				}
				for decl := range children(stmt) {
					if decl.Kind() != "variable_declarator" {
						continue
					}
					name := decl.ChildByFieldName("name")
					if kind(name) != "identifier" {
						continue
					}
					localName := f.text(name)
					value := decl.ChildByFieldName("value")
					if receiver := f.boundRegisterToolReceiver(value); receiver != "" {
						if origByReceiver[receiver] == nil {
							origByReceiver[receiver] = make(map[string]bool)
						}
						origByReceiver[receiver][localName] = true
					}
					if unwrapped := unwrapExpr(value); isFunction(unwrapped) {
						wrappers[localName] = unwrapped
					}
				}
			case "function_declaration":
				if name := stmt.ChildByFieldName("name"); kind(name) == "identifier" {
					wrappers[f.text(name)] = stmt
				}
			case "expression_statement":
				assign := first(stmt)
				if kind(assign) != "assignment_expression" {
					continue
				}
				left := unwrapExpr(assign.ChildByFieldName("left"))
				right := unwrapExpr(assign.ChildByFieldName("right"))
				if kind(left) != "member_expression" || f.text(left.ChildByFieldName("property")) != "registerTool" {
					continue
				}
				obj := unwrapExpr(left.ChildByFieldName("object"))
				if kind(obj) != "identifier" {
					continue
				}
				ra := reassignment{receiver: f.text(obj)}
				switch {
				case kind(right) == "identifier":
					ra.wrapperName = f.text(right)
				case isFunction(right):
					ra.wrapperNode = right
				default:
					continue
				}
				reassignments = append(reassignments, ra)
			}
		}
		for _, ra := range reassignments {
			origNames := origByReceiver[ra.receiver]
			wrapper := ra.wrapperNode
			if wrapper == nil {
				wrapper = wrappers[ra.wrapperName]
			}
			if len(origNames) == 0 || wrapper == nil {
				continue
			}
			params := f.functionParameterNames(wrapper)
			if len(params) == 0 {
				continue
			}
			wrappedBody := wrapper.ChildByFieldName("body")
			var visit func(*sitter.Node, int)
			visit = func(cur *sitter.Node, depth int) {
				if cur == nil || depth > 64 || f.remaining < 0 {
					return
				}
				f.remaining--
				if isFunction(cur) && cur.Id() != wrapper.Id() {
					return
				}
				if cur.Kind() == "call_expression" {
					callee := unwrapExpr(cur.ChildByFieldName("function"))
					if kind(callee) == "identifier" && origNames[f.text(callee)] {
						arg := unwrapExpr(first(cur.ChildByFieldName("arguments")))
						if kind(arg) == "identifier" && params[f.text(arg)] {
							if f.suppressedRegCalls == nil {
								f.suppressedRegCalls = make(map[uintptr]bool)
							}
							f.suppressedRegCalls[cur.Id()] = true
						}
					}
				}
				for child := range children(cur) {
					visit(child, depth+1)
				}
			}
			visit(wrappedBody, 0)
		}
	}
}

func (f *sourceFile) extractRegistration(reg registration) {
	call := reg.call
	args := call.ChildByFieldName("arguments")
	if reg.gap != "" {
		if reg.gap == "unresolved_server_receiver" && f.sdkLine == 0 {
			f.remaining -= 64 + len(f.path)
			f.receiverGaps = append(f.receiverGaps, model.UnresolvedRegistration{Path: f.path, Line: int(call.StartPosition().Row) + 1, Reason: reg.gap})
			return
		}
		if resourceMethod(reg.method) || resourceRequest(reg.request) {
			f.appendResource(call, nil, nil, resourceTarget{listed: resourceRequest(reg.request)})
			return
		}
		if promptMethod(reg.method) || promptRequest(reg.request) {
			f.specializePromptGap(call, reg)
			return
		}
		if reg.gap == "spread_arguments" && (reg.method == "tool" || reg.method == "registerTool") {
			nameNode := first(args)
			name := f.constString(nameNode)
			var nameExpr *constExpr
			if name == nil && nameNode != nil {
				nameExpr = f.buildToolNameExpr(nameNode, constTrail{}, 0, false)
			}
			if name != nil || nameExpr != nil {
				t := f.newToolExpr(call, nameNode, name)
				t.ServerID = tsServerGroupID(reg.instance, f.path)
				t.ParametersIncomplete = true
				f.annotations(&t, nil, true)
				t.DeclaredDescription, t.DescriptionResolved = f.description(&t, "description", nil, true)
				f.result.Tools = append(f.result.Tools, t)
			}
		}
		f.siteGap(call, reg.gap)
		return
	}
	if reg.loopSpec != nil {
		spec, ok := f.finalizeLoopSpec(reg.loopSpec)
		listExpr := f.buildToolListExpr(reg.loopList, constTrail{}, 0, false)
		if !ok || spec == nil {
			if listExpr == nil {
				f.siteGap(call, "loop_registration")
				return
			}
			f.remaining -= 48
			f.pendingLoops = append(f.pendingLoops, pendingLoopReg{
				site:     *f.location(call),
				listExpr: listExpr,
				spec:     loopRegSpec{method: reg.loopSpec.method, invalid: true},
			})
			return
		}
		if listExpr == nil {
			f.siteGap(call, "loop_registration")
			return
		}
		f.remaining -= 48
		f.pendingLoops = append(f.pendingLoops, pendingLoopReg{
			site:     *f.location(call),
			listExpr: listExpr,
			spec:     *spec,
		})
		return
	}
	switch reg.method {
	case "resource", "registerResource", "addResource", "addResourceTemplate":
		f.highResource(reg)
	case "prompt", "registerPrompt":
		f.highPrompt(reg)
	case "tool", "registerTool":
		f.ftRegisterToolCall(reg)
	case "addTool":
		if !f.ftRegisterAddTool(reg) {
			obj := f.object(f.constantValue(first(args)))
			nameNode := obj.values["name"]
			t := f.newToolExpr(call, nameNode, f.constString(nameNode))
			t.ServerID = tsServerGroupID(reg.instance, f.path)
			f.readConfig(&t, obj, "parameters", false)
			f.targets[len(f.result.Tools)] = f.handlerReference(reg.handler)
			f.result.Tools = append(f.result.Tools, t)
		}
	case "setRequestHandler":
		f.requestHandler(call, reg.handler, reg.request, reg.instance)
	}
}

func (f *sourceFile) siteGap(site *sitter.Node, reason string) {
	f.gap(&model.ToolFact{DeclarationLocation: f.location(site)}, reason)
}

func (f *sourceFile) inRegistrationLoop(n *sitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch p.Kind() {
		case "for_statement", "for_in_statement", "while_statement", "do_statement":
			return true
		case "call_expression":
			fn := p.ChildByFieldName("function")
			if kind(fn) == "member_expression" {
				switch f.text(fn.ChildByFieldName("property")) {
				case "forEach", "map":
					return true
				}
			}
		}
	}
	return false
}

func (f *sourceFile) readConfig(t *model.ToolFact, config fields, schema string, schemaRequired bool) {
	t.DeclaredDescription, t.DescriptionResolved = f.description(t, "description", config.values["description"], !config.complete)
	title, known := f.description(t, "title", config.values["title"], !config.complete)
	t.DeclaredTitle, t.TitleOpaque = title, !known
	f.annotations(t, config.values["annotations"], !config.complete)
	if schemaRequired || !config.complete || config.values[schema] != nil {
		f.schema(t, config.values[schema])
	}
	if outputNode := config.values["outputSchema"]; outputNode != nil {
		t.RawOutputSchema = f.captureRawJSONSchema(outputNode)
	}
}

func (f *sourceFile) requestHandler(call *sitter.Node, callback binding, role role, instance serverInstanceKey) {
	if promptRequest(role) {
		f.promptRequestHandler(call, callback, role, instance)
		return
	}
	if role == readResourceSchema {
		ref := f.handlerReference(callback)
		if _, exists := f.resourceReaders[instance]; exists {
			ref = handlerRef{}
		}
		f.resourceReaders[instance] = ref
		if !f.resourceLists[instance] {
			f.appendResource(call, nil, nil, resourceTarget{readerOnly: true, instance: instance})
		}
		return
	}
	if role != listSchema && role != callSchema && !resourceRequest(role) {
		return
	}
	if role == callSchema {
		ref := f.handlerReference(callback)
		if _, duplicate := f.dispatchers[instance]; duplicate {
			ref = handlerRef{}
		}
		f.dispatchers[instance] = ref
		return
	}
	fn := callback.handler
	if fn == nil {
		if callback.ref.file != "" && callback.ref.name != "" && callback.ref.name != "*" {
			f.remaining -= 48
			if f.remaining >= 0 {
				f.pendingListings = append(f.pendingListings, pendingListing{
					site:     *f.location(call),
					instance: instance,
					expr:     &toolListExpr{kind: toolListListingCall, ref: callback.ref, location: *f.location(call)},
				})
				return
			}
		}
		f.opaqueListing(call, role, instance)
		return
	}
	// A callback can be registered repeatedly. Bound the work of inspecting it.
	f.remaining -= int(fn.EndByte() - fn.StartByte())
	if f.remaining < 0 {
		return
	}
	body := unwrapExpr(fn.ChildByFieldName("body"))
	if kind(body) != "statement_block" {
		f.listing(body, call, instance, role)
		return
	}
	found := false
	var visit func(*sitter.Node, int)
	visit = func(stmt *sitter.Node, depth int) {
		if f.remaining < 0 || isFunction(stmt) || kind(stmt) == "class" || kind(stmt) == "class_declaration" {
			return
		}
		if depth > maxDepth {
			f.opaqueListing(call, role, instance)
			return
		}
		if stmt.Kind() == "return_statement" {
			f.listing(unwrapExpr(first(stmt)), call, instance, role)
			found = true
			return
		}
		for child := range children(stmt) {
			visit(child, depth+1)
		}
	}
	visit(body, 0)
	if !found {
		f.opaqueListing(call, role, instance)
	}
}

func (f *sourceFile) listing(expr, call *sitter.Node, instance serverInstanceKey, role role) {
	if resourceRequest(role) {
		f.resourceListing(expr, call, instance, role)
		return
	}
	if expr != nil {
		if resolved := unwrapExpr(expr); kind(resolved) == "call_expression" {
			if target := f.callTargets[resolved.Id()]; target != nil {
				if listExpr := f.localListingToolList(resolved, 0); listExpr != nil {
					f.remaining -= 48
					if f.remaining >= 0 {
						f.pendingListings = append(f.pendingListings, pendingListing{
							site:     *f.location(call),
							instance: instance,
							expr:     listExpr,
						})
					}
					return
				}
			} else {
				fn := unwrapExpr(resolved.ChildByFieldName("function"))
				if iref := f.importRefs[fn.Id()]; iref.file != "" && iref.name != "" && iref.name != "*" {
					f.remaining -= 48
					if f.remaining >= 0 {
						f.pendingListings = append(f.pendingListings, pendingListing{
							site:     *f.location(call),
							instance: instance,
							expr:     &toolListExpr{kind: toolListListingCall, ref: iref, location: *f.location(resolved)},
						})
					}
					return
				}
			}
		}
	}
	toolsVal := f.object(f.constantValue(expr)).values["tools"]
	array := f.constantValue(toolsVal)
	if !f.isSimpleInlineListingArray(array) {
		if listExpr := f.buildToolListExpr(toolsVal, constTrail{}, 0, false); listExpr != nil {
			f.remaining -= 48
			f.pendingListings = append(f.pendingListings, pendingListing{
				site:     *f.location(call),
				instance: instance,
				expr:     listExpr,
			})
			return
		}
		f.siteGap(call, "unresolved_listing")
		return
	}
	for orig := range children(array) {
		if f.remaining < 0 {
			return
		}
		item := f.constantValue(orig)
		if kind(item) != "object" {
			f.siteGap(orig, "unresolved_listing")
			continue
		}
		obj := f.object(item)
		nameNode := obj.values["name"]
		name := f.constString(nameNode)
		t := f.newToolExpr(orig, nameNode, name)
		t.ServerID = tsServerGroupID(instance, f.path)
		f.readConfig(&t, obj, "inputSchema", true)
		if name != nil || f.pendingToolNames[len(f.result.Tools)] != nil {
			f.listings[len(f.result.Tools)] = dispatchKey{instance, t.Name}
		}
		f.result.Tools = append(f.result.Tools, t)
	}
}

func (f *sourceFile) requestField(n *sitter.Node, field string) *sitter.Node {
	n = unwrapExpr(n)
	if kind(n) != "member_expression" || f.text(n.ChildByFieldName("property")) != field {
		return nil
	}
	return n.ChildByFieldName("object")
}

func (f *sourceFile) nameSelectorPos(n, fn *sitter.Node, env *scope) (int, bool) {
	n = unwrapExpr(n)
	if kind(n) == "identifier" {
		b, _ := env.lookup(f.text(n))
		if b.reqNameOwner == fn.Id() {
			return bindingReqPos(b), true
		}
		return 0, false
	}
	if base := f.requestField(n, "name"); base != nil {
		if b := f.reference(base, env); requestParamsOwner(b) == fn.Id() {
			return bindingReqPos(b), true
		}
	}
	return 0, false
}

// inDispatchScope accepts top-level dispatch blocks, try bodies, and switch/if
// blocks nested at most two statement levels inside a top-level guard.
func (f *sourceFile) inDispatchScope(stmt, fn *sitter.Node) bool {
	if stmt == nil || fn == nil {
		return false
	}
	fnBody := fn.ChildByFieldName("body")
	if fnBody == nil {
		return false
	}
	prev := stmt
	cur := stmt.Parent()
	steps := 0
	for cur != nil {
		if cur.Id() == fnBody.Id() {
			return true
		}
		if cur.Kind() == "else_clause" {
			prev = cur
			cur = cur.Parent()
			continue
		}
		switch cur.Kind() {
		case "statement_block", "if_statement", "try_statement":
			if cur.Kind() == "try_statement" && (prev == nil || cur.ChildByFieldName("body") == nil || cur.ChildByFieldName("body").Id() != prev.Id()) {
				return false
			}
			steps++
			if steps > 2 {
				return false
			}
			prev = cur
			cur = cur.Parent()
		default:
			return false
		}
	}
	return false
}

// Summarize direct branches while their lexical bindings are in scope. A
// dispatcher may be registered later, including in another snapshot file.
func (f *sourceFile) dispatch(stmt, fn *sitter.Node, env *scope) {
	if fn == nil {
		return
	}
	if !f.inDispatchScope(stmt, fn) {
		return
	}
	selector := func(n *sitter.Node) (role, int) {
		if b := f.reference(n, env); b.reqURIOwner == fn.Id() {
			return readResourceSchema, bindingReqPos(b)
		}
		if pos, ok := f.nameSelectorPos(n, fn, env); ok {
			return callSchema, pos
		}
		return unknown, 0
	}
	record := func(key role, prefix bool, reqPos int, value *sitter.Node, branch *model.Location) {
		if branch == nil {
			return
		}
		name := f.constString(value)
		if name == nil {
			if value != nil {
				if expr := f.buildConstExpr(value, constTrail{}, 0, false); expr != nil {
					b := f.body(fn)
					f.remaining -= 48
					b.pendingBranches = append(b.pendingBranches, pendingBranch{key: key, prefix: prefix, reqPos: reqPos, expr: expr, branch: branch})
				}
			}
			return
		}
		b := f.body(fn)
		f.remaining -= 64 + len(*name)
		if key == readResourceSchema {
			b.resourceBranches.Add(*name, prefix, branch)
			return
		}
		if b.branches == nil {
			b.branches = make(map[string]*model.Location)
		}
		if _, duplicate := b.branches[*name]; duplicate {
			b.branches[*name] = nil
		} else {
			b.branches[*name] = branch
			if b.branchReqPos == nil {
				b.branchReqPos = make(map[string]int)
			}
			b.branchReqPos[*name] = max(1, reqPos)
		}
	}
	switch stmt.Kind() {
	case "switch_statement":
		valNode := stmt.ChildByFieldName("value")
		key, reqPos := selector(valNode)
		paramPos := 0
		if key == unknown {
			if kk, kp := f.dispatchSelector(valNode, fn, env); kk == dispatchArgParam {
				paramPos = kp
			} else {
				return
			}
		}
		// A fall-through label shares the subsequent statements. Work backwards
		// so a long run of labels takes one pass.
		clauses := slices.Collect(children(stmt.ChildByFieldName("body")))
		var end *model.Location
		for _, clause := range slices.Backward(clauses) {
			if f.remaining < 0 {
				return
			}
			if kind(clause) != "switch_case" && kind(clause) != "switch_default" {
				continue
			}
			loc := f.location(clause)
			if end == nil || exitsCase(clause) {
				end = loc
			}
			loc.EndLine, loc.EndColumn = end.EndLine, end.EndColumn
			if key != unknown {
				record(key, false, reqPos, clause.ChildByFieldName("value"), loc)
			} else {
				f.recordParamBranch(fn, paramPos, clause.ChildByFieldName("value"), loc)
			}
		}
	case "if_statement":
		test := unwrapExpr(stmt.ChildByFieldName("condition"))
		if kind(test) == "call_expression" {
			obj := f.requestField(test.ChildByFieldName("function"), "startsWith")
			if key, reqPos := selector(obj); key == readResourceSchema {
				record(readResourceSchema, true, reqPos, onlyArgument(test.ChildByFieldName("arguments")), f.location(stmt.ChildByFieldName("consequence")))
			}
			return
		}
		if kind(test) != "binary_expression" {
			return
		}
		operator := kind(test.ChildByFieldName("operator"))
		if operator != "===" && operator != "==" {
			return
		}
		left, right := test.ChildByFieldName("left"), test.ChildByFieldName("right")
		if key, _ := selector(right); key != unknown {
			left, right = right, left
		}
		if key, reqPos := selector(left); key != unknown {
			record(key, false, reqPos, right, f.location(stmt.ChildByFieldName("consequence")))
			return
		}
		if kk, kp := f.dispatchSelector(right, fn, env); kk == dispatchArgParam {
			f.recordParamBranch(fn, kp, left, f.location(stmt.ChildByFieldName("consequence")))
			return
		}
		if kk, kp := f.dispatchSelector(left, fn, env); kk == dispatchArgParam {
			f.recordParamBranch(fn, kp, right, f.location(stmt.ChildByFieldName("consequence")))
		}
	}
}

// A case exits if its trailing statement is guaranteed to terminate normal flow.
func exitsCase(clause *sitter.Node) bool {
	val := clause.ChildByFieldName("value")
	var last *sitter.Node
	for child := range children(clause) {
		if val != nil && child.Id() == val.Id() {
			continue
		}
		last = child
	}
	return exitsStatement(last, 0)
}

func exitsStatement(n *sitter.Node, depth int) bool {
	if n == nil || depth > maxDepth {
		return false
	}
	switch n.Kind() {
	case "break_statement", "return_statement", "throw_statement", "continue_statement":
		return true
	case "statement_block":
		var last *sitter.Node
		for child := range children(n) {
			last = child
		}
		return exitsStatement(last, depth+1)
	case "if_statement":
		alt := n.ChildByFieldName("alternative")
		if alt == nil {
			return false
		}
		return exitsStatement(n.ChildByFieldName("consequence"), depth+1) && exitsStatement(first(alt), depth+1)
	case "try_statement":
		if fin := n.ChildByFieldName("finalizer"); fin != nil && exitsStatement(fin.ChildByFieldName("body"), depth+1) {
			return true
		}
		if !exitsStatement(n.ChildByFieldName("body"), depth+1) {
			return false
		}
		handler := n.ChildByFieldName("handler")
		return handler == nil || exitsStatement(handler.ChildByFieldName("body"), depth+1)
	default:
		return false
	}
}
