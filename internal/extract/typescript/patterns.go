package typescript

import (
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

type dispatchKey struct {
	instance uintptr
	name     string
}

type registration struct {
	call     *sitter.Node
	method   string
	instance uintptr
	request  role
	handler  binding
	gap      string
}

func (f *sourceFile) registrationCall(call *sitter.Node, env *scope) {
	fn := call.ChildByFieldName("function")
	if kind(fn) != "member_expression" {
		return
	}
	method := f.text(fn.ChildByFieldName("property"))
	switch method {
	case "registerTool", "tool", "addTool", "setRequestHandler", "registerResource", "resource", "addResource", "addResourceTemplate":
	default:
		return
	}
	receiver := f.value(fn.ChildByFieldName("object"), env)
	official := receiver.role == server && (method == "registerTool" || method == "tool" || method == "registerResource" || method == "resource")
	fast := receiver.role == fastServer && (method == "addTool" || method == "addResource" || method == "addResourceTemplate")
	low := receiver.role == lowServer && method == "setRequestHandler"
	args := call.ChildByFieldName("arguments")
	if kind(args) != "arguments" {
		return
	}
	reg := registration{call: call, method: method, instance: receiver.instance}
	if method == "setRequestHandler" {
		reg.request = f.value(first(args), env).role
	}
	if low && (reg.request == listResourcesSchema || reg.request == listTemplatesSchema) {
		f.resourceLists[receiver.instance] = true
	}
	switch {
	case !official && !fast && !low:
		if reg.request != listSchema && !resourceRequest(reg.request) {
			return
		}
		reg.gap = "unresolved_listing"
	case f.inRegistrationLoop(call):
		reg.gap = "loop_registration"
	default:
		var handler *sitter.Node
		count := 0
		for arg := range children(args) {
			if kind(arg) == "spread_element" {
				reg.gap = "spread_arguments"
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
			if method != "addTool" {
				field = "load"
				if b := f.reference(descriptor, env); b.constant != nil && b.constant.EndByte() <= call.StartByte() {
					descriptor = f.constantValue(b.constant)
				}
				if descriptor != nil {
					f.remaining -= int(descriptor.EndByte() - descriptor.StartByte())
				}
			}
			handler = f.object(descriptor).values[field]
			// A named descriptor's callback is bound in the descriptor's
			// lexical scope. Resolve inline functions from their own nodes.
			if method != "addTool" && kind(unwrapExpr(first(args))) == "identifier" && !isFunction(handler) {
				handler = nil
			}
		}
		reg.handler = f.value(handler, env)
	}
	f.remaining -= 32
	f.registrations = append(f.registrations, reg)
}

func (f *sourceFile) extractRegistration(reg registration) {
	call := reg.call
	args := call.ChildByFieldName("arguments")
	if reg.gap != "" {
		if resourceMethod(reg.method) || resourceRequest(reg.request) {
			f.appendResource(call, nil, nil, resourceTarget{listed: resourceRequest(reg.request)})
			return
		}
		if reg.gap == "spread_arguments" && (reg.method == "tool" || reg.method == "registerTool") {
			if name := f.literal(f.constantValue(first(args))); name != nil {
				t := f.newTool(call, name)
				t.ParametersIncomplete = true
				f.annotations(&t, nil, true)
				t.DeclaredDescription, t.DescriptionResolved = f.description(&t, "description", nil, true)
				f.result.Tools = append(f.result.Tools, t)
			}
		}
		f.siteGap(call, reg.gap)
		return
	}
	switch reg.method {
	case "resource", "registerResource", "addResource", "addResourceTemplate":
		f.highResource(reg)
	case "tool", "registerTool":
		f.register(call, reg.method, reg.handler)
	case "addTool":
		obj := f.object(f.constantValue(first(args)))
		t := f.newTool(call, f.literal(f.constantValue(obj.values["name"])))
		f.readConfig(&t, obj, "parameters", false)
		f.targets[len(f.result.Tools)] = f.handlerReference(reg.handler)
		f.result.Tools = append(f.result.Tools, t)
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
}

func (f *sourceFile) requestHandler(call *sitter.Node, callback binding, role role, instance uintptr) {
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

func (f *sourceFile) listing(expr, call *sitter.Node, instance uintptr, role role) {
	if resourceRequest(role) {
		f.resourceListing(expr, call, instance, role)
		return
	}
	array := f.constantValue(f.object(f.constantValue(expr)).values["tools"])
	if kind(array) != "array" {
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
		name := f.literal(f.constantValue(obj.values["name"]))
		t := f.newTool(orig, name)
		f.readConfig(&t, obj, "inputSchema", true)
		if name != nil {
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

func (f *sourceFile) nameSelector(n, fn *sitter.Node, env *scope) bool {
	n = unwrapExpr(n)
	if kind(n) == "identifier" {
		b, _ := env.lookup(f.text(n))
		return b.reqNameOwner == fn.Id()
	}
	if base := f.requestField(n, "name"); base != nil {
		if b := f.reference(base, env); requestParamsOwner(b) == fn.Id() {
			return true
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
	parent := stmt.Parent()
	for kind(parent) == "else_clause" {
		if parent.Parent() == nil {
			return
		}
		parent = parent.Parent().Parent()
	}
	fnBody := fn.ChildByFieldName("body")
	if fnBody == nil || parent == nil {
		return
	}
	if parent.Id() != fnBody.Id() {
		tryStmt := parent.Parent()
		if kind(parent) != "statement_block" || kind(tryStmt) != "try_statement" ||
			tryStmt.ChildByFieldName("body") == nil || tryStmt.ChildByFieldName("body").Id() != parent.Id() ||
			tryStmt.Parent() == nil || tryStmt.Parent().Id() != fnBody.Id() {
			return
		}
	}
	selector := func(n *sitter.Node) role {
		if f.reference(n, env).reqURIOwner == fn.Id() {
			return readResourceSchema
		}
		if f.nameSelector(n, fn, env) {
			return callSchema
		}
		return unknown
	}
	record := func(key role, prefix bool, value *sitter.Node, branch *model.Location) {
		name := f.literal(value)
		if name == nil || branch == nil {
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
		}
	}
	switch stmt.Kind() {
	case "switch_statement":
		key := selector(stmt.ChildByFieldName("value"))
		if key == unknown {
			return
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
			record(key, false, clause.ChildByFieldName("value"), loc)
		}
	case "if_statement":
		test := unwrapExpr(stmt.ChildByFieldName("condition"))
		if kind(test) == "call_expression" {
			obj := f.requestField(test.ChildByFieldName("function"), "startsWith")
			if selector(obj) == readResourceSchema {
				record(readResourceSchema, true, onlyArgument(test.ChildByFieldName("arguments")), f.location(stmt.ChildByFieldName("consequence")))
			}
			return
		}
		if kind(test) != "binary_expression" || kind(test.ChildByFieldName("operator")) != "===" {
			return
		}
		left, right := test.ChildByFieldName("left"), test.ChildByFieldName("right")
		if selector(right) != unknown {
			left, right = right, left
		}
		if key := selector(left); key != unknown {
			record(key, false, right, f.location(stmt.ChildByFieldName("consequence")))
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
