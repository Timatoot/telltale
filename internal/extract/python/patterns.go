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
	loop    bool
	body    uintptr
	low     lowHandler
	factory *functionDef
}

type lowServer struct {
	index       int
	branches    map[string]*sitter.Node
	dispatchers int
	resources   *resourceDispatch
}

type lowHandler struct {
	server   *lowServer
	resource bool
	list     bool
	param    string
	body     uintptr
	loop     bool
}

type listedTool struct {
	index  int
	server int
}

type handlerUse struct {
	index int
	body  uintptr
}

type functionDef struct {
	node       *sitter.Node
	params     []model.Parameter
	annotation serverKind
	inferred   serverKind
	sawReturn  bool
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
	def := &functionDef{node: fn}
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

func (f *sourceFile) decorator(dec *sitter.Node, env *scope, loop bool) bool {
	def := dec.Parent()
	fn := def.ChildByFieldName("definition")
	expr := firstChild(dec)
	if fn == nil || fn.Kind() != "function_definition" || expr == nil {
		return true
	}
	if expr.Kind() == "attribute" {
		receiver := f.serverValue(expr.ChildByFieldName("object"), env)
		method := f.text(expr.ChildByFieldName("attribute"))
		if method == "tool" && receiver.qualified == serverInstance {
			return f.registerFunction(dec, def, f.function(fn, env), symbol{}, nil, env, loop)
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
	if method == "tool" && receiver.qualified == serverInstance {
		return f.registerFunction(dec, def, f.function(fn, env), symbol{}, expr.ChildByFieldName("arguments"), env, loop)
	}
	if method == "resource" && receiver.qualified == serverInstance {
		args := expr.ChildByFieldName("arguments")
		uri := f.keyword(args, "uri")
		if uri == nil {
			uri = firstChild(args)
		}
		name := f.metadataLiteral(f.keyword(args, "name"), env)
		if name == nil && f.keyword(args, "name") == nil {
			name = new(f.text(fn.ChildByFieldName("name")))
		}
		return f.recordResource(dec, f.function(fn, env), name, f.metadataLiteral(uri, env), symbol{}, nil, loop)
	}
	if receiver.low == nil {
		return true
	}
	h := lowHandler{server: receiver.low, body: fn.ChildByFieldName("body").Id(), loop: loop}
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
		if param := firstChild(fn.ChildByFieldName("parameters")); param != nil {
			h.param = f.text(parameterName(param))
		}
	default:
		return true
	}
	f.lowHandlers[fn.Id()] = h
	return true
}

func (f *sourceFile) addTool(call *sitter.Node, env *scope, loop bool) bool {
	callee := call.ChildByFieldName("function")
	args := call.ChildByFieldName("arguments")
	var ref *sitter.Node
	factory := callee.Kind() == "call"
	if factory {
		ref = firstChild(args)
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
	receiver := f.serverValue(callee.ChildByFieldName("object"), env)
	if receiver.qualified != serverInstance {
		if method == "add_tool" && receiver.low == nil && f.sdkLine != 0 {
			f.allowExpansion(64 + len(f.path))
			f.registrationGap(call, "unresolved_server_receiver")
		}
		return f.remaining >= 0
	}
	if !factory {
		ref = f.keyword(args, "fn")
		if method == "tool" && isDecoratorOrFactoryCall(call, args, ref) {
			return true
		}
		if ref == nil {
			ref = firstChild(args)
		}
	}
	fn, imported := f.handler(ref, env)
	span := call
	if fn != nil {
		span = fn.node
	}
	return f.registerFunction(call, span, fn, imported, args, env, loop)
}

func isDecoratorOrFactoryCall(call, args, fnKw *sitter.Node) bool {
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
	if fnKw != nil {
		return false
	}
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" && arg.Kind() != "dictionary_splat" {
			return false
		}
	}
	return true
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

func (f *sourceFile) registerFunction(site, span *sitter.Node, fn *functionDef, imported symbol, args *sitter.Node, env *scope, loop bool) bool {
	var name *string
	reason := ""
	if !f.allowRegistration() {
		return false
	}
	if fn != nil {
		if !f.allowExpansion(int(fn.node.EndByte() - fn.node.StartByte())) {
			return false
		}
		defaultName := f.text(fn.node.ChildByFieldName("name"))
		name = &defaultName
	} else if imported.name == "" {
		reason = "unresolved_handler"
	}
	explicit := f.registrationName(site, args)
	hasName := explicit != nil && explicit.Kind() != "none"
	if hasName {
		name = f.metadataLiteral(explicit, env)
		if name == nil {
			reason = "computed_name"
		}
	}
	if loop {
		name, reason = nil, "loop_registration"
	}
	tool := f.newTool(name, site, span, reason)
	if site.Kind() == "call" && fn != nil {
		tool.DeclarationLocation = f.location(site)
	}
	tool.imported = imported
	tool.inheritName = !hasName && !loop
	tool.ParametersIncomplete = fn == nil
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
	} else if imported.name == "" {
		tool.gaps = append(tool.gaps, "description")
	}
	if fn != nil {
		tool.Parameters = slices.Clone(fn.params)
		tool.parameterGaps()
		f.handlers = append(f.handlers, handlerUse{len(f.tools), fn.node.ChildByFieldName("body").Id()})
	}
	tool.Annotations, tool.DeclaredTitle, tool.TitleOpaque, tool.AnnotationTitleOpaque = f.readHints(&tool, args, env)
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
	f.registrations = append(f.registrations, model.UnresolvedRegistration{
		Path: f.path, Line: int(n.StartPosition().Row) + 1, Reason: reason,
	})
}

func (f *sourceFile) location(n *sitter.Node) *model.Location {
	start, end := n.StartPosition(), n.EndPosition()
	return &model.Location{Path: f.path, StartLine: int(start.Row) + 1, StartColumn: int(start.Column) + 1,
		EndLine: int(end.Row) + 1, EndColumn: int(end.Column) + 1}
}

// Only returned descriptors advertise tools. Calls elsewhere in the listing
// function (logging, temporaries, nested functions) do not declare entries.
func (f *sourceFile) listReturn(n *sitter.Node, env *scope, state walkState) bool {
	seq := firstChild(n)
	if seq == nil || (seq.Kind() != "list" && seq.Kind() != "tuple" && seq.Kind() != "expression_list") {
		if !f.allowRegistration() {
			return false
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
					ref: b.imported, location: f.location(entry), serverIndex: state.low.server.index, loop: state.loop, before: len(f.tools),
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
		tool := desc.registration(site, state.loop, &f.registrations)
		if tool.name != nil {
			f.listings = append(f.listings, listedTool{len(f.tools), state.low.server.index})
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
	tool := registration{name: f.metadataLiteral(f.keyword(args, "name"), env)}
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
	tool.Parameters, tool.ParametersIncomplete = f.schemaParameters(&tool, schema)
	d := &toolDescriptor{
		name: tool.name, declaredDescription: tool.DeclaredDescription, descriptionResolved: tool.DescriptionResolved,
		annotations: tool.Annotations, declaredTitle: tool.DeclaredTitle, titleOpaque: tool.TitleOpaque,
		annotationTitleOpaque: tool.AnnotationTitleOpaque, parameters: tool.Parameters,
		parametersIncomplete: tool.ParametersIncomplete, gaps: tool.gaps, schemaGap: tool.ParametersIncomplete,
		location: f.location(call),
	}
	if d.name == nil {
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

func (f *sourceFile) schemaParameters(tool *registration, schema *sitter.Node) ([]model.Parameter, bool) {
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
				p.Description, p.DescriptionResolved = f.description(tool, "param:"+key+".description", desc)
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
	if h.server == nil || h.list {
		return state, env
	}
	consequence := parent.ChildByFieldName("consequence")
	if consequence == nil || consequence.Id() != body.Id() {
		return state, env
	}
	if h.resource {
		f.resourceBranch(parent, body, h, env)
		f.locations[*f.location(body)] = f.graphs[state.body]
		return state, &scope{parent: env, names: make(map[string]binding)}
	}
	if name := f.dispatchName(parent, h, env); name != nil {
		h.server.recordBranch(*name, body)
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

// Attribute only direct literal branches on the dispatch argument. Guarded
// patterns and opaque lookups retain the listing and an unresolved_dispatch gap.
func (f *sourceFile) dispatchName(clause *sitter.Node, h lowHandler, env *scope) *string {
	var arg, value *sitter.Node
	parent := clause.Parent()
	switch clause.Kind() {
	case "if_statement", "elif_clause":
		if clause.Kind() == "elif_clause" {
			parent = parent.Parent()
		}
		cond := clause.ChildByFieldName("condition")
		if cond.Kind() != "comparison_operator" || cond.ChildCount() != 3 || cond.Child(1).Kind() != "==" {
			return nil
		}
		arg, value = cond.Child(0), cond.Child(2)
		if arg.Kind() == "string" {
			arg, value = value, arg
		}
	case "case_clause":
		match := parent.Parent()
		// Exact arity also excludes guards, tuple subjects and sequence patterns.
		if match.Kind() != "match_statement" || match.ChildCount() != 4 || clause.ChildCount() != 4 {
			return nil
		}
		parent = match.Parent()
		arg, value = match.ChildByFieldName("subject"), firstChild(firstChild(clause))
	default:
		return nil
	}
	if parent.Id() != h.body || arg.Kind() != "identifier" || env.lookup(f.text(arg)).dispatch != h.server {
		return nil
	}
	return f.literal(value)
}

func (s *lowServer) recordBranch(name string, body *sitter.Node) {
	if _, duplicate := s.branches[name]; duplicate {
		s.branches[name] = nil
	} else {
		s.branches[name] = body
	}
}

func (f *sourceFile) finishHandlers(ctx context.Context) bool {
	f.dispatches = make([]dispatchSummary, len(f.lowInstances))
	for _, server := range f.lowInstances {
		if ctx.Err() != nil {
			return false
		}
		summary := dispatchSummary{dispatchers: server.dispatchers}
		if len(server.branches) != 0 {
			summary.branches = make(map[string]dispatchBranch, len(server.branches))
		}
		for name, body := range server.branches {
			if ctx.Err() != nil || !f.allowExpansion(64+len(name)+len(f.path)) {
				return false
			}
			if body != nil {
				summary.branches[name] = dispatchBranch{location: f.location(body), body: f.bodySummary(body.Id())}
			}
		}
		f.dispatches[server.index] = summary
	}
	for _, listing := range f.listings {
		if ctx.Err() != nil {
			return false
		}
		f.dispatches[listing.server].bind(&f.tools[listing.index], &f.registrations)
	}
	for _, h := range f.handlers {
		if ctx.Err() != nil {
			return false
		}
		f.tools[h.index].body = f.bodySummary(h.body)
	}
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
	case "as_pattern":
		if alias := n.ChildByFieldName("alias"); alias != nil {
			record(f.text(alias))
		}
	case "global_statement":
		for name := range children(n) {
			ident := f.text(name)
			f.unstable[ident], seen[ident] = true, true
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
		f.eachTarget(target, record, 0)
	case "delete_statement":
		for target := range children(n) {
			f.eachTarget(target, record, 0)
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
	if n != nil && n.Kind() == "identifier" {
		v := env.lookup(f.text(n)).constant
		if v != nil {
			f.allowExpansion(len(*v))
		}
		return v
	}
	return f.literal(n)
}

func (f *sourceFile) toolDescription(t *registration, n *sitter.Node, env *scope) (*string, bool) {
	if n == nil {
		return nil, true
	}
	v := f.metadataLiteral(n, env)
	if v == nil {
		t.gaps = append(t.gaps, "description")
	}
	return v, v != nil
}

// Index ordinary instance methods before visiting their bodies, including
// methods declared after setup_tools. Decorated descriptors are opaque.
func (f *sourceFile) indexMethods(class *sitter.Node) map[string]*sitter.Node {
	methods := make(map[string]*sitter.Node)
	for stmt := range children(class.ChildByFieldName("body")) {
		var fn *sitter.Node
		name := stmt.ChildByFieldName("name")
		switch stmt.Kind() {
		case "function_definition":
			fn = stmt
		case "decorated_definition":
			name = stmt.ChildByFieldName("definition").ChildByFieldName("name")
		case "expression_statement":
			if expr := firstChild(stmt); expr != nil {
				name = expr.ChildByFieldName("left")
			}
		}
		if name != nil {
			methods[f.text(name)] = fn
		}
	}
	for name := range f.methodWrites[class.Id()] {
		delete(methods, name)
	}
	return methods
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
		return f.serverValue(right, env)
	}
	return f.serverBinding(f.serverType(n.ChildByFieldName("type"), env), n)
}

// Instance methods can use class declarations and straight-line initializer
// writes even when the method is declared before __init__ in the source.
func (f *sourceFile) indexServerFields(class *sitter.Node, env *scope) map[string]binding {
	env.initialFields = make(map[string]binding)
	var initializer *sitter.Node
	for stmt := range children(class.ChildByFieldName("body")) {
		switch stmt.Kind() {
		case "expression_statement":
			assignment := firstChild(stmt)
			if assignment != nil && assignment.Kind() == "assignment" {
				left := assignment.ChildByFieldName("left")
				if left.Kind() == "identifier" {
					env.initialFields[f.text(left)] = f.fieldAssignment(assignment, env)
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
	params := initializer.ChildByFieldName("parameters")
	first := firstChild(params)
	if first == nil || parameterName(first) == nil {
		return env.initialFields
	}
	initEnv := &scope{parent: env, names: make(map[string]binding)}
	fields := maps.Clone(env.initialFields)
	for param := range children(params) {
		if name := parameterName(param); name != nil {
			initEnv.names[f.text(name)] = f.serverBinding(f.serverType(param.ChildByFieldName("type"), env), param)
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
	if ref == nil {
		return nil, symbol{}
	}
	switch ref.Kind() {
	case "identifier":
		b := env.lookup(f.text(ref))
		return b.fn, b.imported
	case "attribute":
		obj, method := f.text(ref.ChildByFieldName("object")), f.text(ref.ChildByFieldName("attribute"))
		if class := env.lookup(obj).receiver; class != nil {
			node := class.methods[method]
			if node == nil {
				return nil, symbol{}
			}
			if !f.allowExpansion(int(node.EndByte() - node.StartByte())) {
				return nil, symbol{}
			}
			// Resolve the signature at class scope, outside the registering method.
			fn := f.function(node, class)
			if first := firstChild(node.ChildByFieldName("parameters")); first != nil && len(fn.params) > 0 &&
				fn.params[0].Name == f.text(parameterName(first)) {
				fn.params = fn.params[1:]
			}
			return fn, symbol{}
		}
		return nil, f.symbol(env.resolve(obj), method)
	}
	return nil, symbol{}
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
		receiver := firstChild(fn.ChildByFieldName("parameters"))
		if class != nil && receiver != nil && f.text(parameterName(receiver)) == f.text(target.ChildByFieldName("object")) {
			if f.methodWrites[class.Id()] == nil {
				f.methodWrites[class.Id()] = make(map[string]bool)
			}
			f.methodWrites[class.Id()][f.text(target.ChildByFieldName("attribute"))] = true
		}
		return
	}
}
