package typescript

import (
	"context"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
)

// The index contains every manifest path, including files that failed to parse.
// Those paths still win exact-match resolution over an alternate extension.
type moduleIndex map[string]*moduleSummary

type sinkKey struct {
	ruleID string
	span   model.Location
}

type enrichedSink struct {
	callee          string
	callSpan        model.Location
	binaryHint      string
	followsRedirect bool
}

type classSummary struct {
	name          string
	methods       map[string]*handlerBody
	staticMethods map[string]*handlerBody
	mcpTied       bool
}

type classRef struct {
	local    *classSummary
	imported importRef
}

type typeExport struct {
	ctor     role
	imported importRef
}

type typedParamTypeRef struct {
	slot     propParamSlot
	instance serverInstanceKey
	ref      importRef
}

type typedFieldTypeRef struct {
	slot     propFieldSlot
	instance serverInstanceKey
	ref      importRef
}

type moduleSummary struct {
	path                   string
	lang                   string
	resourceTargets        []resourceTarget
	resourceReaders        map[serverInstanceKey]handlerRef
	resourceLists          map[serverInstanceKey]bool
	promptTargets          []promptTarget
	promptReaders          map[serverInstanceKey]handlerRef
	promptLists            map[serverInstanceKey]bool
	pendingPromptNames     map[int]*constExpr
	unresolvedPromptNames  map[int]bool
	pendingPromptFields    []promptPendingField
	pendingInstructions    []pendingInstruction
	identityExports        map[string]identityExport
	pendingDeclarative     []pendingDeclarativeTool
	enrichedSinks          map[sinkKey]enrichedSink
	remaining              int
	exports                map[string]handlerRef
	typeExports            map[string]typeExport
	classExports           map[string]classRef
	instanceExports        map[string]classRef
	schemaExports          map[string]*schemaExpr
	fieldSchemaExports     map[string]fieldSchemaSummary
	schemaWrapperExports   map[string]bool
	schemaWrapperImports   map[string]importRef
	constExports           map[string]*constExpr
	toolListExports        map[string]*toolListExpr
	toolCategoryExports    map[string]toolCategoryMapExport
	schemaTableExports     map[string]schemaTableExport
	handlerMapExports      map[string]*handlerMapExpr
	handlerReturnExports   map[string]*handlerBody
	handlerObjectExports   map[string]map[string]*handlerBody
	handlerFactoryExports  map[string]map[string]*handlerBody
	handlerFactoryFns      map[uint64]map[string]*handlerBody
	handlerObjMutated      map[uintptr]bool
	objMutatedImports      map[importRef]bool
	serverExports          map[string]serverExport
	serverCallEdges        []serverCallEdge
	fieldAssignEdges       []fieldAssignEdge
	fnReturnOrigins        map[uint64]serverOrigin
	fnReturnConflict       map[uint64]bool
	fnReturnedClosures     map[uint64]uint64
	fnClosureConflict      map[uint64]bool
	fnToolExports          map[string]*toolListExpr
	fnListingExports       map[string]*toolListExpr
	fnDeclaredRoles        map[uint64]role
	fnDeclaredTypeRefs     map[uint64]importRef
	classCtors             map[uint64]uint64
	typedParamSlots        map[serverInstanceKey]propParamSlot
	typedParamTypeRefs     []typedParamTypeRef
	typedFieldTypeRefs     []typedFieldTypeRef
	deferredRegs           []deferredRegistration
	deferredReadPending    []deferredReadResEntry
	pendingDescs           []pendingDesc
	pendingToolNames       map[int]*constExpr
	unresolvedToolNames    map[int]bool
	pendingListings        []pendingListing
	pendingLoops           []pendingLoopReg
	bodiesList             []*handlerBody
	materializedTools      bool
	materializedResources  bool
	manifestToolIndices    map[int]bool
	manualProxyGapSite     map[int]model.Location
	fallbackResourceIDs    facts.ResourceIDs
	stars                  []string
	typeStars              []string
	targets                map[int]handlerRef
	targetPositions        map[int]int
	pendingSchemas         map[int]pendingSchema
	listings               map[int]dispatchKey
	dispatchers            map[serverInstanceKey]handlerRef
	wrapperExports         map[string]wrapperExport
	wrapperTables          map[uint64]*wrapperTable
	wrapperTableExports    map[string]wrapperTableExport
	wrapperInnerRegs       map[uint64]wrapperInnerReg
	calledLocalWrappers    map[uint64]bool
	escapedImportWrappers  map[importRef]bool
	importedWrapperCalls   []importedWrapperCall
	wrapperPropertyCalls   []wrapperPropertyCall
	wrapperCallEdges       []wrapperCallEdge
	wrapperHelperTemplates map[uint64]*wrapperHelperTemplate
	wrapperHelperOwners    map[uint64]bool
	wrapperHelperSpecs     map[uint64]*regWrapperSpec
	wrapperHelperCalls     []wrapperHelperCall
	declaredTypes          map[string]bool
	wrapperReturnTypeRefs  map[uint64]wrapperTypeRef
	wrapperParamTypeRefs   []wrapperParamTypeRef
	typedWrapperTables     map[wrapperTypeKey]*typedWrapperTable
	taintGaps              map[string]bool
	transportSummary       facts.TransportModuleSummary
	result                 facts.Result
	receiverGaps           []model.UnresolvedRegistration
	vendoredSDKClasses     map[string]role
	isVendoredSDKFile      bool
	vendoredClassUses      map[importRef]bool
	annotationExports      map[string]*annotationSummary
	pendingAnnotations     []pendingAnnotation
}

type importRef struct{ file, name string }

type handlerRef struct {
	imported        importRef
	body            *handlerBody
	handlerObj      *handlerObjRef
	returnedHandler bool
}

func nearestConfig(file string, configs []ingest.TSConfigAliases) *ingest.TSConfigAliases {
	var nearest *ingest.TSConfigAliases
	for i := range configs {
		c := &configs[i]
		if c.Dir == "." || strings.HasPrefix(file, c.Dir+"/") {
			if nearest == nil || nearest.Dir == "." || len(c.Dir) > len(nearest.Dir) {
				nearest = c
			}
		}
	}
	return nearest
}

// An exact paths key wins, then the wildcard with the longest literal prefix.
// TypeScript keeps the first declaration on ties.
func aliasPattern(c *ingest.TSConfigAliases, spec string) (key, capture string) {
	if _, ok := c.Paths[spec]; ok {
		return spec, ""
	}
	longest := -1
	for _, pattern := range c.PatternOrder {
		prefix, suffix, ok := strings.Cut(pattern, "*")
		if len(c.Paths[pattern]) == 0 || !ok || strings.Contains(suffix, "*") || len(prefix) <= longest ||
			len(spec) < len(prefix)+len(suffix) || !strings.HasPrefix(spec, prefix) || !strings.HasSuffix(spec, suffix) {
			continue
		}
		key, capture, longest = pattern, spec[len(prefix):len(spec)-len(suffix)], len(prefix)
	}
	return key, capture
}

func (f *sourceFile) resolvePath(spec string) string {
	if spec == "." || spec == ".." || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") {
		return f.modules.probe(path.Join(path.Dir(f.path), spec))
	}
	c := f.config
	if c == nil || spec == "" || strings.ContainsAny(spec, ":\\*\x00") || path.IsAbs(spec) {
		return ""
	}
	key, capture := aliasPattern(c, spec)
	if key == "" {
		if c.BaseURL == "" {
			return ""
		}
		f.remaining -= len(c.BaseURL) + len(spec)
		if f.remaining < 0 {
			return ""
		}
		return f.modules.probe(path.Join(c.BaseURL, spec))
	}
	// Charge the expanded paths before constructing them. A long baseUrl or
	// wildcard capture can otherwise be multiplied across imports and targets.
	for _, target := range c.Paths[key] {
		f.remaining -= max(len(c.Dir), len(c.BaseURL)) + len(target) + len(capture)
	}
	if f.remaining < 0 {
		return ""
	}
	for _, target := range c.Targets(key) {
		if strings.Count(target, "*") > 1 || (strings.Contains(target, "*") && !strings.Contains(key, "*")) {
			continue
		}
		base := path.Clean(strings.Replace(target, "*", capture, 1))
		if file := f.modules.probe(base); file != "" {
			return file
		}
	}
	return ""
}

func (m moduleIndex) probe(base string) string {
	if !fs.ValidPath(base) {
		return ""
	}
	if _, exists := m[base]; exists {
		return base
	}
	ext := path.Ext(base)
	extensions := []string{".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
	var suffixes []string
	switch ext {
	case ".js":
		suffixes = []string{".ts", ".tsx", ".jsx"}
	case ".mjs":
		suffixes = []string{".mts"}
	case ".cjs":
		suffixes = []string{".cts"}
	case ".ts", ".tsx", ".mts", ".cts", ".jsx":
	default:
		ext = ""
		suffixes = extensions
	}
	for _, suffix := range suffixes {
		probe := strings.TrimSuffix(base, ext) + suffix
		if _, exists := m[probe]; exists {
			return probe
		}
	}
	for _, suffix := range extensions {
		probe := path.Join(base, "index"+suffix)
		if _, exists := m[probe]; exists {
			return probe
		}
	}
	return ""
}

func (f *sourceFile) moduleBinding(source *sitter.Node) binding {
	return f.moduleBindingWithIndicator(source, true)
}

func (f *sourceFile) moduleBindingWithIndicator(source *sitter.Node, record bool) binding {
	spec := f.literal(source)
	if spec == nil {
		return binding{}
	}
	if file := f.resolvePath(*spec); file != "" {
		return binding{ref: importRef{file: file}}
	}
	if record {
		f.recordMCPImport(*spec, int(source.StartPosition().Row)+1)
	}
	b := binding{role: moduleRole(spec)}
	for _, pkg := range []string{"@modelcontextprotocol/server", "@modelcontextprotocol/node", "@modelcontextprotocol/express", "@modelcontextprotocol/core", "agents/mcp"} {
		if *spec == pkg || strings.HasPrefix(*spec, pkg+"/") {
			b.qualified = pkg
			if record && strings.HasPrefix(*spec, pkg+"/auth") {
				f.result.OAuthScopeDetected = true
			}
		}
	}
	if *spec == "agents/mcp/server" {
		b.qualified = *spec
	}
	switch strings.TrimPrefix(*spec, "node:") {
	case "fs", "fs/promises", "path", "child_process", "http", "https", "http2", "url", "vm", "net", "tls", "dns/promises":
		b.qualified = "node:" + strings.TrimPrefix(*spec, "node:")
	}
	switch *spec {
	case "@modelcontextprotocol/sdk/server/stdio", "@modelcontextprotocol/sdk/server/sse", "@modelcontextprotocol/sdk/server/streamableHttp", "@modelcontextprotocol/sdk/server/express":
		b.qualified = *spec
	case "@modelcontextprotocol/sdk/server/stdio.js", "@modelcontextprotocol/sdk/server/sse.js", "@modelcontextprotocol/sdk/server/streamableHttp.js", "@modelcontextprotocol/sdk/server/express.js":
		b.qualified = strings.TrimSuffix(*spec, ".js")
	case "axios", "got", "undici", "node-fetch", "ky", "superagent", "ofetch", "ipaddr.js", "playwright", "playwright-core", "puppeteer", "puppeteer-core", "ws", "express", "fastify", "hono", "cors", "@fastify/cors", "hono/cors", "hono/bearer-auth", "@hono/node-server", "jsonwebtoken", "jose":
		b.qualified = *spec
	}
	authModule := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(*spec, ".js"), ".ts"), ".mjs")
	if authModule == "@modelcontextprotocol/sdk/server/auth" || strings.HasPrefix(*spec, "@modelcontextprotocol/sdk/server/auth/") {
		if record {
			f.result.OAuthScopeDetected = true
		}
		b.qualified = strings.TrimSuffix(*spec, ".js")
	}
	return b
}

func isMCPServerSDKImport(spec string) bool {
	if strings.HasPrefix(spec, "@modelcontextprotocol/sdk/") {
		return strings.HasPrefix(spec, "@modelcontextprotocol/sdk/server/") ||
			spec == "@modelcontextprotocol/sdk/server"
	}
	if spec == "@modelcontextprotocol/server" || strings.HasPrefix(spec, "@modelcontextprotocol/server/") ||
		spec == "@modelcontextprotocol/node" || strings.HasPrefix(spec, "@modelcontextprotocol/node/") ||
		spec == "@modelcontextprotocol/express" || strings.HasPrefix(spec, "@modelcontextprotocol/express/") ||
		spec == "@modelcontextprotocol/core" || strings.HasPrefix(spec, "@modelcontextprotocol/core/") {
		return true
	}
	return spec == "fastmcp" || strings.HasPrefix(spec, "fastmcp/") ||
		spec == "tmcp" || strings.HasPrefix(spec, "tmcp/") ||
		spec == "@remote-mcp/server" || strings.HasPrefix(spec, "@remote-mcp/server/") ||
		spec == "agents/mcp" || strings.HasPrefix(spec, "agents/mcp/") ||
		isNestJSPackage(spec)
}

func (f *sourceFile) recordMCPImport(spec string, line int) {
	if strings.HasPrefix(spec, "@modelcontextprotocol/") ||
		spec == "fastmcp" || strings.HasPrefix(spec, "fastmcp/") ||
		spec == "tmcp" || strings.HasPrefix(spec, "tmcp/") ||
		spec == "@remote-mcp/server" || strings.HasPrefix(spec, "@remote-mcp/server/") ||
		spec == "agents/mcp" || strings.HasPrefix(spec, "agents/mcp/") ||
		isNestJSPackage(spec) {
		if f.sdkLine == 0 || line < f.sdkLine {
			f.sdkLine = line
		}
		if isMCPServerSDKImport(spec) {
			f.mcpServerSDK = true
		}
		return
	}
	if spec == "" || strings.HasPrefix(spec, ".") || path.IsAbs(spec) || strings.ContainsAny(spec, ":\\\x00") {
		return
	}
	pkg, rest, hasSlash := strings.Cut(spec, "/")
	key := pkg
	var scope string
	if strings.HasPrefix(pkg, "@") {
		if !hasSlash {
			return
		}
		scope = strings.TrimPrefix(pkg, "@")
		pkg, _, _ = strings.Cut(rest, "/")
		if pkg == "" {
			return
		}
		key = spec[:len(key)+1+len(pkg)]
	}
	for _, part := range []string{scope, pkg} {
		for segment := range strings.FieldsFuncSeq(part, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			switch segment {
			case "ui", "client", "types", "spec", "schema", "react", "vue", "svelte", "cli", "inspector":
				return
			}
		}
	}
	for _, part := range []string{scope, pkg} {
		for segment := range strings.FieldsFuncSeq(part, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			if segment != "mcp" {
				continue
			}
			if f.wrapperLines == nil {
				f.wrapperLines = make(map[string]int)
			}
			previous := f.wrapperLines[key]
			if previous == 0 {
				f.remaining -= 64 + len(key)
			}
			if previous == 0 || line < previous {
				// Retain the package name without keeping the subpath's backing string.
				f.wrapperLines[strings.Clone(key)] = line
			}
			return
		}
	}
}

func (f *sourceFile) recordDispatchLiteral(n *sitter.Node) {
	if value := f.literal(n); value != nil {
		if *value == "tools/list" || *value == "tools/call" {
			f.mcpJSONRPC = true
		}
		if f.listLine == 0 || f.callLine == 0 {
			line := int(n.StartPosition().Row) + 1
			switch {
			case *value == "tools/list" && f.listLine == 0:
				f.listLine = line
			case *value == "tools/call" && f.callLine == 0:
				f.callLine = line
			}
		}
	}
}

func (f *sourceFile) finishMCPIndicators() {
	if f.sdkLine != 0 {
		f.addMCPIndicator(f.sdkLine, facts.MCPNoTools, "")
	}
	for _, key := range slices.Sorted(maps.Keys(f.wrapperLines)) {
		f.addMCPIndicator(f.wrapperLines[key], facts.MCPUnsupportedFramework, key)
	}
	if f.listLine != 0 && f.callLine != 0 && !f.isVendoredSDKFile {
		f.addMCPIndicator(max(f.listLine, f.callLine), facts.MCPManualDispatch, "")
	}
}

func (f *sourceFile) addMCPIndicator(line int, reason, key string) {
	f.result.MCPIndicators = append(f.result.MCPIndicators, facts.MCPIndicator{
		Registration: model.UnresolvedRegistration{Path: f.path, Line: line, Reason: reason},
		Key:          key,
	})
}

func (b binding) importMember(name string) binding {
	var field binding
	if b.ref.file != "" && (b.ref.name == "" || b.ref.name == "*") {
		field.ref = importRef{file: b.ref.file, name: name}
	}
	if b.qualified != "" && len(b.qualified)+len(name) < 1024 {
		field.qualified = b.qualified + "." + name
	}
	return field
}

func (f *sourceFile) body(n *sitter.Node) *handlerBody {
	b := f.bodies[n.Id()]
	if b == nil {
		name := n.ChildByFieldName("name")
		if name == nil && kind(n.Parent()) == "variable_declarator" {
			name = n.Parent().ChildByFieldName("name")
		}
		var label string
		if kind(name) == "identifier" || kind(name) == "property_identifier" || kind(name) == "private_property_identifier" {
			label = f.text(name)
		}
		b = &handlerBody{location: f.location(n), graph: facts.FunctionSummary{Path: f.path, Name: label}}
		b.templateLiterals = f.fnTemplateFragments[n.Id()]
		f.bodies[n.Id()] = b
		f.bodiesList = append(f.bodiesList, b)
		f.remaining -= 96
	}
	return b
}

func (f *sourceFile) handlerReference(b binding) handlerRef {
	if b.handler != nil {
		return handlerRef{body: f.body(b.handler)}
	}
	if b.handlerObj != nil && b.handlerObj.prop != "" {
		return handlerRef{handlerObj: b.handlerObj}
	}
	return handlerRef{imported: b.ref}
}

func (f *sourceFile) storeExport(name string, b binding) {
	f.storeExportWithNode(name, b.constant, b)
}

func (f *sourceFile) storeExportWithNode(name string, node *sitter.Node, b binding) {
	f.remaining -= 64 + len(name)
	f.recordIdentityExport(name, node, b)
	if f.remaining >= 0 {
		f.exports[name] = f.handlerReference(b)
		f.storeServerExport(name, b)
		f.exportTransport(name, node, b)
		var exportedFn *sitter.Node
		switch {
		case b.handler != nil:
			exportedFn = b.handler
		case b.constant != nil && isFunction(unwrapExpr(b.constant)):
			exportedFn = unwrapExpr(b.constant)
		case node != nil && isFunction(unwrapExpr(node)):
			exportedFn = unwrapExpr(node)
		}
		if exportedFn != nil {
			if f.authMiddlewareFns[exportedFn.Id()] {
				f.transports.MarkAuthMiddleware(name)
			}
			if f.authFactoryFns[exportedFn.Id()] {
				f.transports.MarkAuthMiddlewareFactory(name)
			}
			fnEnv := f.fnScopes[exportedFn.Id()]
			if params := f.authParamNames(exportedFn); len(params) > 0 && params[0] != "" &&
				f.isAuthPredicateFunction(exportedFn, params[0], fnEnv) {
				f.transports.MarkAuthPredicate(name, f.authFunctionIsAsync(exportedFn))
			}
			if f.provenLocalhostGuardFunction(exportedFn) {
				f.transports.MarkLocalhostGuard(name)
			}
		}
		if !b.mutable {
			switch {
			case b.classSummary != nil:
				f.classExports[name] = classRef{local: b.classSummary}
			case b.instanceClass.local != nil || b.instanceClass.imported.file != "":
				f.instanceExports[name] = b.instanceClass
			case b.ref.file != "":
				f.classExports[name] = classRef{imported: b.ref}
			}
		}
		if !b.mutable && (node != nil || b.ref.file != "") {
			cand := schemaExportCandidate{node: node, imported: b.ref}
			f.exportSchemaCandidates[name] = cand
			f.exportConstCandidates[name] = cand
		}
		f.recordTableExportCandidate(name, node, b)
		if !b.mutable {
			var fnNode *sitter.Node
			switch {
			case b.handler != nil:
				fnNode = b.handler
			case b.constant != nil && isFunction(unwrapExpr(b.constant)):
				fnNode = unwrapExpr(b.constant)
			case node != nil && isFunction(unwrapExpr(node)):
				fnNode = unwrapExpr(node)
			}
			if fnNode != nil {
				if f.exportWrapperCandidates == nil {
					f.exportWrapperCandidates = make(map[string]wrapperExportCandidate)
				}
				f.exportWrapperCandidates[name] = wrapperExportCandidate{fnNode: fnNode}
			} else if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
				if f.exportWrapperCandidates == nil {
					f.exportWrapperCandidates = make(map[string]wrapperExportCandidate)
				}
				f.exportWrapperCandidates[name] = wrapperExportCandidate{imported: b.ref}
			}
		}
	}
}

func (f *sourceFile) storeTypeExport(name string, exp typeExport) {
	if name == "" || (exp.ctor == unknown && exp.imported.file == "") {
		return
	}
	f.remaining -= 48 + len(name)
	if f.remaining < 0 {
		return
	}
	if f.typeExports == nil {
		f.typeExports = make(map[string]typeExport)
	}
	f.typeExports[name] = exp
}

func (f *sourceFile) exportTypeSpecifiers(clause, source *sitter.Node, env *scope, module binding) {
	for spec := range children(clause) {
		if f.remaining < 0 {
			return
		}
		name := f.text(spec.ChildByFieldName("name"))
		alias := spec.ChildByFieldName("alias")
		key := name
		if alias != nil {
			key = f.text(alias)
		}
		f.storeTypeExport(key, f.resolveTypeExportSpecifier(name, source, env, module))
	}
}

func (f *sourceFile) resolveTypeExportSpecifier(name string, source *sitter.Node, env *scope, module binding) typeExport {
	if source != nil {
		if tr := memberTypeRole(module.role, name); tr != unknown {
			return typeExport{ctor: tr}
		}
		if module.ref.file != "" {
			return typeExport{imported: importRef{file: module.ref.file, name: name}}
		}
		return typeExport{}
	}
	return f.resolveTypeName(name, env, 0, 0, nil)
}

func allTypeExportSpecifiers(clause *sitter.Node) bool {
	if kind(clause) != "export_clause" || childCount(clause) == 0 {
		return false
	}
	for spec := range children(clause) {
		if !hasTypeModifier(spec) {
			return false
		}
	}
	return true
}

func (f *sourceFile) collectExports(root *sitter.Node, env *scope) {
	for stmt := range children(root) {
		if f.remaining < 0 {
			return
		}
		if stmt.Kind() != "export_statement" {
			continue
		}
		source := stmt.ChildByFieldName("source")
		if hasTypeModifier(stmt) {
			if clause := first(stmt); kind(clause) == "export_clause" {
				var module binding
				if source != nil {
					module = f.moduleBindingWithIndicator(source, false)
				}
				f.exportTypeSpecifiers(clause, source, env, module)
			} else if source != nil && hasToken(stmt, "*") {
				if file := f.moduleBindingWithIndicator(source, false).ref.file; file != "" && !slices.Contains(f.typeStars, file) {
					f.remaining -= 32
					f.typeStars = append(f.typeStars, file)
				}
			}
			continue
		}
		decl := stmt.ChildByFieldName("declaration")
		value := stmt.ChildByFieldName("value")
		switch {
		case decl != nil:
			if decl.Kind() == "type_alias_declaration" {
				if name := decl.ChildByFieldName("name"); name != nil {
					f.storeTypeExport(f.text(name), f.resolveTypeAliasDecl(decl, env))
				}
				continue
			}
			if name := decl.ChildByFieldName("name"); name != nil {
				key := f.text(name)
				if hasToken(stmt, "default") {
					key = "default"
				}
				b, _ := env.lookup(f.text(name))
				f.storeExport(key, b)
			} else if (decl.Kind() == "class_declaration" || decl.Kind() == "abstract_class_declaration") && hasToken(stmt, "default") {
				f.storeExport("default", binding{classID: f.classID(decl), classSummary: f.getClassSummary(decl, env)})
			} else {
				for d := range children(decl) {
					f.exportPattern(d.ChildByFieldName("name"), env, 0)
				}
			}
		case value != nil:
			f.storeExportWithNode("default", value, f.value(value, env))
			if u := unwrapExpr(value); kind(u) == "identifier" {
				f.storeTypeExport("default", f.resolveTypeName(f.text(u), env, 0, 0, nil))
			}
		case kind(first(stmt)) == "export_clause":
			clause := first(stmt)
			module := f.moduleBindingWithIndicator(source, !allTypeExportSpecifiers(clause))
			for spec := range children(clause) {
				if f.remaining < 0 {
					return
				}
				name := f.text(spec.ChildByFieldName("name"))
				alias := spec.ChildByFieldName("alias")
				key := name
				if alias != nil {
					key = f.text(alias)
				}
				f.storeTypeExport(key, f.resolveTypeExportSpecifier(name, source, env, module))
				if hasTypeModifier(spec) {
					continue
				}
				b, _ := env.lookup(name)
				if source != nil {
					b = member(module, name)
				}
				f.storeExport(key, b)
			}
		case source != nil && hasToken(stmt, "*"):
			if file := f.moduleBinding(source).ref.file; file != "" {
				f.remaining -= 32
				f.stars = append(f.stars, file)
			}
		}
	}
}

func (f *sourceFile) exportPattern(n *sitter.Node, env *scope, depth int) {
	if n == nil || depth > maxDepth || f.remaining < 0 {
		return
	}
	switch n.Kind() {
	case "identifier", "shorthand_property_identifier_pattern":
		name := f.text(n)
		b, _ := env.lookup(name)
		f.storeExport(name, b)
	case "assignment_pattern", "object_assignment_pattern":
		f.exportPattern(n.ChildByFieldName("left"), env, depth+1)
	case "rest_pattern":
		f.exportPattern(first(n), env, depth+1)
	case "array_pattern", "object_pattern":
		for field := range children(n) {
			if field.Kind() == "pair_pattern" {
				f.exportPattern(field.ChildByFieldName("value"), env, depth+1)
			} else {
				f.exportPattern(field, env, depth+1)
			}
		}
	}
}

func hasToken(n *sitter.Node, token string) bool {
	for i := uint(0); i < n.ChildCount(); i++ {
		if n.Child(i).Kind() == token {
			return true
		}
	}
	return false
}

// Handle only unconditional module-level CommonJS assignments.
func (f *sourceFile) commonJSExport(n *sitter.Node, env *scope) {
	if n.Kind() != "assignment_expression" || kind(n.Parent()) != "expression_statement" || kind(n.Parent().Parent()) != "program" {
		return
	}
	left := n.ChildByFieldName("left")
	if kind(left) == "identifier" && f.text(left) == "exports" {
		f.exportsDetached = true
	}
	if kind(left) != "member_expression" {
		return
	}
	obj := left.ChildByFieldName("object")
	key := f.text(left.ChildByFieldName("property"))
	base := f.text(obj)
	switch {
	case kind(obj) == "member_expression" && f.text(obj.ChildByFieldName("property")) == "exports" && f.text(obj.ChildByFieldName("object")) == "module":
		base = "module"
	case base == "module" && key == "exports":
		key = ""
	case base != "exports" || f.exportsDetached:
		return
	}
	if _, shadowed := env.lookup(base); shadowed {
		return
	}
	value := n.ChildByFieldName("right")
	if key == "" {
		f.exportsDetached = true
		clear(f.exports)
		clear(f.classExports)
		clear(f.instanceExports)
		clear(f.exportSchemaCandidates)
		clear(f.exportConstCandidates)
		clear(f.exportWrapperCandidates)
		clear(f.tableExportCandidates)
		clear(f.serverExports)
		for name, field := range f.object(value).values {
			f.storeExportWithNode(name, field, f.value(field, env))
		}
		f.storeExportWithNode("default", value, f.value(value, env))
	}
	f.storeExportWithNode(key, value, f.value(value, env))
}

// Four re-export edges are allowed. Charge each lookup to the registering
// file, including failed wildcard probes, to bound wide, branching barrels.
func (m *moduleSummary) resolve(index moduleIndex, ref handlerRef, stack []importRef) (*handlerBody, bool) {
	m.remaining -= 16
	if m.remaining < 0 {
		return nil, false
	}
	if ref.body != nil {
		return ref.body, true
	}
	if ref.returnedHandler {
		return m.resolveHandlerReturnExport(index, ref.imported, nil)
	}
	if ref.handlerObj != nil && ref.handlerObj.prop != "" {
		body, _ := m.resolveHandlerObjectProp(index, *ref.handlerObj, ref.handlerObj.prop, 0, nil)
		return body, body != nil
	}
	r := ref.imported
	mod := index[r.file]
	if mod == nil || len(stack) >= 5 {
		return nil, false
	}
	for _, seen := range stack {
		if seen == r {
			return nil, false
		}
	}
	stack = append(stack, r)
	if target, ok := mod.exports[r.name]; ok {
		return m.resolve(index, target, stack)
	}
	if r.name == "default" || r.name == "" {
		return nil, true
	}
	var found *handlerBody
	for _, file := range mod.stars {
		b, ok := m.resolve(index, handlerRef{imported: importRef{file: file, name: r.name}}, stack)
		if !ok || (found != nil && b != nil && found != b) {
			return nil, false
		}
		if b != nil {
			found = b
		}
	}
	return found, true
}

func (m *moduleSummary) resolveClassMethod(index moduleIndex, ref importRef, method string, static bool, stack []importRef) (*handlerBody, bool) {
	m.remaining -= 16
	if m.remaining < 0 || method == "" {
		return nil, false
	}
	mod := index[ref.file]
	if mod == nil || len(stack) >= 5 {
		return nil, false
	}
	for _, seen := range stack {
		if seen == ref {
			return nil, false
		}
	}
	stack = append(stack, ref)
	if cls, ok := mod.classExports[ref.name]; ok {
		if cls.local != nil {
			if static {
				return cls.local.staticMethods[method], true
			}
			return cls.local.methods[method], true
		}
		if cls.imported.file != "" {
			return m.resolveClassMethod(index, cls.imported, method, static, stack)
		}
		return nil, true
	}
	if inst, ok := mod.instanceExports[ref.name]; ok {
		if inst.local != nil {
			return inst.local.methods[method], true
		}
		if inst.imported.file != "" {
			return m.resolveClassMethod(index, inst.imported, method, false, stack)
		}
		return nil, true
	}
	if ref.name == "default" || ref.name == "" {
		return nil, true
	}
	var found *handlerBody
	for _, file := range mod.stars {
		b, ok := m.resolveClassMethod(index, importRef{file: file, name: ref.name}, method, static, stack)
		if !ok || (found != nil && b != nil && found != b) {
			return nil, false
		}
		if b != nil {
			found = b
		}
	}
	return found, true
}

func (m *moduleSummary) link(ctx context.Context, index moduleIndex, globalDispatchers, globalReaders map[serverInstanceKey]handlerRef, globalLists map[serverInstanceKey]bool, globalPromptReaders map[serverInstanceKey]handlerRef, globalPromptLists map[serverInstanceKey]bool) bool {
	if !m.linkResources(ctx, index, globalReaders, globalLists) {
		return false
	}
	if !m.linkPrompts(ctx, index, globalPromptReaders, globalPromptLists) {
		return false
	}
	manifestGapDone := false
	seenManualProxyGap := make(map[model.UnresolvedRegistration]bool)
	for i := range m.result.Tools {
		if ctx.Err() != nil || m.remaining < 0 {
			return false
		}
		t := &m.result.Tools[i]
		if t.ServerID == "" {
			t.ServerID = tsServerGroupID(serverInstanceKey{}, m.path)
		}
		if pending, ok := m.pendingSchemas[i]; ok {
			m.resolvePendingSchema(index, t, pending)
			if m.remaining < 0 {
				return false
			}
		}
		ref, exists := m.targets[i]
		key, low := m.listings[i]
		var body *handlerBody
		var branch *model.Location
		position := 1
		if p := m.targetPositions[i]; p > 0 {
			position = p
		}
		hasArgs := true
		reason := "unresolved_handler"
		switch {
		case low:
			reason = "unresolved_dispatch"
			dispBody, _ := m.resolve(index, globalDispatchers[key.instance], nil)
			if dispBody != nil {
				if resolved, ok := m.resolveDispatch(index, dispBody, key.name, delegateRequest, 1, 0, 0, 0, nil); ok {
					body = resolved.body
					branch = resolved.branch
					hasArgs = resolved.hasArgs
					if hasArgs {
						position = resolved.position
					} else {
						position = -1
					}
				}
			}
		case !exists:
			m.emitTSChainFacts(t, nil, nil)
			continue
		default:
			if ref.handlerObj != nil && ref.handlerObj.prop != "" {
				body, _ = m.resolveHandlerObjectProp(index, *ref.handlerObj, ref.handlerObj.prop, 0, nil)
			} else {
				body, _ = m.resolve(index, ref, nil)
			}
		}
		if body == nil {
			if m.manifestToolIndices[i] {
				if !manifestGapDone {
					loc := t.DeclarationLocation
					if loc == nil {
						loc = t.SourceLocation
					}
					if loc != nil {
						m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{Path: loc.Path, Line: loc.StartLine, Reason: reason})
					}
					manifestGapDone = true
				}
				m.emitTSChainFacts(t, nil, nil)
				continue
			}
			if site, ok := m.manualProxyGapSite[i]; ok && low {
				gap := model.UnresolvedRegistration{Path: site.Path, Line: site.StartLine, Reason: reason}
				if !seenManualProxyGap[gap] {
					seenManualProxyGap[gap] = true
					m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, gap)
				}
				m.emitTSChainFacts(t, nil, nil)
				continue
			}
			m.emitTSChainFacts(t, nil, nil)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{Path: t.DeclarationLocation.Path, Line: t.DeclarationLocation.StartLine, Reason: reason})
			continue
		}
		if t.ParametersIncomplete && hasArgs {
			m.mergeHandlerASTParamsPos(t, body, branch, position)
			if m.remaining < 0 {
				return false
			}
		}
		params := make(map[string]bool, len(t.Parameters))
		for _, p := range t.Parameters {
			params[p.Name] = true
		}
		m.joinBodyPos(t, body, branch, params, position)
		s := facts.Surface{ID: t.ToolID, ToolID: t.ToolID, Name: t.Name, Location: *t.SourceLocation, Branch: branch}
		m.propagate(ctx, index, body, s, params, position)
		m.emitTSChainFacts(t, body, branch)
	}
	for i := range m.result.Prompts {
		if ctx.Err() != nil || m.remaining < 0 {
			return false
		}
		p := &m.result.Prompts[i]
		if i >= len(m.promptTargets) || p.SourceLocation == nil {
			continue
		}
		target := m.promptTargets[i]
		if target.body == nil {
			continue
		}
		params := make(map[string]bool, len(p.Arguments))
		for _, arg := range p.Arguments {
			if arg.Name != "" {
				params[arg.Name] = true
			}
		}
		s := facts.Surface{ID: p.PromptID, Name: p.Name, Location: *p.SourceLocation, Branch: target.branch}
		m.propagate(ctx, index, target.body, s, params, target.position)
	}
	if m.remaining >= 0 && len(m.enrichedSinks) > 0 {
		m.result.EnrichedCallees = make(map[facts.SinkKey]string, len(m.enrichedSinks))
		for k, v := range m.enrichedSinks {
			if v.callee != "" {
				m.result.EnrichedCallees[facts.SinkKey{RuleID: k.ruleID, Span: k.span}] = v.callee
			}
		}
	}
	return m.remaining >= 0
}
