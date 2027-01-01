package python

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const (
	maxReExports             = 4
	maxConstDepth            = 4
	maxClassInheritanceDepth = 4
)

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

type interfileSpan struct {
	loc    model.Location
	argKey string
}

type interfileCandidate struct {
	match    opengrep.SinkMatch
	paramPos int
	spans    []interfileSpan
}

// Only these Go values survive the per-file parse. Neither a source buffer nor
// a Tree-sitter node, cursor or scope is needed to link a registration.
type moduleSummary struct {
	locations               map[model.Location]*facts.FunctionSummary
	branchOwners            map[*facts.FunctionSummary]*facts.FunctionSummary
	enrichedSinks           map[sinkKey]enrichedSink
	interfile               map[*facts.FunctionSummary][]interfileCandidate
	transportSummary        facts.TransportModuleSummary
	oauthIssues             []model.OAuthIssue
	transportAuthIssues     []model.OAuthIssue
	samplingIssues          []model.SamplingIssue
	oauthScope              bool
	path                    string
	remaining               int
	exports                 map[string]export
	resources               []resourceRegistration
	tools                   []registration
	listedImports           []listedImport
	listedExprs             []listedExprImport
	listedFunctions         []listedFunctionImport
	listedFunctionResources []listedFunctionResourceImport
	pendingReadResources    []pendingReadResource
	resourceIDs             facts.ResourceIDs
	pendingLoops            []pendingLoopReg
	deferredLoops           []deferredLoopReg
	pendingDictKeyCalls     []pendingDictKeyCall
	dispatches              map[serverInstanceKey]*dispatchSummary
	resourceDispatches      map[serverInstanceKey]*resourceDispatch
	provisionalLows         map[serverInstanceKey]*provisionalLowSummary
	deferredTools           []deferredToolReg
	deferredWrapperTools    []deferredWrapperTool
	deferredResources       []deferredResourceReg
	deferredPrompts         []deferredPromptReg
	prompts                 []promptRegistration
	promptDispatches        map[serverInstanceKey]*promptDispatch
	instructions            []instructionRegistration
	materializedPrompts     bool
	serverCallEdges         []serverCallEdge
	moduleCallEdges         []moduleCallEdge
	fieldAssignEdges        []fieldAssignEdge
	fnReturnOrigins         map[uint64]serverOrigin
	fnReturnConflict        map[uint64]bool
	fnDeclaredKinds         map[uint64]serverKind
	fnParamNames            map[uint64][]string
	classCtors              map[uint64]uint64
	typedParamSlots         map[serverInstanceKey]propParamSlot
	localFunctions          map[string]*functionSummary
	composedSurfaces        bool
	serverMounts            []serverMountEdge
	decoratorFactories      map[uint64]*decoratorFactorySummary
	annotationHelpers       map[uint64]*annotationHelperSummary
	kwargsHelpers           map[uint64]*kwargsHelperSummary
	dictKeyHelpers          map[uint64]*dictKeyLoopSummary
	pendingFactoryTools     []pendingFactoryTool
	factoryGapCandidates    []factoryGapCandidate
	materializedTools       bool
	materializedResources   bool
	manifestGapKeys         map[model.UnresolvedRegistration]bool
	registrations           []model.UnresolvedRegistration
	indicators              []facts.MCPIndicator
	sinkSpanGap             bool
	taintPaths              map[string]bool
}

type symbol struct {
	file, name string
}

func (f *sourceFile) recordSDKImport(n *sitter.Node) {
	if f.sdkLine != 0 {
		return
	}
	if module := n.ChildByFieldName("module_name"); module != nil {
		if sdkModuleName(f.text(module)) {
			f.sdkLine = int(n.StartPosition().Row) + 1
		}
		return
	}
	for child := range children(n) {
		if child.Kind() == "aliased_import" {
			child = child.ChildByFieldName("name")
		}
		if sdkModuleName(f.text(child)) {
			f.sdkLine = int(n.StartPosition().Row) + 1
			return
		}
	}
}

func sdkModuleName(name string) bool {
	pkg, _, _ := strings.Cut(name, ".")
	return pkg == "mcp" || pkg == "fastmcp" || pkg == "dedalus_mcp" || pkg == "zeromcp"
}

func (f *sourceFile) recordDispatchLiteral(n *sitter.Node) {
	if f.listLine != 0 && f.callLine != 0 {
		return
	}
	if value := f.literal(n); value != nil {
		line := int(n.StartPosition().Row) + 1
		switch {
		case *value == "tools/list" && f.listLine == 0:
			f.listLine = line
		case *value == "tools/call" && f.callLine == 0:
			f.callLine = line
		}
	}
}

func (f *sourceFile) recordIndicator(line int, reason string) {
	f.indicators = append(f.indicators, facts.MCPIndicator{
		Registration: model.UnresolvedRegistration{Path: f.path, Line: line, Reason: reason},
	})
}

type classSummary struct {
	name               string
	file               string
	bases              []classRef
	methods            map[string]*functionSummary
	staticMethods      map[string]*functionSummary
	blockedMethods     map[string]bool
	constAttrs         map[string]string
	constMethods       map[string]string
	constSchemas       map[string]*classSchemaSummary
	instanceDictFields map[string]map[string]classRef
	wrapper            *fastWrapperClass
}

type classSchemaSummary struct {
	parameters           []model.Parameter
	parametersIncomplete bool
	rawInputSchema       json.RawMessage
	gaps                 []string
}

type classRef struct {
	local    *classSummary
	imported symbol
}

type classMethodRef struct {
	class  classRef
	method string
}

type classBaseRef struct {
	ref  symbol
	kind serverKind
}

type export struct {
	fn            *functionSummary
	class         *classSummary
	instanceClass classRef
	tool          *toolDescriptor
	toolList      *toolListExpr
	handlerMap    *handlerMapExpr
	loopColl      *loopCollectionExpr
	moduleList    *moduleListExpr
	staticKeys    *staticKeyDictExpr
	constVal      *constExpr
	promptConst   *constExpr
	origin        serverOrigin
	classID       uint64
	ctorFnID      uint64
	subclass      serverKind
	baseClasses   []classBaseRef
	ref           symbol
	unstable      bool
}

type bodySummary struct {
	sinks     []opengrep.SinkMatch
	sinkSlots []facts.Slot
	graph     *facts.FunctionSummary
	chain     *chainBodySummary
}

type toolDescriptor struct {
	manifest              bool
	name                  *string
	declaredDescription   *string
	descriptionResolved   bool
	descriptionVisibleNUL bool
	annotations           model.Annotations
	declaredTitle         *string
	titleOpaque           bool
	annotationTitleOpaque bool
	parameters            []model.Parameter
	parametersIncomplete  bool
	rawInputSchema        json.RawMessage
	rawOutputSchema       json.RawMessage
	gaps                  []string
	nameReason            string
	schemaGap             bool
	location              *model.Location
	metadataBytes         int
	pendingName           *constExpr
	pendingDesc           *constExpr
	pendingTitle          *constExpr
	pendingAnnTitle       *constExpr
}

type listedImport struct {
	ref         symbol
	location    *model.Location
	serverKey   serverInstanceKey
	provisional bool
	loop        bool
	before      int // Index of the next non-deferred registration.
}

type dispatchSummary struct {
	dispatchers     int
	branches        map[string]dispatchBranch
	pendingBranches []pendingBranch
	callRouter      *functionSummary
	callRef         symbol
}

type dispatchBranch struct {
	location *model.Location
	body     bodySummary
}

type functionSummary struct {
	id               uint64
	name             string
	location         *model.Location
	params           []model.Parameter
	doc              *string
	docResolved      bool
	body             bodySummary
	router           *routerSummary
	listings         []*toolListExpr
	resourceListings []parsedResourceEntry
	metadataBytes    int
}

type registration struct {
	model.ToolFact
	manifest                bool
	proxyGap                bool
	gapSite                 *model.Location
	name                    *string // nil distinguishes an unknown name from a literal empty name.
	dispatch                bool
	dispatchArgPos          int
	branch                  *model.Location
	gaps                    []string
	imported                symbol
	inheritName, inheritDoc bool
	body                    bodySummary
	listedServer            serverInstanceKey
	provisional             bool
	pendingName             *constExpr
	pendingDesc             *constExpr
	pendingTitle            *constExpr
	pendingAnnTitle         *constExpr
	localHoisted            bool
	serverKey               serverInstanceKey
	pendingKwargsHelper     *pendingKwargsHelper
	classHandler            *classMethodRef
}

func (f *moduleSummary) allowExpansion(size int) bool {
	f.remaining -= size
	return f.remaining >= 0
}

func moduleStatement(n *sitter.Node) bool {
	parent := n.Parent()
	if parent.Kind() == "decorated_definition" {
		parent = parent.Parent()
	}
	return parent.Kind() == "module"
}

func (f *sourceFile) symbol(module, name string) symbol {
	if module == "" {
		return symbol{}
	}
	return symbol{file: f.modules[f.moduleName(module, false)], name: name}
}

func (f *sourceFile) bodySummary(body uintptr) bodySummary {
	return bodySummary{sinks: f.bodySinks[body], sinkSlots: f.bodySinkSlots[body], graph: f.graphs[body], chain: f.chainBodies[body]}
}

func (f *sourceFile) summarizeExports(ctx context.Context, global *scope) bool {
	f.exports = make(map[string]export)
	f.localFunctions = make(map[string]*functionSummary)
	for _, name := range slices.Sorted(maps.Keys(global.names)) {
		b := global.names[name]
		if ctx.Err() != nil {
			return false
		}
		if !b.export {
			if b.fn != nil && !f.unstable[name] {
				fn := f.buildLocalFunctionSummary(b.fn)
				if !f.allowExpansion(128 + fn.metadataBytes) {
					return false
				}
				f.localFunctions[name] = fn
			}
			continue
		}
		if b.fn == nil {
			if b.class != nil || b.instanceClass.local != nil || b.instanceClass.imported.file != "" || b.tool != nil || b.toolList != nil || b.handlerMap != nil || b.loopColl != nil || b.moduleList != nil || b.staticKeys != nil || b.imported.file != "" || b.constVal != nil || b.promptConstVal != nil || b.origin.kind != originNone || b.classID != 0 || b.subclass != unknownServer || len(b.baseClasses) > 0 {
				f.exports[name] = export{
					class:         b.class,
					instanceClass: b.instanceClass,
					tool:          b.tool,
					toolList:      b.toolList,
					handlerMap:    b.handlerMap,
					loopColl:      b.loopColl,
					moduleList:    b.moduleList,
					staticKeys:    b.staticKeys,
					constVal:      b.constVal,
					promptConst:   b.promptConstVal,
					origin:        b.origin,
					classID:       b.classID,
					ctorFnID:      b.ctorFnID,
					subclass:      b.subclass,
					baseClasses:   slices.Clone(b.baseClasses),
					ref:           b.imported,
					unstable:      f.unstable[name],
				}
			}
			continue
		}
		fn := f.buildLocalFunctionSummary(b.fn)
		if !f.allowExpansion(128 + fn.metadataBytes) {
			return false
		}
		f.exports[name] = export{fn: fn}
		if !f.unstable[name] {
			f.localFunctions[name] = fn
		}
	}
	return true
}

// resolveCrossFileSubclasses resolves multi-level class inheritance chains that
// cross module boundaries. Depth is capped, cycles fail closed, and every key
// is processed in sorted order for deterministic results.
func resolveCrossFileSubclasses(modules map[string]*moduleSummary) {
	sortedFiles := slices.Sorted(maps.Keys(modules))
	var resolve func(mod *moduleSummary, file, name string, seen []symbol, depth int) serverKind
	resolve = func(mod *moduleSummary, file, name string, seen []symbol, depth int) serverKind {
		if mod == nil || depth > maxPropDepth || !mod.allowExpansion(16+len(name)) {
			return unknownServer
		}
		key := symbol{file: file, name: name}
		if slices.Contains(seen, key) {
			return unknownServer
		}
		seen = append(seen, key)
		e, ok := mod.exports[name]
		if !ok || e.unstable {
			return unknownServer
		}
		if e.subclass != unknownServer {
			return e.subclass
		}
		if e.class == nil && e.classID == 0 && len(e.baseClasses) == 0 {
			if e.ref.file != "" && e.ref.name != "" {
				if target := modules[e.ref.file]; target != nil {
					if k := resolve(target, e.ref.file, e.ref.name, seen, depth+1); k != unknownServer {
						if !mod.allowExpansion(16 + len(name)) {
							return unknownServer
						}
						e.subclass = k
						mod.exports[name] = e
						return k
					}
				}
			}
			return unknownServer
		}
		var resolved serverKind
		for _, base := range e.baseClasses {
			if base.kind != unknownServer {
				resolved = base.kind
				break
			}
			if base.ref.file == "" || base.ref.name == "" {
				continue
			}
			target := modules[base.ref.file]
			if target == nil {
				continue
			}
			if k := resolve(target, base.ref.file, base.ref.name, seen, depth+1); k != unknownServer {
				resolved = k
				break
			}
		}
		if resolved != unknownServer {
			if !mod.allowExpansion(16 + len(name)) {
				return unknownServer
			}
			e.subclass = resolved
			mod.exports[name] = e
		}
		return resolved
	}
	for _, file := range sortedFiles {
		mod := modules[file]
		if mod == nil {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(mod.exports)) {
			e := mod.exports[name]
			if e.subclass != unknownServer || (e.class == nil && e.classID == 0 && len(e.baseClasses) == 0 && e.ref.file == "") {
				continue
			}
			resolve(mod, file, name, nil, 0)
		}
	}
}

func resolveHandler(modules map[string]*moduleSummary, ref symbol) *functionSummary {
	return resolveExport(modules, ref, false).fn
}

func resolveToolDescriptor(modules map[string]*moduleSummary, ref symbol) *toolDescriptor {
	return resolveExport(modules, ref, true).tool
}

func resolveExportedClassKind(modules map[string]*moduleSummary, ref symbol) (*classSummary, bool) {
	if ref.file == "" || ref.name == "" {
		return nil, false
	}
	var visited [maxReExports + 1]symbol
	for i := range visited {
		m := modules[ref.file]
		if m == nil || slices.Contains(visited[:i], ref) {
			break
		}
		visited[i] = ref
		e := m.exports[ref.name]
		if e.unstable {
			break
		}
		if e.class != nil {
			return e.class, false
		}
		if e.instanceClass.local != nil {
			return e.instanceClass.local, true
		}
		if e.instanceClass.imported.file != "" {
			ref = e.instanceClass.imported
			continue
		}
		if e.ref.file != "" {
			ref = e.ref
			continue
		}
		break
	}
	return nil, false
}

func resolveExportedClass(modules map[string]*moduleSummary, ref symbol) *classSummary {
	cls, _ := resolveExportedClassKind(modules, ref)
	return cls
}

func resolveClassSummary(modules map[string]*moduleSummary, ref classRef, depth int) *classSummary {
	if ref.local != nil {
		return ref.local
	}
	if ref.imported.file == "" || depth > maxClassInheritanceDepth {
		return nil
	}
	return resolveExportedClass(modules, ref.imported)
}

func classInheritanceValid(modules map[string]*moduleSummary, ref classRef, depth int, stack []*classSummary) bool {
	if depth > maxClassInheritanceDepth {
		return false
	}
	cls := resolveClassSummary(modules, ref, depth)
	if cls == nil {
		return depth > 0
	}
	if slices.Contains(stack, cls) {
		return false
	}
	stack = append(stack, cls)
	for _, base := range cls.bases {
		if !classInheritanceValid(modules, base, depth+1, stack) {
			return false
		}
	}
	return true
}

func resolveClassMethodSummary(modules map[string]*moduleSummary, ref classRef, method string, static bool, depth int, seen []*classSummary) *functionSummary {
	if method == "" || depth > maxClassInheritanceDepth {
		return nil
	}
	if depth == 0 && !classInheritanceValid(modules, ref, 0, nil) {
		return nil
	}
	cls := resolveClassSummary(modules, ref, depth)
	if cls == nil || slices.Contains(seen, cls) {
		return nil
	}
	seen = append(seen, cls)
	if cls.blockedMethods[method] {
		return nil
	}
	methods := cls.methods
	if static {
		methods = cls.staticMethods
	}
	if fn, ok := methods[method]; ok {
		return fn
	}
	if depth >= maxClassInheritanceDepth {
		return nil
	}
	for _, base := range cls.bases {
		if fn := resolveClassMethodSummary(modules, base, method, static, depth+1, seen); fn != nil {
			return fn
		}
	}
	return nil
}

func resolveClassStringMember(modules map[string]*moduleSummary, ref classRef, member string, method bool, depth int, seen []*classSummary) (string, bool) {
	if member == "" || depth > maxClassInheritanceDepth {
		return "", false
	}
	cls := resolveClassSummary(modules, ref, depth)
	if cls == nil || slices.Contains(seen, cls) {
		return "", false
	}
	seen = append(seen, cls)
	if method {
		if v, ok := cls.constMethods[member]; ok {
			return v, true
		}
		if _, defined := cls.methods[member]; defined || cls.blockedMethods[member] {
			return "", false
		}
	} else {
		if v, ok := cls.constAttrs[member]; ok {
			return v, true
		}
		if v, ok := cls.constMethods[member]; ok {
			return v, true // @property returning a literal string
		}
		if _, defined := cls.methods[member]; defined || cls.blockedMethods[member] {
			return "", false
		}
	}
	if depth >= maxClassInheritanceDepth {
		return "", false
	}
	for _, base := range cls.bases {
		if v, ok := resolveClassStringMember(modules, base, member, method, depth+1, seen); ok {
			return v, true
		}
	}
	return "", false
}

func resolveClassSchema(modules map[string]*moduleSummary, ref classRef, member string, depth int, seen []*classSummary) (*classSchemaSummary, bool) {
	if member == "" || depth > maxClassInheritanceDepth {
		return nil, false
	}
	cls := resolveClassSummary(modules, ref, depth)
	if cls == nil || slices.Contains(seen, cls) {
		return nil, false
	}
	seen = append(seen, cls)
	if schema, ok := cls.constSchemas[member]; ok && schema != nil {
		return schema, true
	}
	if _, defined := cls.methods[member]; defined || cls.blockedMethods[member] {
		return nil, false
	}
	if depth >= maxClassInheritanceDepth {
		return nil, false
	}
	for _, base := range cls.bases {
		if schema, ok := resolveClassSchema(modules, base, member, depth+1, seen); ok {
			return schema, true
		}
	}
	return nil, false
}

func resolveClassMethod(modules map[string]*moduleSummary, ref symbol, method string, static bool) *facts.FunctionSummary {
	cls, instance := resolveExportedClassKind(modules, ref)
	if cls == nil {
		return nil
	}
	if instance {
		static = false
	}
	fn := resolveClassMethodSummary(modules, classRef{local: cls}, method, static, 0, nil)
	if fn == nil || fn.body.graph == nil {
		return nil
	}
	return fn.body.graph
}

func resolveExport(modules map[string]*moduleSummary, ref symbol, descriptor bool) export {
	var visited [maxReExports + 1]symbol
	for i := range visited {
		m := modules[ref.file]
		if m == nil || slices.Contains(visited[:i], ref) {
			break
		}
		visited[i] = ref
		e := m.exports[ref.name]
		if descriptor && e.unstable {
			break
		}
		if e.ref.file == "" {
			return e
		}
		ref = e.ref
	}
	return export{}
}

func listingGap(gaps *[]model.UnresolvedRegistration, site *model.Location, reason string) {
	if site == nil {
		return
	}
	*gaps = append(*gaps, model.UnresolvedRegistration{Path: site.Path, Line: site.StartLine, Reason: reason})
}

func (t *registration) gapLocation() *model.Location {
	if t.SourceLocation != nil {
		return t.SourceLocation
	}
	if t.gapSite != nil {
		return t.gapSite
	}
	if t.DeclarationLocation != nil {
		return t.DeclarationLocation
	}
	return nil
}

func (d *toolDescriptor) registration(site *model.Location, loop bool, gaps *[]model.UnresolvedRegistration) registration {
	name, reason := d.name, d.nameReason
	pendingName := d.pendingName
	if loop {
		name, pendingName, reason = nil, nil, "loop_registration"
	}
	t := registration{
		ToolFact: model.ToolFact{
			DeclaredDescription: d.declaredDescription, DescriptionResolved: d.descriptionResolved,
			DescriptionVisibleNUL: d.descriptionVisibleNUL,
			Annotations:           d.annotations, DeclaredTitle: d.declaredTitle, TitleOpaque: d.titleOpaque,
			AnnotationTitleOpaque: d.annotationTitleOpaque, Parameters: slices.Clone(d.parameters), ParametersIncomplete: d.parametersIncomplete,
			RawInputSchema: slices.Clone(d.rawInputSchema), RawOutputSchema: slices.Clone(d.rawOutputSchema),
		},
		name: name, gaps: slices.Clone(d.gaps),
		pendingName: pendingName, pendingDesc: d.pendingDesc, pendingTitle: d.pendingTitle, pendingAnnTitle: d.pendingAnnTitle,
	}
	if d.manifest {
		t.manifest = true
		t.DeclarationLocation = pyCloneLocation(d.location)
		t.SourceLocation = nil
		t.gapSite = pyCloneLocation(site)
	} else {
		t.SourceLocation = site
	}
	if name != nil {
		t.Name = *name
	}
	if reason != "" {
		listingGap(gaps, site, reason)
	}
	if d.schemaGap {
		listingGap(gaps, site, "unresolved_input_schema")
	}
	return t
}

// Assign final IDs in declaration order after imported names are known. All
// coverage and sink evidence for this file is committed together.
func (f *moduleSummary) link(ctx context.Context, modules map[string]*moduleSummary, globalDispatches map[serverInstanceKey]*dispatchSummary, globalResources map[serverInstanceKey]*resourceDispatch, globalPromptDispatches map[serverInstanceKey]*promptDispatch, globalPromptListings map[serverInstanceKey]bool) (Result, bool) {
	indicators := f.indicators
	if f.composedSurfaces {
		indicators = slices.Clone(indicators)
		indicators = slices.DeleteFunc(indicators, func(indicator facts.MCPIndicator) bool {
			return indicator.Registration.Reason == facts.MCPNoTools
		})
	}
	result := Result{
		OAuthConfigIssues:       f.oauthIssues,
		TransportAuthIssues:     f.transportAuthIssues,
		SamplingIssues:          f.samplingIssues,
		OAuthScopeDetected:      f.oauthScope,
		UnresolvedRegistrations: f.registrations,
		MCPIndicators:           indicators,
	}
	if !f.prepareImperativeResources(ctx, modules, globalResources, &result) || !f.linkResources(ctx, modules, globalResources, &result) {
		return Result{}, false
	}
	if !f.linkPrompts(ctx, modules, globalPromptDispatches, globalPromptListings, &result) || !f.emitInstructions(&result) {
		return Result{}, false
	}
	if len(result.Prompts) > 0 {
		result.MCPIndicators = slices.Clone(result.MCPIndicators)
		result.MCPIndicators = slices.DeleteFunc(result.MCPIndicators, func(indicator facts.MCPIndicator) bool {
			return indicator.Registration.Reason == facts.MCPNoTools
		})
	}
	ordinals := make(map[string]int)
	unknown := 0
	emitTool := func(t registration) bool {
		if t.imported.name != "" {
			var fn *functionSummary
			if t.localHoisted && t.imported.file == f.path {
				fn = f.localFunctions[t.imported.name]
			}
			if fn == nil {
				fn = resolveHandler(modules, t.imported)
			}
			if !f.bindHandler(&t, fn, &result) {
				return false
			}
		} else if t.classHandler != nil {
			fn := resolveClassMethodSummary(modules, t.classHandler.class, t.classHandler.method, false, 0, nil)
			if !f.bindHandler(&t, fn, &result) {
				return false
			}
		}
		if t.name == nil {
			unknown++
			t.ToolID = model.ToolID(f.path, nil, unknown)
		} else {
			ordinals[t.Name]++
			t.ToolID = model.ToolID(f.path, t.name, ordinals[t.Name])
		}
		for _, field := range t.gaps {
			if !f.allowExpansion(32 + len(field) + len(t.ToolID)) {
				return false
			}
			result.UnresolvedDescriptions = append(result.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: t.ToolID, Field: field})
		}
		params := make(map[string]bool, len(t.Parameters))
		for _, p := range t.Parameters {
			params[p.Name] = true
		}
		var surfaceLoc model.Location
		if loc := t.SourceLocation; loc != nil {
			surfaceLoc = *loc
		} else if loc := t.MetadataLocation(); loc != nil {
			surfaceLoc = *loc
		}
		s := facts.Surface{ID: t.ToolID, ToolID: t.ToolID, Name: t.Name, Location: surfaceLoc, Branch: t.branch}
		f.propagate(ctx, modules, &result, t.body.graph, s, params, t.dispatchArgPos)
		if f.remaining < 0 {
			return false
		}
		if !f.joinSinks(ctx, &result, &t, params) {
			return false
		}
		t.ServerID = pyServerGroupID(t.serverKey, f.path)
		f.emitChainFacts(&result, &t)
		result.Tools = append(result.Tools, t.ToolFact)
		return true
	}
	for i, j, k, l := 0, 0, 0, 0; i < len(f.tools) || j < len(f.listedImports) || k < len(f.listedExprs) || l < len(f.listedFunctions); {
		if ctx.Err() != nil {
			return Result{}, false
		}
		if j < len(f.listedImports) && f.listedImports[j].before == i {
			item := f.listedImports[j]
			j++
			desc := resolveToolDescriptor(modules, item.ref)
			if desc == nil {
				listingGap(&result.UnresolvedRegistrations, item.location, "dynamic_listing")
				continue
			}
			if !f.allowExpansion(desc.metadataBytes) {
				return Result{}, false
			}
			resolvedDesc := f.resolveDescriptorConsts(modules, desc)
			t := resolvedDesc.registration(item.location, item.loop, &result.UnresolvedRegistrations)
			if t.name != nil {
				f.bindDispatch(modules, globalDispatches[item.serverKey], &t, &result.UnresolvedRegistrations)
			}
			if !emitTool(t) {
				return Result{}, false
			}
			continue
		}
		if k < len(f.listedExprs) && f.listedExprs[k].before == i {
			item := f.listedExprs[k]
			k++
			var evalItems []evalPyToolItem
			var failed []model.Location
			ok, overCap := f.evalToolList(modules, item.expr, nil, 0, 0, &evalItems, &failed, true)
			if f.remaining < 0 {
				return Result{}, false
			}
			if overCap || len(evalItems) > maxStaticListItems {
				listingGap(&result.UnresolvedRegistrations, item.location, "dynamic_listing")
				continue
			}
			if !ok && len(evalItems) == 0 && len(failed) == 0 {
				listingGap(&result.UnresolvedRegistrations, item.location, "dynamic_listing")
				continue
			}
			for _, fl := range failed {
				flCopy := fl
				listingGap(&result.UnresolvedRegistrations, &flCopy, "dynamic_listing")
			}
			for _, ev := range evalItems {
				if !f.allowExpansion(ev.desc.metadataBytes) {
					return Result{}, false
				}
				resolvedDesc := f.resolveDescriptorConsts(modules, ev.desc)
				site := item.location
				if ev.location.Path == f.path {
					locCopy := ev.location
					site = &locCopy
				}
				t := resolvedDesc.registration(site, item.loop, &result.UnresolvedRegistrations)
				if item.manualJSONRPC && !t.manifest {
					t.proxyGap = true
					if item.location != nil {
						t.gapSite = item.location
					}
				}
				if t.name != nil {
					f.bindDispatch(modules, globalDispatches[item.serverKey], &t, &result.UnresolvedRegistrations)
				}
				if !emitTool(t) {
					return Result{}, false
				}
			}
			continue
		}
		if l < len(f.listedFunctions) && f.listedFunctions[l].before == i {
			item := f.listedFunctions[l]
			l++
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
			if fn == nil || targetMod == nil || len(fn.listings) == 0 {
				listingGap(&result.UnresolvedRegistrations, item.location, "dynamic_listing")
				continue
			}
			for _, list := range fn.listings {
				var evalItems []evalPyToolItem
				var failed []model.Location
				ok, overCap := targetMod.evalToolList(modules, list, nil, 0, 0, &evalItems, &failed, true)
				if f.remaining < 0 || targetMod.remaining < 0 {
					return Result{}, false
				}
				if overCap || len(evalItems) > maxStaticListItems {
					listingGap(&result.UnresolvedRegistrations, item.location, "dynamic_listing")
					continue
				}
				if !ok && len(evalItems) == 0 && len(failed) == 0 {
					listingGap(&result.UnresolvedRegistrations, item.location, "dynamic_listing")
					continue
				}
				for _, fl := range failed {
					flCopy := fl
					listingGap(&result.UnresolvedRegistrations, &flCopy, "dynamic_listing")
				}
				for _, ev := range evalItems {
					if !f.allowExpansion(ev.desc.metadataBytes) {
						return Result{}, false
					}
					resolvedDesc := targetMod.resolveDescriptorConsts(modules, ev.desc)
					siteCopy := ev.location
					if siteCopy.Path == "" {
						siteCopy = *item.location
					}
					t := resolvedDesc.registration(&siteCopy, item.loop, &result.UnresolvedRegistrations)
					if t.name != nil {
						f.bindDispatch(modules, globalDispatches[item.serverKey], &t, &result.UnresolvedRegistrations)
					}
					if !emitTool(t) {
						return Result{}, false
					}
				}
			}
			continue
		}
		switch {
		case i < len(f.tools):
			t := f.tools[i]
			i++
			if t.listedServer != (serverInstanceKey{}) && t.name != nil {
				f.bindDispatch(modules, globalDispatches[t.listedServer], &t, &result.UnresolvedRegistrations)
			}
			if !emitTool(t) {
				return Result{}, false
			}
		case j < len(f.listedImports):
			f.listedImports[j].before = i
		case k < len(f.listedExprs):
			f.listedExprs[k].before = i
		case l < len(f.listedFunctions):
			f.listedFunctions[l].before = i
		}
	}
	if f.materializedTools && len(result.Tools) > 0 {
		recomputeLinkedToolIDs(f.path, &result)
	}
	if f.sinkSpanGap {
		result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: f.path, Engine: "opengrep", Reason: "unresolved_sink_span"})
	}
	if len(f.enrichedSinks) > 0 {
		result.EnrichedCallees = make(map[facts.SinkKey]string, len(f.enrichedSinks))
		for k, v := range f.enrichedSinks {
			if v.callee != "" {
				result.EnrichedCallees[facts.SinkKey{RuleID: k.ruleID, Span: k.span}] = v.callee
			}
		}
	}
	return result, true
}

func (f *moduleSummary) bindHandler(t *registration, fn *functionSummary, result *Result) bool {
	if fn == nil {
		line := 0
		if loc := t.gapLocation(); loc != nil {
			line = loc.StartLine
		}
		result.UnresolvedRegistrations = append(result.UnresolvedRegistrations, model.UnresolvedRegistration{
			Path: f.path, Line: line, Reason: "unresolved_handler",
		})
		if t.inheritDoc {
			t.gaps = append(t.gaps, "description")
		}
		return true
	}
	if !f.allowExpansion(fn.metadataBytes) {
		return false
	}
	if t.manifest {
		t.SourceLocation = fn.location
	} else {
		t.DeclarationLocation, t.SourceLocation = t.SourceLocation, fn.location
	}
	t.Parameters, t.ParametersIncomplete = slices.Clone(fn.params), false
	t.body = fn.body
	t.parameterGaps()
	if t.inheritName {
		t.name, t.Name = &fn.name, fn.name
	}
	if t.inheritDoc {
		t.DeclaredDescription, t.DescriptionResolved = fn.doc, fn.docResolved
		if !fn.docResolved {
			t.gaps = append(t.gaps, "description")
		}
	}
	return true
}

func (t *registration) parameterGaps() {
	for _, p := range t.Parameters {
		if !p.DescriptionResolved {
			t.gaps = append(t.gaps, "param:"+p.Name+".description")
		}
	}
}
