package python

import (
	"context"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const (
	maxReExports  = 4
	maxConstDepth = 4
)

type sinkKey struct {
	ruleID string
	span   model.Location
}

type enrichedSink struct {
	callee   string
	callSpan model.Location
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
	locations             map[model.Location]*facts.FunctionSummary
	branchOwners          map[*facts.FunctionSummary]*facts.FunctionSummary
	enrichedSinks         map[sinkKey]enrichedSink
	interfile             map[*facts.FunctionSummary][]interfileCandidate
	transportFacts        []model.TransportFact
	path                  string
	remaining             int
	exports               map[string]export
	resources             []resourceRegistration
	tools                 []registration
	listedImports         []listedImport
	dispatches            map[serverInstanceKey]*dispatchSummary
	resourceDispatches    map[serverInstanceKey]*resourceDispatch
	provisionalLows       map[serverInstanceKey]*provisionalLowSummary
	deferredTools         []deferredToolReg
	deferredResources     []deferredResourceReg
	serverCallEdges       []serverCallEdge
	fieldAssignEdges      []fieldAssignEdge
	fnReturnOrigins       map[uint64]serverOrigin
	fnReturnConflict      map[uint64]bool
	fnDeclaredKinds       map[uint64]serverKind
	fnParamNames          map[uint64][]string
	classCtors            map[uint64]uint64
	typedParamSlots       map[serverInstanceKey]propParamSlot
	materializedTools     bool
	materializedResources bool
	registrations         []model.UnresolvedRegistration
	indicators            []facts.MCPIndicator
	sinkSpanGap           bool
	taintPaths            map[string]bool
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
	return pkg == "mcp" || pkg == "fastmcp"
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

type export struct {
	fn       *functionSummary
	tool     *toolDescriptor
	constVal *constExpr
	origin   serverOrigin
	classID  uint64
	ctorFnID uint64
	ref      symbol
	unstable bool
}

type bodySummary struct {
	sinks []opengrep.SinkMatch
	graph *facts.FunctionSummary
}

type toolDescriptor struct {
	name                  *string
	declaredDescription   *string
	descriptionResolved   bool
	annotations           model.Annotations
	declaredTitle         *string
	titleOpaque           bool
	annotationTitleOpaque bool
	parameters            []model.Parameter
	parametersIncomplete  bool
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
}

type dispatchBranch struct {
	location *model.Location
	body     bodySummary
}

type functionSummary struct {
	id            uint64
	name          string
	location      *model.Location
	params        []model.Parameter
	doc           *string
	docResolved   bool
	body          bodySummary
	metadataBytes int
}

type registration struct {
	model.ToolFact
	name                    *string // nil distinguishes an unknown name from a literal empty name.
	dispatch                bool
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
	return bodySummary{sinks: f.bodySinks[body], graph: f.graphs[body]}
}

func (f *sourceFile) summarizeExports(ctx context.Context, global *scope) bool {
	f.exports = make(map[string]export)
	for name, b := range global.names {
		if ctx.Err() != nil {
			return false
		}
		if !b.export {
			continue
		}
		if b.fn == nil {
			if b.tool != nil || b.imported.file != "" || b.constVal != nil || b.origin.kind != originNone || b.classID != 0 {
				f.exports[name] = export{
					tool:     b.tool,
					constVal: b.constVal,
					origin:   b.origin,
					classID:  b.classID,
					ctorFnID: b.ctorFnID,
					ref:      b.imported,
					unstable: f.unstable[name],
				}
			}
			continue
		}
		def := b.fn
		expr := docstring(def.node)
		doc := f.literal(expr)
		fn := &functionSummary{
			id: def.id, name: name, location: f.location(def.node), params: def.params, doc: doc, docResolved: expr == nil || doc != nil,
			body: f.bodySummary(def.node.ChildByFieldName("body").Id()),
		}
		// Charge the actual metadata that can fan out to multiple tools.
		fn.metadataBytes = len(name) + len(f.path)
		if doc != nil {
			fn.metadataBytes += len(*doc)
		}
		for _, p := range fn.params {
			fn.metadataBytes += 64 + len(p.Name) + len(p.DeclaredType)
			if p.Description != nil {
				fn.metadataBytes += len(*p.Description)
			}
		}
		if !f.allowExpansion(128 + fn.metadataBytes) {
			return false
		}
		f.exports[name] = export{fn: fn}
	}
	return true
}

func resolveHandler(modules map[string]*moduleSummary, ref symbol) *functionSummary {
	return resolveExport(modules, ref, false).fn
}

func resolveToolDescriptor(modules map[string]*moduleSummary, ref symbol) *toolDescriptor {
	return resolveExport(modules, ref, true).tool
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
	*gaps = append(*gaps, model.UnresolvedRegistration{Path: site.Path, Line: site.StartLine, Reason: reason})
}

func (d *toolDescriptor) registration(site *model.Location, loop bool, gaps *[]model.UnresolvedRegistration) registration {
	name, reason := d.name, d.nameReason
	pendingName := d.pendingName
	if loop {
		name, pendingName, reason = nil, nil, "loop_registration"
	}
	t := registration{
		ToolFact: model.ToolFact{
			SourceLocation: site, DeclaredDescription: d.declaredDescription, DescriptionResolved: d.descriptionResolved,
			Annotations: d.annotations, DeclaredTitle: d.declaredTitle, TitleOpaque: d.titleOpaque,
			AnnotationTitleOpaque: d.annotationTitleOpaque, Parameters: slices.Clone(d.parameters), ParametersIncomplete: d.parametersIncomplete,
		},
		name: name, gaps: d.gaps,
		pendingName: pendingName, pendingDesc: d.pendingDesc, pendingTitle: d.pendingTitle, pendingAnnTitle: d.pendingAnnTitle,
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

func (s dispatchSummary) bind(t *registration, gaps *[]model.UnresolvedRegistration) {
	branch, ok := s.branches[t.Name]
	if !ok || branch.location == nil || s.dispatchers != 1 {
		listingGap(gaps, t.SourceLocation, "unresolved_dispatch")
		return
	}
	t.DeclarationLocation, t.SourceLocation = t.SourceLocation, branch.location
	t.dispatch, t.body = true, branch.body
}

// Assign final IDs in declaration order after imported names are known. All
// coverage and sink evidence for this file is committed together.
func (f *moduleSummary) link(ctx context.Context, modules map[string]*moduleSummary, globalDispatches map[serverInstanceKey]*dispatchSummary, globalResources map[serverInstanceKey]*resourceDispatch) (Result, bool) {
	result := Result{Transports: f.transportFacts, UnresolvedRegistrations: f.registrations, MCPIndicators: f.indicators}
	if !f.linkResources(ctx, modules, globalResources, &result) {
		return Result{}, false
	}
	ordinals := make(map[string]int)
	unknown := 0
	for i, j := 0, 0; i < len(f.tools) || j < len(f.listedImports); {
		if ctx.Err() != nil {
			return Result{}, false
		}
		var t registration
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
			t = resolvedDesc.registration(item.location, item.loop, &result.UnresolvedRegistrations)
			if t.name != nil {
				if ds := globalDispatches[item.serverKey]; ds != nil {
					ds.bind(&t, &result.UnresolvedRegistrations)
				} else {
					listingGap(&result.UnresolvedRegistrations, t.SourceLocation, "unresolved_dispatch")
				}
			}
		} else {
			t = f.tools[i]
			i++
			if t.listedServer != (serverInstanceKey{}) && t.name != nil {
				if ds := globalDispatches[t.listedServer]; ds != nil {
					ds.bind(&t, &result.UnresolvedRegistrations)
				} else {
					listingGap(&result.UnresolvedRegistrations, t.SourceLocation, "unresolved_dispatch")
				}
			}
		}
		if t.imported.name != "" && !f.bindHandler(&t, resolveHandler(modules, t.imported), &result) {
			return Result{}, false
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
				return Result{}, false
			}
			result.UnresolvedDescriptions = append(result.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: t.ToolID, Field: field})
		}
		params := make(map[string]bool, len(t.Parameters))
		for _, p := range t.Parameters {
			params[p.Name] = true
		}
		s := facts.Surface{ID: t.ToolID, ToolID: t.ToolID, Name: t.Name, Location: *t.SourceLocation}
		f.propagate(ctx, modules, &result, t.body.graph, s, params, t.dispatch)
		if f.remaining < 0 {
			return Result{}, false
		}
		if !f.joinSinks(ctx, &result, &t, params) {
			return Result{}, false
		}
		result.Tools = append(result.Tools, t.ToolFact)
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
		result.UnresolvedRegistrations = append(result.UnresolvedRegistrations, model.UnresolvedRegistration{
			Path: f.path, Line: t.SourceLocation.StartLine, Reason: "unresolved_handler",
		})
		if t.inheritDoc {
			t.gaps = append(t.gaps, "description")
		}
		return true
	}
	if !f.allowExpansion(fn.metadataBytes) {
		return false
	}
	t.DeclarationLocation, t.SourceLocation = t.SourceLocation, fn.location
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
