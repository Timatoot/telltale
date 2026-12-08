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

const maxReExports = 4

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
	locations      map[model.Location]*facts.FunctionSummary
	branchOwners   map[*facts.FunctionSummary]*facts.FunctionSummary
	enrichedSinks  map[sinkKey]enrichedSink
	interfile      map[*facts.FunctionSummary][]interfileCandidate
	transportFacts []model.TransportFact
	path           string
	remaining      int
	exports        map[string]export
	resources      []resourceRegistration
	tools          []registration
	registrations  []model.UnresolvedRegistration
	indicators     []facts.MCPIndicator
	sinkSpanGap    bool
	taintPaths     map[string]bool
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
	fn  *functionSummary
	ref symbol
}

type bodySummary struct {
	sinks []opengrep.SinkMatch
	graph *facts.FunctionSummary
}

type functionSummary struct {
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
			if b.imported.file != "" {
				f.exports[name] = export{ref: b.imported}
			}
			continue
		}
		def := b.fn
		expr := docstring(def.node)
		doc := f.literal(expr)
		fn := &functionSummary{
			name: name, location: f.location(def.node), params: def.params, doc: doc, docResolved: expr == nil || doc != nil,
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
	var visited [maxReExports + 1]symbol
	for i := range visited {
		m := modules[ref.file]
		if m == nil || slices.Contains(visited[:i], ref) {
			break
		}
		visited[i] = ref
		e := m.exports[ref.name]
		if e.fn != nil {
			return e.fn
		}
		ref = e.ref
	}
	return nil
}

// Assign final IDs in declaration order after imported names are known. All
// coverage and sink evidence for this file is committed together.
func (f *moduleSummary) link(ctx context.Context, modules map[string]*moduleSummary) (Result, bool) {
	result := Result{Transports: f.transportFacts, UnresolvedRegistrations: f.registrations, MCPIndicators: f.indicators}
	if !f.linkResources(ctx, modules, &result) {
		return Result{}, false
	}
	ordinals := make(map[string]int)
	unknown := 0
	for i := range f.tools {
		if ctx.Err() != nil {
			return Result{}, false
		}
		t := &f.tools[i]
		if t.imported.name != "" && !f.bindHandler(t, resolveHandler(modules, t.imported), &result) {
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
		if !f.joinSinks(ctx, &result, t, params) {
			return Result{}, false
		}
		result.Tools = append(result.Tools, t.ToolFact)
	}
	if f.sinkSpanGap {
		result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: f.path, Engine: "opengrep", Reason: "unresolved_sink_span"})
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
