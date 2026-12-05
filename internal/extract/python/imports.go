package python

import (
	"context"
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const maxReExports = 4

// Only these Go values survive the per-file parse. Neither a source buffer nor
// a Tree-sitter node, cursor or scope is needed to link a registration.
type moduleSummary struct {
	transportFacts []model.TransportFact
	path           string
	remaining      int
	exports        map[string]export
	resources      []resourceRegistration
	tools          []registration
	registrations  []model.UnresolvedRegistration
	sinkSpanGap    bool
	taintPaths     map[string]bool
}

type symbol struct {
	file, name string
}

type export struct {
	fn  *functionSummary
	ref symbol
}

type bodySummary struct {
	sinks   []opengrep.SinkMatch
	helpers []string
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
	if b, ok := f.bodies[body]; ok {
		return b
	}
	b := bodySummary{sinks: f.bodySinks[body]}
	if len(f.bodyModules[body]) != 0 {
		if f.bodies == nil {
			f.bodies = make(map[uintptr]bodySummary)
		}
		b.helpers = slices.Sorted(maps.Keys(f.bodyModules[body]))
		f.bodies[body] = b
	}
	return b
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
	result := Result{Transports: f.transportFacts, UnresolvedRegistrations: f.registrations}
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
		for _, module := range t.body.helpers {
			if !f.allowExpansion(len(t.ToolID) + len(module) + 32) {
				return Result{}, false
			}
			result.CrossFileHelperCalls = append(result.CrossFileHelperCalls, model.HelperCall{ToolID: t.ToolID, CalleeModule: module})
		}
		if !f.joinSinks(ctx, &result, t) {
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
