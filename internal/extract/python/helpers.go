package python

import (
	"cmp"
	"context"
	"path"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

// Index module filenames from the snapshot manifest. Import resolution never
// consults Python, sys.path, the live checkout or installed packages.
func snapshotModules(files []string) map[string]string {
	modules := make(map[string]string, len(files))
	for _, file := range files {
		stem, ok := strings.CutSuffix(file, ".py")
		if !ok || strings.Contains(stem, ".") {
			continue
		}
		stem = strings.TrimSuffix(stem, "/__init__")
		modules[strings.ReplaceAll(stem, "/", ".")] = file
	}
	return modules
}

func (f *sourceFile) moduleName(module string, siblingFallback bool) string {
	dir := path.Dir(f.path)
	if dir == "." {
		dir = ""
	}
	tail := strings.TrimLeft(module, ".")
	if len(tail) == len(module) {
		if _, ok := f.modules[module]; ok {
			return module
		}
		if module != "" {
			if _, ok := f.modules["src."+module]; ok {
				return "src." + module
			}
		}
		if !siblingFallback {
			return ""
		}
	} else {
		// One leading dot refers to the containing directory.
		for up := len(module) - len(tail) - 1; up > 0; up-- {
			if dir == "" {
				return ""
			}
			dir = path.Dir(dir)
			if dir == "." {
				dir = ""
			}
		}
	}
	if module != "" && tail == "" && dir == "" {
		return "__init__" // The snapshot root may itself be a Python package.
	}
	if strings.Contains(dir, ".") {
		return ""
	}
	if dir != "" {
		pkg := strings.ReplaceAll(dir, "/", ".")
		if tail == "" {
			tail = pkg
		} else {
			tail = pkg + "." + tail
		}
	}
	if _, ok := f.modules[tail]; ok {
		return tail
	}
	return ""
}

// Tree-sitter node IDs are confined to this file's parse. Only the Go
// summaries (and symbolic imports) survive into the module link.
func (f *sourceFile) graph(fn *sitter.Node) *facts.FunctionSummary {
	id := fn.ChildByFieldName("body").Id()
	g := f.graphs[id]
	if g == nil {
		g = &facts.FunctionSummary{Path: f.path, Name: f.text(fn.ChildByFieldName("name"))}
		f.graphs[id] = g
		f.locations[*f.location(fn)] = g
	}
	return g
}

type helperReference struct {
	graph        *facts.FunctionSummary
	edge         facts.CallEdge
	root, suffix string
	scope        *scope
	bound        *binding
	dynamic      bool
}

func (f *sourceFile) sourceSlot(n *sitter.Node, env *scope, owner *facts.FunctionSummary) facts.Slot {
	if n == nil {
		return facts.Slot{}
	}
	switch n.Kind() {
	case "identifier":
		b := env.lookup(f.text(n))
		if b.owner == owner {
			return b.slot
		}
	case "subscript":
		b := env.lookup(f.text(n.ChildByFieldName("value")))
		if b.owner == owner && b.slot.Position != 0 && b.slot.Field == "" {
			if key := f.literal(n.ChildByFieldName("subscript")); key != nil {
				return facts.Slot{Position: b.slot.Position, Field: *key}
			}
		}
	}
	return facts.Slot{}
}

func (f *sourceFile) observeHelper(call *sitter.Node, env *scope, state walkState) bool {
	graph := f.graphs[state.body]
	if graph == nil {
		return true
	}
	callee := call.ChildByFieldName("function")
	ref := helperReference{graph: graph, scope: env, edge: facts.CallEdge{Span: *f.location(call)}}
	switch callee.Kind() {
	case "identifier", "attribute":
		if !f.allowExpansion(int(callee.EndByte() - callee.StartByte())) {
			return false
		}
		name := f.text(callee)
		ref.root, ref.suffix, _ = strings.Cut(name, ".")
		if b, ok := env.names[ref.root]; ok {
			ref.bound = &b
		}
	case "subscript", "call":
		ref.dynamic = true
	default:
		return true
	}
	owner := graph
	if state.low.body != 0 {
		owner = f.graphs[state.low.body]
	}
	pos := 0
arguments:
	for arg := range children(call.ChildByFieldName("arguments")) {
		pos++
		kw := ""
		switch arg.Kind() {
		case "keyword_argument":
			kw = f.text(arg.ChildByFieldName("name"))
			arg = arg.ChildByFieldName("value")
		case "dictionary_splat", "list_splat":
			// Unknown arity can shift or replace every remaining binding.
			ref.edge.Args = nil
			break arguments
		}
		from := f.sourceSlot(arg, env, owner)
		if from.Position != 0 {
			ref.edge.Args = append(ref.edge.Args, facts.Forward{From: from, To: facts.Slot{Position: pos}, Keyword: kw})
		}
	}
	if !f.allowExpansion(16 + len(ref.edge.Args)*16) {
		return false
	}
	f.helperRefs = append(f.helperRefs, ref)
	return true
}

func (f *sourceFile) resolveHelpers(ctx context.Context) bool {
	for _, ref := range f.helperRefs {
		if ctx.Err() != nil {
			return false
		}
		b := binding{}
		if ref.bound != nil {
			b = *ref.bound
		} else {
			if _, local := ref.scope.names[ref.root]; local {
				continue
			}
			b = ref.scope.parent.lookup(ref.root)
		}
		edge := ref.edge
		switch {
		case ref.suffix == "" && b.fn != nil:
			edge.Local = f.graph(b.fn.node)
		case ref.suffix != "" && b.receiver != nil:
			if method := b.receiver.methods[ref.suffix]; method != nil {
				edge.Local = f.graph(method)
			}
			if edge.Local == nil {
				edge.LimitModule = f.path
			}
		case b.qualified != "" && b.qualified != serverInstance:
			if !f.allowExpansion(len(b.qualified) + len(ref.suffix)) {
				return false
			}
			qualified := b.qualified
			if ref.suffix != "" {
				qualified += "." + ref.suffix
			}
			for dot := strings.LastIndexByte(qualified, '.'); dot >= 0; dot = strings.LastIndexByte(qualified[:dot], '.') {
				if !f.allowExpansion(dot + 1) {
					return false
				}
				prefix := qualified[:dot]
				if strings.TrimLeft(prefix, ".") == "" {
					prefix = qualified[:dot+1]
				}
				if mod := f.moduleName(prefix, true); mod != "" {
					edge.File, edge.Export = f.modules[mod], qualified[dot+1:]
					if edge.File != f.path {
						edge.LimitModule = mod
					}
					break
				}
				if dot == 0 || strings.TrimLeft(qualified[:dot], ".") == "" {
					break
				}
			}
		case ref.dynamic || (ref.bound != nil && len(edge.Args) > 0 && b.qualified == "" && b.fn == nil):
			edge.LimitModule = f.path
		}
		if edge.Local != nil || edge.File != "" || edge.LimitModule != "" {
			ref.graph.Edges = append(ref.graph.Edges, edge)
		}
	}
	return true
}

func (f *moduleSummary) propagate(ctx context.Context, modules map[string]*moduleSummary, result *Result, g *facts.FunctionSummary, s facts.Surface, params map[string]bool, dispatch bool) {
	if g == nil {
		return
	}
	s.EntryParam = func(slot facts.Slot) string {
		param := g.Params[slot.Position-1].Name
		// Only the dispatch dictionary's fields denote public tool inputs.
		// For an ordinary Python formal, its own name is the MCP parameter.
		if dispatch {
			if slot.Position != 2 {
				return ""
			}
			param = slot.Field
		}
		if s.Branch != nil && s.ToolID == "" {
			if slot.Position != 1 {
				return ""
			}
			param = "uri"
		}
		if params[param] {
			return param
		}
		return ""
	}
	start := len(result.CrossFileHelperCalls)
	facts.Propagate(ctx, g, s, func(file, name string) *facts.FunctionSummary {
		if fn := resolveHandler(modules, symbol{file, name}); fn != nil {
			return fn.body.graph
		}
		return nil
	}, result, &f.remaining)
	slices.SortFunc(result.CrossFileHelperCalls[start:], func(a, b model.HelperCall) int { return cmp.Compare(a.CalleeModule, b.CalleeModule) })
}
