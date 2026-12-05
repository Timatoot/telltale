package python

import (
	"context"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

// Unlike lowServer's tool branch index, this summary survives CST teardown.
type resourceDispatch struct {
	branches   facts.ResourceBranches
	readers    int
	hasListing bool
}

type resourceRegistration struct {
	fact     model.ResourceFact
	imported symbol
	listed   *resourceDispatch
}

func (f *sourceFile) recordResource(site, fn *sitter.Node, name, uri *string, imported symbol, listed *resourceDispatch, loop bool) bool {
	if !f.allowRegistration() {
		return false
	}
	loc := f.location(site)
	if loop {
		name, uri = nil, nil
	}
	if uri == nil {
		f.registrationGap(site, "unresolved_resource")
	}
	if fn != nil {
		loc = f.location(fn)
	}
	r := f.resourceIDs.New(model.LangPython, f.path, name, uri, loc, listed != nil)
	if !f.allowExpansion(len(r.ResourceID) + len(r.Parameters)*32) {
		return false
	}
	f.resources = append(f.resources, resourceRegistration{r, imported, listed})
	return true
}

func (f *sourceFile) addResource(call *sitter.Node, env *scope, loop bool) bool {
	attr := call.ChildByFieldName("function")
	if attr.Kind() != "attribute" || f.text(attr.ChildByFieldName("attribute")) != "add_resource" ||
		env.lookup(f.text(attr.ChildByFieldName("object"))).qualified != serverInstance {
		return true
	}
	args := call.ChildByFieldName("arguments")
	first := firstChild(args)
	if descriptor := f.keyword(args, "resource"); descriptor != nil {
		first = descriptor
	}
	// Support inline SDK resource objects and FunctionResource.from_function.
	descriptor := false
	if first != nil && first.Kind() == "call" {
		ctor := env.resolve(f.text(first.ChildByFieldName("function")))
		if strings.HasPrefix(ctor, "fastmcp.") || strings.HasPrefix(ctor, "mcp.") {
			typ := strings.TrimSuffix(ctor, ".from_function")
			switch typ[strings.LastIndexByte(typ, '.')+1:] {
			case "FunctionResource", "TextResource", "FileResource", "Resource":
				args = first.ChildByFieldName("arguments")
				first = firstChild(args)
				descriptor = true
			}
		}
	}
	name := f.metadataLiteral(f.keyword(args, "name"), env)
	uri := f.resourceURI(f.keyword(args, "uri"), env)
	ref := f.keyword(args, "fn")
	if ref == nil {
		ref = f.keyword(args, "handler")
	}
	if first != nil && first.Kind() != "keyword_argument" {
		if f.literal(first) != nil {
			if uri == nil {
				uri = f.literal(first)
			}
			if ref == nil {
				ref = args.NamedChild(1)
			}
		} else if ref == nil {
			ref = first
		}
	}
	fn, imported := f.handler(ref, env)
	var node *sitter.Node
	if fn != nil {
		node = fn.node
		if name == nil && f.keyword(args, "name") == nil {
			name = new(f.text(node.ChildByFieldName("name")))
		}
	}
	if uri != nil && fn == nil && imported.name == "" && (!descriptor || ref != nil) {
		f.registrationGap(call, "unresolved_resource")
	}
	return f.recordResource(call, node, name, uri, imported, nil, loop)
}

func (f *sourceFile) resourceURI(n *sitter.Node, env *scope) *string {
	if n != nil && n.Kind() == "call" && env.resolve(f.text(n.ChildByFieldName("function"))) == "pydantic.AnyUrl" {
		args := n.ChildByFieldName("arguments")
		if args.NamedChildCount() == 1 {
			n = firstChild(args)
		}
	}
	return f.metadataLiteral(n, env)
}

func (f *sourceFile) resourceReturn(stmt *sitter.Node, env *scope, state walkState) bool {
	seq := firstChild(stmt)
	if seq == nil || (seq.Kind() != "list" && seq.Kind() != "tuple") {
		return f.recordResource(stmt, nil, nil, nil, symbol{}, state.low.server.resources, state.loop)
	}
	for entry := range children(seq) {
		var name, uri *string
		if entry.Kind() == "call" {
			ctor := env.resolve(f.text(entry.ChildByFieldName("function")))
			args := entry.ChildByFieldName("arguments")
			switch ctor {
			case "mcp.types.Resource":
				uri = f.resourceURI(f.keyword(args, "uri"), env)
			case "mcp.types.ResourceTemplate":
				uri = f.metadataLiteral(f.keyword(args, "uriTemplate"), env)
			}
			if ctor == "mcp.types.Resource" || ctor == "mcp.types.ResourceTemplate" {
				name = f.metadataLiteral(f.keyword(args, "name"), env)
			}
		}
		if !f.recordResource(entry, nil, name, uri, symbol{}, state.low.server.resources, state.loop) {
			return false
		}
	}
	return true
}

func (f *sourceFile) resourceBranch(clause, body *sitter.Node, h lowHandler, env *scope) {
	if clause.Kind() == "case_clause" {
		if v := f.dispatchName(clause, h, env); v != nil {
			h.server.resources.branches.Add(*v, false, f.location(body))
		}
		return
	}
	parent := clause.Parent()
	if clause.Kind() == "elif_clause" {
		parent = parent.Parent()
	}
	if parent.Id() != h.body {
		return
	}
	cond := clause.ChildByFieldName("condition")
	if cond == nil {
		return
	}
	var receiver, value *sitter.Node
	prefix := false
	switch cond.Kind() {
	case "comparison_operator":
		if cond.ChildCount() != 3 || cond.Child(1).Kind() != "==" {
			return
		}
		receiver, value = cond.Child(0), cond.Child(2)
		if receiver.Kind() == "string" {
			receiver, value = value, receiver
		}
	case "call":
		attr := cond.ChildByFieldName("function")
		args := cond.ChildByFieldName("arguments")
		if attr.Kind() != "attribute" || f.text(attr.ChildByFieldName("attribute")) != "startswith" || args.NamedChildCount() != 1 {
			return
		}
		receiver, value, prefix = attr.ChildByFieldName("object"), firstChild(args), true
	default:
		return
	}
	if receiver.Kind() == "call" && f.text(receiver.ChildByFieldName("function")) == "str" && !env.hasName("str") {
		args := receiver.ChildByFieldName("arguments")
		if args.NamedChildCount() != 1 {
			return
		}
		receiver = firstChild(args)
	}
	if receiver == nil || receiver.Kind() != "identifier" || env.lookup(f.text(receiver)).dispatch != h.server {
		return
	}
	if v := f.literal(value); v != nil {
		h.server.resources.branches.Add(*v, prefix, f.location(body))
	}
}

func (s *scope) hasName(name string) bool {
	for ; s != nil; s = s.parent {
		if _, ok := s.names[name]; ok {
			return true
		}
	}
	return false
}

func (f *sourceFile) finishResourceCoverage() bool {
	for _, fn := range f.resourceReaders {
		h := f.lowHandlers[fn.Id()]
		if (h.list && !f.resourceLists[h.body]) || (!h.list && !h.server.resources.hasListing) {
			if !f.recordResource(fn, nil, nil, nil, symbol{}, h.server.resources, false) {
				return false
			}
		}
	}
	return true
}

func (f *moduleSummary) linkResources(ctx context.Context, modules map[string]*moduleSummary, result *Result) bool {
	for _, reg := range f.resources {
		if ctx.Err() != nil {
			return false
		}
		r := reg.fact
		var handler *model.Location
		switch {
		case reg.imported.name != "":
			if fn := resolveHandler(modules, reg.imported); fn != nil {
				handler = fn.location
			}
		case reg.listed != nil && r.URITemplate != "":
			if reg.listed.readers == 1 {
				handler = reg.listed.branches.Lookup(r.URITemplate, &f.remaining)
			}
		default:
			handler = r.SourceLocation
		}
		if handler == nil {
			result.UnresolvedRegistrations = append(result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: f.path, Line: r.SourceLocation.StartLine, Reason: "unresolved_resource",
			})
		} else {
			r.SourceLocation = handler
		}
		result.Resources = append(result.Resources, r)
	}
	return f.remaining >= 0
}
