package typescript

import (
	"context"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	sitter "github.com/tree-sitter/go-tree-sitter"
)

type resourceTarget struct {
	paramPosition   int // template variables in the resolved callback signature
	ref             handlerRef
	instance        serverInstanceKey
	listed          bool
	readerOnly      bool
	pendingNameExpr *constExpr
	pendingURIExpr  *constExpr
}

func resourceMethod(method string) bool {
	switch method {
	case "resource", "registerResource", "addResource", "addResourceTemplate":
		return true
	default:
		return false
	}
}

func resourceRequest(request role) bool {
	return request == listResourcesSchema || request == listTemplatesSchema || request == readResourceSchema
}

func (f *sourceFile) appendResource(site *sitter.Node, name, uri *string, target resourceTarget) {
	r := f.resourceIDs.New(f.lang, f.path, name, uri, f.location(site), target.listed || target.readerOnly)
	f.remaining -= 256 + len(r.ResourceID) + 32*len(r.Parameters)
	if (uri == nil || *uri == "") && target.pendingURIExpr == nil {
		f.siteGap(site, "unresolved_resource")
	}
	f.result.Resources = append(f.result.Resources, r)
	f.resourceTargets = append(f.resourceTargets, target)
}

func (f *sourceFile) highResource(reg registration) {
	args := reg.call.ChildByFieldName("arguments")
	var nameNode, uriNode *sitter.Node
	switch reg.method {
	case "resource", "registerResource":
		i := 0
		for arg := range children(args) {
			switch i {
			case 0:
				nameNode = arg
			case 1:
				uriNode = arg
			}
			i++
		}
	default:
		descriptor := f.constantValue(first(args))
		if descriptor == nil {
			reg.handler = binding{}
		}
		obj := f.object(descriptor)
		nameNode = obj.values["name"]
		if reg.method == "addResourceTemplate" {
			uriNode = obj.values["uriTemplate"]
		} else {
			uriNode = obj.values["uri"]
		}
	}
	uriNode = f.constantValue(uriNode)
	if uriNode != nil && f.resourceTemplates[uriNode.Id()] {
		uriNode = f.constantValue(first(uriNode.ChildByFieldName("arguments")))
	}
	position := 2 // McpServer callbacks receive (uri, variables).
	if reg.method == "addResourceTemplate" {
		position = 1
	} // FastMCP load(variables, auth).
	name := f.constString(nameNode)
	uri := f.constString(uriNode)
	target := resourceTarget{ref: f.handlerReference(reg.handler), paramPosition: position}
	if name == nil && nameNode != nil {
		target.pendingNameExpr = f.buildConstExpr(nameNode, constTrail{}, 0, false)
	}
	if uri == nil && uriNode != nil {
		target.pendingURIExpr = f.buildConstExpr(uriNode, constTrail{}, 0, false)
	}
	f.appendResource(reg.call, name, uri, target)
}

func (f *sourceFile) opaqueListing(site *sitter.Node, role role, instance serverInstanceKey) {
	if resourceRequest(role) {
		f.appendResource(site, nil, nil, resourceTarget{listed: true, instance: instance})
	} else {
		f.siteGap(site, "unresolved_listing")
	}
}

func (f *sourceFile) resourceListing(expr, site *sitter.Node, instance serverInstanceKey, role role) {
	key, field := "resources", "uri"
	if role == listTemplatesSchema {
		key, field = "resourceTemplates", "uriTemplate"
	}
	array := f.constantValue(f.object(f.constantValue(expr)).values[key])
	if kind(array) != "array" {
		f.opaqueListing(site, role, instance)
		return
	}
	for item := range children(array) {
		if f.remaining < 0 {
			return
		}
		obj := f.object(f.constantValue(item))
		nameNode, uriNode := obj.values["name"], obj.values[field]
		name := f.constString(nameNode)
		uri := f.constString(uriNode)
		target := resourceTarget{listed: true, instance: instance}
		if name == nil && nameNode != nil {
			target.pendingNameExpr = f.buildConstExpr(nameNode, constTrail{}, 0, false)
		}
		if uri == nil && uriNode != nil {
			target.pendingURIExpr = f.buildConstExpr(uriNode, constTrail{}, 0, false)
		}
		f.appendResource(item, name, uri, target)
	}
}

func (m *moduleSummary) linkResources(ctx context.Context, index moduleIndex, globalReaders map[serverInstanceKey]handlerRef, globalLists map[serverInstanceKey]bool) bool {
	for i, target := range m.resourceTargets {
		if ctx.Err() != nil || m.remaining < 0 {
			return false
		}
		r := &m.result.Resources[i]
		ref := target.ref
		if target.listed || target.readerOnly {
			if target.readerOnly && globalLists[target.instance] {
				continue
			}
			ref = globalReaders[target.instance]
			if target.listed && r.URITemplate == "" {
				continue
			}
		}
		body, _ := m.resolve(index, ref, nil)
		var loc *model.Location
		if body != nil {
			loc = body.location
			if target.listed {
				loc = body.resourceBranches.Lookup(r.URITemplate, &m.remaining)
			}
		}
		if loc != nil {
			r.SourceLocation = loc
			var branch *model.Location
			if target.listed {
				branch = loc
			}
			params := make(map[string]bool, len(r.Parameters))
			for _, p := range r.Parameters {
				params[p] = true
			}
			s := facts.Surface{ID: r.ResourceID, Name: r.Name, Location: *loc, Branch: branch}
			m.propagate(ctx, index, body, s, params, target.paramPosition)
		} else if r.URITemplate != "" {
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: r.SourceLocation.Path, Line: r.SourceLocation.StartLine, Reason: "unresolved_resource",
			})
		}
	}
	return m.remaining >= 0
}
