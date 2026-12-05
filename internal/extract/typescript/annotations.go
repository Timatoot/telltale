package typescript

import (
	"maps"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

type fields struct {
	values   map[string]*sitter.Node
	complete bool
}

// A spread or computed key can replace every preceding field. Explicit keys
// after it are known again. Shorthand keys have a known name and opaque value.
func (f *sourceFile) object(n *sitter.Node) fields {
	return f.objectWithSpreads(n, nil)
}

func (obj *fields) overlay(other fields) {
	if !other.complete {
		clear(obj.values)
		obj.complete = false
	}
	maps.Copy(obj.values, other.values)
}

func (f *sourceFile) objectWithSpreads(n *sitter.Node, spread func(*sitter.Node) fields) fields {
	n = unwrapExpr(n)
	var obj fields
	if kind(n) != "object" {
		return obj
	}
	obj = fields{values: make(map[string]*sitter.Node), complete: true}
	for item := range children(n) {
		if item.Kind() == "spread_element" && spread != nil {
			obj.overlay(spread(first(item)))
			if f.remaining < 0 {
				return fields{}
			}
			continue
		}
		key, value := item, item
		if item.Kind() == "method_definition" {
			key = item.ChildByFieldName("name")
			// Accessors compute a property value. Their bodies are not handlers.
			if hasToken(item, "get") || hasToken(item, "set") {
				value = item.ChildByFieldName("body")
			}
		} else if item.Kind() == "pair" {
			key, value = item.ChildByFieldName("key"), item.ChildByFieldName("value")
		}
		var name string
		switch kind(key) {
		case "property_identifier", "shorthand_property_identifier":
			name = f.text(key)
		case "string":
			if s := f.literal(key); s != nil {
				name = *s
				break
			}
			fallthrough
		default:
			obj.values = make(map[string]*sitter.Node)
			obj.complete = false
			continue
		}
		obj.values[name] = value
	}
	return obj
}

func (f *sourceFile) annotations(tool *model.ToolFact, n *sitter.Node, opaque bool) {
	if n == nil && !opaque {
		return
	}
	obj := f.object(n)
	title, ok := f.description(tool, "annotation:title", obj.values["title"], !obj.complete)
	tool.Annotations.Title, tool.AnnotationTitleOpaque = title, !ok
	for _, hint := range []struct {
		key string
		out **bool
	}{
		{"readOnlyHint", &tool.Annotations.ReadOnlyHint},
		{"destructiveHint", &tool.Annotations.DestructiveHint},
		{"openWorldHint", &tool.Annotations.OpenWorldHint},
	} {
		value := unwrapExpr(obj.values[hint.key])
		switch kind(value) {
		case "true", "false":
			b := value.Kind() == "true"
			*hint.out = &b
		case "":
			if obj.complete {
				continue
			}
			fallthrough
		default:
			f.description(tool, "annotation:"+hint.key, nil, true)
		}
	}
}
