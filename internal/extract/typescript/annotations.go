package typescript

import (
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

type pendingAnnotation struct {
	toolIdx int
	ref     importRef
}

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

// annotationImportRef resolves a local const alias chain to an imported
// constant reference. The boolean reports whether the reference was found and
// whether mutation invalidated it.
func (f *sourceFile) annotationImportRef(n *sitter.Node) (importRef, bool, bool) {
	var trail constTrail
	for depth := 0; depth <= maxConstDepth; depth++ {
		n = unwrapExpr(n)
		if n == nil {
			return importRef{}, false, false
		}
		switch kind(n) {
		case "member_expression":
			if ref, ok := f.importRefs[n.Id()]; ok && ref.file != "" {
				invalid := f.mutated[n.Id()] || f.isMutatedImport(ref)
				return ref, true, invalid
			}
			return importRef{}, false, false
		case "identifier", "shorthand_property_identifier":
			if ref, ok := f.importRefs[n.Id()]; ok && ref.file != "" && f.constRefs[n.Id()] == nil {
				invalid := f.mutated[n.Id()] || f.isMutatedImport(ref)
				return ref, true, invalid
			}
			value := f.constRefs[n.Id()]
			if value == nil || f.mutated[value.Id()] || trail.count >= len(trail.ids) || slices.Contains(trail.ids[:trail.count], value.Id()) {
				return importRef{}, false, false
			}
			trail.ids[trail.count] = value.Id()
			trail.count++
			f.remaining -= int(value.EndByte() - value.StartByte())
			if f.remaining < 0 {
				return importRef{}, false, false
			}
			n = value
		default:
			return importRef{}, false, false
		}
	}
	return importRef{}, false, false
}

func (f *sourceFile) annotations(tool *model.ToolFact, n *sitter.Node, opaque bool) {
	if n == nil && !opaque {
		return
	}
	if n != nil {
		if ref, found, invalid := f.annotationImportRef(n); found {
			if !invalid {
				f.pendingAnnotations = append(f.pendingAnnotations, pendingAnnotation{toolIdx: len(f.result.Tools), ref: ref})
				return
			}
			n = nil
		} else {
			n = f.constantValue(n)
		}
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
		{"idempotentHint", &tool.Annotations.IdempotentHint},
	} {
		raw := obj.values[hint.key]
		value := unwrapExpr(raw)
		if resolved := f.constantValue(raw); resolved != nil {
			value = resolved
		}
		switch kind(value) {
		case "true", "false":
			b := value.Kind() == "true"
			*hint.out = &b
		case "":
			if raw == nil && (obj.complete || hint.key == "idempotentHint") {
				continue
			}
			fallthrough
		default:
			f.description(tool, "annotation:"+hint.key, nil, true)
		}
	}
}

func hasAnnotationKeys(obj fields) bool {
	for _, key := range []string{"title", "readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint"} {
		if _, ok := obj.values[key]; ok {
			return true
		}
	}
	return false
}
