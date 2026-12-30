package typescript

import (
	"maps"
	"slices"
	"strings"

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

type computedObjectField struct {
	key     string
	keyExpr *constExpr
	value   *sitter.Node
}

// computedPropertyKey resolves a computed property name to either a static
// string or a deferred constant expression. Dynamic or non-string keys fail
// closed.
func (f *sourceFile) computedPropertyKey(keyNode *sitter.Node, trail constTrail, depth int) (string, *constExpr, bool) {
	if keyNode == nil || depth > maxConstDepth || f.remaining < 0 {
		return "", nil, false
	}
	inner := first(keyNode)
	if inner == nil {
		return "", nil, false
	}
	if s := f.constStringDepth(inner, trail, depth+1); s != nil {
		return *s, nil, true
	}
	ce := f.buildConstExpr(inner, trail, depth+1, false)
	if ce == nil {
		return "", nil, false
	}
	switch ce.kind {
	case constExprString:
		return ce.str, nil, true
	case constExprImport, constExprMember, constExprTemplate, constExprConcat:
		return "", ce, true
	default:
		return "", nil, false
	}
}

func (f *sourceFile) computedObjectKey(keyNode *sitter.Node, trail constTrail, depth int) (string, *constExpr, bool, bool) {
	switch kind(keyNode) {
	case "property_identifier", "shorthand_property_identifier":
		return f.text(keyNode), nil, false, true
	case "string":
		if s := f.literal(keyNode); s != nil {
			return *s, nil, false, true
		}
		return "", nil, false, false
	case "computed_property_name":
		key, expr, ok := f.computedPropertyKey(keyNode, trail, depth)
		return key, expr, true, ok
	default:
		return "", nil, false, false
	}
}

// objectWithComputedKeys reads an immutable object literal, resolving computed
// constant keys and treating unresolved or duplicate computed keys as
// incomplete. Source order is retained for unresolved keys while resolved keys
// are sorted deterministically.
func (f *sourceFile) objectWithComputedKeys(n *sitter.Node, trail constTrail, depth int) ([]computedObjectField, bool) {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil, false
	}
	n = unwrapExpr(n)
	if kind(n) != "object" || f.mutated[n.Id()] {
		return nil, false
	}
	var entries []computedObjectField
	index := make(map[string]int)
	computedKeys := make(map[string]bool)
	put := func(entry computedObjectField, computed bool) bool {
		if entry.key == "" {
			if entry.keyExpr == nil {
				return false
			}
			entries = append(entries, entry)
			return true
		}
		if pos, exists := index[entry.key]; exists {
			if computed || computedKeys[entry.key] {
				return false
			}
			entries[pos].value = entry.value
			return true
		}
		index[entry.key] = len(entries)
		computedKeys[entry.key] = computed
		entries = append(entries, entry)
		return true
	}
	for item := range children(n) {
		if f.remaining < 0 {
			return nil, false
		}
		f.remaining -= 2
		switch item.Kind() {
		case "spread_element":
			resolved, ref, nextTrail := f.resolveConstOrImport(first(item), trail)
			if ref.file != "" || resolved == nil {
				return nil, false
			}
			resolved, _ = f.unwrapToolValue(resolved, false, false)
			if kind(resolved) != "object" || f.mutated[resolved.Id()] {
				return nil, false
			}
			sub, ok := f.objectWithComputedKeys(resolved, nextTrail, depth+1)
			if !ok {
				return nil, false
			}
			for _, entry := range sub {
				if entry.key == "" {
					entries = append(entries, entry)
					continue
				}
				if pos, exists := index[entry.key]; exists {
					entries[pos].value = entry.value
					continue
				}
				index[entry.key] = len(entries)
				entries = append(entries, entry)
			}
		case "pair":
			keyNode, valNode := item.ChildByFieldName("key"), item.ChildByFieldName("value")
			key, keyExpr, computed, ok := f.computedObjectKey(keyNode, trail, depth)
			if !ok {
				return nil, false
			}
			if !put(computedObjectField{key: key, keyExpr: keyExpr, value: valNode}, computed) {
				return nil, false
			}
		case "shorthand_property_identifier":
			if !put(computedObjectField{key: f.text(item), value: item}, false) {
				return nil, false
			}
		case "method_definition":
			keyNode := item.ChildByFieldName("name")
			key, keyExpr, computed, ok := f.computedObjectKey(keyNode, trail, depth)
			if !ok {
				return nil, false
			}
			if !put(computedObjectField{key: key, keyExpr: keyExpr, value: item}, computed) {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	slices.SortStableFunc(entries, func(a, b computedObjectField) int {
		switch {
		case a.key != "" && b.key == "":
			return -1
		case a.key == "" && b.key != "":
			return 1
		case a.key != "" && b.key != "":
			return strings.Compare(a.key, b.key)
		default:
			return 0
		}
	})
	return entries, true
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
