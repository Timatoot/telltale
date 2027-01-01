package typescript

import (
	"encoding/json"
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

type schemaKind uint8

const (
	schemaOpaque schemaKind = iota
	schemaRawShape
	schemaZodObject
	schemaJSONSchema
	schemaZodField
)

type schemaSummary struct {
	kind                   schemaKind
	params                 []model.Parameter
	paramDescExprs         map[string]*constExpr
	complete               bool
	unresolvedDescriptions []string
	metadataBytes          int
	zodObject              bool
	rawSchema              json.RawMessage
}

type fieldSchemaSummary struct {
	declaredType        string
	typeUncertain       bool
	description         *string
	descriptionResolved bool
	descExpr            *constExpr
	metadataBytes       int
	imported            importRef
}

type schemaExprKind uint8

const (
	schemaExprLiteral schemaExprKind = iota
	schemaExprImport
	schemaExprShape
	schemaExprToJSON
	schemaExprFromJSON
	schemaExprZodObj
	schemaExprZodModifier
	schemaExprExtend
	schemaExprMerge
	schemaExprObject
	schemaExprFilter
	schemaExprPipe
	schemaExprPreprocess
	schemaExprWrapperCall
)

type schemaExpr struct {
	kind    schemaExprKind
	summary schemaSummary
	ref     importRef
	base    *schemaExpr
	arg     *schemaExpr
	parts   []schemaObjectPart
	keys    []string
	omit    bool
}

type schemaFieldRef struct {
	ref             importRef
	descOverride    *string
	hasDescOverride bool
	descUnresolved  bool
	transformed     bool
}

type schemaObjectPart struct {
	spread       *schemaExpr
	opaqueSpread bool
	name         string
	param        *model.Parameter
	descExpr     *constExpr
	fieldRef     *schemaFieldRef
	opaqueField  bool
}

type pendingSchemaMode uint8

const (
	pendingDirect pendingSchemaMode = iota
	pendingOverloadOne
	pendingOverloadTwo
)

type annotationSummary struct {
	annotations model.Annotations
	titleOpaque bool
	titleExpr   *constExpr
	unresolved  []string
	ref         importRef
}

type pendingSchema struct {
	expr        *schemaExpr
	descExpr    *constExpr
	secondExpr  *schemaExpr
	mode        pendingSchemaMode
	mayDescribe bool
	annotations *annotationSummary
}

type schemaExportCandidate struct {
	node     *sitter.Node
	imported importRef
}

func (e *schemaExpr) hasImport() bool {
	if e == nil {
		return false
	}
	switch e.kind {
	case schemaExprLiteral:
		return len(e.summary.paramDescExprs) > 0
	case schemaExprImport, schemaExprWrapperCall:
		return true
	case schemaExprShape, schemaExprToJSON, schemaExprFromJSON, schemaExprZodObj, schemaExprZodModifier, schemaExprFilter, schemaExprPipe, schemaExprPreprocess:
		return e.base.hasImport()
	case schemaExprExtend, schemaExprMerge:
		return e.base.hasImport() || e.arg.hasImport()
	case schemaExprObject:
		for _, part := range e.parts {
			if part.fieldRef != nil || part.spread.hasImport() {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (f *sourceFile) resolveConstOrImport(n *sitter.Node, trail constTrail) (*sitter.Node, importRef, constTrail) {
	for {
		n = unwrapExpr(n)
		if kind(n) != "identifier" && kind(n) != "shorthand_property_identifier" {
			return n, importRef{}, trail
		}
		if ref := f.importRefs[n.Id()]; ref.file != "" && f.constRefs[n.Id()] == nil {
			if f.mutated[n.Id()] || f.mutatedImports[ref] {
				return nil, importRef{}, trail
			}
			return nil, ref, trail
		}
		value := f.constRefs[n.Id()]
		if value == nil || trail.count == len(trail.ids) || f.mutated[value.Id()] || slices.Contains(trail.ids[:trail.count], value.Id()) {
			return nil, importRef{}, trail
		}
		trail.ids[trail.count] = value.Id()
		trail.count++
		f.remaining -= int(value.EndByte() - value.StartByte())
		if f.remaining < 0 {
			return nil, importRef{}, trail
		}
		n = value
	}
}

func (f *sourceFile) isZodModifier(method string) bool {
	switch method {
	case "describe", "transform",
		"optional", "nullable", "nullish", "default", "catch", "readonly", "brand", "refine", "superRefine",
		"min", "max", "length", "regex", "trim", "toLowerCase", "toUpperCase", "nonempty",
		"email", "url", "uuid", "cuid", "cuid2", "ulid", "emoji", "ip", "cidr", "datetime", "date", "time", "duration", "base64",
		"startsWith", "endsWith", "includes",
		"int", "positive", "nonnegative", "negative", "nonpositive", "multipleOf", "finite", "safe", "gt", "gte", "lt", "lte",
		"strict", "passthrough", "strip", "partial", "required", "deepPartial", "catchall", "meta", "pipe":
		return true
	default:
		return false
	}
}

func (f *sourceFile) fieldImportRef(spec *sitter.Node) *schemaFieldRef {
	var descNode *sitter.Node
	transformed := false
	cur := spec
	makeRef := func(ref importRef) *schemaFieldRef {
		fr := &schemaFieldRef{ref: ref, transformed: transformed}
		if descNode != nil {
			fr.hasDescOverride = true
			val := f.constString(descNode)
			if val == nil {
				fr.descUnresolved = true
			} else {
				fr.descOverride = val
			}
		}
		return fr
	}
	for depth := 0; depth < maxDepth; depth++ {
		resolved, ref, _ := f.resolveConstOrImport(cur, constTrail{})
		if ref.file != "" {
			return makeRef(ref)
		}
		cur = resolved
		if cur == nil {
			return nil
		}
		if kind(cur) == "member_expression" {
			if ref := f.importRefs[cur.Id()]; ref.file != "" && !f.mutatedImports[ref] {
				return makeRef(ref)
			}
			return nil
		}
		if kind(cur) == "call_expression" {
			if ref := f.importRefs[cur.Id()]; ref.file != "" && !f.mutatedImports[ref] {
				return makeRef(ref)
			}
			if _, ok := f.zodCalls[cur.Id()]; ok {
				return nil
			}
			fn := unwrapExpr(cur.ChildByFieldName("function"))
			if ref := f.importedCalleeRef(fn); ref.file != "" && !f.isMutatedImport(ref) {
				return makeRef(ref)
			}
			if kind(fn) != "member_expression" {
				return nil
			}
			method := f.text(fn.ChildByFieldName("property"))
			if !f.isZodModifier(method) {
				return nil
			}
			if method == "describe" && descNode == nil {
				descNode = first(cur.ChildByFieldName("arguments"))
				if descNode == nil {
					descNode = cur
				}
			}
			if method == "meta" && descNode == nil {
				metadata := f.object(first(cur.ChildByFieldName("arguments")))
				descNode = metadata.values["description"]
				if !metadata.complete && descNode == nil {
					descNode = cur
				}
			}
			if method == "transform" || method == "pipe" {
				transformed = true
			}
			cur = fn.ChildByFieldName("object")
			continue
		}
		return nil
	}
	return nil
}

func (f *sourceFile) buildSchemaExpr(n *sitter.Node, trail constTrail, depth int, forExport bool) *schemaExpr {
	if depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	resolved, ref, nextTrail := f.resolveConstOrImport(n, trail)
	if ref.file != "" {
		return &schemaExpr{kind: schemaExprImport, ref: ref}
	}
	if resolved == nil {
		return nil
	}
	n = resolved
	trail = nextTrail

	switch kind(n) {
	case "member_expression":
		if ref := f.importRefs[n.Id()]; ref.file != "" && !f.mutatedImports[ref] {
			return &schemaExpr{kind: schemaExprImport, ref: ref}
		}
		if f.text(n.ChildByFieldName("property")) == "shape" {
			base := f.buildSchemaExpr(n.ChildByFieldName("object"), trail, depth+1, false)
			if base == nil {
				return nil
			}
			if !base.hasImport() {
				if base.summary.kind != schemaZodObject {
					return nil
				}
				out := cloneSchemaSummary(base.summary)
				out.kind = schemaRawShape
				out.zodObject = false
				return &schemaExpr{kind: schemaExprLiteral, summary: out}
			}
			return &schemaExpr{kind: schemaExprShape, base: base}
		}
		return nil

	case "call_expression":
		if ref := f.importRefs[n.Id()]; ref.file != "" && !f.mutatedImports[ref] {
			return &schemaExpr{kind: schemaExprImport, ref: ref}
		}
		if f.fromJsonSchemaCalls[n.Id()] {
			arg := first(n.ChildByFieldName("arguments"))
			if arg == nil || kind(arg) == "spread_element" {
				return nil
			}
			base := f.buildSchemaExpr(arg, trail, depth+1, false)
			if base == nil {
				return nil
			}
			if !base.hasImport() {
				if base.summary.kind != schemaJSONSchema {
					return nil
				}
				return base
			}
			return &schemaExpr{kind: schemaExprFromJSON, base: base}
		}
		if f.isToJSONSchemaCall(n) {
			arg := first(n.ChildByFieldName("arguments"))
			base := f.buildSchemaExpr(arg, trail, depth+1, false)
			if base == nil {
				return nil
			}
			if !base.hasImport() {
				if base.summary.kind != schemaZodObject {
					return nil
				}
				out := cloneSchemaSummary(base.summary)
				out.kind = schemaJSONSchema
				out.zodObject = false
				return &schemaExpr{kind: schemaExprLiteral, summary: out}
			}
			return &schemaExpr{kind: schemaExprToJSON, base: base}
		}
		if expr, matched := f.buildSchemaWrapperCallExpr(n, trail, depth, forExport); matched {
			return expr
		}
		if expr := f.buildZodCallExpr(n, trail, depth, forExport); expr != nil {
			return expr
		}
		return nil

	case "object":
		return f.buildObjectSchemaExpr(n, trail, depth, forExport)

	default:
		return nil
	}
}

func (f *sourceFile) buildSchemaWrapperCallExpr(n *sitter.Node, trail constTrail, depth int, forExport bool) (*schemaExpr, bool) {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil, false
	}
	arg := onlyArgument(n.ChildByFieldName("arguments"))
	if arg == nil || kind(arg) == "spread_element" {
		return nil, false
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	localWrapper := false
	if target := f.callTargets[n.Id()]; target != nil && isFunction(target) && f.isSchemaPreservingWrapper(target) {
		localWrapper = true
	}
	var ref importRef
	if !localWrapper {
		ref = f.importedCalleeRef(fn)
		if ref.file == "" || f.isMutatedImport(ref) {
			return nil, false
		}
	}
	argExpr := f.buildSchemaExpr(arg, trail, depth+1, forExport)
	if argExpr == nil {
		return nil, true
	}
	if !argExpr.hasImport() && argExpr.summary.kind != schemaZodObject && argExpr.summary.kind != schemaRawShape {
		return nil, true
	}
	if localWrapper {
		return argExpr, true
	}
	return &schemaExpr{kind: schemaExprWrapperCall, ref: ref, base: argExpr}, true
}

func (f *sourceFile) isToJSONSchemaCall(n *sitter.Node) bool {
	if f.zodToJsonSchemaCalls[n.Id()] {
		return true
	}
	if _, ok := f.zodCalls[n.Id()]; !ok {
		return false
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	return kind(fn) == "member_expression" && f.text(fn.ChildByFieldName("property")) == "toJSONSchema"
}

func (f *sourceFile) buildZodCallExpr(n *sitter.Node, trail constTrail, depth int, forExport bool) *schemaExpr {
	cur := n
	peeled := false
	for loopDepth := 0; loopDepth < maxDepth; loopDepth++ {
		resolved, ref, nextTrail := f.resolveConstOrImport(cur, trail)
		if ref.file != "" {
			if !peeled {
				return &schemaExpr{kind: schemaExprImport, ref: ref}
			}
			return &schemaExpr{kind: schemaExprZodModifier, base: &schemaExpr{kind: schemaExprImport, ref: ref}}
		}
		if resolved == nil {
			return nil
		}
		cur = resolved
		trail = nextTrail

		if kind(cur) == "member_expression" && peeled {
			if ref := f.importRefs[cur.Id()]; ref.file != "" && !f.mutatedImports[ref] {
				return &schemaExpr{kind: schemaExprZodModifier, base: &schemaExpr{kind: schemaExprImport, ref: ref}}
			}
			return nil
		}
		if kind(cur) != "call_expression" {
			return nil
		}
		fn := unwrapExpr(cur.ChildByFieldName("function"))
		info, isZod := f.zodCalls[cur.Id()]
		method := ""
		var obj *sitter.Node
		if isZod {
			method = info.method
		} else {
			if kind(fn) != "member_expression" {
				return nil
			}
			obj = fn.ChildByFieldName("object")
			method = f.text(fn.ChildByFieldName("property"))
		}
		if isZod {
			if method == "preprocess" {
				inner := f.preprocessInnerSchema(cur)
				if inner == nil {
					return nil
				}
				innerCall := f.zodCallDepth(inner, trail, 1)
				if innerCall.typ != "" && innerCall.directScalar && !innerCall.transformed {
					break
				}
				innerExpr := f.buildSchemaExpr(inner, trail, depth+1, forExport)
				if innerExpr == nil {
					return nil
				}
				if innerExpr.hasImport() {
					return &schemaExpr{kind: schemaExprPreprocess, base: innerExpr}
				}
				out := cloneSchemaSummary(innerExpr.summary)
				for i := range out.params {
					out.params[i].TypeUncertain = true
				}
				return &schemaExpr{kind: schemaExprLiteral, summary: out}
			}
			if method == "object" {
				argExpr := f.buildSchemaExpr(first(cur.ChildByFieldName("arguments")), trail, depth, false)
				if argExpr == nil {
					return nil
				}
				if !argExpr.hasImport() {
					if argExpr.summary.kind != schemaRawShape {
						return nil
					}
					out := cloneSchemaSummary(argExpr.summary)
					out.kind = schemaZodObject
					out.zodObject = true
					return &schemaExpr{kind: schemaExprLiteral, summary: out}
				}
				return &schemaExpr{kind: schemaExprZodObj, base: argExpr}
			}
			break
		}
		if method == "pick" || method == "omit" || method == "pipe" || method == "transform" {
			return f.buildSchemaCombinator(cur, obj, method, trail, depth, forExport)
		}
		if method == "extend" || method == "merge" {
			baseExpr := f.buildSchemaExpr(obj, trail, depth+1, false)
			if baseExpr == nil {
				return nil
			}
			argExpr := f.buildSchemaExpr(onlyArgument(cur.ChildByFieldName("arguments")), trail, depth+1, false)
			if !baseExpr.hasImport() && !argExpr.hasImport() {
				if baseExpr.summary.kind != schemaZodObject {
					return nil
				}
				var other schemaSummary
				if argExpr != nil && (argExpr.summary.kind == schemaZodObject) == (method == "merge") &&
					(argExpr.summary.kind == schemaRawShape || argExpr.summary.kind == schemaZodObject) {
					other = argExpr.summary
				}
				out := overlaySchemaSummary(baseExpr.summary, other)
				return &schemaExpr{kind: schemaExprLiteral, summary: out}
			}
			kindExpr := schemaExprExtend
			if method == "merge" {
				kindExpr = schemaExprMerge
			}
			return &schemaExpr{kind: kindExpr, base: baseExpr, arg: argExpr}
		}
		if !f.isZodModifier(method) {
			return nil
		}
		peeled = true
		cur = obj
	}
	if forExport {
		call := f.parameterCall(n)
		if call.typ != "" && call.typ != "object" {
			p, descExpr := f.paramFromZodCall("", call)
			var descExprs map[string]*constExpr
			if descExpr != nil {
				descExprs = map[string]*constExpr{"": descExpr}
			}
			summary := finalizeSchemaSummary(schemaZodField, map[string]model.Parameter{"": p}, descExprs, true, &f.remaining)
			return &schemaExpr{kind: schemaExprLiteral, summary: summary}
		}
	}
	return nil
}

func (f *sourceFile) paramFromZodCall(name string, call zodCall) (model.Parameter, *constExpr) {
	p := model.Parameter{
		Name:          name,
		DeclaredType:  call.typ,
		TypeUncertain: call.transformed,
	}
	if call.description == nil && call.helper != nil {
		if call.helper.descriptionResolved {
			p.Description = cloneStringPtr(call.helper.description)
			p.DescriptionResolved = true
			return p, nil
		}
		p.DescriptionResolved = false
		if call.helper.descExpr != nil {
			return p, call.helper.descExpr
		}
		return p, nil
	}
	val := f.constString(call.description)
	if val == nil && call.description != nil {
		p.DescriptionResolved = false
		return p, f.buildConstExpr(call.description, constTrail{}, 0, false)
	}
	p.Description = val
	p.DescriptionResolved = true
	return p, nil
}

func (f *sourceFile) buildObjectSchemaExpr(n *sitter.Node, trail constTrail, depth int, forExport bool) *schemaExpr {
	rawObj := f.object(n)
	rawProps := rawObj.values["properties"]
	propsNode := f.constantValue(rawProps)
	typeNode := f.constantValue(rawObj.values["type"])
	isJSON := kind(propsNode) == "object"
	if !isJSON {
		if forExport {
			if typ := f.literal(typeNode); typ != nil && *typ == "object" {
				isJSON = true
			}
		} else if kind(typeNode) == "string" {
			isJSON = true
		}
	}
	if isJSON {
		var props fields
		switch {
		case rawProps == nil:
			props = fields{complete: true}
		case kind(propsNode) == "object":
			props = f.object(propsNode)
		default:
			props = fields{complete: false}
		}
		complete := rawObj.complete && props.complete &&
			rawObj.values["$ref"] == nil && rawObj.values["oneOf"] == nil &&
			rawObj.values["anyOf"] == nil && rawObj.values["allOf"] == nil
		paramsMap := make(map[string]model.Parameter, len(props.values))
		var paramDescExprs map[string]*constExpr
		for _, name := range slices.Sorted(maps.Keys(props.values)) {
			if f.remaining < 0 {
				return nil
			}
			attrs := f.object(props.values[name])
			descNode := attrs.values["description"]
			opaque := !attrs.complete || attrs.values["$ref"] != nil
			p := model.Parameter{Name: name}
			if typ := f.literal(attrs.values["type"]); typ != nil {
				p.DeclaredType = *typ
			}
			val := f.constString(descNode)
			if val == nil && (opaque || descNode != nil) {
				p.DescriptionResolved = false
				if descNode != nil {
					if expr := f.buildConstExpr(descNode, constTrail{}, 0, false); expr != nil {
						if paramDescExprs == nil {
							paramDescExprs = make(map[string]*constExpr)
						}
						paramDescExprs[name] = expr
					}
				}
			} else {
				p.Description = val
				p.DescriptionResolved = true
			}
			f.remaining -= 48 + len(name)
			paramsMap[name] = p
		}
		summary := finalizeSchemaSummary(schemaJSONSchema, paramsMap, paramDescExprs, complete, &f.remaining)
		summary.rawSchema = f.captureRawJSONSchema(n)
		return &schemaExpr{kind: schemaExprLiteral, summary: summary}
	}

	var parts []schemaObjectPart
	hasImport := false
	for item := range children(n) {
		if f.remaining < 0 {
			return nil
		}
		if item.Kind() == "spread_element" {
			sp := f.buildSchemaExpr(first(item), trail, depth+1, false)
			switch {
			case sp != nil && sp.hasImport():
				hasImport = true
				parts = append(parts, schemaObjectPart{spread: sp})
			case sp != nil && sp.summary.kind == schemaRawShape:
				parts = append(parts, schemaObjectPart{spread: sp})
			default:
				parts = append(parts, schemaObjectPart{opaqueSpread: true})
			}
			continue
		}
		key, val := item, item
		if item.Kind() == "method_definition" {
			key = item.ChildByFieldName("name")
			if hasToken(item, "get") || hasToken(item, "set") {
				val = item.ChildByFieldName("body")
			}
		} else if item.Kind() == "pair" {
			key, val = item.ChildByFieldName("key"), item.ChildByFieldName("value")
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
			parts = append(parts, schemaObjectPart{opaqueSpread: true})
			continue
		}
		call := f.parameterCall(val)
		if call.typ != "" {
			p, descExpr := f.paramFromZodCall(name, call)
			f.remaining -= 48 + len(name)
			parts = append(parts, schemaObjectPart{name: name, param: &p, descExpr: descExpr})
		} else if fr := f.fieldImportRef(val); fr != nil {
			hasImport = true
			f.remaining -= 48 + len(name)
			parts = append(parts, schemaObjectPart{name: name, fieldRef: fr})
		} else {
			parts = append(parts, schemaObjectPart{name: name, opaqueField: true})
		}
	}
	if hasImport {
		return &schemaExpr{kind: schemaExprObject, parts: parts}
	}
	summary, ok := foldSchemaObjectParts(parts, nil, &f.remaining)
	if !ok {
		return nil
	}
	if forExport && len(summary.params) == 0 && !summary.complete {
		return nil
	}
	return &schemaExpr{kind: schemaExprLiteral, summary: summary}
}

func foldSchemaObjectParts(parts []schemaObjectPart, resolvePart func(schemaObjectPart) (schemaSummary, bool), remaining *int) (schemaSummary, bool) {
	paramsMap := make(map[string]model.Parameter)
	var descExprs map[string]*constExpr
	complete := true
	for _, part := range parts {
		if *remaining < 0 {
			return schemaSummary{}, false
		}
		switch {
		case part.opaqueSpread:
			clear(paramsMap)
			clear(descExprs)
			complete = false
		case part.spread != nil:
			var sp schemaSummary
			var ok bool
			if part.spread.kind == schemaExprLiteral {
				sp, ok = part.spread.summary, true
			} else if resolvePart != nil {
				sp, ok = resolvePart(part)
			}
			if ok && sp.kind == schemaRawShape {
				if !sp.complete {
					clear(paramsMap)
					clear(descExprs)
					complete = false
				}
				for _, p := range sp.params {
					paramsMap[p.Name] = p
					if expr := sp.paramDescExprs[p.Name]; expr != nil {
						if descExprs == nil {
							descExprs = make(map[string]*constExpr)
						}
						descExprs[p.Name] = expr
					} else {
						delete(descExprs, p.Name)
					}
				}
			} else {
				clear(paramsMap)
				clear(descExprs)
				complete = false
			}
		case part.opaqueField:
			delete(paramsMap, part.name)
			delete(descExprs, part.name)
			complete = false
		case part.param != nil:
			paramsMap[part.name] = *part.param
			if part.descExpr != nil {
				if descExprs == nil {
					descExprs = make(map[string]*constExpr)
				}
				descExprs[part.name] = part.descExpr
			} else {
				delete(descExprs, part.name)
			}
		case part.fieldRef != nil:
			if resolvePart == nil {
				delete(paramsMap, part.name)
				delete(descExprs, part.name)
				complete = false
				continue
			}
			resolved, ok := resolvePart(part)
			if !ok {
				delete(paramsMap, part.name)
				delete(descExprs, part.name)
				complete = false
				continue
			}
			var p model.Parameter
			switch resolved.kind {
			case schemaZodField:
				if len(resolved.params) != 1 {
					delete(paramsMap, part.name)
					delete(descExprs, part.name)
					complete = false
					continue
				}
				p = resolved.params[0]
				p.Name = part.name
				if !part.fieldRef.hasDescOverride {
					if expr := resolved.paramDescExprs[""]; expr != nil {
						if descExprs == nil {
							descExprs = make(map[string]*constExpr)
						}
						descExprs[part.name] = expr
					}
				}
			case schemaZodObject:
				p = model.Parameter{Name: part.name, DeclaredType: "object", DescriptionResolved: true}
			default:
				delete(paramsMap, part.name)
				delete(descExprs, part.name)
				complete = false
				continue
			}
			if part.fieldRef.transformed {
				p.TypeUncertain = true
			}
			if part.fieldRef.hasDescOverride {
				delete(descExprs, part.name)
				if part.fieldRef.descUnresolved {
					p.Description = nil
					p.DescriptionResolved = false
				} else {
					p.Description = part.fieldRef.descOverride
					p.DescriptionResolved = true
				}
			}
			paramsMap[part.name] = p
		}
	}
	return finalizeSchemaSummary(schemaRawShape, paramsMap, descExprs, complete, remaining), true
}

func finalizeSchemaSummary(kind schemaKind, paramsMap map[string]model.Parameter, descExprs map[string]*constExpr, complete bool, remaining *int) schemaSummary {
	summary := schemaSummary{
		kind:           kind,
		paramDescExprs: descExprs,
		complete:       complete,
		zodObject:      kind == schemaZodObject,
	}
	if len(paramsMap) == 0 {
		return summary
	}
	names := slices.Sorted(maps.Keys(paramsMap))
	summary.params = make([]model.Parameter, 0, len(names))
	for _, name := range names {
		p := paramsMap[name]
		summary.params = append(summary.params, p)
		byteCost := 48 + len(p.Name) + len(p.DeclaredType)
		if p.Description != nil {
			byteCost += len(*p.Description)
		}
		if !p.DescriptionResolved && p.Name != "" {
			field := "param:" + p.Name + ".description"
			summary.unresolvedDescriptions = append(summary.unresolvedDescriptions, field)
			byteCost += len(field)
		}
		summary.metadataBytes += byteCost
		*remaining -= 16 + len(p.Name)
	}
	return summary
}

func cloneSchemaSummary(s schemaSummary) schemaSummary {
	out := s
	out.params = slices.Clone(s.params)
	out.paramDescExprs = maps.Clone(s.paramDescExprs)
	out.unresolvedDescriptions = slices.Clone(s.unresolvedDescriptions)
	out.rawSchema = slices.Clone(s.rawSchema)
	return out
}

func overlaySchemaSummary(base, other schemaSummary) schemaSummary {
	paramsMap := make(map[string]model.Parameter, len(base.params)+len(other.params))
	var descExprs map[string]*constExpr
	if other.complete {
		for _, p := range base.params {
			paramsMap[p.Name] = p
			if expr := base.paramDescExprs[p.Name]; expr != nil {
				if descExprs == nil {
					descExprs = make(map[string]*constExpr)
				}
				descExprs[p.Name] = expr
			}
		}
	}
	for _, p := range other.params {
		paramsMap[p.Name] = p
		if expr := other.paramDescExprs[p.Name]; expr != nil {
			if descExprs == nil {
				descExprs = make(map[string]*constExpr)
			}
			descExprs[p.Name] = expr
		} else {
			delete(descExprs, p.Name)
		}
	}
	complete := base.complete && other.complete
	dummy := 1 << 20
	return finalizeSchemaSummary(schemaZodObject, paramsMap, descExprs, complete, &dummy)
}

func (f *sourceFile) materializeSchemaExports() {
	for _, name := range slices.Sorted(maps.Keys(f.exportSchemaCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.exportSchemaCandidates[name]
		if cand.node != nil && f.mutated[cand.node.Id()] {
			continue
		}
		var expr *schemaExpr
		if cand.node != nil {
			expr = f.buildSchemaExpr(cand.node, constTrail{}, 0, true)
		} else if cand.imported.file != "" && !f.mutatedImports[cand.imported] {
			expr = &schemaExpr{kind: schemaExprImport, ref: cand.imported}
		}
		if expr == nil {
			continue
		}
		f.remaining -= 64 + len(name)
		if f.remaining < 0 {
			return
		}
		f.schemaExports[name] = expr
	}
}

func (m *moduleSummary) resolveSchemaRef(index moduleIndex, ref importRef, stack []importRef, depth int) (schemaSummary, bool) {
	m.remaining -= 16
	if m.remaining < 0 || depth > 32 {
		return schemaSummary{}, false
	}
	mod := index[ref.file]
	if mod == nil || len(stack) >= 5 {
		return schemaSummary{}, false
	}
	for _, seen := range stack {
		if seen == ref {
			return schemaSummary{}, false
		}
	}
	stack = append(stack, ref)
	if target, ok := mod.schemaExports[ref.name]; ok {
		return m.evalSchema(index, target, stack, depth+1)
	}
	if fs, ok := mod.fieldSchemaExports[ref.name]; ok {
		if fs.imported.file != "" {
			return m.resolveSchemaRef(index, fs.imported, stack, depth+1)
		}
		m.remaining -= fs.metadataBytes
		if m.remaining < 0 {
			return schemaSummary{}, false
		}
		return fieldSchemaToSummary(fs), true
	}
	if ref.name == "default" || ref.name == "" {
		return schemaSummary{}, false
	}
	var found schemaSummary
	foundOK := false
	for _, file := range mod.stars {
		s, ok := m.resolveSchemaRef(index, importRef{file: file, name: ref.name}, stack, depth+1)
		if m.remaining < 0 {
			return schemaSummary{}, false
		}
		if ok {
			if foundOK {
				return schemaSummary{}, false
			}
			found, foundOK = s, true
		}
	}
	return found, foundOK
}

func fieldSchemaToSummary(fs fieldSchemaSummary) schemaSummary {
	p := model.Parameter{
		DeclaredType:        fs.declaredType,
		TypeUncertain:       fs.typeUncertain,
		Description:         cloneStringPtr(fs.description),
		DescriptionResolved: fs.descriptionResolved,
	}
	var descExprs map[string]*constExpr
	if fs.descExpr != nil {
		descExprs = map[string]*constExpr{"": fs.descExpr}
	}
	return schemaSummary{
		kind:           schemaZodField,
		params:         []model.Parameter{p},
		paramDescExprs: descExprs,
		complete:       true,
		metadataBytes:  fs.metadataBytes,
	}
}

func resolveSchemaWrapperExport(index moduleIndex, ref importRef, stack []importRef, depth int, budget *int) bool {
	matched, result := resolveSchemaWrapperExportMatch(index, ref, stack, depth, budget)
	return matched && result
}

func resolveSchemaWrapperExportMatch(index moduleIndex, ref importRef, stack []importRef, depth int, budget *int) (bool, bool) {
	if depth > maxPropDepth || ref.file == "" || ref.name == "" || ref.name == "*" || budget == nil {
		return false, false
	}
	*budget -= 16
	if *budget < 0 {
		return false, false
	}
	mod := index[ref.file]
	if mod == nil || slices.Contains(stack, ref) {
		return false, false
	}
	next := make([]importRef, len(stack)+1)
	copy(next, stack)
	next[len(stack)] = ref
	matched := false
	result := false
	if res, ok := mod.schemaWrapperExports[ref.name]; ok {
		matched, result = true, res
	}
	if imp, ok := mod.schemaWrapperImports[ref.name]; ok {
		if matched {
			return false, false
		}
		return resolveSchemaWrapperExportMatch(index, imp, next, depth+1, budget)
	}
	if matched {
		return true, result
	}
	if ref.name == "default" || ref.name == "" {
		return false, false
	}
	foundMatched := false
	foundResult := false
	for _, file := range mod.stars {
		m, r := resolveSchemaWrapperExportMatch(index, importRef{file: file, name: ref.name}, next, depth+1, budget)
		if *budget < 0 {
			return false, false
		}
		if m {
			if foundMatched {
				return false, false
			}
			foundMatched, foundResult = true, r
		}
	}
	return foundMatched, foundResult
}

func (m *moduleSummary) evalSchema(index moduleIndex, expr *schemaExpr, stack []importRef, depth int) (schemaSummary, bool) {
	m.remaining -= 16
	if m.remaining < 0 || depth > 32 || expr == nil {
		return schemaSummary{}, false
	}
	switch expr.kind {
	case schemaExprLiteral:
		return expr.summary, true
	case schemaExprImport:
		return m.resolveSchemaRef(index, expr.ref, stack, depth+1)
	case schemaExprShape:
		base, ok := m.evalSchema(index, expr.base, stack, depth+1)
		if !ok || base.kind != schemaZodObject {
			return schemaSummary{}, false
		}
		out := cloneSchemaSummary(base)
		out.kind = schemaRawShape
		out.zodObject = false
		return out, true
	case schemaExprToJSON:
		base, ok := m.evalSchema(index, expr.base, stack, depth+1)
		if !ok || base.kind != schemaZodObject {
			return schemaSummary{}, false
		}
		out := cloneSchemaSummary(base)
		out.kind = schemaJSONSchema
		out.zodObject = false
		return out, true
	case schemaExprFromJSON:
		base, ok := m.evalSchema(index, expr.base, stack, depth+1)
		if !ok || base.kind != schemaJSONSchema {
			return schemaSummary{}, false
		}
		return base, true
	case schemaExprZodModifier:
		base, ok := m.evalSchema(index, expr.base, stack, depth+1)
		if !ok || base.kind != schemaZodObject {
			return schemaSummary{}, false
		}
		return base, true
	case schemaExprZodObj:
		base, ok := m.evalSchema(index, expr.base, stack, depth+1)
		if !ok || base.kind != schemaRawShape {
			return schemaSummary{}, false
		}
		out := cloneSchemaSummary(base)
		out.kind = schemaZodObject
		out.zodObject = true
		return out, true
	case schemaExprExtend, schemaExprMerge:
		base, ok := m.evalSchema(index, expr.base, stack, depth+1)
		if !ok || base.kind != schemaZodObject {
			return schemaSummary{}, false
		}
		var other schemaSummary
		if expr.arg != nil {
			if argSummary, argOK := m.evalSchema(index, expr.arg, stack, depth+1); argOK &&
				(argSummary.kind == schemaZodObject) == (expr.kind == schemaExprMerge) &&
				(argSummary.kind == schemaRawShape || argSummary.kind == schemaZodObject) {
				other = argSummary
			}
		}
		out := overlaySchemaSummary(base, other)
		m.remaining -= out.metadataBytes
		return out, m.remaining >= 0
	case schemaExprFilter, schemaExprPipe:
		base, ok := m.evalSchema(index, expr.base, stack, depth+1)
		if !ok || (base.kind != schemaZodObject && (expr.kind != schemaExprPipe || base.kind != schemaZodField)) {
			return schemaSummary{}, false
		}
		return applySchemaCombinator(base, expr, &m.remaining), m.remaining >= 0
	case schemaExprObject:
		return foldSchemaObjectParts(expr.parts, func(part schemaObjectPart) (schemaSummary, bool) {
			if part.spread != nil {
				return m.evalSchema(index, part.spread, stack, depth+1)
			}
			if part.fieldRef != nil {
				return m.resolveSchemaRef(index, part.fieldRef.ref, stack, depth+1)
			}
			return schemaSummary{}, false
		}, &m.remaining)
	case schemaExprPreprocess:
		base, ok := m.evalSchema(index, expr.base, stack, depth+1)
		if !ok {
			return schemaSummary{}, false
		}
		out := cloneSchemaSummary(base)
		for i := range out.params {
			out.params[i].TypeUncertain = true
		}
		return out, true
	case schemaExprWrapperCall:
		if !resolveSchemaWrapperExport(index, expr.ref, nil, 0, &m.remaining) {
			return schemaSummary{}, false
		}
		base, ok := m.evalSchema(index, expr.base, stack, depth+1)
		if !ok || (base.kind != schemaZodField && !isValidToolSchemaKind(base.kind)) {
			return schemaSummary{}, false
		}
		return base, true
	default:
		return schemaSummary{}, false
	}
}

func isValidToolSchemaKind(k schemaKind) bool {
	return k == schemaRawShape || k == schemaZodObject || k == schemaJSONSchema
}

func (m *moduleSummary) applySchemaSummary(index moduleIndex, tool *model.ToolFact, summary schemaSummary) {
	m.remaining -= summary.metadataBytes
	if m.remaining < 0 {
		return
	}
	if len(tool.RawInputSchema) == 0 && len(summary.rawSchema) > 0 {
		tool.RawInputSchema = slices.Clone(summary.rawSchema)
	}
	for _, p := range summary.params {
		m.remaining -= 48 + len(p.Name)
		if m.remaining < 0 {
			return
		}
		if !p.DescriptionResolved && index != nil {
			if expr := summary.paramDescExprs[p.Name]; expr != nil {
				if s := m.evalConstString(index, expr); s != nil {
					p.Description = s
					p.DescriptionResolved = true
				}
			}
		}
		tool.Parameters = append(tool.Parameters, p)
		if !p.DescriptionResolved {
			field := "param:" + p.Name + ".description"
			m.remaining -= 64 + len(tool.ToolID) + len(field)
			m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: tool.ToolID, Field: field})
		}
	}
	if !summary.complete {
		tool.ParametersIncomplete = true
		m.remaining -= 64 + len(tool.DeclarationLocation.Path)
		m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
			Path:   tool.DeclarationLocation.Path,
			Line:   tool.DeclarationLocation.StartLine,
			Reason: "unresolved_input_schema",
		})
	}
}

func (m *moduleSummary) ambiguousTool(tool *model.ToolFact, mayDescribe bool) {
	line := tool.DeclarationLocation.StartLine
	path := tool.DeclarationLocation.Path
	m.remaining -= 128 + 2*len(path)
	m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations,
		model.UnresolvedRegistration{Path: path, Line: line, Reason: "ambiguous_overload"},
		model.UnresolvedRegistration{Path: path, Line: line, Reason: "unresolved_input_schema"},
	)
	tool.ParametersIncomplete = true
	tool.AnnotationTitleOpaque = true
	for _, field := range []string{"annotation:title", "annotation:readOnlyHint", "annotation:destructiveHint", "annotation:openWorldHint"} {
		m.remaining -= 64 + len(tool.ToolID) + len(field)
		m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: tool.ToolID, Field: field})
	}
	if mayDescribe {
		tool.DeclaredDescription = nil
		tool.DescriptionResolved = false
		m.remaining -= 64 + len(tool.ToolID) + len("description")
		m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: tool.ToolID, Field: "description"})
	}
}

func (m *moduleSummary) resolvePendingSchema(index moduleIndex, tool *model.ToolFact, p pendingSchema) {
	var summary schemaSummary
	var ok bool
	if p.expr != nil {
		summary, ok = m.evalSchema(index, p.expr, nil, 0)
	}
	valid := ok && isValidToolSchemaKind(summary.kind)
	if valid && p.mode != pendingDirect && summary.kind == schemaRawShape && len(summary.params) == 0 && !summary.complete {
		valid = false
	}
	if valid {
		m.applySchemaSummary(index, tool, summary)
		if p.mode == pendingOverloadTwo && p.annotations != nil {
			m.applyAnnotationSummary(index, tool, p.annotations)
		}
		return
	}
	if p.descExpr != nil {
		if desc := m.evalConstString(index, p.descExpr); desc != nil {
			tool.DeclaredDescription = desc
			tool.DescriptionResolved = true
			if p.mode == pendingOverloadTwo {
				if p.secondExpr != nil {
					secSummary, secOK := m.evalSchema(index, p.secondExpr, nil, 0)
					if secOK && isValidToolSchemaKind(secSummary.kind) {
						m.applySchemaSummary(index, tool, secSummary)
						return
					}
				}
				tool.ParametersIncomplete = true
				m.remaining -= 64 + len(tool.DeclarationLocation.Path)
				m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
					Path:   tool.DeclarationLocation.Path,
					Line:   tool.DeclarationLocation.StartLine,
					Reason: "unresolved_input_schema",
				})
			}
			return
		}
	}
	switch p.mode {
	case pendingDirect:
		tool.ParametersIncomplete = true
		m.remaining -= 64 + len(tool.DeclarationLocation.Path)
		m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
			Path:   tool.DeclarationLocation.Path,
			Line:   tool.DeclarationLocation.StartLine,
			Reason: "unresolved_input_schema",
		})
	case pendingOverloadOne:
		m.ambiguousTool(tool, p.mayDescribe)
	case pendingOverloadTwo:
		m.ambiguousTool(tool, true)
	}
}

func (f *sourceFile) summarizeAnnotations(n *sitter.Node) *annotationSummary {
	summary := &annotationSummary{}
	if n == nil {
		return summary
	}
	if ref, found, invalid := f.annotationImportRef(n); found {
		if !invalid {
			summary.ref = ref
			return summary
		}
		n = nil
	} else {
		n = f.constantValue(n)
	}
	obj := f.object(n)
	title := f.constString(obj.values["title"])
	if title == nil && (!obj.complete || obj.values["title"] != nil) {
		if obj.values["title"] != nil {
			if expr := f.buildConstExpr(obj.values["title"], constTrail{}, 0, false); expr != nil {
				summary.titleExpr = expr
			}
		}
		if summary.titleExpr == nil {
			summary.titleOpaque = true
			summary.unresolved = append(summary.unresolved, "annotation:title")
		}
	} else {
		summary.annotations.Title = title
	}
	for _, hint := range []struct {
		key string
		out **bool
	}{
		{"readOnlyHint", &summary.annotations.ReadOnlyHint},
		{"destructiveHint", &summary.annotations.DestructiveHint},
		{"openWorldHint", &summary.annotations.OpenWorldHint},
		{"idempotentHint", &summary.annotations.IdempotentHint},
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
			summary.unresolved = append(summary.unresolved, "annotation:"+hint.key)
		}
	}
	return summary
}
