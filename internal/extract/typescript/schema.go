package typescript

import (
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

// zodCall peels only the supported modifiers. The outermost describe wins.
type zodCallInfo struct {
	method string
	typ    string
}

type zodCall struct {
	typ         string
	args        *sitter.Node
	receiver    *sitter.Node
	trail       constTrail
	description *sitter.Node
	transformed bool
}

func isZodCoercedScalar(method string) bool {
	switch method {
	case "string", "number", "boolean", "bigint", "date":
		return true
	default:
		return false
	}
}

func zodStringFormatType(method string) (string, bool) {
	switch method {
	case "email", "url", "uuid", "guid", "uuidv4", "uuidv6", "uuidv7", "nanoid", "cuid", "cuid2",
		"ulid", "emoji", "ip", "cidr", "ipv4", "ipv6", "cidrv4", "cidrv6", "base64", "base64url",
		"jwt", "xid", "ksuid", "e164", "httpUrl":
		return "string", true
	default:
		return "", false
	}
}

func zodTopLevelType(method string) string {
	if typ, ok := zodStringFormatType(method); ok {
		return typ
	}
	return method
}

func isZodISOMethod(method string) bool {
	switch method {
	case "datetime", "date", "time", "duration":
		return true
	default:
		return false
	}
}

func isZodNamedConstructor(name string) bool {
	if _, ok := zodStringFormatType(name); ok {
		return true
	}
	switch name {
	case "string", "number", "boolean", "bigint", "date", "object", "array", "record", "tuple",
		"enum", "nativeEnum", "literal", "union", "discriminatedUnion", "intersection", "map", "set",
		"custom", "lazy", "promise":
		return true
	default:
		return false
	}
}

func (f *sourceFile) zodCall(n *sitter.Node, trail constTrail) zodCall {
	var call zodCall
	for depth := 0; depth < maxDepth; depth++ {
		n, trail = f.resolveConst(n, trail)
		if kind(n) != "call_expression" {
			break
		}
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if info, ok := f.zodCalls[n.Id()]; ok {
			call.trail = trail
			call.typ, call.args = info.typ, n.ChildByFieldName("arguments")
			return call
		}
		if kind(fn) != "member_expression" {
			break
		}
		obj := fn.ChildByFieldName("object")
		method := f.text(fn.ChildByFieldName("property"))
		switch method {
		case "merge", "extend":
			call.typ, call.receiver, call.args, call.trail = method, obj, n.ChildByFieldName("arguments"), trail
			return call
		case "describe":
			if call.description == nil {
				call.description = first(n.ChildByFieldName("arguments"))
				if call.description == nil {
					// A missing argument cannot establish a description.
					call.description = n
				}
			}
		case "meta":
			if call.description == nil {
				metadata := f.object(first(n.ChildByFieldName("arguments")))
				call.description = metadata.values["description"]
				if !metadata.complete && call.description == nil {
					call.description = n
				}
			}
		case "transform", "pipe":
			call.transformed = true
		case "optional", "nullable", "nullish", "default", "catch", "readonly", "brand", "refine", "superRefine",
			"min", "max", "length", "regex", "trim", "toLowerCase", "toUpperCase", "nonempty",
			"email", "url", "uuid", "cuid", "cuid2", "ulid", "emoji", "ip", "cidr", "datetime", "date", "time", "duration", "base64",
			"startsWith", "endsWith", "includes",
			"int", "positive", "nonnegative", "negative", "nonpositive", "multipleOf", "finite", "safe", "gt", "gte", "lt", "lte",
			"strict", "passthrough", "strip", "partial", "required", "deepPartial", "catchall":
		default:
			return zodCall{}
		}
		n = obj
	}
	return zodCall{}
}

// A raw field map may be spread or passed to extend. Merge takes a Zod
// object schema. Keep the two forms distinct so opaque calls stay opaque.
func (f *sourceFile) shape(n *sitter.Node, trail constTrail, depth int) (fields, bool) {
	if depth > maxConstDepth || f.remaining < 0 {
		return fields{}, false
	}
	n, trail = f.resolveConst(n, trail)
	if kind(n) == "object" {
		obj := f.objectWithSpreads(n, func(operand *sitter.Node) fields {
			part, schema := f.shape(operand, trail, depth+1)
			if schema {
				return fields{}
			}
			return part
		})
		return obj, false
	}
	call := f.zodCall(n, trail)
	switch call.typ {
	case "object":
		arg, next := f.resolveConst(first(call.args), call.trail)
		if kind(arg) != "object" {
			return fields{}, true
		}
		shape, _ := f.shape(arg, next, depth)
		return shape, true
	case "merge", "extend":
		base, schema := f.shape(call.receiver, call.trail, depth+1)
		if !schema || base.values == nil {
			return fields{}, false
		}
		part, otherSchema := f.shape(onlyArgument(call.args), call.trail, depth+1)
		if otherSchema != (call.typ == "merge") {
			part = fields{}
		}
		base.overlay(part)
		return base, true
	default:
		return fields{}, false
	}
}

func (f *sourceFile) parameterCall(spec *sitter.Node) zodCall {
	call := f.zodCall(spec, constTrail{})
	if call.receiver != nil {
		shape, schema := f.shape(spec, constTrail{}, 0)
		if !schema || !shape.complete {
			return zodCall{}
		}
		call.typ = "object"
	}
	return call
}

func (f *sourceFile) schema(tool *model.ToolFact, n *sitter.Node) {
	if len(tool.RawInputSchema) == 0 {
		tool.RawInputSchema = f.captureRawJSONSchema(n)
	}
	expr := f.buildSchemaExpr(n, constTrail{}, 0, false)
	if expr != nil && expr.hasImport() {
		f.pendingSchemas[len(f.result.Tools)] = pendingSchema{expr: expr, mode: pendingDirect}
		return
	}
	if expr != nil && isValidToolSchemaKind(expr.summary.kind) {
		f.applySchemaSummary(nil, tool, expr.summary)
		return
	}
	tool.ParametersIncomplete = true
	f.gap(tool, "unresolved_input_schema")
}

func (f *sourceFile) schemaFields(tool *model.ToolFact, obj fields, zodObject bool) {
	complete := obj.complete
	props := obj
	jsonSchema := !zodObject && (kind(unwrapExpr(obj.values["properties"])) == "object" || kind(unwrapExpr(obj.values["type"])) == "string")
	if jsonSchema {
		if propNode := obj.values["properties"]; propNode != nil {
			props = f.object(propNode)
		} else {
			props = fields{complete: true}
		}
		complete = complete && props.complete && obj.values["$ref"] == nil && obj.values["oneOf"] == nil && obj.values["anyOf"] == nil && obj.values["allOf"] == nil
	}
	for _, name := range slices.Sorted(maps.Keys(props.values)) {
		if f.remaining < 0 {
			return
		}
		spec := props.values[name]
		p := model.Parameter{Name: name}
		var desc *sitter.Node
		opaque := false
		if jsonSchema {
			attrs := f.object(spec)
			desc, opaque = attrs.values["description"], !attrs.complete || attrs.values["$ref"] != nil
			if typ := f.literal(attrs.values["type"]); typ != nil {
				p.DeclaredType = *typ
			}
		} else {
			call := f.parameterCall(spec)
			if call.typ == "" {
				complete = false
				continue
			}
			p.DeclaredType, desc = call.typ, call.description
			p.TypeUncertain = call.transformed
		}
		f.remaining -= 48 + len(name)
		p.Description, p.DescriptionResolved = f.description(tool, "param:"+name+".description", desc, opaque)
		tool.Parameters = append(tool.Parameters, p)
	}
	if !complete {
		tool.ParametersIncomplete = true
		f.gap(tool, "unresolved_input_schema")
	}
}

func (f *sourceFile) ambiguous(tool *model.ToolFact, mayDescribe bool) {
	f.gap(tool, "ambiguous_overload")
	tool.ParametersIncomplete = true
	f.gap(tool, "unresolved_input_schema")
	f.annotations(tool, nil, true)
	if mayDescribe {
		tool.DeclaredDescription, tool.DescriptionResolved = f.description(tool, "description", nil, true)
	}
}

// A single object can represent either a parameter shape or annotations.
// Check the values first: a Zod parameter may itself be named readOnlyHint.
func (f *sourceFile) overload(tool *model.ToolFact, args []*sitter.Node) {
	firstKind := ""
	var firstLit *string
	if len(args) > 0 {
		firstKind = kind(f.constantValue(args[0]))
		firstLit = f.constString(args[0])
	}
	hasDescription := len(args) > 0 && (len(args) == 3 || firstKind == "string" || firstKind == "template_string" || firstLit != nil)
	if hasDescription {
		tool.DeclaredDescription, tool.DescriptionResolved = f.description(tool, "description", args[0], false)
		args = args[1:]
	}
	switch len(args) {
	case 0:
		// The SDK explicitly declares this overload as a zero-argument tool.
	case 2:
		// Without a known first object the leading argument could instead
		// be a dynamic description followed by a schema or annotations.
		expr := f.buildSchemaExpr(args[0], constTrail{}, 0, false)
		var descExpr *constExpr
		if !hasDescription {
			if ce := f.buildConstExpr(args[0], constTrail{}, 0, false); ce != nil && (ce.kind == constExprImport || ce.kind == constExprMember || ce.kind == constExprTemplate) {
				descExpr = ce
			}
		}
		if (expr != nil && expr.hasImport()) || descExpr != nil {
			if hasDescription {
				f.annotations(tool, args[1], false)
				f.pendingSchemas[len(f.result.Tools)] = pendingSchema{expr: expr, mode: pendingDirect}
			} else {
				f.pendingSchemas[len(f.result.Tools)] = pendingSchema{
					expr:        expr,
					descExpr:    descExpr,
					secondExpr:  f.buildSchemaExpr(args[1], constTrail{}, 0, false),
					mode:        pendingOverloadTwo,
					annotations: f.summarizeAnnotations(args[1]),
				}
			}
			return
		}
		if expr != nil && isValidToolSchemaKind(expr.summary.kind) {
			f.applySchemaSummary(nil, tool, expr.summary)
			f.annotations(tool, args[1], false)
			return
		}
		if !hasDescription {
			f.ambiguous(tool, true)
			return
		}
		tool.ParametersIncomplete = true
		f.gap(tool, "unresolved_input_schema")
		f.annotations(tool, args[1], false)
	case 1:
		n := args[0]
		expr := f.buildSchemaExpr(n, constTrail{}, 0, false)
		var descExpr *constExpr
		if !hasDescription {
			if ce := f.buildConstExpr(n, constTrail{}, 0, false); ce != nil && (ce.kind == constExprImport || ce.kind == constExprMember || ce.kind == constExprTemplate) {
				descExpr = ce
			}
		}
		if (expr != nil && expr.hasImport()) || descExpr != nil {
			f.pendingSchemas[len(f.result.Tools)] = pendingSchema{
				expr:        expr,
				descExpr:    descExpr,
				mode:        pendingOverloadOne,
				mayDescribe: !hasDescription && kind(unwrapExpr(n)) != "object",
			}
			return
		}
		if expr != nil && (expr.summary.kind == schemaZodObject || expr.summary.kind == schemaJSONSchema ||
			(expr.summary.kind == schemaRawShape && kind(unwrapExpr(f.constantValue(n))) != "object")) {
			f.applySchemaSummary(nil, tool, expr.summary)
			return
		}
		obj, schema := f.shape(n, constTrail{}, 0)
		if schema || kind(unwrapExpr(obj.values["properties"])) == "object" {
			f.schemaFields(tool, obj, schema)
			return
		}
		hasSchema, hasHints, literalHint := false, false, false
		onlyHints := obj.complete
		// Dynamic hint values alone can also be Zod parameter expressions.
		for key, value := range obj.values {
			if f.parameterCall(value).typ != "" {
				hasSchema = true
			} else {
				switch key {
				case "readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint", "title":
					hasHints = true
					switch kind(unwrapExpr(value)) {
					case "false", "true", "string", "template_string":
						literalHint = true
					}
				default:
					onlyHints = false
				}
			}
		}
		switch {
		case hasSchema && !hasHints:
			f.schemaFields(tool, obj, schema)
		case literalHint && hasHints && !hasSchema && onlyHints:
			f.annotations(tool, n, false)
		case obj.complete && len(obj.values) == 0:
			// Either interpretation declares no parameters and no hints.
		case hasDescription && kind(unwrapExpr(f.constantValue(n))) == "object":
			// A described object literal is an input shape even when its fields
			// use custom helpers the extractor cannot resolve.
			tool.ParametersIncomplete = true
			f.gap(tool, "unresolved_input_schema")
		default:
			f.ambiguous(tool, !hasDescription && kind(unwrapExpr(n)) != "object")
		}
	default:
		f.ambiguous(tool, !hasDescription)
	}
}
