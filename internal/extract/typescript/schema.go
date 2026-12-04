package typescript

import (
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

// zodCall peels only the supported modifiers. The outermost describe wins.
type zodCall struct {
	typ         string
	args        *sitter.Node
	description *sitter.Node
}

func (f *sourceFile) zodCall(n *sitter.Node, env *scope) zodCall {
	var call zodCall
	for depth := 0; depth < maxDepth; depth++ {
		n = unwrapExpr(n)
		if kind(n) != "call_expression" {
			break
		}
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) != "member_expression" {
			break
		}
		obj := fn.ChildByFieldName("object")
		method := f.text(fn.ChildByFieldName("property"))
		if f.reference(obj, env).role == zod {
			call.typ, call.args = method, n.ChildByFieldName("arguments")
			return call
		}
		switch method {
		case "describe":
			if call.description == nil {
				call.description = first(n.ChildByFieldName("arguments"))
				if call.description == nil {
					// A missing argument cannot establish a description.
					call.description = n
				}
			}
		case "optional", "nullable", "nullish", "default", "catch", "readonly", "brand", "refine", "superRefine", "transform",
			"min", "max", "length", "regex", "trim", "toLowerCase", "toUpperCase", "nonempty",
			"email", "url", "uuid", "cuid", "cuid2", "ulid", "emoji", "ip", "cidr", "datetime", "date", "time", "duration", "base64",
			"startsWith", "endsWith", "includes",
			"int", "positive", "nonnegative", "negative", "nonpositive", "multipleOf", "finite", "safe", "gt", "gte", "lt", "lte",
			"strict", "passthrough", "strip":
		default:
			return zodCall{}
		}
		n = obj
	}
	return zodCall{}
}

func (f *sourceFile) schema(tool *model.ToolFact, n *sitter.Node, env *scope) {
	if call := f.zodCall(n, env); call.typ == "object" {
		n = first(call.args)
	}
	obj := f.object(n)
	complete := obj.complete
	props := obj
	jsonSchema := kind(unwrapExpr(obj.values["properties"])) == "object" || kind(unwrapExpr(obj.values["type"])) == "string"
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
			call := f.zodCall(spec, env)
			if call.typ == "" {
				complete = false
				continue
			}
			p.DeclaredType, desc = call.typ, call.description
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
func (f *sourceFile) overload(tool *model.ToolFact, args []*sitter.Node, env *scope) {
	firstKind := ""
	if len(args) > 0 {
		firstKind = kind(unwrapExpr(args[0]))
	}
	hasDescription := len(args) > 0 && (len(args) == 3 || firstKind == "string" || firstKind == "template_string")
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
		if kind(unwrapExpr(args[0])) != "object" && f.zodCall(args[0], env).typ != "object" && !hasDescription {
			f.ambiguous(tool, true)
			return
		}
		f.schema(tool, args[0], env)
		f.annotations(tool, args[1], false)
	case 1:
		n := args[0]
		obj := f.object(n)
		if f.zodCall(n, env).typ == "object" || kind(unwrapExpr(obj.values["properties"])) == "object" {
			f.schema(tool, n, env)
			return
		}
		hasSchema, hasHints, literalHint := false, false, false
		// Dynamic hint values alone can also be Zod parameter expressions.
		for key, value := range obj.values {
			if f.zodCall(value, env).typ != "" {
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
					obj.complete = false
				}
			}
		}
		switch {
		case hasSchema && !hasHints:
			f.schema(tool, n, env)
		case literalHint && hasHints && !hasSchema && obj.complete:
			f.annotations(tool, n, false)
		case obj.complete && len(obj.values) == 0:
			// Either interpretation declares no parameters and no hints.
		default:
			f.ambiguous(tool, !hasDescription && kind(unwrapExpr(n)) != "object")
		}
	default:
		f.ambiguous(tool, !hasDescription)
	}
}
