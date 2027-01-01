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
	typ          string
	args         *sitter.Node
	receiver     *sitter.Node
	trail        constTrail
	description  *sitter.Node
	transformed  bool
	directScalar bool
	helper       *fieldSchemaSummary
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
	return f.zodCallDepth(n, trail, 0)
}

func (f *sourceFile) zodCallDepth(n *sitter.Node, trail constTrail, callDepth int) zodCall {
	if callDepth > maxConstDepth || f.remaining < 0 {
		return zodCall{}
	}
	var call zodCall
	for depth := 0; depth < maxDepth; depth++ {
		n, trail = f.resolveConst(n, trail)
		if kind(n) != "call_expression" {
			break
		}
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if info, ok := f.zodCalls[n.Id()]; ok {
			if info.method == "preprocess" {
				inner := f.preprocessInnerSchema(n)
				if inner == nil {
					return zodCall{}
				}
				innerCall := f.zodCallDepth(inner, trail, callDepth+1)
				if innerCall.typ == "" {
					return zodCall{}
				}
				if call.description != nil {
					innerCall.description = call.description
				}
				if call.transformed || !innerCall.directScalar {
					innerCall.transformed = true
				}
				return innerCall
			}
			call.trail = trail
			call.typ, call.args = info.typ, n.ChildByFieldName("arguments")
			call.directScalar = isDirectScalarZodType(info.typ)
			return call
		}
		if summary := f.fieldSchemaSummaryForCall(n, callDepth); summary != nil {
			call.trail = trail
			call.typ = summary.declaredType
			call.transformed = call.transformed || summary.typeUncertain
			call.helper = summary
			f.remaining -= 16 + len(summary.declaredType)
			if f.remaining < 0 {
				return zodCall{}
			}
			return call
		}
		if kind(fn) != "member_expression" {
			if arg := f.schemaWrapperCallArg(n, callDepth); arg != nil {
				innerCall := f.zodCallDepth(arg, trail, callDepth+1)
				if innerCall.typ == "" {
					return zodCall{}
				}
				if call.description != nil {
					innerCall.description = call.description
				}
				if call.transformed {
					innerCall.transformed = true
				}
				return innerCall
			}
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

func isDirectScalarZodType(typ string) bool {
	switch typ {
	case "string", "number", "boolean", "bigint", "date":
		return true
	default:
		return false
	}
}

// preprocessInnerSchema returns the schema argument of a two-argument
// z.preprocess(fn, schema) call.
func (f *sourceFile) preprocessInnerSchema(n *sitter.Node) *sitter.Node {
	if n == nil {
		return nil
	}
	args := n.ChildByFieldName("arguments")
	if kind(args) != "arguments" {
		return nil
	}
	count := 0
	var inner *sitter.Node
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			return nil
		}
		count++
		if count == 2 {
			inner = arg
		}
	}
	if count != 2 {
		return nil
	}
	return inner
}

func (f *sourceFile) fieldSchemaSummaryForCall(n *sitter.Node, callDepth int) *fieldSchemaSummary {
	if n == nil || callDepth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	target := f.callTargets[n.Id()]
	if target == nil || !isFunction(target) {
		return nil
	}
	return f.localFieldSchemaSummary(target, callDepth+1)
}

func (f *sourceFile) schemaWrapperCallArg(n *sitter.Node, callDepth int) *sitter.Node {
	if n == nil || callDepth > maxConstDepth {
		return nil
	}
	arg := onlyArgument(n.ChildByFieldName("arguments"))
	if arg == nil || kind(arg) == "spread_element" {
		return nil
	}
	target := f.callTargets[n.Id()]
	if target == nil || !isFunction(target) || !f.isSchemaPreservingWrapper(target) {
		return nil
	}
	return arg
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
	return f.parameterCallDepth(spec, 0)
}

func (f *sourceFile) parameterCallDepth(spec *sitter.Node, depth int) zodCall {
	call := f.zodCallDepth(spec, constTrail{}, depth)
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
			p.DeclaredType = call.typ
			p.TypeUncertain = call.transformed
			if call.description == nil && call.helper != nil {
				if call.helper.descriptionResolved {
					p.Description = cloneStringPtr(call.helper.description)
					p.DescriptionResolved = true
				} else {
					p.DescriptionResolved = false
					field := "param:" + name + ".description"
					if call.helper.descExpr != nil {
						f.remaining -= 48
						f.pendingDescs = append(f.pendingDescs, pendingDesc{toolIdx: len(f.result.Tools), field: field, expr: call.helper.descExpr})
					} else {
						f.remaining -= 64 + len(tool.ToolID) + len(field)
						f.result.UnresolvedDescriptions = append(f.result.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: tool.ToolID, Field: field})
					}
				}
			} else {
				desc = call.description
				p.Description, p.DescriptionResolved = f.description(tool, "param:"+name+".description", desc, opaque)
			}
		}
		f.remaining -= 48 + len(name)
		if jsonSchema {
			p.Description, p.DescriptionResolved = f.description(tool, "param:"+name+".description", desc, opaque)
		}
		tool.Parameters = append(tool.Parameters, p)
	}
	if !complete {
		tool.ParametersIncomplete = true
		f.gap(tool, "unresolved_input_schema")
	}
}

func (f *sourceFile) singleReturnExpr(fn *sitter.Node) *sitter.Node {
	if fn == nil {
		return nil
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	if kind(body) != "statement_block" {
		return unwrapExpr(body)
	}
	var stmt *sitter.Node
	count := 0
	for child := range children(body) {
		count++
		if count > 1 {
			return nil
		}
		stmt = child
	}
	if count != 1 || kind(stmt) != "return_statement" {
		return nil
	}
	return unwrapExpr(first(stmt))
}

func hasOptionalParamToken(n *sitter.Node) bool {
	if n == nil {
		return false
	}
	for i := uint(0); i < n.ChildCount(); i++ {
		if n.Child(i).Kind() == "?" {
			return true
		}
	}
	return false
}

func (f *sourceFile) fieldSchemaFunctionParamsOK(fn *sitter.Node) bool {
	if single := fn.ChildByFieldName("parameter"); single != nil {
		return false
	}
	params := fn.ChildByFieldName("parameters")
	if params == nil {
		return true
	}
	count := 0
	for param := range children(params) {
		count++
		if count > 8 {
			return false
		}
		switch param.Kind() {
		case "optional_parameter", "assignment_pattern":
		case "required_parameter":
			if !hasOptionalParamToken(param) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (f *sourceFile) localFieldSchemaSummary(fn *sitter.Node, depth int) *fieldSchemaSummary {
	if fn == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	if summary := f.localFieldSchemas[fn.Id()]; summary != nil {
		return summary
	}
	if f.fieldSchemaBuilding[fn.Id()] {
		return nil
	}
	switch fn.Kind() {
	case "function_declaration", "function_expression", "arrow_function":
	default:
		return nil
	}
	if f.mutated[fn.Id()] || f.mutatedFns[fn.Id()] || hasToken(fn, "async") || hasToken(fn, "*") {
		return nil
	}
	if !f.fieldSchemaFunctionParamsOK(fn) {
		return nil
	}
	ret := f.singleReturnExpr(fn)
	if ret == nil {
		return nil
	}
	if f.fieldSchemaBuilding == nil {
		f.fieldSchemaBuilding = make(map[uintptr]bool)
	}
	f.fieldSchemaBuilding[fn.Id()] = true
	defer delete(f.fieldSchemaBuilding, fn.Id())
	call := f.parameterCallDepth(ret, depth)
	if call.typ == "" {
		return nil
	}
	p, descExpr := f.paramFromZodCall("", call)
	if p.DeclaredType == "" {
		return nil
	}
	summary := &fieldSchemaSummary{
		declaredType:        p.DeclaredType,
		typeUncertain:       p.TypeUncertain,
		description:         cloneStringPtr(p.Description),
		descriptionResolved: p.DescriptionResolved,
		descExpr:            descExpr,
	}
	summary.metadataBytes = 48 + len(summary.declaredType)
	if summary.description != nil {
		summary.metadataBytes += len(*summary.description)
	}
	if descExpr != nil {
		summary.metadataBytes += 16
	}
	f.remaining -= summary.metadataBytes + 32
	if f.remaining < 0 {
		return nil
	}
	if f.localFieldSchemas == nil {
		f.localFieldSchemas = make(map[uintptr]*fieldSchemaSummary)
	}
	if len(f.localFieldSchemas) >= 1024 {
		return nil
	}
	f.localFieldSchemas[fn.Id()] = summary
	return summary
}

func cloneStringPtr(s *string) *string {
	if s == nil {
		return nil
	}
	c := *s
	return &c
}

func (f *sourceFile) materializeFieldSchemaExports() {
	if len(f.exportWrapperCandidates) == 0 || f.remaining < 0 {
		return
	}
	if f.fieldSchemaExports == nil {
		f.fieldSchemaExports = make(map[string]fieldSchemaSummary)
	}
	for _, name := range slices.Sorted(maps.Keys(f.exportWrapperCandidates)) {
		if f.remaining < 0 || len(f.fieldSchemaExports) >= 256 {
			return
		}
		cand := f.exportWrapperCandidates[name]
		var summary fieldSchemaSummary
		ok := false
		switch {
		case cand.fnNode != nil:
			if s := f.localFieldSchemaSummary(cand.fnNode, 0); s != nil {
				summary, ok = *s, true
			}
		case cand.imported.file != "" && !f.isMutatedImport(cand.imported):
			summary = fieldSchemaSummary{imported: cand.imported}
			ok = true
		}
		if !ok {
			continue
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		f.fieldSchemaExports[name] = summary
	}
}

func (f *sourceFile) materializeSchemaWrapperExports() {
	if len(f.exportWrapperCandidates) == 0 || f.remaining < 0 {
		return
	}
	if f.schemaWrapperExports == nil {
		f.schemaWrapperExports = make(map[string]bool)
	}
	if f.schemaWrapperImports == nil {
		f.schemaWrapperImports = make(map[string]importRef)
	}
	for _, name := range slices.Sorted(maps.Keys(f.exportWrapperCandidates)) {
		if f.remaining < 0 || len(f.schemaWrapperExports)+len(f.schemaWrapperImports) >= 256 {
			return
		}
		cand := f.exportWrapperCandidates[name]
		switch {
		case cand.fnNode != nil:
			f.remaining -= 48 + len(name)
			if f.remaining < 0 {
				return
			}
			if f.mutated[cand.fnNode.Id()] || f.mutatedFns[cand.fnNode.Id()] {
				f.schemaWrapperExports[name] = false
				continue
			}
			f.schemaWrapperExports[name] = f.isSchemaPreservingWrapper(cand.fnNode)
		case cand.imported.file != "" && !f.isMutatedImport(cand.imported):
			f.remaining -= 48 + len(name)
			if f.remaining < 0 {
				return
			}
			f.schemaWrapperImports[name] = cand.imported
		}
	}
}

func (f *sourceFile) singleFormalParameter(fn *sitter.Node) *sitter.Node {
	if fn == nil {
		return nil
	}
	if single := fn.ChildByFieldName("parameter"); single != nil {
		return single
	}
	params := fn.ChildByFieldName("parameters")
	if params == nil {
		return nil
	}
	var only *sitter.Node
	count := 0
	for param := range children(params) {
		count++
		if count > 1 {
			return nil
		}
		only = param
	}
	if count != 1 {
		return nil
	}
	return only
}

func (f *sourceFile) typeParameterNames(fn *sitter.Node) map[string]bool {
	tps := fn.ChildByFieldName("type_parameters")
	if tps == nil {
		return nil
	}
	out := make(map[string]bool)
	for tp := range children(tps) {
		if tp.Kind() != "type_parameter" {
			continue
		}
		name := tp.ChildByFieldName("name")
		if name == nil {
			for child := range children(tp) {
				if kind(child) == "type_identifier" {
					name = child
					break
				}
			}
		}
		if kind(name) == "type_identifier" {
			out[f.text(name)] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (f *sourceFile) typeIdentifierName(n *sitter.Node) string {
	for depth := 0; n != nil && depth < 8; depth++ {
		if kind(n) == "type_annotation" {
			n = first(n)
			continue
		}
		n = unwrapTSType(n)
		if kind(n) == "type_identifier" {
			return f.text(n)
		}
		return ""
	}
	return ""
}

func (f *sourceFile) identityGenericSchemaSignature(fn *sitter.Node, param string) bool {
	names := f.typeParameterNames(fn)
	if len(names) == 0 {
		return false
	}
	formal := f.singleFormalParameter(fn)
	if formal == nil {
		return false
	}
	paramType := ""
	if kind(formal) == "required_parameter" || kind(formal) == "optional_parameter" {
		paramType = f.typeIdentifierName(formal.ChildByFieldName("type"))
	} else {
		paramType = f.typeIdentifierName(formal)
	}
	if paramType == "" || !names[paramType] {
		return false
	}
	returnType := f.typeIdentifierName(fn.ChildByFieldName("return_type"))
	return returnType != "" && returnType == paramType
}

func (f *sourceFile) isStandardSchemaMemberRef(n *sitter.Node, param string) bool {
	n = unwrapExpr(n)
	switch kind(n) {
	case "subscript_expression":
		obj := unwrapExpr(n.ChildByFieldName("object"))
		if kind(obj) != "identifier" || f.text(obj) != param {
			return false
		}
		idx := unwrapExpr(n.ChildByFieldName("index"))
		lit := f.literal(idx)
		return lit != nil && *lit == "~standard"
	case "member_expression":
		obj := unwrapExpr(n.ChildByFieldName("object"))
		if kind(obj) != "identifier" || f.text(obj) != param {
			return false
		}
		prop := n.ChildByFieldName("property")
		if kind(prop) == "property_identifier" {
			return f.text(prop) == "~standard"
		}
		if lit := f.literal(prop); lit != nil {
			return *lit == "~standard"
		}
	}
	return false
}

func (f *sourceFile) wrapsStandardSchemaValue(n *sitter.Node, param string, depth int) bool {
	if n == nil || depth > maxConstDepth {
		return false
	}
	if f.isStandardSchemaMemberRef(n, param) {
		return true
	}
	if kind(n) != "object" {
		return false
	}
	found := false
	for item := range children(n) {
		if item.Kind() == "spread_element" {
			operand := unwrapExpr(first(item))
			if !f.isStandardSchemaMemberRef(operand, param) {
				return false
			}
			found = true
			continue
		}
		if item.Kind() != "pair" {
			return false
		}
		if !f.wrapsStandardSchemaValue(unwrapExpr(item.ChildByFieldName("value")), param, depth+1) {
			return false
		}
		found = true
	}
	return found
}

func (f *sourceFile) wrapsStandardSchemaMember(fn *sitter.Node, param string) bool {
	ret := f.singleReturnExpr(fn)
	if ret == nil || kind(ret) != "object" {
		return false
	}
	found := false
	for item := range children(ret) {
		switch item.Kind() {
		case "spread_element":
			operand := unwrapExpr(first(item))
			if kind(operand) == "identifier" && f.text(operand) == param {
				found = true
				continue
			}
			if !f.wrapsStandardSchemaValue(operand, param, 0) {
				return false
			}
			found = true
		case "pair":
			key := item.ChildByFieldName("key")
			keyName := ""
			switch kind(key) {
			case "string":
				if s := f.literal(key); s != nil {
					keyName = *s
				}
			case "property_identifier":
				keyName = f.text(key)
			}
			if keyName != "~standard" {
				return false
			}
			if !f.wrapsStandardSchemaValue(unwrapExpr(item.ChildByFieldName("value")), param, 0) {
				return false
			}
			found = true
		default:
			return false
		}
	}
	return found
}

func (f *sourceFile) isSchemaPreservingWrapper(fn *sitter.Node) bool {
	if fn == nil || f.remaining < 0 || f.mutated[fn.Id()] || f.mutatedFns[fn.Id()] {
		return false
	}
	if cached, ok := f.localSchemaWrappers[fn.Id()]; ok {
		return cached
	}
	f.remaining -= 16
	result := false
	param, identity := f.identityFunctionParam(fn)
	if param != "" {
		switch {
		case identity:
			result = true
		case f.identityGenericSchemaSignature(fn, param):
			result = true
		case f.wrapsStandardSchemaMember(fn, param):
			result = true
		}
	}
	if f.localSchemaWrappers == nil {
		f.localSchemaWrappers = make(map[uintptr]bool)
	}
	if len(f.localSchemaWrappers) < 1024 {
		f.localSchemaWrappers[fn.Id()] = result
	}
	return result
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
