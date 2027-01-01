package typescript

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

const nestJSPackage = "@rekog/mcp-nest"

func isNestJSPackage(spec string) bool {
	return spec == nestJSPackage || strings.HasPrefix(spec, nestJSPackage+"/")
}

func isNestJSDecoratorName(name string) bool {
	switch name {
	case "McpController", "Tool", "Resource", "Prompt", "Payload":
		return true
	default:
		return false
	}
}

// recordNestJSImport records decorator bindings from @rekog/mcp-nest. The
// package import is the strict gate for all NestJS decorator extraction.
func (f *sourceFile) recordNestJSImport(spec string, clause *sitter.Node) {
	if !isNestJSPackage(spec) {
		return
	}
	f.nestJSImported = true
	if kind(clause) != "import_clause" {
		return
	}
	for item := range children(clause) {
		switch item.Kind() {
		case "namespace_import":
			if local := first(item); kind(local) == "identifier" {
				if f.nestJSNamespaces == nil {
					f.nestJSNamespaces = make(map[string]bool)
				}
				f.nestJSNamespaces[f.text(local)] = true
			}
		case "named_imports":
			for spec := range children(item) {
				if spec.Kind() != "import_specifier" || hasTypeModifier(spec) {
					continue
				}
				name := f.text(spec.ChildByFieldName("name"))
				if !isNestJSDecoratorName(name) {
					continue
				}
				local := spec.ChildByFieldName("alias")
				localName := name
				if local != nil {
					localName = f.text(local)
				}
				if localName == "" {
					continue
				}
				if f.nestJSSymbols == nil {
					f.nestJSSymbols = make(map[string]string)
				}
				f.nestJSSymbols[localName] = name
			}
		}
	}
}

// nestJSDecoratorName resolves a decorator node to its canonical
// @rekog/mcp-nest decorator symbol and returns its call arguments, if any.
func (f *sourceFile) nestJSDecoratorName(dec *sitter.Node) (string, *sitter.Node) {
	if kind(dec) != "decorator" {
		return "", nil
	}
	expr := unwrapExpr(first(dec))
	if expr == nil {
		return "", nil
	}
	var args *sitter.Node
	if kind(expr) == "call_expression" {
		args = expr.ChildByFieldName("arguments")
		expr = unwrapExpr(expr.ChildByFieldName("function"))
	}
	switch kind(expr) {
	case "identifier":
		if canonical, ok := f.nestJSSymbols[f.text(expr)]; ok {
			return canonical, args
		}
	case "member_expression":
		obj := unwrapExpr(expr.ChildByFieldName("object"))
		prop := f.text(expr.ChildByFieldName("property"))
		if kind(obj) == "identifier" && f.nestJSNamespaces[f.text(obj)] && isNestJSDecoratorName(prop) {
			return prop, args
		}
	}
	return "", nil
}

func (f *sourceFile) nestJSExportDecorators(clsNode *sitter.Node) []*sitter.Node {
	parent := clsNode.Parent()
	if parent == nil || parent.Kind() != "export_statement" {
		return nil
	}
	var decorators []*sitter.Node
	for child := range children(parent) {
		if child.Kind() == "decorator" {
			decorators = append(decorators, child)
		}
	}
	return decorators
}

func (f *sourceFile) nestJSClassDecorators(clsNode *sitter.Node, exportDecorators []*sitter.Node) []*sitter.Node {
	decorators := slicesCloneDecorators(exportDecorators)
	for child := range children(clsNode) {
		if child.Kind() == "decorator" {
			decorators = append(decorators, child)
		}
	}
	return decorators
}

func slicesCloneDecorators(in []*sitter.Node) []*sitter.Node {
	if len(in) == 0 {
		return nil
	}
	out := make([]*sitter.Node, len(in))
	copy(out, in)
	return out
}

// extractNestJSMCPClass extracts @Tool and @Resource methods from a class in a
// file that imports @rekog/mcp-nest. It pairs preceding class_body decorator
// siblings with the following method_definition in source order.
func (f *sourceFile) extractNestJSMCPClass(clsNode *sitter.Node, exportDecorators []*sitter.Node, env *scope) {
	if clsNode == nil || f.remaining < 0 || !f.nestJSImported {
		return
	}
	body := clsNode.ChildByFieldName("body")
	if kind(body) != "class_body" {
		return
	}
	classDecorators := f.nestJSClassDecorators(clsNode, exportDecorators)
	for _, dec := range classDecorators {
		if name, _ := f.nestJSDecoratorName(dec); name == "McpController" {
			f.remaining -= 16
			break
		}
	}
	var pending []*sitter.Node
	for child := range children(body) {
		if f.remaining < 0 {
			return
		}
		switch child.Kind() {
		case "comment":
			continue
		case "decorator":
			f.remaining -= 8
			if len(pending) < 16 {
				pending = append(pending, child)
			}
		case "method_definition":
			if len(pending) > 0 {
				f.extractNestJSMethod(clsNode, child, pending, env)
				pending = nil
			}
		default:
			pending = nil
		}
	}
}

func (f *sourceFile) extractNestJSMethod(clsNode, methodNode *sitter.Node, decorators []*sitter.Node, env *scope) {
	if f.remaining < 0 {
		return
	}
	f.remaining -= 32
	for _, dec := range decorators {
		if f.remaining < 0 {
			return
		}
		name, args := f.nestJSDecoratorName(dec)
		switch name {
		case "Tool":
			f.extractNestJSTool(methodNode, dec, args, env)
		case "Resource":
			f.extractNestJSResource(methodNode, dec, args, env)
		case "Prompt":
			if f.remaining >= 0 {
				f.nestJSPromptCandidates = append(f.nestJSPromptCandidates, pendingNestJSPrompt{
					methodNode: methodNode,
					decNode:    dec,
					args:       args,
					env:        env,
				})
			}
		}
	}
}

func (f *sourceFile) nestJSConfig(args *sitter.Node) fields {
	if args == nil || f.remaining < 0 {
		return fields{}
	}
	arg := first(args)
	if arg == nil || kind(arg) == "spread_element" {
		return fields{}
	}
	return f.object(f.constantValue(arg))
}

func (f *sourceFile) nestJSMethodName(method *sitter.Node) string {
	nameNode := method.ChildByFieldName("name")
	switch kind(nameNode) {
	case "property_identifier", "private_property_identifier":
		return f.text(nameNode)
	case "string":
		if s := f.literal(nameNode); s != nil {
			return *s
		}
	case "number":
		return f.text(nameNode)
	}
	return ""
}

func (f *sourceFile) nestJSPayloadPosition(method *sitter.Node) int {
	params := method.ChildByFieldName("parameters")
	if params == nil {
		if method.ChildByFieldName("parameter") != nil {
			return 1
		}
		return 0
	}
	pos := 0
	payloadPos := 0
	for param := range children(params) {
		pos++
		if payloadPos != 0 {
			continue
		}
		for child := range children(param) {
			if child.Kind() != "decorator" {
				continue
			}
			if name, _ := f.nestJSDecoratorName(child); name == "Payload" {
				payloadPos = pos
				break
			}
		}
	}
	return payloadPos
}

func (f *sourceFile) extractNestJSTool(methodNode, decNode, args *sitter.Node, env *scope) {
	if f.remaining < 0 {
		return
	}
	f.remaining -= 64
	obj := f.nestJSConfig(args)
	nameNode := obj.values["name"]
	var literalName *string
	switch {
	case nameNode != nil:
		literalName = f.constString(nameNode)
	default:
		if fallback := f.nestJSMethodName(methodNode); fallback != "" {
			literalName = &fallback
		}
	}
	var tool model.ToolFact
	if nameNode != nil || literalName != nil {
		tool = f.newToolExpr(decNode, nameNode, literalName)
	} else {
		tool = f.newToolExpr(decNode, nil, nil)
	}
	tool.DeclaredDescription, tool.DescriptionResolved = f.description(&tool, "description", obj.values["description"], !obj.complete)
	f.annotations(&tool, obj.values["annotations"], !obj.complete)
	if !obj.complete || obj.values["parameters"] != nil {
		f.schema(&tool, obj.values["parameters"])
	}
	if outputNode := obj.values["outputSchema"]; outputNode != nil {
		tool.RawOutputSchema = f.captureRawJSONSchema(outputNode)
	}
	idx := len(f.result.Tools)
	f.targets[idx] = f.handlerReference(binding{handler: methodNode})
	if pos := f.nestJSPayloadPosition(methodNode); pos > 0 {
		if f.targetPositions == nil {
			f.targetPositions = make(map[int]int)
		}
		f.targetPositions[idx] = pos
	}
	f.result.Tools = append(f.result.Tools, tool)
}

func (f *sourceFile) extractNestJSResource(methodNode, decNode, args *sitter.Node, env *scope) {
	if f.remaining < 0 {
		return
	}
	f.remaining -= 64
	obj := f.nestJSConfig(args)
	nameNode := obj.values["name"]
	uriNode := obj.values["uri"]
	name := f.constString(nameNode)
	uri := f.constString(uriNode)
	pos := f.nestJSPayloadPosition(methodNode)
	if pos <= 0 {
		pos = 1
	}
	target := resourceTarget{
		ref:           f.handlerReference(binding{handler: methodNode}),
		paramPosition: pos,
	}
	if name == nil && nameNode != nil {
		target.pendingNameExpr = f.buildConstExpr(nameNode, constTrail{}, 0, false)
	}
	if uri == nil && uriNode != nil {
		target.pendingURIExpr = f.buildConstExpr(uriNode, constTrail{}, 0, false)
	}
	f.appendResource(decNode, name, uri, target)
}
