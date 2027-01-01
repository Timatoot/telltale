package typescript

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

const (
	maxPromptTemplates           = 16
	maxPromptTemplateBytes       = 32 << 10
	maxFunctionTemplateFragments = 64
)

type promptTemplateFragment struct {
	location model.Location
	text     string
}

type promptTarget struct {
	ref      handlerRef
	instance serverInstanceKey
	listed   bool
	resolved bool
	body     *handlerBody
	branch   *model.Location
	position int
}

type instructionCandidate struct {
	optsArg *sitter.Node
	env     *scope
}

type pendingNestJSPrompt struct {
	methodNode *sitter.Node
	decNode    *sitter.Node
	args       *sitter.Node
	env        *scope
}

type pendingInstruction struct {
	index int
	expr  *constExpr
}

type promptPendingField struct {
	promptIdx int
	field     string
	expr      *constExpr
}

func promptMethod(method string) bool {
	return method == "prompt" || method == "registerPrompt"
}

func promptRequest(role role) bool {
	return role == listPromptsSchema || role == getPromptSchema
}

func truncatePromptTemplate(text string) string {
	if len(text) <= maxPromptTemplateBytes {
		return text
	}
	cut := maxPromptTemplateBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

// boundPromptTemplateFragments selects template literals from a handler (or
// from a single dispatch branch) in source order. It enforces the per-prompt
// 16-literal x 32 KiB bound deterministically.
func boundPromptTemplateFragments(fragments []promptTemplateFragment, branch *model.Location) []string {
	var out []string
	for _, fragment := range fragments {
		if branch != nil && !facts.Encloses(*branch, fragment.location) {
			continue
		}
		text := truncatePromptTemplate(fragment.text)
		if text == "" {
			continue
		}
		out = append(out, text)
		if len(out) == maxPromptTemplates {
			break
		}
	}
	return out
}

func (f *sourceFile) promptStringValue(n *sitter.Node) (*string, *constExpr) {
	if n == nil || f.remaining < 0 {
		return nil, nil
	}
	if s := f.constString(n); s != nil {
		return s, nil
	}
	if ce := f.buildConstExpr(n, constTrail{}, 0, false); ce != nil {
		if ce.kind == constExprString {
			s := ce.str
			return &s, nil
		}
		return nil, ce
	}
	return nil, nil
}

// promptStringValueInEnv resolves identifiers that have not yet been visited by
// the pre-order walk (for example an inline options object at a constructor
// call) through the lexical binding's constant initializer.
func (f *sourceFile) promptStringValueInEnv(n *sitter.Node, env *scope) (*string, *constExpr) {
	if s, ce := f.promptStringValue(n); s != nil || ce != nil {
		return s, ce
	}
	if env == nil || n == nil {
		return nil, nil
	}
	u := unwrapExpr(n)
	if kind(u) != "identifier" && kind(u) != "shorthand_property_identifier" {
		return nil, nil
	}
	b, ok := env.lookup(f.text(u))
	if !ok || b.mutable {
		return nil, nil
	}
	if b.constant != nil && !f.mutated[b.constant.Id()] {
		return f.promptStringValue(b.constant)
	}
	if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
		return nil, &constExpr{kind: constExprImport, ref: b.ref}
	}
	return nil, nil
}

// extractAllTemplateLiterals captures bounded static return/template strings
// while the file's CST is still open so cross-file summaries stay CST-free.
func (f *sourceFile) extractAllTemplateLiterals() {
	if f.remaining < 0 {
		return
	}
	if f.fnTemplateFragments == nil {
		f.fnTemplateFragments = make(map[uintptr][]promptTemplateFragment)
	}
	saved := f.remaining
	// Template pre-capture runs across every function in case it is imported as
	// a prompt handler elsewhere. Isolate its work under a dedicated cap so
	// large documentation strings in non-prompt helpers cannot exhaust the
	// file's primary parse budget and drop exports with resource_limit.
	totalLimit := max(saved, maxPromptTemplates*maxPromptTemplateBytes)
	totalSpent := 0
	for _, fn := range f.functionNodes {
		if totalSpent >= totalLimit {
			break
		}
		fnBudget := min(totalLimit-totalSpent, maxFunctionTemplateFragments*maxPromptTemplateBytes)
		f.remaining = fnBudget
		fragments := f.extractTemplateFragmentsFromFunction(fn)
		totalSpent += fnBudget - max(f.remaining, 0)
		if len(fragments) > 0 {
			f.fnTemplateFragments[fn.Id()] = fragments
		}
	}
	f.remaining = saved
	for id, body := range f.bodies {
		if fragments, ok := f.fnTemplateFragments[id]; ok {
			body.templateLiterals = fragments
		}
	}
}

func (f *sourceFile) extractTemplateFragmentsFromFunction(fn *sitter.Node) []promptTemplateFragment {
	if fn == nil || !isFunction(fn) || f.remaining < 0 {
		return nil
	}
	var out []promptTemplateFragment
	add := func(node *sitter.Node, text string) bool {
		if node == nil || f.remaining < 0 || len(out) >= maxFunctionTemplateFragments {
			return false
		}
		text = truncatePromptTemplate(text)
		if text == "" {
			return true
		}
		f.remaining -= 8 + len(text)
		if f.remaining < 0 {
			return false
		}
		out = append(out, promptTemplateFragment{location: *f.location(node), text: text})
		return true
	}
	var collectExpr func(*sitter.Node, int)
	collectExpr = func(expr *sitter.Node, depth int) {
		if expr == nil || depth > 16 || f.remaining < 0 || len(out) >= maxFunctionTemplateFragments {
			return
		}
		expr = unwrapExpr(expr)
		if expr == nil {
			return
		}
		if s := f.constString(expr); s != nil {
			add(expr, *s)
			return
		}
		switch kind(expr) {
		case "template_string":
			_ = f.templateParts(expr, func(s string) bool {
				if s == "" {
					return true
				}
				return add(expr, s)
			}, func(formula *sitter.Node) bool {
				collectExpr(formula, depth+1)
				return f.remaining >= 0 && len(out) < maxFunctionTemplateFragments
			})
		case "binary_expression":
			if f.text(expr.ChildByFieldName("operator")) == "+" {
				collectExpr(expr.ChildByFieldName("left"), depth+1)
				collectExpr(expr.ChildByFieldName("right"), depth+1)
			}
		case "string":
			if s := f.literal(expr); s != nil {
				add(expr, *s)
			}
		case "object":
			for item := range children(expr) {
				switch item.Kind() {
				case "pair":
					collectExpr(item.ChildByFieldName("value"), depth+1)
				case "spread_element":
					collectExpr(first(item), depth+1)
				}
			}
		case "array":
			for item := range children(expr) {
				collectExpr(item, depth+1)
			}
		case "call_expression", "new_expression":
			args := expr.ChildByFieldName("arguments")
			for arg := range children(args) {
				if kind(arg) == "spread_element" {
					collectExpr(first(arg), depth+1)
					continue
				}
				collectExpr(arg, depth+1)
			}
		case "arguments":
			for arg := range children(expr) {
				collectExpr(arg, depth+1)
			}
		case "pair":
			collectExpr(expr.ChildByFieldName("value"), depth+1)
		case "ternary_expression":
			collectExpr(expr.ChildByFieldName("consequence"), depth+1)
			collectExpr(expr.ChildByFieldName("alternative"), depth+1)
		case "await_expression":
			collectExpr(first(expr), depth+1)
		}
	}
	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || depth > maxDepth || f.remaining < 0 || len(out) >= maxFunctionTemplateFragments {
			return
		}
		if n.Id() != fn.Id() && (isFunction(n) || kind(n) == "class" || kind(n) == "class_declaration") {
			return
		}
		if kind(n) == "return_statement" {
			collectExpr(first(n), 0)
			return
		}
		for child := range children(n) {
			visit(child, depth+1)
		}
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	if kind(body) != "statement_block" {
		collectExpr(unwrapExpr(body), 0)
	} else {
		visit(body, 0)
	}
	return out
}

func (f *sourceFile) recordInstructionCandidate(call *sitter.Node, env *scope) {
	if call == nil || f.remaining < 0 {
		return
	}
	args := call.ChildByFieldName("arguments")
	optsArg := nth(args, 1)
	if optsArg == nil || kind(optsArg) == "spread_element" {
		return
	}
	if len(f.instructionCandidates) >= 256 {
		return
	}
	f.instructionCandidates = append(f.instructionCandidates, instructionCandidate{optsArg: optsArg, env: env})
}

// resolveInstructionsObject finds the options object without trusting mutated
// constant values so mutation invalidation can be reported as unresolved.
func (f *sourceFile) resolveInstructionsObject(optsArg *sitter.Node, env *scope) (*sitter.Node, bool) {
	node := unwrapExpr(optsArg)
	mutated := false
	for depth := 0; node != nil && depth <= maxConstDepth; depth++ {
		switch kind(node) {
		case "identifier", "shorthand_property_identifier":
			if f.mutated[node.Id()] {
				mutated = true
			}
			value := f.constRefs[node.Id()]
			if value == nil && env != nil {
				if b, ok := env.lookup(f.text(node)); ok && b.constant != nil {
					value = b.constant
				}
			}
			if value == nil {
				return nil, mutated
			}
			if f.mutated[value.Id()] {
				mutated = true
			}
			node = unwrapExpr(value)
		case "object":
			if f.mutated[node.Id()] {
				mutated = true
			}
			return node, mutated
		default:
			return nil, mutated
		}
	}
	return nil, mutated
}

func (f *sourceFile) resolveServerInstructions() {
	for _, candidate := range f.instructionCandidates {
		if f.remaining < 0 {
			return
		}
		objNode, mutated := f.resolveInstructionsObject(candidate.optsArg, candidate.env)
		if kind(objNode) != "object" {
			continue
		}
		obj := f.objectWithSpreads(objNode, func(operand *sitter.Node) fields {
			if f.mutated[operand.Id()] {
				return fields{}
			}
			return f.constSpreadFields(operand, constTrail{}, 0)
		})
		valueNode := obj.values["instructions"]
		if valueNode == nil {
			continue
		}
		fact := model.InstructionFact{
			InstructionID: model.InstructionIDForLanguage(f.lang, f.path, len(f.result.ServerInstructions)+1),
			Location:      *f.location(valueNode),
		}
		if mutated || f.mutated[objNode.Id()] {
			// A mutated options object cannot prove its final instructions.
		} else if text, ce := f.promptStringValueInEnv(valueNode, candidate.env); text != nil {
			fact.Text = *text
			fact.Resolved = true
		} else if ce != nil {
			f.pendingInstructions = append(f.pendingInstructions, pendingInstruction{
				index: len(f.result.ServerInstructions),
				expr:  ce,
			})
		}
		f.remaining -= 64 + len(fact.Text)
		if f.remaining < 0 {
			return
		}
		f.result.ServerInstructions = append(f.result.ServerInstructions, fact)
	}
	f.instructionCandidates = nil
}

func (m *moduleSummary) resolvePendingInstructions(index moduleIndex) {
	for _, pending := range m.pendingInstructions {
		if m.remaining < 0 {
			return
		}
		if pending.index < 0 || pending.index >= len(m.result.ServerInstructions) {
			continue
		}
		if s := m.evalConstString(index, pending.expr); s != nil {
			m.result.ServerInstructions[pending.index].Text = *s
			m.result.ServerInstructions[pending.index].Resolved = true
		}
	}
	m.pendingInstructions = nil
}

func (f *sourceFile) promptArgOptional(n *sitter.Node, depth int) bool {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return false
	}
	n = f.constantValue(n)
	if kind(n) != "call_expression" {
		return false
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	if kind(fn) != "member_expression" {
		return false
	}
	switch f.text(fn.ChildByFieldName("property")) {
	case "optional", "nullish", "default", "catch":
		return true
	}
	return f.promptArgOptional(fn.ChildByFieldName("object"), depth+1)
}

func (f *sourceFile) parsePromptArguments(schemaNode *sitter.Node, promptIdx int) []model.PromptArgument {
	if schemaNode == nil || f.remaining < 0 {
		return nil
	}
	resolved, _ := f.unwrapToolValue(schemaNode, false, true)
	if kind(resolved) == "object" {
		raw := f.object(resolved)
		if propsNode := raw.values["properties"]; propsNode != nil {
			propsResolved := f.constantValue(propsNode)
			if kind(propsResolved) == "object" {
				required := make(map[string]bool)
				if reqNode := raw.values["required"]; reqNode != nil {
					arr := f.constantValue(reqNode)
					if kind(arr) == "array" {
						for item := range children(arr) {
							if s := f.constString(item); s != nil {
								required[*s] = true
							}
						}
					}
				}
				props := f.objectWithSpreads(propsResolved, func(operand *sitter.Node) fields {
					return f.constSpreadFields(operand, constTrail{}, 0)
				})
				var out []model.PromptArgument
				for _, name := range slices.Sorted(maps.Keys(props.values)) {
					if f.remaining < 0 {
						return out
					}
					attrs := f.object(f.constantValue(props.values[name]))
					arg := model.PromptArgument{Name: name, Required: required[name], DescriptionResolved: true}
					if descNode := attrs.values["description"]; descNode != nil {
						if s, ce := f.promptStringValue(descNode); s != nil {
							arg.Description = s
						} else {
							arg.DescriptionResolved = false
							if ce != nil {
								f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
									promptIdx: promptIdx, field: "arg:" + name + ".description", expr: ce,
								})
							}
						}
					}
					f.remaining -= 48 + len(name)
					out = append(out, arg)
				}
				return out
			}
		}
	}
	shape, _ := f.shape(schemaNode, constTrail{}, 0)
	if shape.values == nil {
		return nil
	}
	var out []model.PromptArgument
	for _, name := range slices.Sorted(maps.Keys(shape.values)) {
		if f.remaining < 0 {
			return out
		}
		spec := shape.values[name]
		arg := model.PromptArgument{Name: name, Required: !f.promptArgOptional(spec, 0), DescriptionResolved: true}
		call := f.parameterCall(spec)
		descNode := call.description
		switch {
		case descNode != nil:
			if s, ce := f.promptStringValue(descNode); s != nil {
				arg.Description = s
			} else {
				arg.DescriptionResolved = false
				if ce != nil {
					f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
						promptIdx: promptIdx, field: "arg:" + name + ".description", expr: ce,
					})
				}
			}
		case call.helper != nil && call.helper.descriptionResolved:
			arg.Description = cloneStringPtr(call.helper.description)
		case call.helper != nil && call.helper.descExpr != nil:
			arg.DescriptionResolved = false
			f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
				promptIdx: promptIdx, field: "arg:" + name + ".description", expr: call.helper.descExpr,
			})
		case call.helper != nil:
			arg.DescriptionResolved = false
		}
		f.remaining -= 48 + len(name)
		out = append(out, arg)
	}
	return out
}

func (f *sourceFile) parseListedPromptArguments(node *sitter.Node, promptIdx int) []model.PromptArgument {
	if node == nil || f.remaining < 0 {
		return nil
	}
	arr := f.constantValue(node)
	if kind(arr) != "array" {
		return nil
	}
	var out []model.PromptArgument
	for item := range children(arr) {
		if f.remaining < 0 {
			return out
		}
		resolved := f.constantValue(item)
		if kind(resolved) != "object" {
			continue
		}
		obj := f.objectWithSpreads(resolved, func(operand *sitter.Node) fields {
			return f.constSpreadFields(operand, constTrail{}, 0)
		})
		name := f.constString(obj.values["name"])
		if name == nil || *name == "" {
			continue
		}
		arg := model.PromptArgument{Name: *name, DescriptionResolved: true}
		if reqNode := obj.values["required"]; reqNode != nil {
			if kind(f.constantValue(reqNode)) == "true" {
				arg.Required = true
			}
		}
		if descNode := obj.values["description"]; descNode != nil {
			if s, ce := f.promptStringValue(descNode); s != nil {
				arg.Description = s
			} else {
				arg.DescriptionResolved = false
				if ce != nil {
					f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
						promptIdx: promptIdx, field: "arg:" + *name + ".description", expr: ce,
					})
				}
			}
		} else if !obj.complete {
			arg.DescriptionResolved = false
		}
		f.remaining -= 48 + len(arg.Name)
		out = append(out, arg)
	}
	return out
}

func (f *sourceFile) highPrompt(reg registration) {
	if f.remaining < 0 {
		return
	}
	var args []*sitter.Node
	for arg := range children(reg.call.ChildByFieldName("arguments")) {
		args = append(args, arg)
		if len(args) > 6 {
			return
		}
	}
	if len(args) < 2 || kind(args[0]) == "spread_element" || kind(args[len(args)-1]) == "spread_element" {
		return
	}
	nameNode := args[0]
	name := f.constString(nameNode)
	var pendingName *constExpr
	unresolved := false
	if name == nil {
		pendingName = f.buildConstExpr(nameNode, constTrail{}, 0, false)
		if pendingName == nil {
			unresolved = true
		}
	}
	var configNode, titleNode, stringOverload, descOverride, schemaOverride *sitter.Node
	switch {
	case reg.method == "registerPrompt":
		if len(args) >= 3 {
			configNode = args[1]
		}
	case len(args) >= 4:
		// Legacy server.prompt(name, description, argsSchema, callback).
		descOverride = args[1]
		schemaOverride = args[2]
	case len(args) >= 3:
		if kind(f.constantValue(args[1])) == "object" {
			configNode = args[1]
		} else if s := f.constString(args[1]); s != nil {
			titleNode = args[1]
			stringOverload = args[1]
		}
	}
	cfg := fields{complete: true}
	if configNode != nil {
		if kind(configNode) == "spread_element" {
			cfg = fields{}
		} else if resolved := f.constantValue(configNode); kind(resolved) == "object" {
			cfg = f.objectWithSpreads(resolved, func(operand *sitter.Node) fields {
				return f.constSpreadFields(operand, constTrail{}, 0)
			})
		} else {
			cfg = fields{}
		}
	}
	idx := len(f.result.Prompts)
	fact := model.PromptFact{
		DeclarationLocation: f.location(reg.call),
		SourceLocation:      f.location(reg.call),
		DescriptionResolved: true,
	}
	if name != nil {
		fact.Name = *name
	}
	if titleNode == nil && cfg.values != nil {
		titleNode = cfg.values["title"]
	}
	if titleNode != nil {
		if s, ce := f.promptStringValue(titleNode); s != nil {
			fact.DeclaredTitle = s
		} else if ce != nil {
			f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
				promptIdx: idx, field: "title", expr: ce,
			})
		}
	}
	descNode := cfg.values["description"]
	if descNode == nil {
		descNode = stringOverload
	}
	if descNode == nil {
		descNode = descOverride
	}
	switch {
	case descNode != nil:
		if s, ce := f.promptStringValue(descNode); s != nil {
			fact.DeclaredDescription = s
		} else {
			fact.DescriptionResolved = false
			if ce != nil {
				f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
					promptIdx: idx, field: "description", expr: ce,
				})
			}
		}
	case !cfg.complete:
		fact.DescriptionResolved = false
	}
	var schemaNode *sitter.Node
	if cfg.values != nil {
		schemaNode = cfg.values["argsSchema"]
		if schemaNode == nil {
			schemaNode = cfg.values["parameters"]
		}
	}
	if schemaNode == nil {
		schemaNode = schemaOverride
	}
	fact.Arguments = f.parsePromptArguments(schemaNode, idx)
	descLen := 0
	if fact.DeclaredDescription != nil {
		descLen = len(*fact.DeclaredDescription)
	}
	f.remaining -= 256 + len(fact.Name) + descLen
	f.result.Prompts = append(f.result.Prompts, fact)
	f.promptTargets = append(f.promptTargets, promptTarget{ref: f.handlerReference(reg.handler), position: 1})
	if pendingName != nil {
		if f.pendingPromptNames == nil {
			f.pendingPromptNames = make(map[int]*constExpr)
		}
		f.pendingPromptNames[idx] = pendingName
	}
	if unresolved {
		if f.unresolvedPromptNames == nil {
			f.unresolvedPromptNames = make(map[int]bool)
		}
		f.unresolvedPromptNames[idx] = true
		loc := f.location(reg.call)
		if loc != nil {
			f.remaining -= 64 + len(f.path)
			f.result.UnresolvedRegistrations = append(f.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: loc.Path, Line: loc.StartLine, Reason: "computed_name",
			})
		}
	}
}

func (f *sourceFile) promptRequestHandler(call *sitter.Node, callback binding, role role, instance serverInstanceKey) {
	if f.remaining < 0 {
		return
	}
	if role == getPromptSchema {
		ref := f.handlerReference(callback)
		if _, exists := f.promptReaders[instance]; exists {
			ref = handlerRef{}
		}
		f.promptReaders[instance] = ref
		return
	}
	fn := callback.handler
	if fn == nil {
		f.siteGap(call, "unresolved_listing")
		return
	}
	f.remaining -= int(fn.EndByte() - fn.StartByte())
	if f.remaining < 0 {
		return
	}
	body := unwrapExpr(fn.ChildByFieldName("body"))
	if kind(body) != "statement_block" {
		f.promptListing(body, call, instance)
		return
	}
	found := false
	var visit func(*sitter.Node, int)
	visit = func(stmt *sitter.Node, depth int) {
		if stmt == nil || f.remaining < 0 || isFunction(stmt) ||
			kind(stmt) == "class" || kind(stmt) == "class_declaration" {
			return
		}
		if depth > maxDepth {
			f.siteGap(call, "unresolved_listing")
			found = true
			return
		}
		if kind(stmt) == "return_statement" {
			f.promptListing(unwrapExpr(first(stmt)), call, instance)
			found = true
			return
		}
		for child := range children(stmt) {
			visit(child, depth+1)
		}
	}
	visit(body, 0)
	if !found {
		f.siteGap(call, "unresolved_listing")
	}
}

func (f *sourceFile) promptListing(expr, call *sitter.Node, instance serverInstanceKey) {
	resolved := f.constantValue(expr)
	if kind(resolved) != "object" {
		f.siteGap(call, "unresolved_listing")
		return
	}
	obj := f.objectWithSpreads(resolved, func(operand *sitter.Node) fields {
		return f.constSpreadFields(operand, constTrail{}, 0)
	})
	arrNode := obj.values["prompts"]
	if arrNode == nil {
		f.siteGap(call, "unresolved_listing")
		return
	}
	arr := f.constantValue(arrNode)
	if kind(arr) != "array" {
		f.siteGap(call, "unresolved_listing")
		return
	}
	for item := range children(arr) {
		if f.remaining < 0 {
			return
		}
		itemResolved := f.constantValue(item)
		if kind(itemResolved) != "object" {
			f.siteGap(item, "unresolved_listing")
			continue
		}
		pobj := f.objectWithSpreads(itemResolved, func(operand *sitter.Node) fields {
			return f.constSpreadFields(operand, constTrail{}, 0)
		})
		idx := len(f.result.Prompts)
		name := f.constString(pobj.values["name"])
		var pendingName *constExpr
		unresolved := false
		if name == nil {
			if n := pobj.values["name"]; n != nil {
				pendingName = f.buildConstExpr(n, constTrail{}, 0, false)
			}
			if pendingName == nil {
				unresolved = true
			}
		}
		loc := f.location(item)
		fact := model.PromptFact{
			DeclarationLocation: loc,
			SourceLocation:      loc,
			DescriptionResolved: true,
		}
		if name != nil {
			fact.Name = *name
		}
		if titleNode := pobj.values["title"]; titleNode != nil {
			if s, ce := f.promptStringValue(titleNode); s != nil {
				fact.DeclaredTitle = s
			} else if ce != nil {
				f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
					promptIdx: idx, field: "title", expr: ce,
				})
			}
		}
		if descNode := pobj.values["description"]; descNode != nil {
			if s, ce := f.promptStringValue(descNode); s != nil {
				fact.DeclaredDescription = s
			} else {
				fact.DescriptionResolved = false
				if ce != nil {
					f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
						promptIdx: idx, field: "description", expr: ce,
					})
				}
			}
		}
		fact.Arguments = f.parseListedPromptArguments(pobj.values["arguments"], idx)
		f.remaining -= 256 + len(fact.Name)
		f.result.Prompts = append(f.result.Prompts, fact)
		f.promptTargets = append(f.promptTargets, promptTarget{listed: true, instance: instance})
		if pendingName != nil {
			if f.pendingPromptNames == nil {
				f.pendingPromptNames = make(map[int]*constExpr)
			}
			f.pendingPromptNames[idx] = pendingName
		}
		if unresolved {
			if f.unresolvedPromptNames == nil {
				f.unresolvedPromptNames = make(map[int]bool)
			}
			f.unresolvedPromptNames[idx] = true
		}
	}
}

func (f *sourceFile) specializePromptGap(call *sitter.Node, reg registration) {
	reason := reg.gap
	if promptRequest(reg.request) {
		reason = "unresolved_listing"
		if reg.request == getPromptSchema {
			reason = "unresolved_handler"
		}
	}
	if reason == "" {
		reason = "unresolved_prompt"
	}
	f.siteGap(call, reason)
}

func (f *sourceFile) resolvePendingNestJSPrompts() {
	for _, candidate := range f.nestJSPromptCandidates {
		if f.remaining < 0 {
			return
		}
		f.extractNestJSPrompt(candidate.methodNode, candidate.decNode, candidate.args, candidate.env)
	}
	f.nestJSPromptCandidates = nil
}

func (f *sourceFile) nestJSConfigUnresolved(args *sitter.Node) bool {
	if args == nil {
		return false
	}
	arg := first(args)
	if arg == nil {
		return false
	}
	if kind(arg) == "spread_element" {
		return true
	}
	resolved := f.constantValue(arg)
	if kind(resolved) != "object" || f.mutated[resolved.Id()] {
		return true
	}
	return f.nestJSConfigContainsMutatedSpread(arg)
}

func (f *sourceFile) nestJSConfigContainsMutatedSpread(n *sitter.Node) bool {
	n = unwrapExpr(n)
	if kind(n) != "object" {
		return false
	}
	for item := range children(n) {
		if item.Kind() != "spread_element" {
			continue
		}
		operand := first(item)
		for depth := 0; operand != nil && depth <= maxConstDepth; depth++ {
			operand = unwrapExpr(operand)
			switch kind(operand) {
			case "identifier":
				value := f.constRefs[operand.Id()]
				if value == nil {
					return false
				}
				if f.mutated[value.Id()] {
					return true
				}
				operand = value
			case "object":
				if f.mutated[operand.Id()] {
					return true
				}
				return false
			default:
				return false
			}
		}
	}
	return false
}

func (f *sourceFile) extractNestJSPrompt(methodNode, decNode, args *sitter.Node, env *scope) {
	if f.remaining < 0 {
		return
	}
	f.remaining -= 64
	obj := f.nestJSConfig(args)
	configUnresolved := f.nestJSConfigUnresolved(args)
	nameNode := obj.values["name"]
	var name *string
	var pendingName *constExpr
	unresolvedName := false
	switch {
	case configUnresolved:
		unresolvedName = true
	case nameNode == nil:
		if fallback := f.nestJSMethodName(methodNode); fallback != "" {
			name = &fallback
		} else {
			unresolvedName = true
		}
	default:
		if s, ce := f.promptStringValueInEnv(nameNode, env); s != nil && *s != "" {
			name = s
		} else if ce != nil {
			pendingName = ce
			unresolvedName = true
		} else {
			unresolvedName = true
		}
	}
	idx := len(f.result.Prompts)
	fact := model.PromptFact{
		DeclarationLocation: f.location(decNode),
		SourceLocation:      f.location(methodNode),
		DescriptionResolved: true,
	}
	if name != nil {
		fact.Name = *name
	}
	if titleNode := obj.values["title"]; titleNode != nil {
		if s, ce := f.promptStringValue(titleNode); s != nil {
			fact.DeclaredTitle = s
		} else if ce != nil {
			f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
				promptIdx: idx, field: "title", expr: ce,
			})
		}
	}
	if descNode := obj.values["description"]; descNode != nil {
		if s, ce := f.promptStringValue(descNode); s != nil {
			fact.DeclaredDescription = s
		} else {
			fact.DescriptionResolved = false
			if ce != nil {
				f.pendingPromptFields = append(f.pendingPromptFields, promptPendingField{
					promptIdx: idx, field: "description", expr: ce,
				})
			}
		}
	} else if obj.complete {
		fact.DescriptionResolved = true
	} else {
		fact.DescriptionResolved = false
	}
	var schemaNode *sitter.Node
	if obj.values != nil {
		for _, key := range []string{"argsSchema", "parameters", "arguments"} {
			if n := obj.values[key]; n != nil {
				schemaNode = n
				break
			}
		}
	}
	if schemaNode != nil {
		fact.Arguments = f.parsePromptArguments(schemaNode, idx)
	} else {
		fact.Arguments = f.promptArgumentsFromPayloadType(methodNode)
	}
	fact.TemplateLiterals = boundPromptTemplateFragments(f.extractTemplateFragmentsFromFunction(methodNode), nil)
	f.remaining -= 256 + len(fact.Name)
	f.result.Prompts = append(f.result.Prompts, fact)
	pos := f.nestJSPayloadPosition(methodNode)
	if pos <= 0 {
		pos = 1
	}
	f.promptTargets = append(f.promptTargets, promptTarget{ref: f.handlerReference(binding{handler: methodNode}), position: pos})
	if pendingName != nil {
		if f.pendingPromptNames == nil {
			f.pendingPromptNames = make(map[int]*constExpr)
		}
		f.pendingPromptNames[idx] = pendingName
	} else if unresolvedName {
		loc := f.location(decNode)
		if loc != nil {
			f.remaining -= 64 + len(f.path)
			f.result.UnresolvedRegistrations = append(f.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: loc.Path, Line: loc.StartLine, Reason: "computed_name",
			})
		}
	}
	if unresolvedName {
		if f.unresolvedPromptNames == nil {
			f.unresolvedPromptNames = make(map[int]bool)
		}
		f.unresolvedPromptNames[idx] = true
	}
}

func (f *sourceFile) promptArgumentsFromPayloadType(method *sitter.Node) []model.PromptArgument {
	if method == nil || f.remaining < 0 {
		return nil
	}
	pos := f.nestJSPayloadPosition(method)
	if pos <= 0 {
		pos = 1
	}
	params := method.ChildByFieldName("parameters")
	if params == nil {
		return nil
	}
	i := 0
	var target *sitter.Node
	for param := range children(params) {
		i++
		if i == pos {
			target = param
			break
		}
	}
	if target == nil {
		return nil
	}
	switch kind(target) {
	case "required_parameter", "optional_parameter":
		target = target.ChildByFieldName("type")
	default:
		target = target.ChildByFieldName("type")
	}
	for depth := 0; target != nil && depth < 8; depth++ {
		if kind(target) == "type_annotation" || kind(target) == "type" {
			target = first(target)
			continue
		}
		break
	}
	if kind(target) != "object_type" {
		return nil
	}
	var out []model.PromptArgument
	for field := range children(target) {
		if field.Kind() != "property_signature" {
			continue
		}
		nameNode := field.ChildByFieldName("name")
		var name string
		switch kind(nameNode) {
		case "property_identifier":
			name = f.text(nameNode)
		case "string":
			if s := f.literal(nameNode); s != nil {
				name = *s
			}
		}
		if name == "" {
			continue
		}
		optional := hasOptionalParamToken(field)
		f.remaining -= 48 + len(name)
		out = append(out, model.PromptArgument{Name: name, Required: !optional, DescriptionResolved: true})
	}
	slices.SortFunc(out, func(a, b model.PromptArgument) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func (m *moduleSummary) linkPrompts(ctx context.Context, index moduleIndex, globalReaders map[serverInstanceKey]handlerRef, globalLists map[serverInstanceKey]bool) bool {
	if ctx.Err() != nil || m.remaining < 0 {
		return false
	}
	for i := range m.result.Prompts {
		if ctx.Err() != nil || m.remaining < 0 {
			return false
		}
		p := &m.result.Prompts[i]
		var target promptTarget
		if i < len(m.promptTargets) {
			target = m.promptTargets[i]
		}
		if target.resolved {
			continue
		}
		if target.listed {
			ref := globalReaders[target.instance]
			if ref == (handlerRef{}) && len(globalReaders) == 0 {
				ref = m.promptReaders[target.instance]
			}
			if ref == (handlerRef{}) {
				continue
			}
			body, ok := m.resolve(index, ref, nil)
			if !ok || body == nil {
				continue
			}
			var branch *model.Location
			if resolved, ok := m.resolveDispatch(index, body, p.Name, delegateRequest, 1, 0, 0, 0, nil); ok {
				if resolved.branch != nil {
					branch = resolved.branch
					if resolved.body != nil {
						body = resolved.body
					}
					if resolved.hasArgs {
						target.position = resolved.position
					} else {
						target.position = -1
					}
				}
			}
			if branch == nil {
				if direct, ok := body.branches[p.Name]; ok {
					branch = direct
					target.position = 0
				}
			}
			if branch != nil {
				p.SourceLocation = branch
				p.TemplateLiterals = boundPromptTemplateFragments(body.templateLiterals, branch)
				target.body = body
				target.branch = branch
			} else if len(body.branches) == 0 && body.location != nil {
				p.SourceLocation = body.location
				p.TemplateLiterals = boundPromptTemplateFragments(body.templateLiterals, nil)
				target.body = body
				target.branch = nil
				target.position = 0
			}
			m.promptTargets[i] = target
			continue
		}
		if target.ref == (handlerRef{}) {
			continue
		}
		body, ok := m.resolve(index, target.ref, nil)
		if !ok || body == nil {
			loc := p.DeclarationLocation
			if loc == nil {
				loc = p.SourceLocation
			}
			if loc != nil {
				m.remaining -= 64 + len(m.path)
				m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
					Path: loc.Path, Line: loc.StartLine, Reason: "unresolved_handler",
				})
			}
			continue
		}
		if body.location != nil {
			p.SourceLocation = body.location
		}
		p.TemplateLiterals = boundPromptTemplateFragments(body.templateLiterals, nil)
		target.body = body
		target.branch = nil
		if target.position == 0 {
			target.position = 1
		}
		m.promptTargets[i] = target
	}

	for _, inst := range slices.SortedFunc(maps.Keys(m.promptReaders), cmpInstanceKey) {
		if ctx.Err() != nil || m.remaining < 0 {
			return false
		}
		if globalLists[inst] {
			continue
		}
		listed := false
		for i := range m.promptTargets {
			if i < len(m.result.Prompts) && m.promptTargets[i].listed && m.promptTargets[i].instance == inst {
				listed = true
				break
			}
		}
		if listed {
			continue
		}
		ref := m.promptReaders[inst]
		if ref == (handlerRef{}) {
			continue
		}
		body, ok := m.resolve(index, ref, nil)
		if !ok || body == nil {
			continue
		}
		names := slices.Sorted(maps.Keys(body.branches))
		if len(names) > 0 {
			for _, name := range names {
				branch := body.branches[name]
				if branch == nil {
					continue
				}
				loc := *branch
				p := model.PromptFact{
					DeclarationLocation: &loc,
					SourceLocation:      &loc,
					Name:                name,
					DescriptionResolved: true,
					TemplateLiterals:    boundPromptTemplateFragments(body.templateLiterals, branch),
				}
				m.result.Prompts = append(m.result.Prompts, p)
				branchLoc := loc
				m.promptTargets = append(m.promptTargets, promptTarget{resolved: true, body: body, branch: &branchLoc, position: 0})
			}
		} else if body.location != nil {
			loc := *body.location
			p := model.PromptFact{
				DeclarationLocation: &loc,
				SourceLocation:      &loc,
				DescriptionResolved: true,
				TemplateLiterals:    boundPromptTemplateFragments(body.templateLiterals, nil),
			}
			idx := len(m.result.Prompts)
			m.result.Prompts = append(m.result.Prompts, p)
			m.promptTargets = append(m.promptTargets, promptTarget{resolved: true, body: body, position: 0})
			if m.unresolvedPromptNames == nil {
				m.unresolvedPromptNames = make(map[int]bool)
			}
			m.unresolvedPromptNames[idx] = true
		}
	}
	if len(m.result.Prompts) > 0 {
		m.result.MCPIndicators = slices.DeleteFunc(m.result.MCPIndicators, func(indicator facts.MCPIndicator) bool {
			return indicator.Registration.Reason == facts.MCPNoTools
		})
	}
	m.recomputePromptIDs()
	return m.remaining >= 0
}

func (m *moduleSummary) resolvePendingPrompts(index moduleIndex) {
	if m.remaining < 0 {
		return
	}
	for _, idx := range slices.Sorted(maps.Keys(m.pendingPromptNames)) {
		if m.remaining < 0 {
			return
		}
		if idx < 0 || idx >= len(m.result.Prompts) {
			continue
		}
		p := &m.result.Prompts[idx]
		s := m.evalConstString(index, m.pendingPromptNames[idx])
		if s != nil && *s != "" {
			p.Name = *s
			m.unresolvedPromptNames[idx] = false
		} else {
			if m.unresolvedPromptNames == nil {
				m.unresolvedPromptNames = make(map[int]bool)
			}
			m.unresolvedPromptNames[idx] = true
			loc := p.DeclarationLocation
			if loc == nil {
				loc = p.SourceLocation
			}
			if loc != nil {
				m.remaining -= 64 + len(m.path)
				m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
					Path: loc.Path, Line: loc.StartLine, Reason: "computed_name",
				})
			}
		}
		delete(m.pendingPromptNames, idx)
	}
	for _, pf := range m.pendingPromptFields {
		if m.remaining < 0 {
			return
		}
		if pf.promptIdx < 0 || pf.promptIdx >= len(m.result.Prompts) {
			continue
		}
		p := &m.result.Prompts[pf.promptIdx]
		s := m.evalConstString(index, pf.expr)
		if s == nil {
			continue
		}
		switch pf.field {
		case "title":
			p.DeclaredTitle = s
		case "description":
			p.DeclaredDescription = s
			p.DescriptionResolved = true
		default:
			if name, ok := strings.CutPrefix(pf.field, "arg:"); ok {
				if name, ok = strings.CutSuffix(name, ".description"); ok {
					for i := range p.Arguments {
						if p.Arguments[i].Name == name {
							p.Arguments[i].Description = s
							p.Arguments[i].DescriptionResolved = true
						}
					}
				}
			}
		}
	}
	m.pendingPromptFields = nil
	m.recomputePromptIDs()
}

func (m *moduleSummary) recomputePromptIDs() {
	if len(m.result.Prompts) == 0 {
		return
	}
	order := make([]int, len(m.result.Prompts))
	for i := range order {
		order[i] = i
	}
	locationOf := func(p *model.PromptFact) *model.Location {
		if p.DeclarationLocation != nil {
			return p.DeclarationLocation
		}
		return p.SourceLocation
	}
	slices.SortStableFunc(order, func(a, b int) int {
		la, lb := locationOf(&m.result.Prompts[a]), locationOf(&m.result.Prompts[b])
		if la == nil && lb != nil {
			return -1
		}
		if la != nil && lb == nil {
			return 1
		}
		if la == nil {
			return 0
		}
		return cmp.Or(
			cmp.Compare(la.Path, lb.Path),
			cmp.Compare(la.StartLine, lb.StartLine),
			cmp.Compare(la.StartColumn, lb.StartColumn),
		)
	})
	counts := make(map[string]int)
	unnamed := 0
	for _, idx := range order {
		p := &m.result.Prompts[idx]
		if m.unresolvedPromptNames[idx] || p.Name == "" {
			unnamed++
			p.PromptID = model.PromptIDForLanguage(m.lang, m.path, nil, unnamed)
			continue
		}
		name := p.Name
		counts[name]++
		p.PromptID = model.PromptIDForLanguage(m.lang, m.path, &name, counts[name])
	}
}

func buildGlobalPromptMaps(files []string, index moduleIndex) (map[serverInstanceKey]handlerRef, map[serverInstanceKey]bool) {
	readers := make(map[serverInstanceKey]handlerRef)
	lists := make(map[serverInstanceKey]bool)
	for _, file := range files {
		mod := index[file]
		if mod == nil {
			continue
		}
		for _, k := range slices.SortedFunc(maps.Keys(mod.promptReaders), cmpInstanceKey) {
			if _, dup := readers[k]; dup {
				readers[k] = handlerRef{}
			} else {
				readers[k] = mod.promptReaders[k]
			}
		}
		for _, k := range slices.SortedFunc(maps.Keys(mod.promptLists), cmpInstanceKey) {
			if mod.promptLists[k] {
				lists[k] = true
			}
		}
	}
	return readers, lists
}
