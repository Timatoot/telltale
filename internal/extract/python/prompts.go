package python

import (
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

type instructionRegistration struct {
	fact    model.InstructionFact
	pending *constExpr
}

type promptBranch struct {
	location  *model.Location
	templates []string
	bodyID    uintptr
	body      bodySummary
}

type pendingPromptBranch struct {
	expr   *constExpr
	branch promptBranch
}

type promptReaderSummary struct {
	location  model.Location
	templates []string
	bodyID    uintptr
	body      bodySummary
}

type promptDispatch struct {
	readers         int
	branches        map[string]promptBranch
	pendingBranches []pendingPromptBranch
	reader          *promptReaderSummary
}

type pendingPromptArgDesc struct {
	argName string
	expr    *constExpr
}

type promptRegistration struct {
	fact            model.PromptFact
	name            *string
	pendingName     *constExpr
	pendingDesc     *constExpr
	pendingTitle    *constExpr
	pendingArgDescs []pendingPromptArgDesc
	unresolvedName  bool
	nameGap         bool
	listedServer    serverInstanceKey
	provisional     bool
	bodyID          uintptr
	body            bodySummary
	branch          *model.Location
	dispatchArgPos  int
}

type deferredPromptReg struct {
	origin serverOrigin
	reg    promptRegistration
}

type promptEmission struct {
	reg promptRegistration
}

func pyTruncateTemplate(text string) string {
	if len(text) <= maxPromptTemplateBytes {
		return text
	}
	cut := maxPromptTemplateBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

func pyBoundPromptTemplates(in []string) []string {
	var out []string
	for _, item := range in {
		text := pyTruncateTemplate(item)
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

func (f *sourceFile) buildPromptConstExpr(n *sitter.Node, env *scope) *constExpr {
	return f.buildPromptConstExprDepth(n, env, 0)
}

func (f *sourceFile) buildPromptConstExprDepth(n *sitter.Node, env *scope, depth int) *constExpr {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	for pdepth := 0; n != nil && n.Kind() == "parenthesized_expression" && pdepth < maxDepth; pdepth++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	if s := f.literal(n); s != nil {
		if !f.allowExpansion(16 + len(*s)) {
			return nil
		}
		return &constExpr{kind: constExprString, str: *s}
	}
	switch n.Kind() {
	case "concatenated_string":
		var out strings.Builder
		for child := range children(n) {
			part := f.literal(child)
			if part == nil || !f.allowExpansion(16+len(*part)) {
				return nil
			}
			out.WriteString(*part)
		}
		value := out.String()
		if !f.allowExpansion(16 + len(value)) {
			return nil
		}
		return &constExpr{kind: constExprString, str: value}
	case "binary_operator":
		op := n.ChildByFieldName("operator")
		if op == nil || f.text(op) != "+" {
			return nil
		}
		left := f.buildPromptConstExprDepth(n.ChildByFieldName("left"), env, depth+1)
		right := f.buildPromptConstExprDepth(n.ChildByFieldName("right"), env, depth+1)
		if left == nil || right == nil || left.kind != constExprString || right.kind != constExprString {
			return nil
		}
		if !f.allowExpansion(16 + len(left.str) + len(right.str)) {
			return nil
		}
		return &constExpr{kind: constExprString, str: left.str + right.str}
	case "identifier":
		name := f.text(n)
		reassigned, local := env.writes[name]
		if reassigned || (!local && f.unstable[name]) {
			return nil
		}
		b := env.lookup(name)
		if b.promptConstVal != nil {
			return b.promptConstVal
		}
		if b.constVal != nil {
			return b.constVal
		}
		if b.constant != nil {
			return &constExpr{kind: constExprString, str: *b.constant}
		}
		if b.imported.file != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &constExpr{kind: constExprImport, ref: b.imported}
		}
		return nil
	default:
		return f.buildConstExpr(n, env)
	}
}

func (f *sourceFile) pyPromptStringValue(n *sitter.Node, env *scope) (*string, *constExpr) {
	if n == nil || f.remaining < 0 {
		return nil, nil
	}
	if s := f.metadataLiteral(n, env); s != nil {
		return s, nil
	}
	if ce := f.buildPromptConstExpr(n, env); ce != nil {
		if !exprHasImport(ce) {
			if s := evalLocalConstString(ce, &f.remaining, 0); s != nil {
				return s, nil
			}
		}
		return nil, ce
	}
	return nil, nil
}

func (f *sourceFile) recordInstructions(call *sitter.Node, env *scope) bool {
	if call == nil || f.remaining < 0 {
		return true
	}
	fn := call.ChildByFieldName("function")
	if fn == nil || (fn.Kind() != "identifier" && fn.Kind() != "attribute") {
		return true
	}
	qualified := env.resolve(f.text(fn))
	if !isConstructor(qualified) {
		return true
	}
	valueNode := f.keyword(call.ChildByFieldName("arguments"), "instructions")
	if valueNode == nil {
		return true
	}
	reg := instructionRegistration{
		fact: model.InstructionFact{Location: *f.location(valueNode)},
	}
	if s, ce := f.pyPromptStringValue(valueNode, env); s != nil {
		reg.fact.Text = *s
		reg.fact.Resolved = true
	} else if ce != nil {
		reg.pending = ce
	}
	if !f.allowExpansion(64 + len(reg.fact.Text)) {
		return false
	}
	f.instructions = append(f.instructions, reg)
	return true
}

func (m *moduleSummary) resolvePendingInstructions(modules map[string]*moduleSummary) {
	for i := range m.instructions {
		if m.remaining < 0 {
			return
		}
		reg := &m.instructions[i]
		if reg.pending != nil {
			if s := m.evalConstString(modules, reg.pending); s != nil {
				reg.fact.Text = *s
				reg.fact.Resolved = true
			}
			reg.pending = nil
		}
	}
}

func (m *moduleSummary) emitInstructions(result *Result) bool {
	if len(m.instructions) == 0 {
		return true
	}
	order := make([]int, len(m.instructions))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		la, lb := m.instructions[a].fact.Location, m.instructions[b].fact.Location
		if cmp := strings.Compare(la.Path, lb.Path); cmp != 0 {
			return cmp
		}
		if la.StartLine != lb.StartLine {
			if la.StartLine < lb.StartLine {
				return -1
			}
			return 1
		}
		if la.StartColumn != lb.StartColumn {
			if la.StartColumn < lb.StartColumn {
				return -1
			}
			return 1
		}
		return 0
	})
	for ordinal, idx := range order {
		fact := m.instructions[idx].fact
		fact.InstructionID = model.InstructionIDForLanguage(model.LangPython, m.path, ordinal+1)
		if !m.allowExpansion(64 + len(fact.Text) + len(fact.InstructionID)) {
			return false
		}
		result.ServerInstructions = append(result.ServerInstructions, fact)
	}
	return true
}

func (f *sourceFile) recordPromptDecorator(dec, fn, args *sitter.Node, env *scope, loop bool, receiver binding, objNode *sitter.Node) (bool, bool) {
	if f.remaining < 0 {
		return false, true
	}
	trusted := objNode != nil && f.isTrustedImportedServer(objNode, env)
	concrete := receiver.qualified == serverInstance || trusted
	deferred := !concrete && receiver.low == nil && receiver.origin.kind != originNone && receiver.origin.wrapper == nil
	if !concrete && !deferred {
		return true, false
	}
	reg, ok := f.buildPromptRegistration(dec, fn, args, env)
	if !ok {
		return false, true
	}
	if concrete {
		f.prompts = append(f.prompts, reg)
	} else {
		f.deferredPrompts = append(f.deferredPrompts, deferredPromptReg{origin: receiver.origin, reg: reg})
	}
	return true, true
}

func (f *sourceFile) buildPromptRegistration(dec, fn, args *sitter.Node, env *scope) (promptRegistration, bool) {
	if !f.allowRegistration() {
		return promptRegistration{}, false
	}
	var nameNode *sitter.Node
	if args != nil {
		nameNode = f.keyword(args, "name")
		if nameNode == nil {
			if first := firstChild(args); first != nil && first.Kind() != "keyword_argument" &&
				first.Kind() != "dictionary_splat" && first.Kind() != "list_splat" {
				nameNode = first
			}
		}
	}
	var name *string
	var pendingName *constExpr
	unresolvedName := false
	nameGap := false
	if nameNode != nil && nameNode.Kind() != "none" {
		if s := f.metadataLiteral(nameNode, env); s != nil && *s != "" {
			name = s
		} else if ce := f.buildConstExpr(nameNode, env); ce != nil {
			pendingName = ce
		} else {
			unresolvedName = true
			nameGap = true
		}
	} else {
		defaultName := f.text(fn.ChildByFieldName("name"))
		if defaultName != "" {
			name = &defaultName
		} else {
			unresolvedName = true
		}
	}
	var title *string
	var pendingTitle *constExpr
	if titleNode := f.keyword(args, "title"); titleNode != nil && titleNode.Kind() != "none" {
		if s, ce := f.pyPromptStringValue(titleNode, env); s != nil {
			title = s
		} else if ce != nil {
			pendingTitle = ce
		}
	}
	descNode := f.keyword(args, "description")
	if descNode != nil && descNode.Kind() == "none" {
		descNode = nil
	}
	if descNode == nil {
		descNode = docstring(fn)
	}
	var desc *string
	var pendingDesc *constExpr
	descResolved := true
	if descNode != nil {
		if s, ce := f.pyPromptStringValue(descNode, env); s != nil {
			desc = s
		} else {
			descResolved = false
			if ce != nil {
				pendingDesc = ce
			}
		}
	}
	templates := pyBoundPromptTemplates(f.collectPromptTemplatesFromFunction(fn, env))
	var bodyID uintptr
	if body := fn.ChildByFieldName("body"); body != nil {
		bodyID = body.Id()
	}
	reg := promptRegistration{
		fact: model.PromptFact{
			DeclarationLocation: f.location(dec),
			SourceLocation:      f.location(fn),
			DeclaredTitle:       title,
			DeclaredDescription: desc,
			DescriptionResolved: descResolved,
			Arguments:           f.promptArgumentsFromFunction(fn, env),
			TemplateLiterals:    templates,
		},
		name:           name,
		pendingName:    pendingName,
		pendingDesc:    pendingDesc,
		pendingTitle:   pendingTitle,
		unresolvedName: unresolvedName,
		nameGap:        nameGap,
		bodyID:         bodyID,
	}
	if name != nil {
		reg.fact.Name = *name
	}
	metadata := 256 + len(reg.fact.Name) + len(templates)*16
	if desc != nil {
		metadata += len(*desc)
	}
	for _, arg := range reg.fact.Arguments {
		metadata += 64 + len(arg.Name)
		if arg.Description != nil {
			metadata += len(*arg.Description)
		}
	}
	if !f.allowExpansion(metadata) {
		return promptRegistration{}, false
	}
	return reg, true
}

func (f *sourceFile) promptArgumentsFromFunction(fn *sitter.Node, env *scope) []model.PromptArgument {
	var out []model.PromptArgument
	if fn == nil {
		return nil
	}
	method := f.methodClass(fn) != nil
	for param := range children(fn.ChildByFieldName("parameters")) {
		switch param.Kind() {
		case "positional_separator", "keyword_separator":
			continue
		case "list_splat_pattern", "dictionary_splat_pattern":
			continue
		}
		if f.isContextParam(param, env) {
			continue
		}
		ident := parameterName(param)
		if ident == nil {
			continue
		}
		name := f.text(ident)
		if method && (name == "self" || name == "cls") && len(out) == 0 {
			continue
		}
		p := f.parameter(name, param, env)
		required := true
		switch param.Kind() {
		case "default_parameter", "typed_default_parameter":
			required = false
		}
		if param.ChildByFieldName("value") != nil {
			required = false
		}
		out = append(out, model.PromptArgument{
			Name:                name,
			Required:            required,
			Description:         p.Description,
			DescriptionResolved: p.DescriptionResolved,
		})
	}
	return out
}

func (f *sourceFile) collectPromptTemplatesFromFunction(fn *sitter.Node, env *scope) []string {
	if fn == nil {
		return nil
	}
	var out []string
	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || depth > maxDepth || f.remaining < 0 || len(out) >= maxFunctionTemplateFragments {
			return
		}
		if n.Id() != fn.Id() {
			switch n.Kind() {
			case "function_definition", "class_definition", "lambda":
				return
			}
		}
		if n.Kind() == "return_statement" {
			f.collectPromptTemplateExpr(firstChild(n), env, 0, &out)
			return
		}
		for child := range children(n) {
			visit(child, depth+1)
		}
	}
	visit(fn.ChildByFieldName("body"), 0)
	return out
}

func (f *sourceFile) collectPromptTemplatesFromBlock(body *sitter.Node, env *scope) []string {
	var out []string
	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || depth > maxDepth || f.remaining < 0 || len(out) >= maxFunctionTemplateFragments {
			return
		}
		switch n.Kind() {
		case "function_definition", "class_definition", "lambda":
			return
		case "return_statement":
			f.collectPromptTemplateExpr(firstChild(n), env, 0, &out)
			return
		}
		for child := range children(n) {
			visit(child, depth+1)
		}
	}
	visit(body, 0)
	return out
}

func (f *sourceFile) collectPromptTemplateExpr(expr *sitter.Node, env *scope, depth int, out *[]string) {
	if expr == nil || depth > 16 || f.remaining < 0 || len(*out) >= maxFunctionTemplateFragments {
		return
	}
	for d := 0; expr != nil && expr.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		expr = firstChild(expr)
	}
	if expr == nil {
		return
	}
	add := func(text string) bool {
		if f.remaining < 0 || len(*out) >= maxFunctionTemplateFragments {
			return false
		}
		text = pyTruncateTemplate(text)
		if text == "" {
			return true
		}
		f.remaining -= 8 + len(text)
		if f.remaining < 0 {
			return false
		}
		*out = append(*out, text)
		return true
	}
	if s, _ := f.pyPromptStringValue(expr, env); s != nil {
		add(*s)
		return
	}
	switch expr.Kind() {
	case "concatenated_string":
		for child := range children(expr) {
			f.collectPromptTemplateExpr(child, env, depth+1, out)
		}
	case "binary_operator":
		if op := expr.ChildByFieldName("operator"); op != nil && f.text(op) == "+" {
			f.collectPromptTemplateExpr(expr.ChildByFieldName("left"), env, depth+1, out)
			f.collectPromptTemplateExpr(expr.ChildByFieldName("right"), env, depth+1, out)
		}
	case "string":
		for _, part := range f.pyFStringParts(expr) {
			if !add(part) {
				return
			}
		}
	case "list", "tuple", "dictionary", "pair", "keyword_argument", "call", "argument_list",
		"conditional_expression", "boolean_operator":
		for child := range children(expr) {
			f.collectPromptTemplateExpr(child, env, depth+1, out)
		}
	}
}

func (f *sourceFile) pyFStringParts(node *sitter.Node) []string {
	if node == nil || node.Kind() != "string" {
		return nil
	}
	first := node.NamedChild(0)
	if first == nil || first.Kind() != "string_start" {
		return nil
	}
	if !strings.Contains(strings.ToLower(f.text(first)), "f") {
		return nil
	}
	var parts []string
	var raw strings.Builder
	flush := func() {
		if raw.Len() == 0 {
			return
		}
		decoded := decodeEscapes(raw.String())
		raw.Reset()
		if decoded != nil && *decoded != "" {
			parts = append(parts, *decoded)
		}
	}
	for child := range children(node) {
		switch child.Kind() {
		case "string_start", "string_end":
			continue
		case "interpolation":
			flush()
		case "string_content", "escape_sequence":
			raw.WriteString(f.text(child))
		}
	}
	flush()
	return parts
}

func (f *sourceFile) promptListReturn(stmt *sitter.Node, env *scope, state walkState) bool {
	seq := firstChild(stmt)
	for depth := 0; seq != nil && seq.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		seq = firstChild(seq)
	}
	if seq == nil || (seq.Kind() != "list" && seq.Kind() != "tuple") {
		f.registrationGap(stmt, "unresolved_prompt")
		return f.remaining >= 0
	}
	for entry := range children(seq) {
		if !f.allowRegistration() {
			return false
		}
		reg, ok := f.parseListedPrompt(entry, env)
		if !ok {
			return false
		}
		if reg == nil {
			f.registrationGap(entry, "unresolved_prompt")
			continue
		}
		reg.listedServer = state.low.server.key
		reg.provisional = state.low.server.provisional
		f.prompts = append(f.prompts, *reg)
	}
	return f.remaining >= 0
}

func (f *sourceFile) parseListedPrompt(entry *sitter.Node, env *scope) (*promptRegistration, bool) {
	if entry == nil || f.remaining < 0 {
		return nil, true
	}
	var nameNode, descNode, titleNode, argsNode *sitter.Node
	switch entry.Kind() {
	case "call":
		ctor := env.resolve(f.text(entry.ChildByFieldName("function")))
		if ctor != "mcp.types.Prompt" {
			return nil, true
		}
		args := entry.ChildByFieldName("arguments")
		nameNode = f.keyword(args, "name")
		if nameNode == nil {
			if first := firstChild(args); first != nil && first.Kind() != "keyword_argument" &&
				first.Kind() != "dictionary_splat" && first.Kind() != "list_splat" {
				nameNode = first
			}
		}
		descNode = f.keyword(args, "description")
		if descNode == nil {
			if second := nthChild(args, 1); second != nil && second.Kind() != "keyword_argument" &&
				second.Kind() != "dictionary_splat" && second.Kind() != "list_splat" {
				descNode = second
			}
		}
		titleNode = f.keyword(args, "title")
		argsNode = f.keyword(args, "arguments")
	case "dictionary":
		values, _ := f.literalKeys(entry)
		nameNode = values["name"]
		descNode = values["description"]
		titleNode = values["title"]
		argsNode = values["arguments"]
	default:
		return nil, true
	}
	reg := promptRegistration{}
	reg.fact.DeclarationLocation = f.location(entry)
	reg.fact.SourceLocation = f.location(entry)
	reg.fact.DescriptionResolved = true
	if nameNode != nil && nameNode.Kind() != "none" {
		if s := f.metadataLiteral(nameNode, env); s != nil && *s != "" {
			reg.name = s
			reg.fact.Name = *s
		} else if ce := f.buildConstExpr(nameNode, env); ce != nil {
			reg.pendingName = ce
			reg.unresolvedName = true
		} else {
			reg.unresolvedName = true
			reg.nameGap = true
		}
	} else {
		reg.unresolvedName = true
		reg.nameGap = true
	}
	if titleNode != nil && titleNode.Kind() != "none" {
		if s, ce := f.pyPromptStringValue(titleNode, env); s != nil {
			reg.fact.DeclaredTitle = s
		} else if ce != nil {
			reg.pendingTitle = ce
		}
	}
	if descNode != nil && descNode.Kind() != "none" {
		if s, ce := f.pyPromptStringValue(descNode, env); s != nil {
			reg.fact.DeclaredDescription = s
		} else {
			reg.fact.DescriptionResolved = false
			if ce != nil {
				reg.pendingDesc = ce
			}
		}
	}
	if argsNode != nil {
		if !f.parseListedPromptArguments(argsNode, env, &reg) {
			return nil, false
		}
	}
	metadata := 256 + len(reg.fact.Name) + len(reg.fact.TemplateLiterals)*16
	if reg.fact.DeclaredDescription != nil {
		metadata += len(*reg.fact.DeclaredDescription)
	}
	if !f.allowExpansion(metadata) {
		return nil, false
	}
	return &reg, true
}

func (f *sourceFile) parseListedPromptArguments(node *sitter.Node, env *scope, reg *promptRegistration) bool {
	for depth := 0; node != nil && node.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		node = firstChild(node)
	}
	if node == nil || (node.Kind() != "list" && node.Kind() != "tuple") {
		return true
	}
	for item := range children(node) {
		if !f.allowRegistration() {
			return false
		}
		var nameNode, descNode, reqNode *sitter.Node
		switch item.Kind() {
		case "call":
			ctor := env.resolve(f.text(item.ChildByFieldName("function")))
			if ctor != "mcp.types.PromptArgument" {
				continue
			}
			args := item.ChildByFieldName("arguments")
			nameNode = f.keyword(args, "name")
			if nameNode == nil {
				if first := firstChild(args); first != nil && first.Kind() != "keyword_argument" &&
					first.Kind() != "dictionary_splat" && first.Kind() != "list_splat" {
					nameNode = first
				}
			}
			descNode = f.keyword(args, "description")
			reqNode = f.keyword(args, "required")
		case "dictionary":
			values, _ := f.literalKeys(item)
			nameNode = values["name"]
			descNode = values["description"]
			reqNode = values["required"]
		default:
			continue
		}
		if nameNode == nil || nameNode.Kind() == "none" {
			continue
		}
		var name string
		if s := f.metadataLiteral(nameNode, env); s != nil {
			name = *s
		} else if s := f.literal(nameNode); s != nil {
			name = *s
		}
		if name == "" {
			if ce := f.buildConstExpr(nameNode, env); ce != nil {
				// Dynamic argument names are not representable in PromptArgument.
				_ = ce
			}
			continue
		}
		arg := model.PromptArgument{Name: name, DescriptionResolved: true}
		if reqNode != nil {
			text := strings.TrimSpace(f.text(reqNode))
			if reqNode.Kind() == "true" || text == "True" || text == "true" {
				arg.Required = true
			}
		}
		if descNode != nil && descNode.Kind() != "none" {
			if s, ce := f.pyPromptStringValue(descNode, env); s != nil {
				arg.Description = s
			} else {
				arg.DescriptionResolved = false
				if ce != nil {
					reg.pendingArgDescs = append(reg.pendingArgDescs, pendingPromptArgDesc{argName: name, expr: ce})
				}
			}
		}
		reg.fact.Arguments = append(reg.fact.Arguments, arg)
	}
	return true
}

func (m *moduleSummary) resolvePendingPrompts(modules map[string]*moduleSummary) {
	for i := range m.prompts {
		if m.remaining < 0 {
			return
		}
		reg := &m.prompts[i]
		if reg.pendingName != nil {
			if s := m.evalConstString(modules, reg.pendingName); s != nil && *s != "" {
				reg.name = s
				reg.fact.Name = *s
				reg.unresolvedName = false
			} else {
				reg.unresolvedName = true
				reg.nameGap = true
			}
			reg.pendingName = nil
		}
		if reg.pendingTitle != nil {
			if s := m.evalConstString(modules, reg.pendingTitle); s != nil {
				reg.fact.DeclaredTitle = s
			}
			reg.pendingTitle = nil
		}
		if reg.pendingDesc != nil {
			if s := m.evalConstString(modules, reg.pendingDesc); s != nil {
				reg.fact.DeclaredDescription = s
				reg.fact.DescriptionResolved = true
			}
			reg.pendingDesc = nil
		}
		for _, pending := range reg.pendingArgDescs {
			s := m.evalConstString(modules, pending.expr)
			if s == nil {
				continue
			}
			for j := range reg.fact.Arguments {
				if reg.fact.Arguments[j].Name == pending.argName {
					reg.fact.Arguments[j].Description = s
					reg.fact.Arguments[j].DescriptionResolved = true
				}
			}
		}
		reg.pendingArgDescs = nil
	}
	for _, key := range slices.SortedFunc(maps.Keys(m.promptDispatches), cmpInstanceKey) {
		if m.remaining < 0 {
			return
		}
		pd := m.promptDispatches[key]
		if pd == nil || len(pd.pendingBranches) == 0 {
			continue
		}
		for _, pb := range pd.pendingBranches {
			name := m.evalConstString(modules, pb.expr)
			if name == nil || pb.branch.location == nil {
				continue
			}
			if pd.branches == nil {
				pd.branches = make(map[string]promptBranch)
			}
			if _, dup := pd.branches[*name]; dup {
				pd.branches[*name] = promptBranch{}
			} else {
				pd.branches[*name] = pb.branch
			}
		}
		pd.pendingBranches = nil
	}
}

func (m *moduleSummary) linkPrompts(ctx context.Context, modules map[string]*moduleSummary, globalPromptDispatches map[serverInstanceKey]*promptDispatch, globalPromptListings map[serverInstanceKey]bool, result *Result) bool {
	if ctx.Err() != nil || m.remaining < 0 {
		return false
	}
	emissions := make([]promptEmission, 0, len(m.prompts))
	for _, reg := range m.prompts {
		emissions = append(emissions, promptEmission{reg: reg})
	}
	for i := range emissions {
		if ctx.Err() != nil || m.remaining < 0 {
			return false
		}
		reg := &emissions[i].reg
		if reg.listedServer == (serverInstanceKey{}) {
			continue
		}
		pd := globalPromptDispatches[reg.listedServer]
		if pd == nil {
			pd = m.promptDispatches[reg.listedServer]
		}
		if pd == nil {
			continue
		}
		name := ""
		if reg.name != nil {
			name = *reg.name
		}
		if branch, ok := pd.branches[name]; ok && branch.location != nil {
			reg.fact.SourceLocation = branch.location
			reg.fact.TemplateLiterals = pyBoundPromptTemplates(append(reg.fact.TemplateLiterals, branch.templates...))
			reg.body = branch.body
			reg.branch = branch.location
			reg.dispatchArgPos = 2
		} else if pd.reader != nil && len(pd.branches) == 0 {
			loc := pd.reader.location
			reg.fact.SourceLocation = &loc
			reg.fact.TemplateLiterals = pyBoundPromptTemplates(pd.reader.templates)
			reg.body = pd.reader.body
			reg.branch = nil
			reg.dispatchArgPos = 2
		}
	}
	for _, key := range slices.SortedFunc(maps.Keys(m.promptDispatches), cmpInstanceKey) {
		if ctx.Err() != nil || m.remaining < 0 {
			return false
		}
		if globalPromptListings[key] {
			continue
		}
		pd := globalPromptDispatches[key]
		if pd == nil {
			pd = m.promptDispatches[key]
		}
		if pd == nil {
			continue
		}
		if len(pd.branches) > 0 {
			for _, name := range slices.Sorted(maps.Keys(pd.branches)) {
				branch := pd.branches[name]
				if branch.location == nil {
					continue
				}
				loc := *branch.location
				nameCopy := name
				fact := model.PromptFact{
					DeclarationLocation: &loc,
					SourceLocation:      &loc,
					Name:                name,
					DescriptionResolved: true,
					TemplateLiterals:    pyBoundPromptTemplates(branch.templates),
				}
				emissions = append(emissions, promptEmission{reg: promptRegistration{
					fact: fact, name: &nameCopy, listedServer: key,
					body: branch.body, branch: &loc, dispatchArgPos: 2,
				}})
			}
		} else if pd.reader != nil {
			loc := pd.reader.location
			fact := model.PromptFact{
				DeclarationLocation: &loc,
				SourceLocation:      &loc,
				DescriptionResolved: true,
				TemplateLiterals:    pyBoundPromptTemplates(pd.reader.templates),
			}
			emissions = append(emissions, promptEmission{reg: promptRegistration{
				fact: fact, unresolvedName: true, listedServer: key,
				body: pd.reader.body, dispatchArgPos: 2,
			}})
		}
	}
	order := make([]int, len(emissions))
	for i := range order {
		order[i] = i
	}
	locationOf := func(reg *promptRegistration) *model.Location {
		if reg.fact.DeclarationLocation != nil {
			return reg.fact.DeclarationLocation
		}
		return reg.fact.SourceLocation
	}
	slices.SortStableFunc(order, func(a, b int) int {
		la, lb := locationOf(&emissions[a].reg), locationOf(&emissions[b].reg)
		if la == nil && lb != nil {
			return -1
		}
		if la != nil && lb == nil {
			return 1
		}
		if la == nil {
			return 0
		}
		if la.Path != lb.Path {
			if la.Path < lb.Path {
				return -1
			}
			return 1
		}
		if la.StartLine != lb.StartLine {
			if la.StartLine < lb.StartLine {
				return -1
			}
			return 1
		}
		if la.StartColumn != lb.StartColumn {
			if la.StartColumn < lb.StartColumn {
				return -1
			}
			return 1
		}
		return 0
	})
	counts := make(map[string]int)
	unknown := 0
	for _, idx := range order {
		if ctx.Err() != nil || m.remaining < 0 {
			return false
		}
		reg := &emissions[idx].reg
		if reg.name == nil || reg.unresolvedName {
			unknown++
			reg.fact.PromptID = model.PromptIDForLanguage(model.LangPython, m.path, nil, unknown)
		} else {
			name := *reg.name
			counts[name]++
			reg.fact.PromptID = model.PromptIDForLanguage(model.LangPython, m.path, &name, counts[name])
		}
		if reg.nameGap {
			loc := reg.fact.DeclarationLocation
			if loc == nil {
				loc = reg.fact.SourceLocation
			}
			if loc != nil {
				if !m.allowExpansion(64 + len(m.path)) {
					return false
				}
				result.UnresolvedRegistrations = append(result.UnresolvedRegistrations, model.UnresolvedRegistration{
					Path: loc.Path, Line: loc.StartLine, Reason: "computed_name",
				})
			}
		}
		reg.fact.TemplateLiterals = pyBoundPromptTemplates(reg.fact.TemplateLiterals)
		if !m.allowExpansion(256 + len(reg.fact.PromptID) + len(reg.fact.Name)) {
			return false
		}
	}
	for i := range emissions {
		reg := &emissions[i].reg
		if reg.body.graph != nil && reg.fact.SourceLocation != nil {
			params := make(map[string]bool, len(reg.fact.Arguments))
			for _, arg := range reg.fact.Arguments {
				if arg.Name != "" {
					params[arg.Name] = true
				}
			}
			s := facts.Surface{ID: reg.fact.PromptID, Name: reg.fact.Name, Location: *reg.fact.SourceLocation, Branch: reg.branch}
			m.propagate(ctx, modules, result, reg.body.graph, s, params, reg.dispatchArgPos)
			if m.remaining < 0 {
				return false
			}
		}
		result.Prompts = append(result.Prompts, reg.fact)
	}
	return m.remaining >= 0
}

func buildGlobalPromptDispatches(files []string, modules map[string]*moduleSummary) (map[serverInstanceKey]*promptDispatch, map[serverInstanceKey]bool) {
	dispatches := make(map[serverInstanceKey]*promptDispatch)
	listings := make(map[serverInstanceKey]bool)
	for _, file := range files {
		mod := modules[file]
		if mod == nil {
			continue
		}
		for _, key := range slices.SortedFunc(maps.Keys(mod.promptDispatches), cmpInstanceKey) {
			mergePromptDispatch(dispatches, key, mod.promptDispatches[key])
		}
		for i := range mod.prompts {
			if key := mod.prompts[i].listedServer; key != (serverInstanceKey{}) {
				listings[key] = true
			}
		}
	}
	return dispatches, listings
}

func mergePromptDispatch(dest map[serverInstanceKey]*promptDispatch, key serverInstanceKey, src *promptDispatch) {
	if src == nil {
		return
	}
	cur := dest[key]
	if cur == nil {
		cur = &promptDispatch{}
		dest[key] = cur
	}
	cur.readers += src.readers
	if cur.branches == nil && len(src.branches) > 0 {
		cur.branches = make(map[string]promptBranch)
	}
	for _, name := range slices.Sorted(maps.Keys(src.branches)) {
		branch := src.branches[name]
		if _, dup := cur.branches[name]; dup {
			cur.branches[name] = promptBranch{}
		} else {
			cur.branches[name] = branch
		}
	}
	cur.pendingBranches = append(cur.pendingBranches, src.pendingBranches...)
	if src.reader != nil && cur.reader == nil {
		r := *src.reader
		cur.reader = &r
	}
}
