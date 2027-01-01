package python

import (
	"maps"
	"reflect"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

// kwargsHelperSummary is the CST-free shape of a function that always returns
// a dictionary literal and can be unpacked as **helper(...) in a tool
// registration.
type kwargsHelperSummary struct {
	hasNameKey            bool
	nameExpr              *constExpr
	titleExpr             *constExpr
	descExpr              *constExpr
	hasDynamicTitle       bool
	hasDynamicDesc        bool
	annotations           *kwargsAnnotationSummary
	hasDynamicAnnotations bool
}

type pendingKwargsHelper struct {
	ref                 summaryRef
	site                model.Location
	explicitName        bool
	explicitDesc        bool
	explicitTitle       bool
	explicitAnnotations bool
	explicitHints       bool
	explicitHint        [3]bool
	hasFallbackDoc      bool
	fallbackDoc         *string
	fallbackDocResolved bool
	fallbackDocVisible  bool
	fallbackDocGap      bool
	noHandler           bool
}

func appendToolGap(tool *registration, field string) {
	if tool == nil || field == "" || slices.Contains(tool.gaps, field) {
		return
	}
	tool.gaps = append(tool.gaps, field)
}

func appendModuleRegistrationGap(m *moduleSummary, site model.Location, reason string) {
	if m == nil || !m.allowExpansion(64+len(site.Path)) {
		return
	}
	m.registrations = append(m.registrations, model.UnresolvedRegistration{
		Path: site.Path, Line: site.StartLine, Reason: reason,
	})
}

func (f *sourceFile) withShadowedScope(env *scope, shadowed map[string]bool) *scope {
	if env == nil || len(shadowed) == 0 {
		return env
	}
	names := make(map[string]binding, len(shadowed))
	writes := maps.Clone(env.writes)
	if writes == nil {
		writes = make(map[string]bool, len(shadowed))
	}
	for name := range shadowed {
		names[name] = binding{}
		writes[name] = true
	}
	return &scope{parent: env, names: names, writes: writes}
}

func (f *sourceFile) collectLocalTargets(body *sitter.Node) (map[string]bool, bool) {
	locals := make(map[string]bool)
	if body == nil {
		return locals, true
	}
	steps := 0
	complete := true
	var walk func(n *sitter.Node, depth int)
	walk = func(n *sitter.Node, depth int) {
		if n == nil || !complete {
			return
		}
		if depth > maxDepth || steps >= 20000 {
			complete = false
			return
		}
		steps++
		if n.Id() != body.Id() {
			switch n.Kind() {
			case "function_definition", "class_definition", "lambda":
				if name := n.ChildByFieldName("name"); name != nil {
					locals[f.text(name)] = true
				}
				return
			}
		}
		switch n.Kind() {
		case "assignment", "augmented_assignment", "named_expression":
			f.eachTarget(n.ChildByFieldName("left"), func(name string) { locals[name] = true }, 0)
			if left := n.ChildByFieldName("left"); left == nil {
				f.eachTarget(n.ChildByFieldName("name"), func(name string) { locals[name] = true }, 0)
			}
		case "for_statement":
			f.eachTarget(n.ChildByFieldName("left"), func(name string) { locals[name] = true }, 0)
		case "as_pattern":
			if alias := n.ChildByFieldName("alias"); alias != nil {
				if alias.Kind() == "as_pattern_target" {
					alias = firstChild(alias)
				}
				f.eachTarget(alias, func(name string) { locals[name] = true }, 0)
			}
		case "delete_statement":
			for target := range children(n) {
				f.eachTarget(target, func(name string) { locals[name] = true }, 0)
			}
		case "import_statement", "import_from_statement":
			for item := range children(n) {
				if mod := n.ChildByFieldName("module_name"); mod != nil && mod.Id() == item.Id() {
					continue
				}
				if item.Kind() == "aliased_import" {
					if alias := item.ChildByFieldName("alias"); alias != nil {
						locals[f.text(alias)] = true
					}
				} else if item.Kind() == "dotted_name" {
					first, _, _ := strings.Cut(f.text(item), ".")
					if first != "" {
						locals[first] = true
					}
				}
			}
		}
		for child := range children(n) {
			walk(child, depth+1)
		}
	}
	walk(body, 0)
	return locals, complete
}

func (f *sourceFile) collectFnShadowedNames(fn, body *sitter.Node) (map[string]bool, bool) {
	shadowed, ok := f.collectLocalTargets(body)
	if !ok {
		return nil, false
	}
	for _, p := range f.rawFunctionParams(fn) {
		shadowed[p.name] = true
	}
	return shadowed, true
}

func (f *sourceFile) kwargsConstExpr(n *sitter.Node, env *scope, shadowed map[string]bool) *constExpr {
	if n == nil || f.remaining < 0 {
		return nil
	}
	if n.Kind() == "identifier" && shadowed[f.text(n)] {
		return nil
	}
	ce := f.buildConstExpr(n, f.withShadowedScope(env, shadowed))
	if ce == nil {
		return nil
	}
	switch ce.kind {
	case constExprString, constExprImport, constExprMember, constExprEnumVal:
		return ce
	}
	return nil
}

// callsiteSummaryRef resolves a callee expression to a local function ID or an
// imported/re-exported symbol reference for post-parse summary lookup.
func (f *sourceFile) callsiteSummaryRef(callee *sitter.Node, env *scope) (summaryRef, bool) {
	if callee == nil || env == nil {
		return summaryRef{}, false
	}
	switch callee.Kind() {
	case "identifier":
		name := f.text(callee)
		b := env.lookup(name)
		if b.fn != nil {
			return summaryRef{local: true, file: f.path, fnID: b.fn.id}, true
		}
		if b.imported.file != "" && b.imported.name != "" {
			return summaryRef{sym: b.imported}, true
		}
		if sym, ok := f.hoistedFunctionRef(callee, env); ok {
			return summaryRef{sym: sym}, true
		}
	case "attribute":
		if sym := f.moduleAttrSymbol(callee.ChildByFieldName("object"), f.text(callee.ChildByFieldName("attribute")), env); sym.file != "" {
			return summaryRef{sym: sym}, true
		}
	}
	return summaryRef{}, false
}

// kwargsHelperCallRef returns the helper function referenced by a single
// **callee(...) dictionary splat argument.
func (f *sourceFile) kwargsHelperCallRef(args *sitter.Node, env *scope) (summaryRef, bool) {
	if args == nil || env == nil {
		return summaryRef{}, false
	}
	var splat *sitter.Node
	for arg := range children(args) {
		if arg.Kind() != "dictionary_splat" {
			continue
		}
		if splat != nil {
			return summaryRef{}, false // Multiple splats can overwrite each other.
		}
		splat = arg
	}
	if splat == nil {
		return summaryRef{}, false
	}
	inner := firstChild(splat)
	for depth := 0; inner != nil && inner.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		inner = firstChild(inner)
	}
	if inner == nil || inner.Kind() != "call" {
		return summaryRef{}, false
	}
	return f.callsiteSummaryRef(inner.ChildByFieldName("function"), env)
}

func (f *sourceFile) kwargsExplicitFlags(args *sitter.Node) (hasTitle, hasAnnotations, hasHints bool, explicitHint [3]bool) {
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" {
			continue
		}
		name := f.text(arg.ChildByFieldName("name"))
		switch name {
		case "title":
			hasTitle = true
		case "annotations":
			hasAnnotations = true
		default:
			for i, key := range hintKeys {
				if name == key || name == hintSnakeKeys[i] {
					hasHints = true
					explicitHint[i] = true
				}
			}
		}
	}
	return hasTitle, hasAnnotations, hasHints, explicitHint
}

type kwargsReturnDictSummary struct {
	hasName             bool
	nameExpr            *constExpr
	hasTitle, titleNone bool
	titleExpr           *constExpr
	hasDesc, descNone   bool
	descExpr            *constExpr
	hasAnn, annNone     bool
	ann                 *kwargsAnnotationSummary
}

func summarizeKwargsReturnDict(f *sourceFile, dict *sitter.Node, env *scope, shadowed map[string]bool) (r kwargsReturnDictSummary, ok bool) {
	if dict == nil || dict.Kind() != "dictionary" || dict.NamedChildCount() > maxStaticListItems {
		return r, false
	}
	keys, complete := f.literalKeys(dict)
	if !complete || !f.allowExpansion(32+len(keys)*16) {
		return r, false
	}
	if v, present := keys["name"]; present {
		r.hasName = true
		if v.Kind() != "none" {
			r.nameExpr = f.kwargsConstExpr(v, env, shadowed)
		}
	}
	if v, present := keys["title"]; present {
		r.hasTitle = true
		if v.Kind() == "none" {
			r.titleNone = true
		} else {
			r.titleExpr = f.kwargsConstExpr(v, env, shadowed)
		}
	}
	if v, present := keys["description"]; present {
		r.hasDesc = true
		if v.Kind() == "none" {
			r.descNone = true
		} else {
			r.descExpr = f.kwargsConstExpr(v, env, shadowed)
		}
	}
	if v, present := keys["annotations"]; present {
		r.hasAnn = true
		if v.Kind() == "none" {
			r.annNone = true
		} else {
			r.ann, ok = f.summarizeKwargsAnnotation(v, env, shadowed)
			if !ok {
				r.ann = nil
			}
		}
	}
	return r, true
}

func sameConstExpr(a, b *constExpr) bool {
	if a == nil || b == nil {
		return a == b
	}
	return reflect.DeepEqual(a, b)
}

func allSameConstExpr(exprs []*constExpr) *constExpr {
	if len(exprs) == 0 || exprs[0] == nil {
		return nil
	}
	first := exprs[0]
	for _, e := range exprs[1:] {
		if e == nil || !sameConstExpr(first, e) {
			return nil
		}
	}
	return first
}

// summarizeKwargsHelper analyzes a function whose every return statement
// returns a dictionary literal without a dictionary splat. The body is capped
// at 64 statements and the returned summary contains no CST pointers.
func (f *sourceFile) summarizeKwargsHelper(fn *sitter.Node, outer *scope) *kwargsHelperSummary {
	if fn == nil || fn.Kind() != "function_definition" || outer == nil || f.remaining < 0 {
		return nil
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	statements := 0
	steps := 0
	var returns []*sitter.Node
	ok := true
	var walk func(n *sitter.Node, depth int)
	walk = func(n *sitter.Node, depth int) {
		if !ok || n == nil || depth > maxDepth {
			ok = false
			return
		}
		steps++
		if steps > 20000 {
			ok = false
			return
		}
		if n.Id() != body.Id() {
			switch n.Kind() {
			case "function_definition", "class_definition", "decorated_definition", "lambda":
				statements++
				if statements > 64 {
					ok = false
				}
				return
			}
		}
		switch n.Kind() {
		case "expression_statement", "return_statement", "if_statement", "for_statement", "while_statement",
			"try_statement", "with_statement", "raise_statement", "assert_statement", "pass_statement",
			"break_statement", "continue_statement", "delete_statement", "global_statement", "nonlocal_statement",
			"import_statement", "import_from_statement", "match_statement":
			statements++
			if statements > 64 {
				ok = false
				return
			}
		}
		if n.Kind() == "return_statement" {
			returns = append(returns, n)
			if len(returns) > 64 {
				ok = false
				return
			}
		}
		for child := range children(n) {
			walk(child, depth+1)
		}
	}
	walk(body, 0)
	if !ok || len(returns) == 0 {
		return nil
	}
	shadowed, shadowedOK := f.collectFnShadowedNames(fn, body)
	if !shadowedOK {
		return nil
	}
	fields := make([]kwargsReturnDictSummary, 0, len(returns))
	for _, ret := range returns {
		if f.remaining < 0 {
			return nil
		}
		expr := firstChild(ret)
		for depth := 0; expr != nil && expr.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
			expr = firstChild(expr)
		}
		if expr == nil || expr.Kind() != "dictionary" {
			return nil
		}
		parsed, parsedOK := summarizeKwargsReturnDict(f, expr, outer, shadowed)
		if !parsedOK {
			return nil
		}
		fields = append(fields, parsed)
	}
	n := len(fields)
	summary := &kwargsHelperSummary{}
	namePresent := 0
	var nameExprs []*constExpr
	for _, r := range fields {
		if r.hasName {
			namePresent++
			nameExprs = append(nameExprs, r.nameExpr)
		}
	}
	if namePresent > 0 {
		summary.hasNameKey = true
		if namePresent == n {
			summary.nameExpr = allSameConstExpr(nameExprs)
		}
	}
	titlePresent, titleNone := 0, 0
	var titleExprs []*constExpr
	for _, r := range fields {
		if r.hasTitle {
			titlePresent++
			if r.titleNone {
				titleNone++
			}
			titleExprs = append(titleExprs, r.titleExpr)
		}
	}
	if titlePresent > 0 && titleNone != titlePresent {
		if titlePresent == n {
			if expr := allSameConstExpr(titleExprs); expr != nil {
				summary.titleExpr = expr
			} else {
				summary.hasDynamicTitle = true
			}
		} else {
			summary.hasDynamicTitle = true
		}
	}
	descPresent, descNone := 0, 0
	var descExprs []*constExpr
	for _, r := range fields {
		if r.hasDesc {
			descPresent++
			if r.descNone {
				descNone++
			}
			descExprs = append(descExprs, r.descExpr)
		}
	}
	if descPresent > 0 && descNone != descPresent {
		if descPresent == n {
			if expr := allSameConstExpr(descExprs); expr != nil {
				summary.descExpr = expr
			} else {
				summary.hasDynamicDesc = true
			}
		} else {
			summary.hasDynamicDesc = true
		}
	}
	annPresent, annNone := 0, 0
	var anns []*kwargsAnnotationSummary
	for _, r := range fields {
		if r.hasAnn {
			annPresent++
			if r.annNone {
				annNone++
			}
			anns = append(anns, r.ann)
		}
	}
	if annPresent > 0 && annNone != annPresent {
		if annPresent == n && anns[0] != nil {
			same := true
			for _, a := range anns[1:] {
				if a == nil || !reflect.DeepEqual(anns[0], a) {
					same = false
					break
				}
			}
			if same {
				summary.annotations = anns[0]
			} else {
				summary.hasDynamicAnnotations = true
			}
		} else {
			summary.hasDynamicAnnotations = true
		}
	}
	return summary
}

func resolveKwargsHelperSummary(modules map[string]*moduleSummary, ref summaryRef, depth int, budget *int) *kwargsHelperSummary {
	if depth > maxPropDepth || budget == nil {
		return nil
	}
	if ref.local {
		if *budget < 0 || ref.file == "" || ref.fnID == 0 {
			return nil
		}
		*budget -= 16
		m := modules[ref.file]
		if m == nil {
			return nil
		}
		return m.kwargsHelpers[ref.fnID]
	}
	cur := ref.sym
	seen := make(map[symbol]bool)
	for i := 0; i <= maxPropDepth; i++ {
		*budget -= 16
		if *budget < 0 || cur.file == "" || cur.name == "" || seen[cur] {
			return nil
		}
		seen[cur] = true
		m := modules[cur.file]
		if m == nil {
			return nil
		}
		e, ok := m.exports[cur.name]
		if !ok || e.unstable {
			return nil
		}
		if e.ref.file != "" {
			cur = e.ref
			continue
		}
		if e.fn != nil && e.fn.id != 0 {
			return m.kwargsHelpers[e.fn.id]
		}
		return nil
	}
	return nil
}

func (m *moduleSummary) applyPendingKwargsHelpers(modules map[string]*moduleSummary) {
	for i := range m.tools {
		if m.remaining < 0 {
			return
		}
		t := &m.tools[i]
		p := t.pendingKwargsHelper
		if p == nil {
			continue
		}
		t.pendingKwargsHelper = nil
		if !m.allowExpansion(64 + len(m.path)) {
			return
		}
		summary := resolveKwargsHelperSummary(modules, p.ref, 0, &m.remaining)
		if summary == nil {
			applyOpaqueKwargsFallback(m, t, p)
			continue
		}
		applyKwargsHelperSummary(m, t, p, summary)
	}
}

func applyKwargsHelperSummary(m *moduleSummary, t *registration, p *pendingKwargsHelper, s *kwargsHelperSummary) {
	if !p.explicitName {
		if s.hasNameKey {
			t.name, t.Name, t.inheritName = nil, "", false
			if s.nameExpr != nil {
				t.pendingName = s.nameExpr
			} else {
				t.pendingName = nil
				appendModuleRegistrationGap(m, p.site, "computed_name")
			}
		} else {
			t.pendingName = nil
			t.inheritName = true
		}
	}
	if !p.explicitDesc {
		switch {
		case s.descExpr != nil:
			t.DeclaredDescription, t.DescriptionResolved, t.DescriptionVisibleNUL = nil, false, false
			t.pendingDesc, t.inheritDoc = s.descExpr, false
		case s.hasDynamicDesc:
			t.DeclaredDescription, t.DescriptionResolved, t.DescriptionVisibleNUL = nil, false, false
			t.pendingDesc, t.inheritDoc = nil, false
			appendToolGap(t, "description")
		default:
			t.pendingDesc = nil
			switch {
			case p.hasFallbackDoc:
				t.DeclaredDescription, t.DescriptionResolved = p.fallbackDoc, p.fallbackDocResolved
				t.DescriptionVisibleNUL = p.fallbackDocVisible
				t.inheritDoc = false
				if p.fallbackDocGap {
					appendToolGap(t, "description")
				}
			case p.noHandler:
				t.DeclaredDescription, t.DescriptionResolved, t.inheritDoc = nil, false, false
				appendToolGap(t, "description")
			default:
				t.inheritDoc = true
			}
		}
	}
	if !p.explicitTitle {
		switch {
		case s.titleExpr != nil:
			t.DeclaredTitle, t.TitleOpaque, t.pendingTitle = nil, false, s.titleExpr
		case s.hasDynamicTitle:
			t.DeclaredTitle, t.TitleOpaque, t.pendingTitle = nil, true, nil
		}
	}
	if !p.explicitAnnotations {
		if s.annotations != nil {
			mergeKwargsAnnotationSummary(t, s.annotations, p.explicitHint)
		} else if s.hasDynamicAnnotations {
			applyDynamicKwargsAnnotationsWithExplicit(t, p.explicitHint)
		}
	}
}

// applyOpaqueKwargsFallback restores the fail-closed behavior of an
// unsummarized **splat when the callee is not a recognized kwargs helper.
func applyOpaqueKwargsFallback(m *moduleSummary, t *registration, p *pendingKwargsHelper) {
	if !p.explicitName {
		t.name, t.Name, t.inheritName, t.pendingName = nil, "", false, nil
		appendModuleRegistrationGap(m, p.site, "computed_name")
	}
	if !p.explicitDesc {
		t.DeclaredDescription, t.DescriptionResolved, t.DescriptionVisibleNUL = nil, false, false
		t.pendingDesc, t.inheritDoc = nil, false
		appendToolGap(t, "description")
	}
	t.Annotations = model.Annotations{}
	t.pendingAnnTitle = nil
	applyDynamicKwargsAnnotations(t)
	if !p.explicitTitle {
		t.DeclaredTitle, t.TitleOpaque, t.pendingTitle = nil, true, nil
	}
}

func (f *sourceFile) inDictKeyHelper(n *sitter.Node) bool {
	if n == nil || len(f.dictKeyHelperFns) == 0 {
		return false
	}
	for p := n.Parent(); p != nil; p = p.Parent() {
		if p.Kind() == "function_definition" {
			return f.dictKeyHelperFns[p.Id()]
		}
	}
	return false
}
