package python

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

var hintKeys = [...]string{"readOnlyHint", "destructiveHint", "openWorldHint"}
var hintSnakeKeys = [...]string{"read_only_hint", "destructive_hint", "open_world_hint"}

func isToolAnnotationsClass(class string) bool {
	if !strings.HasSuffix(class, ".ToolAnnotations") {
		return false
	}
	return strings.HasPrefix(class, "mcp.") || strings.HasPrefix(class, "mcp_types.") || strings.HasPrefix(class, "fastmcp.")
}

func keywordHint(args *sitter.Node, f *sourceFile, camel, snake string) *sitter.Node {
	if args == nil {
		return nil
	}
	if value := f.keyword(args, camel); value != nil {
		return value
	}
	if snake != "" {
		return f.keyword(args, snake)
	}
	return nil
}

// A missing hint stays nil. An unevaluable hint also gets a coverage record.
func (f *sourceFile) readHints(tool *registration, args *sitter.Node, env *scope) (hints model.Annotations, declaredTitle *string, titleOpaque, annotationTitleOpaque bool) {
	return f.readHintsMode(tool, args, env, false)
}

// readHintsIgnoringSplat is used when a dictionary splat is known to be a
// statically summarized helper, so only explicit keyword metadata remains.
func (f *sourceFile) readHintsIgnoringSplat(tool *registration, args *sitter.Node, env *scope) (hints model.Annotations, declaredTitle *string, titleOpaque, annotationTitleOpaque bool) {
	return f.readHintsMode(tool, args, env, true)
}

func (f *sourceFile) readHintsMode(tool *registration, args *sitter.Node, env *scope, ignoreSplat bool) (hints model.Annotations, declaredTitle *string, titleOpaque, annotationTitleOpaque bool) {
	values := [...]**bool{&hints.ReadOnlyHint, &hints.DestructiveHint, &hints.OpenWorldHint}
	annotation := f.keyword(args, "annotations")
	var nested *sitter.Node
	if annotation != nil && annotation.Kind() == "call" {
		class := env.resolve(f.text(annotation.ChildByFieldName("function")))
		if isToolAnnotationsClass(class) {
			nested = annotation.ChildByFieldName("arguments")
		}
	}
	outerSplat := !ignoreSplat && keywordSplat(args) != nil
	hasSplat := outerSplat || keywordSplat(nested) != nil

	if outerTitle := f.keyword(args, "title"); outerTitle != nil {
		if outerTitle.Kind() != "none" {
			var ok bool
			declaredTitle, ok = f.description(tool, "title", outerTitle, env)
			titleOpaque = !ok
		}
	} else if outerSplat {
		titleOpaque = true
	}

	var dictTitle *sitter.Node
	dictComplete := true
	if annotation != nil && annotation.Kind() == "dictionary" {
		fields, complete := f.literalKeys(annotation)
		dictTitle = fields["title"]
		dictComplete = complete
	}
	switch {
	case hasSplat || (annotation != nil && annotation.Kind() != "none" && nested == nil && annotation.Kind() != "dictionary"):
		annotationTitleOpaque = true
	case dictTitle != nil && dictTitle.Kind() != "none":
		var ok bool
		hints.Title, ok = f.description(tool, "annotation:title", dictTitle, env)
		annotationTitleOpaque = !ok
	case !dictComplete:
		annotationTitleOpaque = true
	case nested != nil:
		if title := f.keyword(nested, "title"); title != nil && title.Kind() != "none" {
			var ok bool
			hints.Title, ok = f.description(tool, "annotation:title", title, env)
			annotationTitleOpaque = !ok
		}
	}
	opaque := hasSplat || (annotation != nil && annotation.Kind() != "none" && nested == nil)
	for i, key := range hintKeys {
		snake := hintSnakeKeys[i]
		value := keywordHint(args, f, key, snake)
		if value == nil {
			value = keywordHint(nested, f, key, snake)
		}
		if !opaque {
			if value == nil || value.Kind() == "none" {
				continue
			}
			switch value.Kind() {
			case "true", "false":
				b := value.Kind() == "true"
				*values[i] = &b
				continue
			}
		}
		tool.gaps = append(tool.gaps, "annotation:"+key)
	}
	return hints, declaredTitle, titleOpaque, annotationTitleOpaque
}

// kwargsAnnotationSummary is the CST-free description of a statically
// analyzable annotations value in a kwargs helper return dictionary.
type kwargsAnnotationSummary struct {
	hints       model.Annotations
	titleExpr   *constExpr
	titleOpaque bool
	gaps        []string
}

// summarizeKwargsAnnotation folds a ToolAnnotations(...) call or a complete
// dictionary literal without splats. Anything dynamic fails closed.
func (f *sourceFile) summarizeKwargsAnnotation(annotation *sitter.Node, env *scope, shadowed map[string]bool) (*kwargsAnnotationSummary, bool) {
	for depth := 0; annotation != nil && annotation.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		annotation = firstChild(annotation)
	}
	if annotation == nil {
		return nil, false
	}
	shadowedEnv := f.withShadowedScope(env, shadowed)
	var fields map[string]*sitter.Node
	switch annotation.Kind() {
	case "dictionary":
		var complete bool
		fields, complete = f.literalKeys(annotation)
		if !complete {
			return nil, false
		}
	case "call":
		callee := annotation.ChildByFieldName("function")
		if callee != nil && callee.Kind() == "identifier" && shadowed[f.text(callee)] {
			return nil, false
		}
		if !f.isAnnotationsCallee(callee, shadowedEnv) {
			return nil, false
		}
		fields = make(map[string]*sitter.Node)
		for arg := range children(annotation.ChildByFieldName("arguments")) {
			if arg.Kind() != "keyword_argument" {
				return nil, false
			}
			name := f.text(arg.ChildByFieldName("name"))
			if _, dup := fields[name]; dup {
				return nil, false
			}
			fields[name] = arg.ChildByFieldName("value")
		}
	default:
		return nil, false
	}
	summary := &kwargsAnnotationSummary{}
	if title := fields["title"]; title != nil && title.Kind() != "none" {
		if s := f.metadataLiteral(title, shadowedEnv); s != nil {
			v := *s
			summary.hints.Title = &v
		} else if ce := f.kwargsConstExpr(title, env, shadowed); ce != nil {
			summary.titleExpr = ce
		} else {
			summary.titleOpaque = true
			summary.gaps = append(summary.gaps, "annotation:title")
		}
	}
	values := [...]**bool{&summary.hints.ReadOnlyHint, &summary.hints.DestructiveHint, &summary.hints.OpenWorldHint}
	for i, key := range hintKeys {
		value := fields[key]
		if value == nil {
			value = fields[hintSnakeKeys[i]]
		}
		if value == nil || value.Kind() == "none" {
			continue
		}
		switch value.Kind() {
		case "true", "false":
			b := value.Kind() == "true"
			*values[i] = &b
		default:
			summary.gaps = append(summary.gaps, "annotation:"+key)
		}
	}
	return summary, true
}

func applyKwargsAnnotationSummary(tool *registration, summary *kwargsAnnotationSummary) {
	mergeKwargsAnnotationSummary(tool, summary, [3]bool{})
}

func mergeKwargsAnnotationSummary(tool *registration, summary *kwargsAnnotationSummary, explicitHint [3]bool) {
	if tool == nil || summary == nil {
		return
	}
	tool.Annotations.Title = summary.hints.Title
	if summary.titleExpr != nil {
		tool.pendingAnnTitle = summary.titleExpr
	}
	tool.AnnotationTitleOpaque = summary.titleOpaque
	if !explicitHint[0] {
		tool.Annotations.ReadOnlyHint = summary.hints.ReadOnlyHint
	}
	if !explicitHint[1] {
		tool.Annotations.DestructiveHint = summary.hints.DestructiveHint
	}
	if !explicitHint[2] {
		tool.Annotations.OpenWorldHint = summary.hints.OpenWorldHint
	}
	for _, gap := range summary.gaps {
		skip := false
		for i, key := range hintKeys {
			if explicitHint[i] && gap == "annotation:"+key {
				skip = true
				break
			}
		}
		if !skip {
			appendToolGap(tool, gap)
		}
	}
}

func applyDynamicKwargsAnnotations(tool *registration) {
	applyDynamicKwargsAnnotationsWithExplicit(tool, [3]bool{})
}

func applyDynamicKwargsAnnotationsWithExplicit(tool *registration, explicitHint [3]bool) {
	if tool == nil {
		return
	}
	tool.AnnotationTitleOpaque = true
	for i, key := range hintKeys {
		if !explicitHint[i] {
			appendToolGap(tool, "annotation:"+key)
		}
	}
}

func keywordSplat(args *sitter.Node) *sitter.Node {
	for arg := range children(args) {
		if arg.Kind() == "dictionary_splat" {
			return arg
		}
	}
	return nil
}
