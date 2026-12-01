package python

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

var hintKeys = [...]string{"readOnlyHint", "destructiveHint", "openWorldHint"}

// A missing hint stays nil. An unevaluable hint also gets a coverage record.
func (f *sourceFile) readHints(toolID string, args *sitter.Node, env *scope) (hints model.Annotations, declaredTitle *string, titleOpaque, annotationTitleOpaque bool) {
	values := [...]**bool{&hints.ReadOnlyHint, &hints.DestructiveHint, &hints.OpenWorldHint}
	annotation := f.keyword(args, "annotations")
	var nested *sitter.Node
	if annotation != nil && annotation.Kind() == "call" {
		class := env.resolve(f.text(annotation.ChildByFieldName("function")))
		if strings.HasPrefix(class, "mcp.") && strings.HasSuffix(class, ".ToolAnnotations") {
			nested = annotation.ChildByFieldName("arguments")
		}
	}
	outerSplat := keywordSplat(args) != nil
	hasSplat := outerSplat || keywordSplat(nested) != nil

	if outerTitle := f.keyword(args, "title"); outerTitle != nil {
		if outerTitle.Kind() != "none" {
			var ok bool
			declaredTitle, ok = f.description(toolID, "title", outerTitle)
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
		hints.Title, ok = f.description(toolID, "annotation:title", dictTitle)
		annotationTitleOpaque = !ok
	case !dictComplete:
		annotationTitleOpaque = true
	case nested != nil:
		if title := f.keyword(nested, "title"); title != nil && title.Kind() != "none" {
			var ok bool
			hints.Title, ok = f.description(toolID, "annotation:title", title)
			annotationTitleOpaque = !ok
		}
	}
	opaque := hasSplat || (annotation != nil && annotation.Kind() != "none" && nested == nil)
	for i, key := range hintKeys {
		value := f.keyword(args, key)
		if value == nil {
			value = f.keyword(nested, key)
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
		f.gaps = append(f.gaps, model.UnresolvedDescription{ToolID: toolID, Field: "annotation:" + key})
	}
	return hints, declaredTitle, titleOpaque, annotationTitleOpaque
}

func keywordSplat(args *sitter.Node) *sitter.Node {
	for arg := range children(args) {
		if arg.Kind() == "dictionary_splat" {
			return arg
		}
	}
	return nil
}
