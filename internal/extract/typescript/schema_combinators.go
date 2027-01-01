package typescript

import (
	"maps"
	"slices"

	"github.com/Timatoot/telltale/internal/model"
	sitter "github.com/tree-sitter/go-tree-sitter"
)

func (f *sourceFile) buildSchemaCombinator(call, object *sitter.Node, method string, trail constTrail, depth int, forExport bool) *schemaExpr {
	isTransform := method == "pipe" || method == "transform"
	base := f.buildSchemaExpr(object, trail, depth+1, forExport && isTransform)
	if base == nil {
		return nil
	}
	expr := &schemaExpr{kind: schemaExprPipe, base: base}
	if !isTransform {
		mask, _ := f.resolveConst(onlyArgument(call.ChildByFieldName("arguments")), trail)
		fields := f.object(mask)
		if kind(mask) != "object" || !fields.complete {
			return nil
		}
		expr.kind, expr.omit = schemaExprFilter, method == "omit"
		for _, key := range slices.Sorted(maps.Keys(fields.values)) {
			value := f.constantValue(fields.values[key])
			if kind(value) != "true" && kind(value) != "false" {
				return nil
			}
			f.remaining -= 16 + len(key)
			if f.remaining < 0 {
				return nil
			}
			if kind(value) == "true" {
				expr.keys = append(expr.keys, key)
			}
		}
	}
	if base.hasImport() {
		return expr
	}
	if base.summary.kind != schemaZodObject && (expr.kind != schemaExprPipe || base.summary.kind != schemaZodField) {
		return nil
	}
	return &schemaExpr{kind: schemaExprLiteral, summary: applySchemaCombinator(base.summary, expr, &f.remaining)}
}

func applySchemaCombinator(base schemaSummary, expr *schemaExpr, remaining *int) schemaSummary {
	params := make(map[string]model.Parameter, len(base.params))
	descriptions := make(map[string]*constExpr)
	for _, p := range base.params {
		if expr.kind == schemaExprFilter && slices.Contains(expr.keys, p.Name) == expr.omit {
			continue
		}
		if expr.kind == schemaExprPipe {
			p.TypeUncertain = true
		}
		params[p.Name] = p
		if description := base.paramDescExprs[p.Name]; description != nil {
			descriptions[p.Name] = description
		}
	}
	return finalizeSchemaSummary(base.kind, params, descriptions, base.complete, remaining)
}
