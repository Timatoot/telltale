// Package extract dispatches the ingest manifest to static language extractors.
package extract

import (
	"context"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/extract/python"
	"github.com/Timatoot/telltale/internal/extract/typescript"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type Result = facts.Result

// ExtractWithMatches preserves manifest and engine order within each language,
// then merges in fixed extractor order, independently of map iteration.
func ExtractWithMatches(ctx context.Context, snap *ingest.Snapshot, matches []opengrep.SinkMatch) (Result, error) {
	files := make(map[string][]string)
	for _, path := range snap.Files {
		if lang, ok := ingest.LanguageForPath(path); ok {
			files[lang] = append(files[lang], path)
		}
	}
	hits := make(map[string][]opengrep.SinkMatch)
	for _, m := range matches {
		if m.IsOAuthRule() {
			continue
		}
		if lang, ok := ingest.LanguageForPath(m.Span.Path); ok {
			hits[lang] = append(hits[lang], m)
		}
	}
	// TS and JS share a module graph. Keep the existing TS-before-JS output order.
	files[model.LangTypeScript] = append(files[model.LangTypeScript], files[model.LangJavaScript]...)
	hits[model.LangTypeScript] = append(hits[model.LangTypeScript], hits[model.LangJavaScript]...)
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	var result Result
	if py := files[model.LangPython]; len(py) > 0 {
		part, err := python.ExtractFiles(ctx, snap.Root(), py, hits[model.LangPython])
		if err != nil {
			return Result{}, err
		}
		result.Merge(part)
	}
	if ts := files[model.LangTypeScript]; len(ts) > 0 {
		part, err := typescript.ExtractWithMatches(ctx, snap, ts, hits[model.LangTypeScript])
		if err != nil {
			return Result{}, err
		}
		result.Merge(part)
	}
	if err := annotateUIAssets(ctx, snap, &result); err != nil {
		return Result{}, err
	}
	return result, nil
}
