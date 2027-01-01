// Package extract dispatches the ingest manifest to static language extractors.
package extract

import (
	"context"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/extract/python"
	"github.com/Timatoot/telltale/internal/extract/typescript"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type Result = facts.Result

func readSnapshotManifests(snap *ingest.Snapshot) (map[string][]byte, error) {
	if snap == nil || snap.Root() == nil || len(snap.ManifestFiles) == 0 {
		return nil, nil
	}
	out := make(map[string][]byte, len(snap.ManifestFiles))
	for _, rel := range snap.ManifestFiles {
		info, err := snap.Root().Lstat(rel)
		if err != nil {
			return nil, fmt.Errorf("stat snapshot manifest %q: %w", rel, err)
		}
		if !info.Mode().IsRegular() || info.Size() > facts.MaxToolManifestBytes {
			continue
		}
		file, err := snap.Root().OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, fmt.Errorf("open snapshot manifest %q: %w", rel, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(file, facts.MaxToolManifestBytes+1))
		closeErr := file.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read snapshot manifest %q: %w", rel, readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close snapshot manifest %q: %w", rel, closeErr)
		}
		if len(data) <= facts.MaxToolManifestBytes {
			out[rel] = data
		}
	}
	return out, nil
}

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
		if m.IsOAuthRule() || m.IsSamplingRule() {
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
	manifests, err := readSnapshotManifests(snap)
	if err != nil {
		return Result{}, err
	}
	var result Result
	if py := files[model.LangPython]; len(py) > 0 {
		part, err := python.ExtractFilesWithManifests(ctx, snap.Root(), py, hits[model.LangPython], manifests)
		if err != nil {
			return Result{}, err
		}
		result.Merge(part)
	}
	if ts := files[model.LangTypeScript]; len(ts) > 0 {
		part, err := typescript.ExtractWithManifests(ctx, snap, ts, hits[model.LangTypeScript], manifests)
		if err != nil {
			return Result{}, err
		}
		result.Merge(part)
	}
	if err := annotateUIAssets(ctx, snap, &result); err != nil {
		return Result{}, err
	}
	facts.SortChainFacts(&result.StateWrites, &result.StateReadsToSink, &result.ToolCapabilities)
	return result, nil
}
