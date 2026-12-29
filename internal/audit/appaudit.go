package audit

import (
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/pkg/appaudit"
	"github.com/Timatoot/telltale/pkg/linttypes"
)

// evaluateAppUI runs pkg/appaudit over static ui:// resource HTML assets and
// tool UI metadata already copied into the immutable snapshot. Static analysis
// reads strictly from snap.Root() and snap.HTMLFiles (never the live repo).
func evaluateAppUI(snap *ingest.Snapshot, result *facts.Result) []model.Finding {
	if snap == nil || result == nil || snap.Root() == nil {
		return nil
	}

	existing := make(map[string]bool, len(snap.HTMLFiles))
	for _, file := range snap.HTMLFiles {
		existing[file] = true
	}
	resolveHTML := func(candidate string) []string {
		if existing[candidate] {
			return []string{candidate}
		}
		var suffixMatches []string
		for _, file := range snap.HTMLFiles {
			if existing[file] && (file == candidate || strings.HasSuffix(file, "/"+candidate)) {
				suffixMatches = append(suffixMatches, file)
				if len(suffixMatches) > 1 {
					break
				}
			}
		}
		if len(suffixMatches) == 1 {
			return suffixMatches
		}
		base := filepathBaseSlash(candidate)
		var matches []string
		for _, file := range snap.HTMLFiles {
			if existing[file] && filepathBaseSlash(file) == base {
				matches = append(matches, file)
			}
		}
		if len(matches) == 1 {
			return matches
		}
		return nil
	}

	var findings []model.Finding
	seen := make(map[string]bool)
	adapt := func(lintFindings []linttypes.Finding, opts rules.PkgAdaptOptions) {
		for _, lintFinding := range lintFindings {
			localOpts := opts
			if localOpts.Location == nil && localOpts.Path != "" {
				line := lintFinding.Line
				if line <= 0 {
					line = 1
				}
				localOpts.Location = &model.Location{
					Path: localOpts.Path, StartLine: line, StartColumn: 1, EndLine: line, EndColumn: 1,
				}
			}
			finding := rules.AdaptPkgFinding(lintFinding, localOpts)
			key := finding.ID + "\x00" + finding.Surface() + "\x00" + finding.Fingerprint
			if seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, finding)
		}
	}

	for _, resource := range result.UIResources {
		auditedHTML := false
		var htmlPaths []string
		seenHTML := make(map[string]bool)
		for _, candidate := range resource.HTMLPaths {
			for _, resolved := range resolveHTML(candidate) {
				if seenHTML[resolved] {
					continue
				}
				seenHTML[resolved] = true
				htmlPaths = append(htmlPaths, resolved)
			}
		}
		for _, htmlPath := range htmlPaths {
			htmlBody, err := snap.Root().ReadFile(htmlPath)
			if err != nil {
				continue
			}
			auditedHTML = true
			lintFindings := appaudit.AuditResource(resource.URI, resource.UIMeta, htmlBody)
			adapt(lintFindings, rules.PkgAdaptOptions{
				Path:      htmlPath,
				SurfaceID: resource.URI,
				Family:    model.FamilyAppSecurity,
			})
		}
		if !auditedHTML && resource.UIMeta != nil {
			lintFindings := appaudit.AuditResource(resource.URI, resource.UIMeta, nil)
			opts := rules.PkgAdaptOptions{
				SurfaceID: resource.URI,
				Family:    model.FamilyAppSecurity,
			}
			if loc := resource.SourceLocation; loc != nil {
				copied := *loc
				opts.Path = copied.Path
				opts.Location = &copied
			}
			adapt(lintFindings, opts)
		}
	}

	metaByTool := make(map[string]*appaudit.UIMeta, len(result.UITools))
	for _, uiTool := range result.UITools {
		metaByTool[uiTool.ToolID] = uiTool.UIMeta
	}
	tools := slices.Clone(result.Tools)
	slices.SortFunc(tools, func(a, b model.ToolFact) int {
		if c := strings.Compare(a.ToolID, b.ToolID); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	summaries := make([]appaudit.ToolUISummary, 0, len(tools))
	readOnly := make(map[string]bool)
	appsContext := len(result.UIResources) > 0
	for _, tool := range tools {
		meta := metaByTool[tool.ToolID]
		if meta != nil {
			appsContext = true
		}
		if tool.Annotations.ReadOnlyHint != nil && *tool.Annotations.ReadOnlyHint {
			readOnly[tool.Name] = true
		}
		summaries = append(summaries, appaudit.ToolUISummary{
			Name:            tool.Name,
			DestructiveHint: tool.Annotations.DestructiveHint,
			UIMeta:          meta,
		})
	}
	if appsContext {
		toolLint := appaudit.AuditToolsWithReadOnlyHints(summaries, appsContext, readOnly)
		for _, lintFinding := range toolLint {
			var matched *model.ToolFact
			for i := range tools {
				if tools[i].Name == lintFinding.Surface {
					matched = &tools[i]
					break
				}
			}
			opts := rules.PkgAdaptOptions{
				SurfaceID: lintFinding.Surface,
				Family:    model.FamilyAppSecurity,
			}
			if matched != nil {
				opts.SurfaceID = matched.ToolID
				opts.ToolID = matched.ToolID
				if loc := matched.MetadataLocation(); loc != nil {
					copied := *loc
					opts.Path = copied.Path
					opts.Location = &copied
				}
			}
			adapt([]linttypes.Finding{lintFinding}, opts)
		}
	}

	report := model.ScanReport{Findings: findings}
	report.Sort()
	return report.Findings
}

func filepathBaseSlash(name string) string {
	if idx := strings.LastIndexByte(name, '/'); idx >= 0 {
		return name[idx+1:]
	}
	return name
}
