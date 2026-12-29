package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
)

type repoSummary struct {
	Repository        string                 `json:"repository"`
	BySeverity        map[model.Severity]int `json:"counts_by_severity"`
	ByFamily          map[model.Family]int   `json:"counts_by_family"`
	Tools             int                    `json:"tools_discovered"`
	Resources         int                    `json:"resources_discovered"`
	Unresolved        int                    `json:"unresolved_registrations"`
	HelperCalls       int                    `json:"cross_file_helper_calls"`
	ParseErrors       int                    `json:"parse_errors"`
	CoverageComplete  bool                   `json:"coverage_complete"`
	UnattributedLeads int                    `json:"unattributed_leads"`
	UnannotatedSinks  int                    `json:"unannotated_sinks"`
	InterfileEnabled  bool                   `json:"interfile_enabled"`
	InterfileFallback string                 `json:"interfile_fallback,omitempty"`
	Gating            int                    `json:"gating_count"`
	Error             string                 `json:"error,omitempty"`
	ReportFile        string                 `json:"report_file,omitempty"`
	TargetIndex       int                    `json:"target_index"` // One-based sorted path order disambiguates equal basenames.
}

func newSummary(name string, index int) repoSummary {
	return repoSummary{Repository: report.SanitizeIdentifier(name, "", 255), TargetIndex: index + 1,
		BySeverity: map[model.Severity]int{}, ByFamily: map[model.Family]int{},
	}
}

func (r *repoSummary) summarize(scan *model.ScanReport) {
	scan.Sort()
	r.BySeverity = scan.Summary.CountsBySeverity
	for _, f := range scan.Findings {
		r.ByFamily[f.Family]++
	}
	if len(scan.Findings) == 0 {
		for _, tool := range scan.Inventory {
			a := tool.Annotations
			if a.ReadOnlyHint == nil && a.DestructiveHint == nil && a.OpenWorldHint == nil {
				r.UnannotatedSinks += highRiskSinks(tool.InferredSinks)
			}
		}
		for _, resource := range scan.Resources {
			r.UnannotatedSinks += highRiskSinks(resource.InferredSinks)
		}
	}
	r.Gating = scan.Summary.GatingCount
	r.CoverageComplete = scan.Summary.CoverageComplete
	r.UnattributedLeads = len(scan.UnattributedLeads)
	r.InterfileEnabled = scan.Tool.InterfileEnabled
	c := scan.Coverage
	r.Tools, r.Resources = c.ToolsDiscovered, c.ResourcesDiscovered
	r.Unresolved = len(c.UnresolvedRegistrations)
	r.HelperCalls = len(c.AnalysisLimits.CrossFileHelperCalls)
	r.ParseErrors = len(c.ParseErrors)
}

// Count the retained surface sink records in the four categories defined by the sweep contract.
func highRiskSinks(sinks []model.Sink) int {
	count := 0
	for _, sink := range sinks {
		switch sink.Category {
		case "exec", "fs_write", "fs_delete", "network":
			count++
		}
	}
	return count
}

func reportName(name string, index int) string {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, name)
	return fmt.Sprintf("%04d-%s.json", index+1, safe[:min(len(safe), 96)])
}

func compareRepos(a, b repoSummary) int {
	for _, severity := range []model.Severity{model.Critical, model.High, model.Medium, model.Low, model.Info} {
		if n := cmp.Compare(b.BySeverity[severity], a.BySeverity[severity]); n != 0 {
			return n
		}
	}
	if n := cmp.Compare(b.UnattributedLeads, a.UnattributedLeads); n != 0 {
		return n
	}
	if n := cmp.Compare(b.UnannotatedSinks, a.UnannotatedSinks); n != 0 {
		return n
	}
	if (a.Error == "") != (b.Error == "") {
		if a.Error == "" {
			return -1
		}
		return 1
	}
	return cmp.Or(
		cmp.Compare(b.Tools, a.Tools), cmp.Compare(b.Resources, a.Resources),
		cmp.Compare(a.Unresolved, b.Unresolved), cmp.Compare(a.HelperCalls, b.HelperCalls),
		cmp.Compare(a.ParseErrors, b.ParseErrors), cmp.Compare(a.Repository, b.Repository),
		cmp.Compare(a.TargetIndex, b.TargetIndex),
	)
}

func publish(ctx context.Context, cfg sweepConfig, stdout io.Writer, rows []repoSummary) (int, error) {
	slices.SortFunc(rows, compareRepos)
	var files []report.Artifact
	if cfg.audit.JSONPath != "" {
		data, err := json.MarshalIndent(struct {
			Repositories []repoSummary `json:"repositories"`
		}{rows}, "", "  ")
		if err != nil {
			return 2, err
		}
		files = append(files, report.Artifact{Name: "aggregate", Path: cfg.audit.JSONPath, Data: append(data, '\n')})
	}
	var table bytes.Buffer
	w := tabwriter.NewWriter(&table, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "Target\tRepository\tCritical\tHigh\tMedium\tLow\tInfo\tLeads\tUnannotated sinks\tTools\tResources\tUnresolved\tHelper calls\tParse errors\tInterfile\tStatus")
	code := 0
	for _, r := range rows {
		status := "complete"
		switch {
		case r.Error != "":
			code = 2
			status = r.Error
		case !r.CoverageComplete:
			status = "partial"
		}
		if r.Gating > 0 && code == 0 {
			code = 1
		}
		_, _ = fmt.Fprintf(w, "%d\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%s\n",
			r.TargetIndex, r.Repository, r.BySeverity[model.Critical], r.BySeverity[model.High],
			r.BySeverity[model.Medium], r.BySeverity[model.Low], r.BySeverity[model.Info],
			r.UnattributedLeads, r.UnannotatedSinks, r.Tools, r.Resources, r.Unresolved, r.HelperCalls, r.ParseErrors, interfileStatus(r), status)
	}
	if err := w.Flush(); err != nil {
		return 2, err
	}

	err := report.Publish(ctx, files, func() error {
		if err := report.WriteConsole(ctx, stdout, table.Bytes()); err != nil {
			return err
		}
		return ctx.Err()
	})
	return code, err
}

func interfileStatus(r repoSummary) string {
	switch {
	case r.InterfileFallback != "":
		return "fallback:" + r.InterfileFallback
	case r.InterfileEnabled:
		return "yes"
	default:
		return "no"
	}
}

func mkdirAllTracked(dir string, perm os.FileMode) ([]string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	var missing []string
	cur := abs
	for {
		info, err := os.Lstat(cur) //nolint:gosec // G703: absolute user-selected output directory; repository names never determine this path.
		if err == nil {
			if cur == abs {
				if info.IsDir() {
					return nil, nil
				}
				if st, statErr := os.Stat(cur); statErr == nil && st.IsDir() { //nolint:gosec // G703: user-selected host output directory aliases are explicitly supported.
					return nil, nil
				}
				return nil, &os.PathError{Op: "mkdir", Path: cur, Err: syscall.ENOTDIR}
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	var created []string
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], perm); err != nil { //nolint:gosec // G703: components of the validated absolute CLI output path, never target-repo input.
			if errors.Is(err, os.ErrExist) {
				if st, statErr := os.Stat(missing[i]); statErr == nil && st.IsDir() { //nolint:gosec // G703: user-selected output directory component, checked after a concurrent mkdir.
					continue
				}
			}
			for j := len(created) - 1; j >= 0; j-- {
				_ = os.Remove(created[j]) //nolint:gosec // G703: remove only empty directories successfully created by this invocation.
			}
			return nil, err
		}
		created = append(created, missing[i])
	}
	return created, nil
}
