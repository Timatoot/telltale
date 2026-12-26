//go:build staticacceptance

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestHeldOutCorpus(t *testing.T) {
	const corpus = "../../testdata/corpus"
	var expectations map[string]struct {
		Languages               []string           `json:"languages"`
		FilesScanned            int                `json:"files_scanned"`
		ToolIDs                 []string           `json:"tool_ids"`
		UnresolvedRegistrations int                `json:"unresolved_registrations"`
		Findings                []reviewedFinding  `json:"findings"`
		ResourceIDs             []string           `json:"resource_ids"`
		TransportIDs            []string           `json:"transport_ids"`
		UnresolvedDescriptions  int                `json:"unresolved_descriptions"`
		ParseErrors             []model.ParseError `json:"parse_errors"`
	}
	if err := json.Unmarshal(readStaticFile(t, corpus, "expectations.json"), &expectations); err != nil {
		t.Fatal(err)
	}
	if len(expectations) < 14 {
		t.Fatalf("expectations cover %d repositories, want at least 14", len(expectations))
	}
	var pythonRepos, tsjsRepos, httpRepos, resourceRepos int
	entries, err := os.ReadDir(corpus)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		repo := entry.Name()
		want, ok := expectations[repo]
		if !ok {
			t.Errorf("vendored repository %s has no expectations", repo)
			continue
		}
		delete(expectations, repo)
		t.Run(repo, func(t *testing.T) {
			repoDir := filepath.Join(corpus, repo)
			if _, err := os.Lstat(filepath.Join(repoDir, ".git")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("vendored repo %s retains .git metadata: %v", repo, err)
			}
			lic, err := os.Lstat(filepath.Join(repoDir, "LICENSE"))
			if err != nil || !lic.Mode().IsRegular() {
				t.Fatalf("vendored repo %s missing regular LICENSE file: %v", repo, err)
			}

			dir := t.TempDir()
			args := []string{"audit", repoDir, "--json", filepath.Join(dir, "report.json")}
			var stderr bytes.Buffer
			code := run(args, io.Discard, &stderr)
			if code != 0 && code != 1 {
				t.Fatalf("static audit exited %d: %s", code, stderr.String())
			}
			var report model.ScanReport
			if err := json.Unmarshal(readStaticFile(t, dir, "report.json"), &report); err != nil {
				t.Fatal(err)
			}
			if report.SchemaVersion != "1.3" {
				t.Fatalf("schema: %q", report.SchemaVersion)
			}
			if code != report.Summary.AnalysisExitCode {
				t.Fatalf("exit code %d != report analysis_exit_code %d", code, report.Summary.AnalysisExitCode)
			}
			wantExit := 0
			for _, f := range want.Findings {
				if meta, ok := rules.FindingMetadata(f.RuleID); ok && (meta.Severity == model.High || meta.Severity == model.Critical) {
					wantExit = 1
					break
				}
			}
			if code != wantExit {
				t.Fatalf("expected exit %d for %s, got %d (findings=%+v)", wantExit, repo, code, report.Findings)
			}
			if report.Target.RepoName != repo || report.Target.Mode != "static" ||
				want.FilesScanned <= 0 || report.Coverage.FilesScanned != want.FilesScanned {
				t.Fatalf("target %+v, scanned %d files, want %s with %d files",
					report.Target, report.Coverage.FilesScanned, repo, want.FilesScanned)
			}
			if len(want.Languages) == 0 || !slices.Equal(report.Target.Languages, want.Languages) {
				t.Fatalf("target languages %v, want %v", report.Target.Languages, want.Languages)
			}
			if slices.Contains(report.Target.Languages, model.LangPython) {
				pythonRepos++
			}
			if slices.Contains(report.Target.Languages, model.LangTypeScript) ||
				slices.Contains(report.Target.Languages, model.LangJavaScript) {
				tsjsRepos++
			}
			if want.Findings == nil || report.Findings == nil {
				t.Fatal("expected explicit findings arrays in expectations and report")
			}
			ids := make([]string, 0, len(report.Inventory))
			for _, tool := range report.Inventory {
				ids = append(ids, tool.ToolID)
			}
			if want.ToolIDs == nil || !slices.Equal(ids, want.ToolIDs) {
				t.Fatalf("tool IDs %v, want %v", ids, want.ToolIDs)
			}
			if !slices.Equal(report.Coverage.ParseErrors, want.ParseErrors) {
				t.Errorf("parse errors %+v, want %+v", report.Coverage.ParseErrors, want.ParseErrors)
			}
			if len(report.Coverage.FilesSkipped) > 0 ||
				report.Coverage.ToolsDiscovered != len(report.Inventory) ||
				len(report.Coverage.UnresolvedRegistrations) != want.UnresolvedRegistrations ||
				report.Summary.CoverageComplete != (want.UnresolvedRegistrations == 0 && len(want.ParseErrors) == 0) {
				t.Fatalf("coverage regression: tools=%d (discovered=%d); unresolved_reg=%d (want %d), complete=%t; errors=%v, skipped=%v",
					len(report.Inventory), report.Coverage.ToolsDiscovered,
					len(report.Coverage.UnresolvedRegistrations), want.UnresolvedRegistrations,
					report.Summary.CoverageComplete, report.Coverage.ParseErrors, report.Coverage.FilesSkipped)
			}
			var resources, transports []string
			for _, resource := range report.Resources {
				resources = append(resources, resource.ResourceID)
			}
			for _, transport := range report.Transports {
				transports = append(transports, transport.TransportID)
			}
			if len(resources) > 0 {
				resourceRepos++
			}
			if slices.ContainsFunc(report.Transports, func(transport model.TransportFact) bool {
				return transport.Kind == "streamable_http" || transport.Kind == "sse"
			}) {
				httpRepos++
			}
			if want.ResourceIDs == nil || want.TransportIDs == nil ||
				!slices.Equal(resources, want.ResourceIDs) || !slices.Equal(transports, want.TransportIDs) ||
				report.Coverage.ResourcesDiscovered != len(resources) || report.Coverage.TransportsDiscovered != len(transports) ||
				len(report.Coverage.UnresolvedDescriptions) != want.UnresolvedDescriptions {
				t.Fatalf("surface/description regression: resources=%v transports=%v unresolved_descriptions=%d", resources, transports, len(report.Coverage.UnresolvedDescriptions))
			}
			for _, msg := range validateCorpusFindings(want.Findings, report.Findings) {
				t.Error(msg)
			}
		})
	}
	for repo := range expectations {
		t.Errorf("missing vendored repository %s", repo)
	}
	if pythonRepos < 7 || tsjsRepos < 7 {
		t.Errorf("audited %d Python and %d TS/JS repositories, want at least 7 of each", pythonRepos, tsjsRepos)
	}
	if httpRepos < 2 || resourceRepos == 0 {
		t.Errorf("audited %d repositories with HTTP/SSE and %d with resources, want at least 2 and 1", httpRepos, resourceRepos)
	}
}
