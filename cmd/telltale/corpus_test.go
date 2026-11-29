//go:build staticacceptance

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

type reviewedFinding struct {
	RuleID      string `json:"rule_id"`
	Fingerprint string `json:"fingerprint"`
	Disposition string `json:"disposition"`
	Rationale   string `json:"rationale"`
}

func TestHeldOutCorpus(t *testing.T) {
	const corpus = "../../testdata/corpus"
	var expectations map[string]struct {
		FilesScanned int               `json:"files_scanned"`
		MinimumTools int               `json:"minimum_tools"`
		Findings     []reviewedFinding `json:"findings"`
	}
	if err := json.Unmarshal(readStaticFile(t, corpus, "expectations.json"), &expectations); err != nil {
		t.Fatal(err)
	}
	if len(expectations) != 5 {
		t.Fatalf("expectations cover %d repositories, want 5", len(expectations))
	}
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
			dir := t.TempDir()
			args := []string{"audit", filepath.Join(corpus, repo), "--json", filepath.Join(dir, "report.json")}
			var stderr bytes.Buffer
			code := run(args, io.Discard, &stderr)
			if code != 0 && code != 1 {
				t.Fatalf("static audit exited %d: %s", code, stderr.String())
			}
			var report model.ScanReport
			if err := json.Unmarshal(readStaticFile(t, dir, "report.json"), &report); err != nil {
				t.Fatal(err)
			}
			if report.Target.RepoName != repo || report.Target.Mode != "static" ||
				want.FilesScanned <= 0 || report.Coverage.FilesScanned != want.FilesScanned {
				t.Fatalf("target %+v, scanned %d files, want %s with %d files",
					report.Target, report.Coverage.FilesScanned, repo, want.FilesScanned)
			}
			if want.Findings == nil || report.Findings == nil {
				t.Fatal("expected explicit findings arrays in expectations and report")
			}
			if len(report.Coverage.ParseErrors) > 0 || len(report.Coverage.FilesSkipped) > 0 ||
				len(report.Inventory) < want.MinimumTools {
				t.Fatalf("coverage regression: %d tools, want at least %d; errors %v, skipped %v",
					len(report.Inventory), want.MinimumTools, report.Coverage.ParseErrors, report.Coverage.FilesSkipped)
			}
			checkCorpusFindings(t, want.Findings, report.Findings)
		})
	}
	for repo := range expectations {
		t.Errorf("missing vendored repository %s", repo)
	}
}

func checkCorpusFindings(t *testing.T, reviews []reviewedFinding, findings []model.Finding) {
	t.Helper()
	type identity struct{ rule, fingerprint string }
	pending := make(map[identity]reviewedFinding, len(reviews))
	for _, review := range reviews {
		key := identity{review.RuleID, review.Fingerprint}
		if key.rule == "" || key.fingerprint == "" || strings.TrimSpace(review.Rationale) == "" ||
			(review.Disposition != "true_positive" && review.Disposition != "false_positive") {
			t.Fatalf("incomplete or invalid review for %v", key)
		}
		if _, exists := pending[key]; exists {
			t.Fatalf("duplicate review for %v", key)
		}
		pending[key] = review
	}
	for _, finding := range findings {
		key := identity{finding.ID, finding.Fingerprint}
		review, ok := pending[key]
		if !ok {
			t.Errorf("unreviewed or duplicate finding %v", key)
			continue
		}
		if review.Disposition == "false_positive" && finding.StaticStatus == model.Proven {
			t.Errorf("false positive %v reported as proven: %s", key, review.Rationale)
		}
		delete(pending, key)
	}
	for key := range pending {
		t.Errorf("stale review for %v", key)
	}
}
