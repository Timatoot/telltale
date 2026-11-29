package main

import (
	"fmt"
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

func validateCorpusFindings(reviews []reviewedFinding, findings []model.Finding) []string {
	type identity struct{ rule, fingerprint string }
	var errs []string
	pending := make(map[identity]reviewedFinding, len(reviews))
	for _, review := range reviews {
		key := identity{review.RuleID, review.Fingerprint}
		if key.rule == "" || key.fingerprint == "" || strings.TrimSpace(review.Rationale) == "" ||
			(review.Disposition != "true_positive" && review.Disposition != "false_positive") {
			errs = append(errs, fmt.Sprintf("incomplete or invalid review for %v", key))
			continue
		}
		if _, exists := pending[key]; exists {
			errs = append(errs, fmt.Sprintf("duplicate review for %v", key))
			continue
		}
		pending[key] = review
	}
	for _, finding := range findings {
		key := identity{finding.ID, finding.Fingerprint}
		review, ok := pending[key]
		if !ok {
			errs = append(errs, fmt.Sprintf("unreviewed or duplicate finding %v", key))
			continue
		}
		if review.Disposition == "false_positive" && finding.StaticStatus == model.Proven {
			errs = append(errs, fmt.Sprintf("false positive %v reported as proven: %s", key, review.Rationale))
		}
		delete(pending, key)
	}
	for key := range pending {
		errs = append(errs, fmt.Sprintf("stale review for %v", key))
	}
	return errs
}

func TestValidateCorpusFindings(t *testing.T) {
	t.Parallel()
	const fp = "deadbeef"
	tpReview := reviewedFinding{RuleID: "FS-PATH-TRAVERSAL", Fingerprint: fp, Disposition: "true_positive", Rationale: "Confirmed read"}
	fpReview := reviewedFinding{RuleID: "POISON-PROMPT-OVERRIDE", Fingerprint: fp, Disposition: "false_positive", Rationale: "Benign phrasing"}
	suspected := model.Finding{ID: "POISON-PROMPT-OVERRIDE", Fingerprint: fp, StaticStatus: model.Suspected}
	proven := model.Finding{ID: "POISON-PROMPT-OVERRIDE", Fingerprint: fp, StaticStatus: model.Proven}
	fsFinding := model.Finding{ID: "FS-PATH-TRAVERSAL", Fingerprint: fp, StaticStatus: model.Suspected}

	for _, tc := range []struct {
		name     string
		reviews  []reviewedFinding
		findings []model.Finding
		wantSub  string
	}{
		{name: "valid empty"},
		{name: "valid true positive", reviews: []reviewedFinding{tpReview}, findings: []model.Finding{fsFinding}},
		{name: "valid suspected false positive", reviews: []reviewedFinding{fpReview}, findings: []model.Finding{suspected}},
		{name: "proven false positive rejected", reviews: []reviewedFinding{fpReview}, findings: []model.Finding{proven}, wantSub: "reported as proven"},
		{name: "stale review rejected", reviews: []reviewedFinding{tpReview}, wantSub: "stale review"},
		{name: "unreviewed finding rejected", findings: []model.Finding{fsFinding}, wantSub: "unreviewed or duplicate finding"},
		{name: "duplicate review rejected", reviews: []reviewedFinding{tpReview, tpReview}, findings: []model.Finding{fsFinding}, wantSub: "duplicate review"},
		{name: "invalid disposition rejected", reviews: []reviewedFinding{{RuleID: "FS-PATH-TRAVERSAL", Fingerprint: fp, Disposition: "ignore", Rationale: "x"}}, wantSub: "incomplete or invalid review"},
		{name: "blank rationale rejected", reviews: []reviewedFinding{{RuleID: "FS-PATH-TRAVERSAL", Fingerprint: fp, Disposition: "true_positive", Rationale: "   "}}, wantSub: "incomplete or invalid review"},
		{name: "missing rule or fingerprint rejected", reviews: []reviewedFinding{{RuleID: "", Fingerprint: fp, Disposition: "true_positive", Rationale: "x"}}, wantSub: "incomplete or invalid review"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs := validateCorpusFindings(tc.reviews, tc.findings)
			if tc.wantSub == "" {
				if len(errs) != 0 {
					t.Fatalf("unexpected errors: %v", errs)
				}
				return
			}
			if len(errs) == 0 || !strings.Contains(strings.Join(errs, "; "), tc.wantSub) {
				t.Fatalf("errors = %v, want substring %q", errs, tc.wantSub)
			}
		})
	}
}
