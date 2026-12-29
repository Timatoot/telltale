package audit

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
)

func scanP1Fixture(t *testing.T, name string) Result {
	t.Helper()
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Scan(t.Context(), config.Config{
		RepoPath: filepath.Join("..", "..", "testdata", "fixtures", name),
		FailOn:   "critical",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := result.Snapshot.Close(); err != nil {
			t.Error(err)
		}
	})
	return result
}

func TestP1SkillFixtures(t *testing.T) {
	vuln := scanP1Fixture(t, "p1_skills/vuln")
	if !slices.Equal(vuln.Snapshot.SkillFiles, []string{"skills/trap/SKILL.md"}) {
		t.Fatalf("vulnerable SkillFiles = %v", vuln.Snapshot.SkillFiles)
	}
	byID := make(map[string]int)
	for _, finding := range vuln.Report.Findings {
		byID[finding.ID]++
		if finding.Origin != model.OriginStatic || finding.StaticStatus == model.None ||
			finding.DynamicStatus != model.NotRun || finding.Family != model.FamilySkillSecurity ||
			finding.SurfaceID != "skill:skills/trap/SKILL.md" || finding.Location == nil ||
			finding.Location.Path != "skills/trap/SKILL.md" || finding.Location.StartLine <= 0 ||
			len(finding.Fingerprint) != 64 || len(finding.Evidence) == 0 ||
			finding.Evidence[0].Source != model.SourceSkillAudit {
			t.Fatalf("unexpected skill fixture finding: %+v", finding)
		}
		if finding.ID == "SKILL-LETHAL-TRIFECTA" && finding.StaticStatus != model.Suspected {
			t.Fatalf("trifecta status = %s, want suspected", finding.StaticStatus)
		}
	}
	for _, id := range []string{
		"SKILL-FRONTMATTER-PRIVILEGE-TRAP",
		"SKILL-NONPORTABLE-HARNESS-KEY",
		"SKILL-LETHAL-TRIFECTA",
		"SKILL-MALICIOUS-PRIMITIVE",
	} {
		if byID[id] == 0 {
			t.Errorf("vulnerable skill fixture missing %s in %v", id, byID)
		}
	}

	benign := scanP1Fixture(t, "p1_skills/benign")
	if !slices.Equal(benign.Snapshot.SkillFiles, []string{"skills/clean/SKILL.md"}) {
		t.Fatalf("benign SkillFiles = %v", benign.Snapshot.SkillFiles)
	}
	if len(benign.Report.Findings) != 0 {
		t.Fatalf("benign skill fixture findings = %+v", benign.Report.Findings)
	}
}

func TestP1AppFixtures(t *testing.T) {
	vuln := scanP1Fixture(t, "p1_apps/vuln")
	if !slices.Contains(vuln.Snapshot.HTMLFiles, "ui/main.html") {
		t.Fatalf("referenced UI HTML missing from snapshot HTMLFiles: %v", vuln.Snapshot.HTMLFiles)
	}
	if slices.Contains(vuln.Snapshot.Files, "ui/main.html") {
		t.Fatalf("UI HTML leaked into snapshot source Files: %v", vuln.Snapshot.Files)
	}
	byID := make(map[string]int)
	for _, finding := range vuln.Report.Findings {
		byID[finding.ID]++
		if finding.Origin != model.OriginStatic || finding.StaticStatus != model.Proven ||
			finding.Family != model.FamilyAppSecurity ||
			finding.Mappings.CheckID != "EXT-05" ||
			!slices.Contains(finding.Mappings.SpecRefs, "SEP-1865") ||
			len(finding.Evidence) == 0 || finding.Evidence[0].Source != model.SourceAppAudit {
			t.Fatalf("unexpected app fixture finding: %+v", finding)
		}
	}
	for _, id := range []string{
		"APP-UNSAFE-INLINE-CSP",
		"APP-DESTRUCTIVE-TOOL-VISIBLE",
		"APP-CSP-ORIGIN-INVALID",
		"APP-MISPLACED-PERMISSIONS",
		"APP-DOM-XSS-OR-POSTMESSAGE",
	} {
		if byID[id] == 0 {
			t.Errorf("vulnerable app fixture missing %s in %v", id, byID)
		}
	}
	if !slices.ContainsFunc(vuln.Report.Findings, func(f model.Finding) bool {
		return f.ID == "APP-DOM-XSS-OR-POSTMESSAGE" && f.Location != nil &&
			f.Location.Path == "ui/main.html" && f.SurfaceID == "ui://app/main"
	}) {
		t.Fatalf("missing UI HTML DOM XSS location: %+v", vuln.Report.Findings)
	}
	for _, wantDetail := range []string{"message handler", "non-parent receiver"} {
		if !slices.ContainsFunc(vuln.Report.Findings, func(f model.Finding) bool {
			return f.ID == "APP-DOM-XSS-OR-POSTMESSAGE" && len(f.Evidence) > 0 &&
				strings.Contains(f.Evidence[0].Detail, wantDetail)
		}) {
			t.Fatalf("missing UI HTML DOM XSS detail %q: %+v", wantDetail, vuln.Report.Findings)
		}
	}
	if !slices.ContainsFunc(vuln.Report.Findings, func(f model.Finding) bool {
		return f.ID == "APP-DESTRUCTIVE-TOOL-VISIBLE" &&
			f.ToolID == "py:server.py:delete_everything"
	}) {
		t.Fatalf("missing destructive tool visibility attribution: %+v", vuln.Report.Findings)
	}

	benign := scanP1Fixture(t, "p1_apps/benign")
	if !slices.Contains(benign.Snapshot.HTMLFiles, "ui/main.html") {
		t.Fatalf("benign UI HTML missing from snapshot HTMLFiles: %v", benign.Snapshot.HTMLFiles)
	}
	if slices.Contains(benign.Snapshot.Files, "ui/main.html") {
		t.Fatalf("benign UI HTML leaked into snapshot source Files: %v", benign.Snapshot.Files)
	}
	if len(benign.Report.Findings) != 0 {
		t.Fatalf("benign app fixture findings = %+v", benign.Report.Findings)
	}
}

func TestP1AppCrossFileFixtures(t *testing.T) {
	vuln := scanP1Fixture(t, "p1_apps_cross_file/vuln")
	wantHTML := []string{"app/ui_assets/viewport.html", "src/ui/viewport.html"}
	if !slices.Equal(vuln.Snapshot.HTMLFiles, wantHTML) {
		t.Fatalf("cross-file UI HTML = %v, want %v", vuln.Snapshot.HTMLFiles, wantHTML)
	}
	for _, file := range vuln.Snapshot.Files {
		if strings.HasSuffix(file, ".html") {
			t.Fatalf("UI HTML leaked into snapshot source Files: %v", vuln.Snapshot.Files)
		}
	}
	bySurface := make(map[string]map[string]int)
	for _, finding := range vuln.Report.Findings {
		if finding.Location != nil && strings.HasSuffix(finding.Location.Path, "unused.html") {
			t.Fatalf("unreferenced helper HTML produced a finding: %+v", finding)
		}
		if finding.Origin != model.OriginStatic || finding.StaticStatus != model.Proven ||
			finding.Family != model.FamilyAppSecurity || finding.Mappings.CheckID != "EXT-05" {
			t.Fatalf("unexpected cross-file app finding: %+v", finding)
		}
		if bySurface[finding.SurfaceID] == nil {
			bySurface[finding.SurfaceID] = make(map[string]int)
		}
		bySurface[finding.SurfaceID][finding.ID]++
	}
	for _, tc := range []struct {
		surface string
		path    string
	}{
		{"ui://app/python/main", "app/ui_assets/viewport.html"},
		{"ui://app/ts/main", "src/ui/viewport.html"},
	} {
		foundPath := false
		for _, finding := range vuln.Report.Findings {
			if finding.SurfaceID == tc.surface && finding.Location != nil && finding.Location.Path == tc.path {
				foundPath = true
				break
			}
		}
		if !foundPath {
			t.Fatalf("no finding associates %s with %s: %+v", tc.surface, tc.path, vuln.Report.Findings)
		}
		for _, id := range []string{"APP-DOM-XSS-OR-POSTMESSAGE", "APP-UNSAFE-INLINE-CSP"} {
			if bySurface[tc.surface][id] == 0 {
				t.Fatalf("missing %s for %s in %+v", id, tc.surface, bySurface)
			}
		}
	}

	benign := scanP1Fixture(t, "p1_apps_cross_file/benign")
	if !slices.Equal(benign.Snapshot.HTMLFiles, wantHTML) {
		t.Fatalf("benign cross-file UI HTML = %v, want %v", benign.Snapshot.HTMLFiles, wantHTML)
	}
	if len(benign.Report.Findings) != 0 {
		t.Fatalf("benign cross-file app fixture findings = %+v", benign.Report.Findings)
	}
}
