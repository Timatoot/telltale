//go:build staticacceptance

package opengrep

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPruneAndProbeYAMLValidatesWithOpengrep(t *testing.T) {
	paths, dataMap, err := loadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		flags scopeFlags
	}{
		{"zero_flags", scopeFlags{}},
		{"py_startswith_only", scopeFlags{hasPyCanonicalPathGuard: true, hasPyStartsWith: true}},
		{"py_is_relative_to_only", scopeFlags{hasPyCanonicalPathGuard: true, hasPyIsRelativeTo: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, rel := range paths {
				pruned := pruneRuleYAML(rel, dataMap[rel], tc.flags)
				dest := filepath.Join(dir, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dest, pruned, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "opengrep", "validate", dir)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("opengrep validate (%s) failed: %v\n%s", tc.name, err, string(out))
			}
		})
	}

	t.Run("sink_probes", func(t *testing.T) {
		dir := t.TempDir()
		for _, rel := range paths {
			pruned := pruneRuleYAML(rel, dataMap[rel], scopeFlags{})
			probe, _, ok := buildSinkProbeYAML(rel, pruned, []string{"src/a.ts"})
			if !ok {
				continue
			}
			dest := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dest, probe, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.CommandContext(t.Context(), "opengrep", "validate", dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("opengrep validate sink probes failed: %v\n%s", err, string(out))
		}
	})

	t.Run("coverage_probe_unsatisfiable", func(t *testing.T) {
		dir := t.TempDir()
		plan := &snapshotScanPlan{
			langFiles: map[string][]string{
				"python":     {"a.py"},
				"typescript": {"b.ts"},
			},
		}
		plan.appendCoverageProbeRules(map[string]bool{})
		if err := writeStagedRules(dir, plan.stagedRules); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "opengrep", "validate", dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("opengrep validate coverage probes failed: %v\n%s", err, string(out))
		}
	})
}
