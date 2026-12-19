package rules

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestEnvLeakRuleCatalog(t *testing.T) {
	for _, tc := range []struct {
		id       string
		severity model.Severity
	}{
		{envDynamicLookup, model.High},
		{envExposure, model.High},
	} {
		t.Run(tc.id, func(t *testing.T) {
			f, ok := FindingMetadata(tc.id)
			if !ok {
				t.Fatalf("missing catalog entry for %s", tc.id)
			}
			if f.ID != tc.id || f.Family != model.FamilyEnvLeak || f.Severity != tc.severity ||
				f.Title == "" || f.Summary == "" || f.Remediation == "" ||
				!slices.Equal(f.Mappings.CWE, []string{"CWE-200"}) {
				t.Fatalf("unexpected metadata for %s: %+v", tc.id, f)
			}
		})
	}
}

func TestEnvLeakFindingEmission(t *testing.T) {
	if _, err := exec.LookPath("opengrep"); err != nil {
		t.Skipf("opengrep not found in PATH: %v", err)
	}
	repo := t.TempDir()
	fixtures := map[string]string{
		"server.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env")


@mcp.tool()
def lookup(key: str) -> str:
    return os.environ.get(key, "")


@mcp.tool()
def dump() -> dict:
    return dict(os.environ)
`,
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env", version: "1.0.0" });

server.registerTool("lookup", { inputSchema: { key: z.string() } }, async ({ key }) => {
  return { content: [{ type: "text", text: process.env[key] ?? "" }] };
});

server.registerTool("dump", {}, async () => {
  return { content: [{ type: "text", text: JSON.stringify(process.env) }] };
});
`,
	}
	for name, src := range fixtures {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(src), 0o600); err != nil {
			t.Fatalf("write fixture %s: %v", name, err)
		}
	}
	runDir := t.TempDir()
	snap, err := ingest.CreateSnapshot(t.Context(), repo, runDir)
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	analyzer := opengrep.SinkAnalyzer{RunDir: runDir, Jobs: 1, Interfile: true}
	sinks, err := analyzer.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if len(sinks.ParseErrors) != 0 || len(sinks.FilesSkipped) != 0 {
		t.Fatalf("incomplete engine scan: parse_errors=%v skipped=%v", sinks.ParseErrors, sinks.FilesSkipped)
	}
	for _, match := range sinks.Matches {
		if match.RuleID == "" {
			t.Fatalf("blank rule ID in match: %+v", match)
		}
	}
	extracted, err := extract.ExtractWithMatches(t.Context(), snap, sinks.Matches)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if len(extracted.ParseErrors) != 0 {
		t.Fatalf("unexpected extraction parse errors: %+v", extracted.ParseErrors)
	}
	evaluated := EvaluateSurfaces(extracted.Tools, extracted.Resources, extracted.Matches, false)
	want := map[string]string{
		"py:server.py:lookup": envDynamicLookup,
		"py:server.py:dump":   envExposure,
		"ts:server.ts:lookup": envDynamicLookup,
		"ts:server.ts:dump":   envExposure,
	}
	got := make(map[string]model.Finding)
	for _, f := range evaluated.Findings {
		if f.ID != envDynamicLookup && f.ID != envExposure {
			continue
		}
		if f.Family != model.FamilyEnvLeak || f.Severity != model.High || f.Title == "" || f.Summary == "" ||
			f.Remediation == "" || !slices.Equal(f.Mappings.CWE, []string{"CWE-200"}) ||
			f.Location == nil || f.Fingerprint == "" || len(f.Evidence) == 0 {
			t.Fatalf("incomplete environment finding metadata: %+v", f)
		}
		got[f.Surface()+":"+f.ID] = f
	}
	for surface, ruleID := range want {
		if _, ok := got[surface+":"+ruleID]; !ok {
			t.Errorf("missing %s on %s; got %v", ruleID, surface, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected environment findings: got %d, want %d (%v)", len(got), len(want), got)
	}
}
