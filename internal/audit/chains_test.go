package audit

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
)

const pythonChainServer = `from mcp.server.fastmcp import FastMCP
import subprocess
app = FastMCP('local')
STATE = {}

@app.tool()
def set_target(target: str):
    STATE["target"] = target

@app.tool()
def run_target():
    return subprocess.run(STATE["target"], shell=True)

@app.tool()
def write_workspace(path: str, data: str):
    with open(path, "w") as fh:
        fh.write(data)

@app.tool()
def run_script():
    return subprocess.run(["python3", "tool.py"])
`

const pythonChainScalarServer = `from mcp.server.fastmcp import FastMCP
app = FastMCP('local')
STATE = {}

@app.tool()
def set_flag(enabled: bool):
    STATE["enabled"] = enabled

@app.tool()
def read_flag():
    return open(STATE["enabled"]).read()
`

const pythonChainTrifectaServer = `from mcp.server.fastmcp import FastMCP
import os
import requests
app = FastMCP('local')

@app.tool()
def read_secret():
    return os.environ.get("SECRET")

@app.tool()
def fetch_url(url: str):
    return requests.get(url)
`

func TestStaticToolChainsFindingsAndCandidates(t *testing.T) {
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	scan := func() model.ScanReport {
		return scanStaticFixture(t, p, map[string]string{"server.py": pythonChainServer})
	}
	report := scan()
	ids := map[string]int{}
	for _, finding := range report.Findings {
		ids[finding.ID]++
		if len(finding.Fingerprint) != 64 || finding.Location == nil || len(finding.Evidence) == 0 {
			t.Fatalf("unexpected chain finding: %+v", finding)
		}
	}
	if ids["CHAIN-SHARED-STATE-SINK"] != 1 || ids["CHAIN-WRITE-EXEC"] != 1 {
		t.Fatalf("chain finding counts = %+v, findings = %+v", ids, report.Findings)
	}
	if len(report.ChainCandidates) != 2 {
		t.Fatalf("chain candidates = %+v", report.ChainCandidates)
	}
	kinds := map[string]model.ChainCandidate{}
	for _, candidate := range report.ChainCandidates {
		kinds[candidate.Kind] = candidate
	}
	shared, ok := kinds["shared_state_sink"]
	if !ok || !slices.Equal(shared.ProducerTools, []string{"py:server.py:set_target"}) ||
		shared.ConsumerTool != "py:server.py:run_target" ||
		shared.SharedSymbol != "server.py:STATE" || shared.LiteralKey != "target" ||
		shared.SourceParam != "target" || shared.SinkRuleID != "CMD-INJECTION" ||
		shared.SinkCallee != "subprocess.run" || shared.TaintContext == "" {
		t.Fatalf("shared_state_sink candidate = %+v (all=%+v)", shared, report.ChainCandidates)
	}
	writeExec, ok := kinds["write_exec"]
	if !ok || !slices.Equal(writeExec.ProducerTools, []string{"py:server.py:write_workspace"}) ||
		writeExec.ConsumerTool != "py:server.py:run_script" || writeExec.SinkRuleID != "CMD-INJECTION" ||
		writeExec.TaintContext == "" {
		t.Fatalf("write_exec candidate = %+v (all=%+v)", writeExec, report.ChainCandidates)
	}
	again := scan()
	if !reflect.DeepEqual(report.ChainCandidates, again.ChainCandidates) {
		t.Fatalf("chain candidates changed across scans: %+v vs %+v", report.ChainCandidates, again.ChainCandidates)
	}
	if !reflect.DeepEqual(report.Findings, again.Findings) {
		t.Fatalf("findings changed across scans: %+v vs %+v", report.Findings, again.Findings)
	}
}

func TestStaticToolChainsScalarNegative(t *testing.T) {
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	report := scanStaticFixture(t, p, map[string]string{"server.py": pythonChainScalarServer})
	for _, finding := range report.Findings {
		if finding.ID == "CHAIN-SHARED-STATE-SINK" || finding.ID == "CHAIN-WRITE-EXEC" {
			t.Fatalf("scalar shared state produced chain finding: %+v", finding)
		}
	}
	if report.ChainCandidates != nil {
		t.Fatalf("scalar shared state produced candidates: %#v", report.ChainCandidates)
	}
}

func TestStaticToolChainsTrifectaNonGating(t *testing.T) {
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	report := scanStaticFixture(t, p, map[string]string{"server.py": pythonChainTrifectaServer})
	if len(report.Findings) != 0 {
		t.Fatalf("trifecta fixture findings = %+v, want none", report.Findings)
	}
	if len(report.ChainCandidates) != 1 {
		t.Fatalf("trifecta candidates = %+v", report.ChainCandidates)
	}
	candidate := report.ChainCandidates[0]
	if candidate.Kind != "lethal_trifecta" ||
		!slices.Equal(candidate.TrifectaBits, []string{"external_egress", "private_data", "untrusted_input"}) ||
		!slices.Equal(candidate.ProducerTools, []string{"py:server.py:fetch_url", "py:server.py:read_secret"}) {
		t.Fatalf("trifecta candidate = %+v", candidate)
	}
	if report.Summary.GatingCount != 0 || !report.Summary.PolicyPassed || report.Summary.AnalysisExitCode != 0 {
		t.Fatalf("trifecta affected policy summary: %+v", report.Summary)
	}
}

func TestStaticToolChainsVerifyNotApplicable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.py"), []byte(pythonChainServer), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Scan(t.Context(), config.Config{
		RepoPath:  dir,
		Languages: []string{model.LangPython},
		FailOn:    "high",
		Verify:    true,
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := result.Snapshot.Close(); err != nil {
			t.Error(err)
		}
	}()
	seen := map[string]bool{}
	for _, finding := range result.Report.Findings {
		if finding.ID != "CHAIN-SHARED-STATE-SINK" && finding.ID != "CHAIN-WRITE-EXEC" {
			continue
		}
		seen[finding.ID] = true
		if finding.DynamicStatus != model.NotApplicable {
			t.Fatalf("verify chain finding %s dynamic status = %s", finding.ID, finding.DynamicStatus)
		}
	}
	if !seen["CHAIN-SHARED-STATE-SINK"] || !seen["CHAIN-WRITE-EXEC"] {
		t.Fatalf("verify findings did not include chain findings: %+v", result.Report.Findings)
	}
}
