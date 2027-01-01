package audit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestStaticPipelineSamplingAndConsentCookieWiring(t *testing.T) {
	pythonSource := `from mcp.server.fastmcp import FastMCP
from starlette.responses import JSONResponse
mcp = FastMCP("demo")
app = mcp.streamable_http_app()

@app.get("/authorize")
async def authorize(request):
    response = JSONResponse({})
    response.set_cookie("oauth_state", "value", secure=True, httponly=True, samesite="strict")
    return response

async def handler(ctx, user_input):
    while True:
        return await ctx.sample(messages=[], system_prompt=user_input, include_context="allServers")
`
	tsSource := `export function handler(server: any, input: string) {
  return server.server.createMessage({ messages: [], systemPrompt: input });
}
`
	match := opengrep.SinkMatch{
		RuleID:           "sampling-system-prompt",
		Span:             model.Location{Path: "server.ts", StartLine: 2, StartColumn: 46, EndLine: 2, EndColumn: 51},
		TaintedParameter: "input",
	}
	analyzer := &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
		return opengrep.Result{Matches: []opengrep.SinkMatch{match}}
	}}
	p, err := Preflight(t.Context(), analyzer)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for path, source := range map[string]string{"server.py": pythonSource, "server.ts": tsSource} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wantIDs := []string{
		"SAMPLING-CONTEXT-OVERSHARE",
		"SAMPLING-UNBOUNDED-TOOL-LOOP",
		"SAMPLING-SYSTEM-PROMPT-TAINT",
		"TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK",
	}
	for _, verify := range []bool{false, true} {
		result, err := p.Scan(t.Context(), config.Config{RepoPath: dir, Verify: verify, FailOn: "critical"}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		report := result.Report
		if err := result.Snapshot.Close(); err != nil {
			t.Error(err)
		}
		byID := make(map[string]model.Finding)
		for _, f := range report.Findings {
			byID[f.ID] = f
		}
		for _, id := range wantIDs {
			f, ok := byID[id]
			if !ok {
				t.Fatalf("verify=%t: missing finding %s; got %+v", verify, id, report.Findings)
			}
			wantDynamic := model.NotRun
			if verify {
				wantDynamic = model.NotApplicable
			}
			if f.DynamicStatus != wantDynamic || f.Origin != model.OriginStatic {
				t.Fatalf("verify=%t: unexpected status for %s: %+v", verify, id, f)
			}
			if id == "TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK" && f.Family != model.FamilyTransportSecurity {
				t.Fatalf("unexpected cookie family: %+v", f)
			}
			if id != "TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK" && f.Family != model.FamilySamplingSecurity {
				t.Fatalf("unexpected sampling family for %s: %+v", id, f)
			}
		}
		if byID["SAMPLING-CONTEXT-OVERSHARE"].Severity != model.High ||
			byID["SAMPLING-UNBOUNDED-TOOL-LOOP"].Severity != model.Medium ||
			byID["SAMPLING-SYSTEM-PROMPT-TAINT"].Severity != model.High ||
			byID["TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK"].Severity != model.Medium {
			t.Fatalf("unexpected severities: %+v", report.Findings)
		}
		for _, lead := range report.UnattributedLeads {
			if lead.RuleID == "sampling-system-prompt" {
				t.Fatalf("sampling taint match leaked into unattributed leads: %+v", lead)
			}
		}
	}
}
