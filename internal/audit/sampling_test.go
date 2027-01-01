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
	tsSource := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "demo", version: "1.0.0" });
server.registerTool("sample_tool", { inputSchema: { input: z.string() } }, async ({ input }) => {
  return server.server.createMessage({ messages: [], systemPrompt: input });
});
`
	match := opengrep.SinkMatch{
		RuleID:           "sampling-system-prompt",
		Span:             model.Location{Path: "server.ts", StartLine: 5, StartColumn: 68, EndLine: 5, EndColumn: 73},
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

func TestSamplingSystemPromptTaintRequiresMCPSurface(t *testing.T) {
	pySource := `from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("scraper")


class SessionHelper:
    async def sample(self, messages, max_tokens=256, system_prompt=None, include_context=None):
        return await self.session.create_message(
            messages=messages,
            max_tokens=max_tokens,
            system_prompt=system_prompt,
            include_context=include_context,
        )


@mcp.tool()
async def scrape(url: str, query: str = "", ctx: Context = None):
    focus = f" Focus specifically on: {query}." if query else ""
    result = await ctx.sample(
        messages=f"Raw scraped content from {url}",
        system_prompt=(
            "You are a web content extractor. "
            f"Preserve important data, facts, and structure.{focus} "
        ),
    )
    return result
`
	helperMatch := opengrep.SinkMatch{
		RuleID:           "sampling-system-prompt",
		Span:             model.Location{Path: "server.py", StartLine: 11, StartColumn: 27, EndLine: 11, EndColumn: 40},
		TaintedParameter: "system_prompt",
	}
	toolMatch := opengrep.SinkMatch{
		RuleID:           "sampling-system-prompt",
		Span:             model.Location{Path: "server.py", StartLine: 22, StartColumn: 13, EndLine: 23, EndColumn: 70},
		TaintedParameter: "query",
	}
	analyzer := &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
		return opengrep.Result{Matches: []opengrep.SinkMatch{helperMatch, toolMatch}}
	}}
	p, err := Preflight(t.Context(), analyzer)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.py"), []byte(pySource), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.Scan(t.Context(), config.Config{RepoPath: dir, FailOn: "high"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := res.Snapshot.Close(); err != nil {
			t.Error(err)
		}
	})
	var samplingTaint []model.Finding
	for _, f := range res.Report.Findings {
		if f.ID == "SAMPLING-SYSTEM-PROMPT-TAINT" {
			samplingTaint = append(samplingTaint, f)
		}
	}
	if len(samplingTaint) != 1 {
		t.Fatalf("expected exactly 1 SAMPLING-SYSTEM-PROMPT-TAINT (from @mcp.tool scrape, not helper sample), got %d: %+v",
			len(samplingTaint), samplingTaint)
	}
	if samplingTaint[0].Location == nil || samplingTaint[0].Location.StartLine != 22 ||
		len(samplingTaint[0].Evidence) == 0 || samplingTaint[0].Evidence[0].RedactedExcerpt != "query" {
		t.Fatalf("unexpected SAMPLING-SYSTEM-PROMPT-TAINT finding: %+v", samplingTaint[0])
	}
	if !res.Report.Summary.CoverageComplete {
		t.Fatalf("expected complete coverage, got parseErrors=%+v unresolved=%+v",
			res.Report.Coverage.ParseErrors, res.Report.Coverage.UnresolvedRegistrations)
	}
}
