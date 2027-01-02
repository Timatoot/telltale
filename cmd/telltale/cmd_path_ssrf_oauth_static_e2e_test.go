//go:build staticacceptance

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

func testCmdPathSSRFOAuthStaticE2E(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte), sweepBinary string) {
	t.Run("cmd_arg", func(t *testing.T) {
		vuln, first := audit(t, copyStaticFixture(t, "cmd_arg_guards_vuln"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "cmd_arg_guards_vuln"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("cmd_arg_guards_vuln canonical JSON changed across checkout paths")
		}
		wantLangs := []string{model.LangJavaScript, model.LangPython, model.LangTypeScript}
		if !vuln.Summary.CoverageComplete || vuln.Coverage.FilesScanned != 3 || vuln.Coverage.ToolsDiscovered != 12 ||
			!slices.Equal(vuln.Target.Languages, wantLangs) {
			t.Fatalf("unexpected cmd_arg_guards_vuln coverage: langs=%v coverage=%+v", vuln.Target.Languages, vuln.Coverage)
		}
		want := map[string]string{
			"py:server.py:py_git_diff":             "CMD-ARG-INJECTION",
			"py:server.py:py_gitpython_show":       "CMD-ARG-INJECTION",
			"py:server.py:py_tar_archive":          "CMD-ARG-INJECTION",
			"py:server.py:py_ssh_connect":          "CMD-ARG-INJECTION",
			"py:server.py:py_find_files":           "CMD-ARG-INJECTION",
			"py:server.py:py_playwright_launch":    "CMD-ARG-INJECTION",
			"ts:src/index.ts:ts_git_show":          "CMD-ARG-INJECTION",
			"ts:src/index.ts:ts_simple_git_raw":    "CMD-ARG-INJECTION",
			"ts:src/index.ts:ts_curl_fetch":        "CMD-ARG-INJECTION",
			"ts:src/index.ts:ts_playwright_launch": "CMD-ARG-INJECTION",
			"js:server.js:js_git_upload":           "CMD-ARG-INJECTION",
			"js:server.js:js_find_search":          "CMD-ARG-INJECTION",
		}
		got := make(map[string]string, len(vuln.Findings))
		for _, f := range vuln.Findings {
			if _, dup := got[f.SurfaceID]; dup {
				t.Fatalf("duplicate finding for %s: %+v", f.SurfaceID, f)
			}
			if f.Severity != model.High || !slices.Equal(f.Mappings.CWE, []string{"CWE-88"}) {
				t.Fatalf("unexpected severity/CWE on %s: %+v", f.SurfaceID, f)
			}
			got[f.SurfaceID] = f.ID
		}
		if !maps.Equal(got, want) {
			t.Fatalf("findings = %v, want %v", got, want)
		}

		benign, bFirst := audit(t, copyStaticFixture(t, "cmd_arg_guards_benign"), 0, "--strict")
		_, bSecond := audit(t, copyStaticFixture(t, "cmd_arg_guards_benign"), 0, "--strict")
		if !bytes.Equal(bFirst, bSecond) {
			t.Fatal("cmd_arg_guards_benign canonical JSON changed across checkout paths")
		}
		if !benign.Summary.CoverageComplete || len(benign.Findings) != 0 || benign.Coverage.ToolsDiscovered != 11 {
			t.Fatalf("unexpected cmd_arg_guards_benign report: findings=%+v coverage=%+v", benign.Findings, benign.Coverage)
		}
	})

	t.Run("weak_path", func(t *testing.T) {
		vuln, first := audit(t, copyStaticFixture(t, "weak_path_guard_vuln"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "weak_path_guard_vuln"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("weak_path_guard_vuln canonical JSON changed across checkout paths")
		}
		wantLangs := []string{model.LangJavaScript, model.LangPython, model.LangTypeScript}
		if !vuln.Summary.CoverageComplete || vuln.Coverage.FilesScanned != 3 || vuln.Coverage.ToolsDiscovered != 8 ||
			!slices.Equal(vuln.Target.Languages, wantLangs) {
			t.Fatalf("unexpected weak_path_guard_vuln coverage: langs=%v coverage=%+v", vuln.Target.Languages, vuln.Coverage)
		}
		want := map[string]struct {
			rule   string
			sev    model.Severity
			reason string
		}{
			"py:server.py:py_prefix_collision":        {"FS-PATH-TRAVERSAL", model.High, "weak_guard=prefix_collision_no_sep"},
			"ts:src/index.ts:ts_prefix_collision":     {"FS-PATH-TRAVERSAL", model.High, "weak_guard=prefix_collision_no_sep"},
			"py:server.py:py_lexical_abspath_helper":  {"FS-WEAK-PATH-GUARD", model.Medium, "weak_guard=lexical_only_no_realpath"},
			"py:server.py:py_naive_dotdot_strip":      {"FS-WEAK-PATH-GUARD", model.Medium, "weak_guard=naive_dotdot_strip"},
			"ts:src/index.ts:ts_lexical_resolve_only": {"FS-WEAK-PATH-GUARD", model.Medium, "weak_guard=lexical_only_no_realpath"},
			"ts:src/index.ts:ts_naive_dotdot":         {"FS-WEAK-PATH-GUARD", model.Medium, "weak_guard=naive_dotdot_strip"},
			"js:server.js:js_lexical_relative":        {"FS-WEAK-PATH-GUARD", model.Medium, "weak_guard=lexical_only_no_realpath"},
			"js:server.js:js_uncanonicalized_join":    {"FS-WEAK-PATH-GUARD", model.Medium, "weak_guard=uncanonicalized_join"},
		}
		seen := make(map[string]bool, len(vuln.Findings))
		for _, f := range vuln.Findings {
			// Overlap deduplication guarantees at most one FS finding per (surface, param).
			if seen[f.SurfaceID] {
				t.Fatalf("duplicate weak-guard/traversal finding on %s: %+v", f.SurfaceID, f)
			}
			seen[f.SurfaceID] = true
			w, ok := want[f.SurfaceID]
			if !ok {
				t.Fatalf("unexpected finding on %s: %+v", f.SurfaceID, f)
			}
			if f.ID != w.rule || f.Severity != w.sev {
				t.Fatalf("%s: got (%s, %s), want (%s, %s)", f.SurfaceID, f.ID, f.Severity, w.rule, w.sev)
			}
			if !slices.ContainsFunc(f.Evidence, func(e model.EvidenceItem) bool { return e.Detail == w.reason }) {
				t.Fatalf("%s: missing %q evidence in %+v", f.SurfaceID, w.reason, f.Evidence)
			}
		}
		if len(seen) != len(want) {
			t.Fatalf("got %d findings, want %d: %+v", len(seen), len(want), vuln.Findings)
		}

		benign, bFirst := audit(t, copyStaticFixture(t, "weak_path_guard_benign"), 0, "--strict")
		_, bSecond := audit(t, copyStaticFixture(t, "weak_path_guard_benign"), 0, "--strict")
		if !bytes.Equal(bFirst, bSecond) {
			t.Fatal("weak_path_guard_benign canonical JSON changed across checkout paths")
		}
		if !benign.Summary.CoverageComplete || len(benign.Findings) != 0 || benign.Coverage.ToolsDiscovered != 6 {
			t.Fatalf("unexpected weak_path_guard_benign report: findings=%+v coverage=%+v", benign.Findings, benign.Coverage)
		}
	})

	t.Run("ssrf", func(t *testing.T) {
		vuln, first := audit(t, copyStaticFixture(t, "ssrf_redirect_vuln"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "ssrf_redirect_vuln"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("ssrf_redirect_vuln canonical JSON changed across checkout paths")
		}
		wantLangs := []string{model.LangJavaScript, model.LangPython, model.LangTypeScript}
		if !vuln.Summary.CoverageComplete || vuln.Coverage.FilesScanned != 5 || vuln.Coverage.ToolsDiscovered != 8 ||
			!slices.Equal(vuln.Target.Languages, wantLangs) {
			t.Fatalf("unexpected ssrf_redirect_vuln coverage: langs=%v coverage=%+v", vuln.Target.Languages, vuln.Coverage)
		}
		want := map[string]struct {
			rule      string
			locPath   string
			callChain bool
		}{
			"py:server.py:py_class_fetch":           {"SSRF-UNRESTRICTED-URL", "py_client.py", true},
			"py:server.py:py_playwright_goto":       {"SSRF-UNRESTRICTED-URL", "server.py", false},
			"py:server.py:py_redirect_bypass":       {"SSRF-REDIRECT-BYPASS", "server.py", false},
			"py:server.py:py_bare_is_private":       {"SSRF-UNRESTRICTED-URL", "server.py", false},
			"ts:src/index.ts:ts_class_fetch":        {"SSRF-UNRESTRICTED-URL", "src/http_client.ts", true},
			"ts:src/index.ts:ts_playwright_goto":    {"SSRF-UNRESTRICTED-URL", "src/index.ts", false},
			"ts:src/index.ts:ts_redirect_bypass":    {"SSRF-REDIRECT-BYPASS", "src/index.ts", false},
			"js:server.js:js_axios_redirect_bypass": {"SSRF-REDIRECT-BYPASS", "server.js", false},
		}
		seen := make(map[string]bool, len(vuln.Findings))
		for _, f := range vuln.Findings {
			// Overlap deduplication guarantees SSRF-REDIRECT-BYPASS never duplicates SSRF-UNRESTRICTED-URL.
			if seen[f.SurfaceID] {
				t.Fatalf("duplicate SSRF finding on %s: %+v", f.SurfaceID, f)
			}
			seen[f.SurfaceID] = true
			w, ok := want[f.SurfaceID]
			if !ok {
				t.Fatalf("unexpected SSRF finding on %s: %+v", f.SurfaceID, f)
			}
			if f.ID != w.rule || f.Severity != model.High || f.Location == nil || f.Location.Path != w.locPath ||
				!slices.Equal(f.Mappings.CWE, []string{"CWE-918"}) {
				t.Fatalf("%s: got %+v, want %+v", f.SurfaceID, f, w)
			}
			hasChain := slices.ContainsFunc(f.Evidence, func(e model.EvidenceItem) bool { return e.Detail == "call_chain" })
			if hasChain != w.callChain {
				t.Fatalf("%s: call_chain=%t, want %t (evidence=%+v)", f.SurfaceID, hasChain, w.callChain, f.Evidence)
			}
		}
		if len(seen) != len(want) {
			t.Fatalf("got %d findings, want %d: %+v", len(seen), len(want), vuln.Findings)
		}

		benign, bFirst := audit(t, copyStaticFixture(t, "ssrf_redirect_benign"), 0, "--strict")
		_, bSecond := audit(t, copyStaticFixture(t, "ssrf_redirect_benign"), 0, "--strict")
		if !bytes.Equal(bFirst, bSecond) {
			t.Fatal("ssrf_redirect_benign canonical JSON changed across checkout paths")
		}
		if !benign.Summary.CoverageComplete || len(benign.Findings) != 0 || benign.Coverage.ToolsDiscovered != 9 {
			t.Fatalf("unexpected ssrf_redirect_benign report: findings=%+v coverage=%+v", benign.Findings, benign.Coverage)
		}
	})

	t.Run("ssrf_cross_file_ip_guard", func(t *testing.T) {
		dir := t.TempDir()
		write := func(rel, content string) {
			t.Helper()
			full := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("py_client.py", `import requests

class ApiClient:
    def fetch_default(self, target: str) -> str:
        return requests.get(target).text

    def fetch_safe(self, target: str) -> str:
        return requests.get(target, allow_redirects=False).text
`)
		write("server.py", `import ipaddress
import socket
from urllib.parse import urlparse
from mcp.server.fastmcp import FastMCP
from py_client import ApiClient

app = FastMCP("rev24-py")

@app.tool()
def py_ip_guarded_redir(url: str) -> str:
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_default(url)

@app.tool()
def py_ip_guarded_safe(url: str) -> str:
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    resp = ApiClient().fetch_safe(url)
    return resp

@app.tool()
def py_incomplete_guard(url: str) -> str:
    addr = socket.gethostbyname(urlparse(url).hostname)
    if ipaddress.ip_address(addr).is_private:
        raise ValueError("blocked")
    return ApiClient().fetch_safe(url)
`)
		write("src/http_client.ts", `export class HttpClient {
  fetchDefault(target: string) {
    return fetch(target);
  }
  fetchManual(target: string) {
    return fetch(target, { redirect: "manual" });
  }
}
`)
		write("src/index.ts", `import * as dns from "node:dns/promises";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import ipaddr from "ipaddr.js";
import { z } from "zod";
import { HttpClient } from "./http_client.js";

const server = new McpServer({ name: "rev24-ts", version: "1.0.0" });
const client = new HttpClient();

server.registerTool(
  "ts_ip_guarded_redir",
  { description: "IP-guarded cross-file fetch leaving redirects enabled.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") {
      throw new Error("blocked");
    }
    const res = await client.fetchDefault(url);
    return res.text();
  },
);

server.registerTool(
  "ts_ip_guarded_safe",
  { description: "IP-guarded cross-file fetch disabling redirects.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") {
      throw new Error("blocked");
    }
    const res = await client.fetchManual(url);
    return res.text();
  },
);
`)
		want := map[string]string{
			"py:server.py:py_ip_guarded_redir":    "SSRF-REDIRECT-BYPASS",
			"py:server.py:py_incomplete_guard":    "SSRF-UNRESTRICTED-URL",
			"ts:src/index.ts:ts_ip_guarded_redir": "SSRF-REDIRECT-BYPASS",
		}
		for _, mode := range []struct {
			name string
			args []string
		}{
			{"intrafile", []string{"--strict"}},
			{"interfile", []string{"--strict", "--interfile"}},
		} {
			t.Run(mode.name, func(t *testing.T) {
				report, _ := audit(t, dir, 1, mode.args...)
				if !report.Summary.CoverageComplete || report.Coverage.ToolsDiscovered != 5 {
					t.Fatalf("%s unexpected coverage: %+v", mode.name, report.Coverage)
				}
				got := make(map[string]string, len(report.Findings))
				for _, f := range report.Findings {
					if prev, dup := got[f.SurfaceID]; dup {
						t.Fatalf("%s duplicate finding on %s: prev=%s, cur=%+v", mode.name, f.SurfaceID, prev, f)
					}
					got[f.SurfaceID] = f.ID
				}
				if !maps.Equal(got, want) {
					t.Fatalf("%s findings = %v, want %v", mode.name, got, want)
				}
			})
		}
	})

	t.Run("transport_oauth", func(t *testing.T) {
		vuln, first := audit(t, copyStaticFixture(t, "transport_oauth_crossfile_vuln"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "transport_oauth_crossfile_vuln"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("transport_oauth_crossfile_vuln canonical JSON changed across checkout paths")
		}
		wantLangs := []string{model.LangPython, model.LangTypeScript}
		if !vuln.Summary.CoverageComplete || vuln.Coverage.FilesScanned != 8 || vuln.Coverage.ToolsDiscovered != 2 ||
			vuln.Coverage.TransportsDiscovered != 2 || !slices.Equal(vuln.Target.Languages, wantLangs) {
			t.Fatalf("unexpected transport_oauth_crossfile_vuln coverage: langs=%v coverage=%+v", vuln.Target.Languages, vuln.Coverage)
		}
		wantRules := map[string]int{
			"TRANSPORT-UNAUTH-EXPOSED":          1,
			"TRANSPORT-MISSING-AUTH":            1,
			"TRANSPORT-CORS-CREDENTIALS":        2,
			"TRANSPORT-OAUTH-OPEN-REDIRECT":     3,
			"TRANSPORT-OAUTH-INSECURE-CONFIG":   4,
			"TRANSPORT-OAUTH-TOKEN-PASSTHROUGH": 2,
		}
		gotRules := make(map[string]int)
		byTransport := make(map[string]map[string]bool)
		for _, f := range vuln.Findings {
			gotRules[f.ID]++
			if byTransport[f.SurfaceID] == nil {
				byTransport[f.SurfaceID] = make(map[string]bool)
			}
			byTransport[f.SurfaceID][f.ID] = true
		}
		if !maps.Equal(gotRules, wantRules) {
			t.Fatalf("rule counts = %v, want %v (findings=%+v)", gotRules, wantRules, vuln.Findings)
		}
		// Verify overlap suppression on both cross-file linked transports.
		pyTr := byTransport["transport:py:py_routes.py:sse#1"]
		if !pyTr["TRANSPORT-UNAUTH-EXPOSED"] || pyTr["TRANSPORT-MISSING-AUTH"] ||
			!pyTr["TRANSPORT-CORS-CREDENTIALS"] || pyTr["TRANSPORT-WILDCARD-CORS"] {
			t.Fatalf("unexpected python transport findings: %v", pyTr)
		}
		tsTr := byTransport["transport:ts:src/routes.ts:streamable_http#1"]
		if !tsTr["TRANSPORT-MISSING-AUTH"] || tsTr["TRANSPORT-UNAUTH-EXPOSED"] ||
			!tsTr["TRANSPORT-CORS-CREDENTIALS"] || tsTr["TRANSPORT-WILDCARD-CORS"] {
			t.Fatalf("unexpected typescript transport findings: %v", tsTr)
		}
		// Verify env_default bind_host_source was projected on both linked transports.
		for _, tr := range vuln.Transports {
			if tr.BindHostSource != "env_default" || !tr.ReflectedCORS || !tr.CredentialsCORS {
				t.Fatalf("expected cross-file env_default + reflected/credentials CORS on %+v", tr)
			}
		}

		benign, bFirst := audit(t, copyStaticFixture(t, "transport_oauth_crossfile_benign"), 0, "--strict")
		_, bSecond := audit(t, copyStaticFixture(t, "transport_oauth_crossfile_benign"), 0, "--strict")
		if !bytes.Equal(bFirst, bSecond) {
			t.Fatal("transport_oauth_crossfile_benign canonical JSON changed across checkout paths")
		}
		if !benign.Summary.CoverageComplete || len(benign.Findings) != 0 ||
			benign.Coverage.ToolsDiscovered != 2 || benign.Coverage.TransportsDiscovered != 2 {
			t.Fatalf("unexpected transport_oauth_crossfile_benign report: findings=%+v coverage=%+v", benign.Findings, benign.Coverage)
		}
	})

	t.Run("sweep", func(t *testing.T) {
		testRuleFamilySweepRanking(t, sweepBinary)
	})
}

func testRuleFamilySweepRanking(t *testing.T, binary string) {
	fixtures := []string{
		"cmd_arg_guards_vuln",
		"ssrf_redirect_vuln",
		"transport_oauth_crossfile_vuln",
		"weak_path_guard_vuln",
		"cmd_arg_guards_benign",
		"weak_path_guard_benign",
		"ssrf_redirect_benign",
		"transport_oauth_crossfile_benign",
	}
	var paths []string
	for _, name := range fixtures {
		p, err := filepath.Abs(filepath.Join(staticFixtures, name))
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	manifest := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(manifest, []byte(strings.Join(paths, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var previous []byte
	for _, workers := range []string{"1", "4"} {
		dir := t.TempDir()
		aggregate := filepath.Join(dir, "sweep.json")
		reports := filepath.Join(dir, "reports")
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		cmd := exec.CommandContext(ctx, binary, manifest, "--workers", workers, "--json", aggregate, "--out-dir", reports) //nolint:gosec // Test-built binary with fixture-only manifest.
		output, err := cmd.CombinedOutput()
		cancel()
		var failure *exec.ExitError
		if !errors.As(err, &failure) || failure.ExitCode() != 1 {
			t.Fatalf("sweep exit: %v\n%s", err, output)
		}
		raw := readStaticFile(t, dir, "sweep.json")
		if previous != nil && !bytes.Equal(previous, raw) {
			t.Fatal("v7 sweep JSON changed with worker count")
		}
		previous = raw
		var result struct {
			Repositories []struct {
				Repository       string         `json:"repository"`
				CountsBySeverity map[string]int `json:"counts_by_severity"`
				GatingCount      int            `json:"gating_count"`
				Error            string         `json:"error"`
				ReportFile       string         `json:"report_file"`
			} `json:"repositories"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		// High-severity findings descend: cmd_arg(12) > ssrf(8) > transport_oauth(6) > weak_path(2) > benign(0).
		// The loopback+Host/Origin-protected missing-auth finding on transport_oauth is low severity.
		wantTop := []struct {
			repo           string
			high, med, low int
		}{
			{"cmd_arg_guards_vuln", 12, 0, 0},
			{"ssrf_redirect_vuln", 8, 0, 0},
			{"transport_oauth_crossfile_vuln", 6, 6, 1},
			{"weak_path_guard_vuln", 2, 6, 0},
		}
		if len(result.Repositories) != len(fixtures) {
			t.Fatalf("got %d repositories, want %d", len(result.Repositories), len(fixtures))
		}
		for i, row := range result.Repositories {
			if row.Error != "" {
				t.Fatalf("unexpected row error: %+v", row)
			}
			if row.ReportFile == "" {
				t.Fatalf("missing saved report_file for %s", row.Repository)
			}
			if _, statErr := os.Stat(filepath.Join(reports, row.ReportFile)); statErr != nil {
				t.Fatalf("saved report missing for %s (%s): %v", row.Repository, row.ReportFile, statErr)
			}
			if i < len(wantTop) {
				if row.Repository != wantTop[i].repo ||
					row.CountsBySeverity["high"] != wantTop[i].high ||
					row.CountsBySeverity["medium"] != wantTop[i].med ||
					row.CountsBySeverity["low"] != wantTop[i].low ||
					row.GatingCount != wantTop[i].high {
					t.Fatalf("rank %d = %+v, want %+v", i, row, wantTop[i])
				}
			} else if row.GatingCount != 0 || row.CountsBySeverity["high"] != 0 || row.CountsBySeverity["medium"] != 0 || row.CountsBySeverity["low"] != 0 || !strings.HasSuffix(row.Repository, "_benign") {
				t.Fatalf("expected benign zero-finding row at rank %d, got %+v", i, row)
			}
		}
	}
}
