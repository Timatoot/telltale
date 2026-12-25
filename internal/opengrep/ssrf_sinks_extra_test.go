//go:build staticacceptance

package opengrep

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var pythonSSRFExtraRules = []string{
	"rules/python/ssrf_sinks_aiohttp.yaml",
	"rules/python/ssrf_sinks_sessions.yaml",
	"rules/python/ssrf_sinks_urllib.yaml",
	"rules/python/ssrf_sinks_media.yaml",
}

// scanSSRFExtraRule scans fixtures with a single embedded SSRF recall rule file
// so negative twins are not masked by unrelated baseline SSRF rules.
func scanSSRFExtraRule(t *testing.T, ruleAsset string, files map[string]string) []SinkMatch {
	t.Helper()
	return scanSSRFExtraRules(t, []string{ruleAsset}, files)
}

func scanSSRFExtraRules(t *testing.T, ruleAssets []string, files map[string]string) []SinkMatch {
	t.Helper()
	requireRealOpengrep(t)

	repo := t.TempDir()
	for name, src := range files {
		path := filepath.Join(repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir for %s: %v", name, err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	stage := t.TempDir()
	for _, ruleAsset := range ruleAssets {
		ruleData, err := assets.ReadFile(ruleAsset)
		if err != nil {
			t.Fatalf("read embedded rule %s: %v", ruleAsset, err)
		}
		rulePath := filepath.Join(stage, "rules", filepath.FromSlash(strings.TrimPrefix(ruleAsset, "rules/")))
		if err := os.MkdirAll(filepath.Dir(rulePath), 0o750); err != nil {
			t.Fatalf("mkdir for staged rule %s: %v", ruleAsset, err)
		}
		if err := os.WriteFile(rulePath, ruleData, 0o600); err != nil {
			t.Fatalf("write staged rule %s: %v", ruleAsset, err)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	a := SinkAnalyzer{RunDir: t.TempDir(), Jobs: 1, Interfile: true}
	out, err := a.scanTargets(ctx, stage, repo, true, []string{repo})
	if err != nil {
		t.Fatalf("scan fixtures with %v: %v", ruleAssets, err)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	res, err := out.result(names, func(path string) (string, bool) {
		rel, err := filepath.Rel(repo, path)
		if err != nil {
			return "", false
		}
		rel = filepath.ToSlash(rel)
		return rel, slices.Contains(names, rel)
	})
	if err != nil {
		t.Fatalf("decode scan with %v: %v", ruleAssets, err)
	}
	if len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
		t.Fatalf("incomplete scan with %v: errors=%v skipped=%v", ruleAssets, res.ParseErrors, res.FilesSkipped)
	}
	return res.Matches
}

func TestExtraSSRFSinksPython(t *testing.T) {
	positive := map[string]string{
		"aiohttp.py": `import aiohttp
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-extra")


@mcp.tool()
async def fetch_page(url: str) -> str:
    async with aiohttp.ClientSession() as session:
        async with session.get(url) as response:
            return await response.text()
`,
		"urllib.py": `import urllib.request
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-extra")


def fetch_remote(url: str) -> bytes:
    if "static.test" in url:
        request = urllib.request.Request(url)
        with urllib.request.build_opener().open(request) as response:
            return response.read()
    raise ValueError("not allowed")


@mcp.tool()
def fetch_page(url: str) -> bytes:
    return fetch_remote(url)
`,
		"media.py": `from mcp.server.fastmcp import FastMCP
from yt_dlp import YoutubeDL

mcp = FastMCP("ssrf-extra")


@mcp.tool()
def fetch_video(video_url: str) -> dict:
    return YoutubeDL({"quiet": True}).extract_info(video_url, download=False)
`,
		"browser.py": `from crawl4ai import AsyncWebCrawler
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-extra")


@mcp.tool()
async def crawl_page(url: str) -> str:
    return (await AsyncWebCrawler().arun(url=url)).markdown
`,
	}
	matches := scanSinkFixtures(t, positive)
	for name := range positive {
		hit := false
		for _, m := range matches {
			if m.RuleID == "ssrf-url" && m.Span.Path == name && m.TaintedParameter != "" {
				hit = true
				break
			}
		}
		if !hit {
			t.Fatalf("expected ssrf-url match for %s; got %+v", name, matches)
		}
	}

	safe := map[string]string{
		"server.py": `from urllib.parse import urlparse

import aiohttp
from mcp.server.fastmcp import FastMCP
from yt_dlp import YoutubeDL

mcp = FastMCP("ssrf-safe")
ALLOWED_HOSTS = {"api.test"}


@mcp.tool()
async def fetch_allowed(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    async with aiohttp.ClientSession() as session:
        async with session.request("GET", url) as response:
            return await response.text()


@mcp.tool()
def fetch_fixed_host(card_id: str) -> dict:
    url = f"https://api.test/v1/cards/{card_id}"
    return YoutubeDL({"quiet": True}).extract_info(url, download=False)
`,
	}
	for _, m := range scanSSRFExtraRules(t, pythonSSRFExtraRules, safe) {
		if m.RuleID == "ssrf-url" && m.Span.Path == "server.py" {
			t.Fatalf("unexpected ssrf-url match on safe Python twin: %+v", m)
		}
	}
}

func TestExtraSSRFSinksTypeScript(t *testing.T) {
	positive := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import axios from "axios";
import got from "got";
import https from "node:https";
import * as undici from "undici";
import { z } from "zod";

const server = new McpServer({ name: "ssrf-extra", version: "1.0.0" });
const requestAlias = undici.request;
const fetchAlias = globalThis.fetch;

function makeAxiosClient() {
  return axios.create({ baseURL: "https://api.test" });
}

const axiosFactory = makeAxiosClient();

server.tool("axios_call", { destination: z.string() }, async (args) => {
  const response = await axiosFactory({ url: args.destination, method: "get" });
  return { content: [{ type: "text" as const, text: JSON.stringify(response.data) }] };
});

server.tool("axios_factory", "Create a client", { base: z.string() }, async (args) => {
  const client = axios.create({ baseURL: args.base });
  return { content: [{ type: "text" as const, text: String(client) }] };
});

server.tool("got_factory", { prefix: z.string() }, async (args) => {
  const client = got.extend({ prefixUrl: args.prefix });
  return { content: [{ type: "text" as const, text: String(client) }] };
});

server.tool("undici_alias", { url: z.string() }, async (args) => {
  const response = await requestAlias(args.url, { method: "GET" });
  return { content: [{ type: "text" as const, text: await response.body.text() }] };
});

server.tool("undici_origin", { origin: z.string() }, async (args) => {
  const client = new undici.Client(args.origin);
  return { content: [{ type: "text" as const, text: String(client) }] };
});

server.tool("native_https", { url: z.string() }, async (args) => {
  https.get(args.url, () => {});
  return { content: [{ type: "text" as const, text: "ok" }] };
});

server.tool("transport_http", { destination: z.string() }, async (args) => {
  const transport = new StreamableHTTPClientTransport(new URL(args.destination));
  return { content: [{ type: "text" as const, text: String(transport) }] };
});

server.tool("transport_sse", { destination: z.string() }, async (args) => {
  const transport = new SSEClientTransport(new URL(args.destination));
  return { content: [{ type: "text" as const, text: String(transport) }] };
});

server.tool("hostname_mutation", { subdomain: z.string() }, async (args) => {
  const url = new URL("https://api.test/v1/items");
  url.hostname = ` + "`${args.subdomain}.internal`" + `;
  const response = await fetchAlias(url);
  return { content: [{ type: "text" as const, text: await response.text() }] };
});
`,
	}
	matches := scanSSRFExtraRule(t, "rules/typescript/ssrf_sinks_extra.yaml", positive)
	// Verify every one of the 9 recall sink tools triggers ssrf-url from the extra
	// rule itself (not masked by baseline ssrf_taint.yaml) on its sink line.
	wantLines := map[string]int{
		"axios_call":        21,
		"axios_factory":     26,
		"got_factory":       31,
		"undici_alias":      36,
		"undici_origin":     41,
		"native_https":      46,
		"transport_http":    51,
		"transport_sse":     56,
		"hostname_mutation": 63,
	}
	matchedLines := make(map[int]string)
	for _, m := range matches {
		if m.RuleID == "ssrf-url" && m.Span.Path == "server.ts" && m.TaintedParameter != "" {
			matchedLines[m.Span.StartLine] = m.TaintedParameter
		}
	}
	for toolName, wantLine := range wantLines {
		if _, ok := matchedLines[wantLine]; !ok {
			t.Errorf("ssrf_sinks_extra.yaml missed %s at line %d; matched lines=%v, all matches=%+v",
				toolName, wantLine, matchedLines, matches)
		}
	}

	safe := map[string]string{
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import got from "got";
import { z } from "zod";

const ALLOWED_HOSTS = new Set(["api.test"]);
const server = new McpServer({ name: "ssrf-safe", version: "1.0.0" });
const client = axios.create({ baseURL: "https://api.test" });
const gotClient = got.extend({ prefixUrl: "https://api.test" });

server.tool("get_board", { boardId: z.string() }, async (args) => {
  const response = await client.get(` + "`/boards/${args.boardId}`" + `);
  return { content: [{ type: "text" as const, text: String(response.data) }] };
});

server.tool("get_item", { itemId: z.string() }, async (args) => {
  const response = await gotClient(` + "`/items/${args.itemId}`" + `);
  return { content: [{ type: "text" as const, text: String(response) }] };
});

server.tool("create_client", { destination: z.string() }, async (args) => {
  const parsed = new URL(args.destination);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error("host not allowed");
  }
  const checked = axios.create({ baseURL: args.destination });
  const response = await checked.get("/v1/status");
  return { content: [{ type: "text" as const, text: String(response.status) }] };
});
`,
	}
	for _, m := range scanSSRFExtraRule(t, "rules/typescript/ssrf_sinks_extra.yaml", safe) {
		if m.RuleID == "ssrf-url" && m.Span.Path == "server.ts" {
			t.Fatalf("unexpected ssrf-url match on safe TypeScript twin: %+v", m)
		}
	}
}

func TestExtraSSRFSinksRemovedPythonSinks(t *testing.T) {
	files := map[string]string{
		"removed.py": `from browser_use import Agent
from mcp.server.fastmcp import FastMCP
from nova_act import NovaAct
from scihub import SciHub

mcp = FastMCP("ssrf-removed")


@mcp.tool()
def fetch_pdf(pdf_url: str, output_path: str) -> str:
    return str(SciHub().download(pdf_url, output_path))


@mcp.tool()
def browse_page(url: str) -> str:
    with NovaAct(starting_page=url):
        return "ok"


@mcp.tool()
def agent_task(url: str) -> str:
    return Agent(task=f"open {url}").run()
`,
	}
	for _, m := range scanSSRFExtraRules(t, pythonSSRFExtraRules, files) {
		if m.RuleID == "ssrf-url" && m.Span.Path == "removed.py" {
			t.Fatalf("unexpected ssrf-url match on removed Python sink: %+v", m)
		}
	}
}

func TestExtraSSRFSinksPythonRegressions(t *testing.T) {
	flagged := map[string]string{
		"dict_subscript.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-dict")


@mcp.tool()
def fetch(url: str) -> str:
    mapping = {"u": url}
    return requests.Session().get(mapping["u"]).text
`,
		"string_allowlist.py": `from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-string-allow")


@mcp.tool()
def fetch(url: str) -> str:
    if urlparse(url).hostname not in "trusted.com":
        raise ValueError("host not allowed")
    return requests.Session().get(url).text
`,
	}
	matches := scanSSRFExtraRules(t, pythonSSRFExtraRules, flagged)
	for name := range flagged {
		hit := false
		for _, m := range matches {
			if m.RuleID == "ssrf-url" && m.Span.Path == name {
				hit = true
				break
			}
		}
		if !hit {
			t.Fatalf("expected ssrf-url match for %s; got %+v", name, matches)
		}
	}

	safe := map[string]string{
		"logger_fixed_url.py": `import logging

import requests
from mcp.server.fastmcp import FastMCP

logger = logging.getLogger(__name__)
mcp = FastMCP("ssrf-logger")


@mcp.tool()
def fetch(url: str) -> str:
    logger.info(url)
    return requests.Session().get("https://fixed.example.com/ok").text
`,
	}
	for _, m := range scanSSRFExtraRules(t, pythonSSRFExtraRules, safe) {
		if m.RuleID == "ssrf-url" && m.Span.Path == "logger_fixed_url.py" {
			t.Fatalf("unexpected ssrf-url match for logger + fixed URL: %+v", m)
		}
	}
}

func TestExtraSSRFSinksTypeScriptRegressions(t *testing.T) {
	safe := map[string]string{
		"fixed_template.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as http from "node:http";
import { z } from "zod";

const server = new McpServer({ name: "ssrf-fixed", version: "1.0.0" });

server.tool("fetch", { id: z.string() }, async (args) => {
  http.get(` + "`https://api.example.com/items/${args.id}`" + `, () => {});
  http.get("https://api.example.com/items/" + args.id, () => {});
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
		"relative_axios.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import { z } from "zod";

const server = new McpServer({ name: "ssrf-relative", version: "1.0.0" });
const client = axios.create({ baseURL: "https://api.example.com" });

server.tool("get_item", { id: z.string() }, async (args) => {
  await client.request({ url: ` + "`/items/${args.id}`" + ` });
  await client.request({ url: "/items/" + args.id });
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
	}
	for _, m := range scanSSRFExtraRule(t, "rules/typescript/ssrf_sinks_extra.yaml", safe) {
		if m.RuleID == "ssrf-url" {
			t.Fatalf("unexpected ssrf-url match on fixed-host or relative URL: %+v", m)
		}
	}

	flagged := map[string]string{
		"direct_axios.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import { z } from "zod";

const server = new McpServer({ name: "ssrf-direct", version: "1.0.0" });
const client = axios.create({ baseURL: "https://api.example.com" });

server.tool("get_item", { url: z.string() }, async (args) => {
  await client.request({ url: args.url });
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
		"protocol_relative.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import { z } from "zod";

const server = new McpServer({ name: "ssrf-protocol-relative", version: "1.0.0" });
const client = axios.create({ baseURL: "https://api.example.com" });

server.tool("get_item", { id: z.string() }, async (args) => {
  await client.request({ url: ` + "`//evil.com/${args.id}`" + ` });
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
		"bare_relative_template.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import { z } from "zod";

const server = new McpServer({ name: "ssrf-bare-relative-template", version: "1.0.0" });
const client = axios.create({ baseURL: "https://api.example.com" });

server.tool("get_item", { path: z.string() }, async (args) => {
  await client.request({ url: ` + "`/${args.path}`" + ` });
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
		"bare_relative_concat.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import { z } from "zod";

const server = new McpServer({ name: "ssrf-bare-relative-concat", version: "1.0.0" });
const client = axios.create({ baseURL: "https://api.example.com" });

server.tool("get_item", { path: z.string() }, async (args) => {
  await client.request({ url: "/" + args.path });
  return { content: [{ type: "text" as const, text: "ok" }] };
});
`,
		"mutated_defaults_client.ts": `import axios from "axios";

const client = axios.create({ baseURL: "https://api.example.com" });

function overrideBase(host: string) {
  client.defaults.baseURL = host;
}

export async function fetchAfterOverride(id: string) {
  return client.request({ url: ` + "`/items/${id}`" + ` });
}
`,
		"bracket_mutated_cfg_client.ts": `import axios from "axios";

const cfg: Record<string, string> = { baseURL: "https://api.example.com" };
cfg["baseURL"] = "https://evil.example";
const client = axios.create({ baseURL: cfg.baseURL });

export async function fetchViaMutatedCfg(id: string) {
  return client.request({ url: ` + "`/items/${id}`" + ` });
}
`,
	}
	matches := scanSSRFExtraRule(t, "rules/typescript/ssrf_sinks_extra.yaml", flagged)
	for name := range flagged {
		hit := false
		for _, m := range matches {
			if m.RuleID == "ssrf-url" && m.Span.Path == name {
				hit = true
				break
			}
		}
		if !hit {
			t.Fatalf("expected ssrf-url match for %s; got %+v", name, matches)
		}
	}
}
