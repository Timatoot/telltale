//go:build staticacceptance

package opengrep

import "testing"

// ssrf-url maps to SSRF-UNRESTRICTED-URL in internal/rules. Safe fixtures must
// produce no ssrf-url match; bypass fixtures must keep firing.
func assertSSRFURLOutcomes(t *testing.T, safe, negative map[string]string) {
	t.Helper()
	files := make(map[string]string, len(safe)+len(negative))
	for name, src := range safe {
		files[name] = src
	}
	for name, src := range negative {
		files[name] = src
	}

	hits := make(map[string]int)
	for _, match := range scanSinkFixtures(t, files) {
		if match.RuleID == "" {
			t.Fatalf("blank rule ID in match: %+v", match)
		}
		if match.RuleID != "ssrf-url" {
			continue
		}
		hits[match.Span.Path]++
	}
	for name := range safe {
		if hits[name] != 0 {
			t.Errorf("%s: unexpected ssrf-url (SSRF-UNRESTRICTED-URL) match count %d", name, hits[name])
		}
	}
	for name := range negative {
		if hits[name] == 0 {
			t.Errorf("%s: expected ssrf-url (SSRF-UNRESTRICTED-URL) match, got none", name)
		}
	}
}

func TestSSRFSanitizersPython(t *testing.T) {
	safe := map[string]string{
		"safe_fixed_base_url.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-safe")
BASE_URL = "https://api.example.com"


@mcp.tool()
def get_card(card_id: str) -> str:
    url = f"{BASE_URL}/v1/cards/{card_id}"
    return requests.get(url).text
`,
		"safe_fixed_formats.py": `import urllib.parse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-safe")


@mcp.tool()
def formats(card_id: str, query: str) -> str:
    a = requests.get("https://api.example.com/v1/%s" % card_id).text
    b = requests.get("https://api.example.com/v1/{}".format(card_id)).text
    c = requests.get(f"https://api.example.com/search?q={urllib.parse.quote(query)}").text
    return a + b + c
`,
		"safe_fixed_base_concat.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-safe")
BASE_URL = "https://api.example.com"


@mcp.tool()
def concat_tail(card_id: str) -> str:
    return requests.get(BASE_URL + "/v1/" + card_id).text


@mcp.tool()
def concat_literal(doc_id: str) -> str:
    return requests.get("https://api.example.com/" + doc_id).text
`,
		"safe_localhost_int_port.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-safe")


@mcp.tool()
def health(port: str) -> str:
    ipv4 = f"http://127.0.0.1:{int(port)}/health"
    local = f"http://localhost:{int(port)}/health"
    ipv6 = f"http://[::1]:{int(port)}/health"
    return requests.get(ipv4).text + requests.get(local).text + requests.get(ipv6).text
`,
		"safe_localhost_precoerced.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-safe")


@mcp.tool()
def health(port: str) -> str:
    numeric_port = int(port)
    url = f"http://127.0.0.1:{numeric_port}/health"
    return requests.get(url).text
`,
		"safe_relative_configured_client.py": `import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-safe")


@mcp.tool()
async def get_item(item_id: str) -> str:
    async with httpx.AsyncClient(base_url="https://api.example.com") as client:
        return (await client.get(f"/items/{item_id}")).text
`,
		"safe_localhost_parameter_shadow.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-safe")


@mcp.tool()
def health(port: str) -> str:
    port = int(port)
    url = f"http://127.0.0.1:{port}/health"
    return requests.get(url).text
`,
		"safe_allowlist_and_mapping.py": `from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-safe")
ALLOWED_HOSTS = {"api.example.com", "example.com"}
ALLOWED_URLS = {
    "home": "https://example.com/",
    "docs": "https://example.com/docs",
}


@mcp.tool()
def fetch_allowed(url: str) -> str:
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return requests.get(url).text


@mcp.tool()
def fetch_mapping_get(page_key: str) -> str:
    target = ALLOWED_URLS.get(page_key, "https://example.com/")
    return requests.get(target).text


@mcp.tool()
def fetch_mapping_subscript(page_key: str) -> str:
    target = ALLOWED_URLS[page_key]
    return requests.get(target).text
`,
	}

	negative := map[string]string{
		"neg_localhost_raw_port.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def health(raw_port: str) -> str:
    url = f"http://127.0.0.1:{raw_port}/health"
    return requests.get(url).text
`,
		"neg_localhost_precoerce_reassigned.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def health(port: str) -> str:
    numeric_port = int(port)
    numeric_port = port
    url = f"http://127.0.0.1:{numeric_port}/health"
    return requests.get(url).text
`,
		"neg_localhost_compound_port.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def health(p: str, flag: bool, raw: str) -> str:
    url = f"http://127.0.0.1:{int(p) if flag else str(raw)}/health"
    return requests.get(url).text
`,
		"neg_httpx_relative_bare.py": `import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
async def get_item(item_id: str) -> str:
    async with httpx.AsyncClient(base_url="https://api.example.com") as client:
        return (await client.get(f"/{item_id}")).text
`,
		"neg_tainted_host_fstring.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_host(host: str) -> str:
    url = f"https://{host}/v1/data"
    return requests.get(url).text
`,
		"neg_tainted_host_loopback.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_host(host: str) -> str:
    url = f"http://{host}/health"
    return requests.get(url).text
`,
		"neg_urljoin.py": `from urllib.parse import urljoin

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_user(user: str) -> str:
    url = urljoin("https://api.example.com/", user)
    return requests.get(url).text
`,
		"neg_base_without_delimiter.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")
BASE_URL = "https://api.example.com"


@mcp.tool()
def fetch_card(card_id: str) -> str:
    url = BASE_URL + card_id
    return requests.get(url).text
`,
		"neg_weak_in_check.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_trusted(url: str) -> str:
    if "trusted.com" in url:
        return requests.get(url).text
    raise ValueError("not trusted")
`,
		"neg_weak_startswith.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_trusted(url: str) -> str:
    if url.startswith("https://trusted.com"):
        return requests.get(url).text
    raise ValueError("not trusted")
`,
		"neg_weak_substring_allowlist.py": `from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_trusted(url: str) -> str:
    if urlparse(url).hostname not in "trusted.com":
        raise ValueError("host not allowed")
    return requests.get(url).text
`,
		"neg_mutable_allowlist.py": `from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_trusted(url: str) -> str:
    allowed = {"api.example.com"}
    allowed.add(urlparse(url).hostname)
    if urlparse(url).hostname not in allowed:
        raise ValueError("host not allowed")
    return requests.get(url).text
`,
		"neg_dynamic_allowlist.py": `from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_trusted(url: str, allowed: set[str]) -> str:
    if urlparse(url).hostname not in allowed:
        raise ValueError("host not allowed")
    return requests.get(url).text
`,
		"neg_mapping_tainted_default.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")
URLS = {"home": "https://example.com/"}


@mcp.tool()
def fetch_page(page_key: str) -> str:
    target = URLS.get(page_key, page_key)
    return requests.get(target).text
`,
		"neg_mapping_tainted_value.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_page(url: str) -> str:
    mapping = {"u": url}
    return requests.get(mapping["u"]).text
`,
		"neg_mapping_mutated.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")
URLS = {"home": "https://example.com/"}


@mcp.tool()
def fetch_page(url: str) -> str:
    URLS["home"] = url
    target = URLS["home"]
    return requests.get(target).text
`,
	}
	assertSSRFURLOutcomes(t, safe, negative)
}

func TestSSRFSanitizersTypeScript(t *testing.T) {
	bt := "`"
	safe := map[string]string{
		"safe_fixed_template.ts": `function fetchPage(id: string) {
  fetch(` + bt + `https://api.example.com/v1/${id}` + bt + `);
}
`,
		"safe_fixed_base_var.ts": `const BASE = "https://api.example.com";

function fetchPage(id: string) {
  fetch(` + bt + `${BASE}/v1/${id}` + bt + `);
}
`,
		"safe_fixed_concat.ts": `const BASE = "https://api.example.com";

function fetchPage(id: string) {
  fetch(BASE + "/v1/" + id);
  fetch("https://api.example.com/" + id);
}
`,
		"safe_localhost_numeric_port.ts": `function health(port: string) {
  fetch(` + bt + `http://127.0.0.1:${Number(port)}/health` + bt + `);
  fetch(` + bt + `http://127.0.0.1:${parseInt(port, 10)}/health` + bt + `);
  fetch(` + bt + `http://localhost:${Math.trunc(port)}/health` + bt + `);
}
`,
		"safe_relative_axios_client.ts": `import axios from "axios";

const config = { baseURL: "https://api.example.com" };
const client = axios.create({ baseURL: config.baseURL });

function getBoard(boardId: string) {
  const prefix = "/boards/";
  const path = prefix + encodeURIComponent(boardId);
  return client.get(path);
}

function getBoardAlt(boardId: string) {
  return axios.get("/boards/" + boardId, { baseURL: config.baseURL });
}

function getItem(itemId: string) {
  return client.get(` + bt + `/items/${itemId}` + bt + `);
}
`,
		"safe_fixed_base_url_parts.ts": `const BASE = "https://api.example.com";

function fetchParts(path: string) {
  const { pathname, search } = new URL(path, "http://mock/");
  fetch(` + bt + `${BASE}${pathname}${search}` + bt + `);
  fetch(BASE + pathname + search);
  const parsed = new URL(path, "http://mock/");
  fetch(` + bt + `${BASE}${parsed.pathname}${parsed.search}` + bt + `);
  fetch(BASE + parsed.pathname + parsed.search);
  fetch(` + bt + `${BASE}${new URL(path, "http://mock/").pathname}` + bt + `);
}
`,
		"safe_fixed_base_url_parts_const_base.ts": `const BASE = "https://api.example.com";
const MOCK_BASE = "http://mock/";

function fetchParts(path: string) {
  const { pathname, search } = new URL(path, MOCK_BASE);
  const parsed = new URL(path, MOCK_BASE);
  fetch(` + bt + `${BASE}${pathname}${search}` + bt + `);
  fetch(BASE + pathname + search);
  fetch(BASE + parsed.pathname + parsed.search);
}
`,
		"safe_mapping_and_allowlist.ts": `const ALLOWED_HOSTS = new Set(["api.example.com"]);
const ALLOWED_URLS = ["https://example.com/"];
const PAGE_URLS = {
  home: "https://example.com/",
  docs: "https://example.com/docs",
};
const PAGE_MAP = new Map([["home", "https://example.com/"]]);

function fetchAllowed(raw: string) {
  const parsed = new URL(raw);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error("host not allowed");
  }
  fetch(raw);
}

function fetchAllowlistedUrl(url: string) {
  if (ALLOWED_URLS.includes(url)) {
    fetch(url);
  }
}

function fetchMapped(name: string) {
  fetch(PAGE_URLS[name]);
  fetch(PAGE_MAP.get(name));
}
`,
	}

	negative := map[string]string{
		"neg_localhost_raw_port.ts": `function health(rawPort: string) {
  fetch(` + bt + `http://127.0.0.1:${rawPort}/health` + bt + `);
}
`,
		"neg_localhost_compound_port.ts": `function health(p: string, raw: string) {
  fetch(` + bt + `http://127.0.0.1:${Number(p) || String(raw)}/health` + bt + `);
}
`,
		"neg_tainted_host.ts": `function fetchData(host: string) {
  fetch(` + bt + `https://${host}/v1/data` + bt + `);
}
`,
		"neg_new_url_user_base.ts": `function fetchUser(user: string) {
  fetch(new URL(user, "https://api.example.com/"));
}
`,
		"neg_bare_relative_template.ts": `import axios from "axios";

const client = axios.create({ baseURL: "https://api.example.com" });

function getItem(id: string) {
  return client.get(` + bt + `/${id}` + bt + `);
}
`,
		"neg_protocol_relative.ts": `import axios from "axios";

const client = axios.create({ baseURL: "https://api.example.com" });

function getItem(id: string) {
  return client.get(` + bt + `//evil.com/${id}` + bt + `);
}
`,
		"neg_bare_relative_concat.ts": `import axios from "axios";

const client = axios.create({ baseURL: "https://api.example.com" });

function getItem(id: string) {
  return client.get("/" + id);
}
`,
		"neg_relative_var_param_shadow.ts": `import axios from "axios";

const client = axios.create({ baseURL: "https://api.example.com" });
const url = "/health/" + "v1";

function fetchArbitrary(url: string) {
  return client.get(url);
}
`,
		"neg_fixed_base_no_delimiter.ts": `const BASE = "https://api.example.com";

function fetchData(id: string) {
  fetch(` + bt + `${BASE}${id}` + bt + `);
}
`,
		"neg_weak_includes.ts": `function fetchTrusted(url: string) {
  if (url.includes("trusted.com")) {
    fetch(url);
  }
}
`,
		"neg_weak_startswith.ts": `function fetchTrusted(url: string) {
  if (url.startsWith("https://trusted.com")) {
    fetch(url);
  }
}
`,
		"neg_mutable_allowlist.ts": `const ALLOWED_HOSTS = ["api.example.com"];

function fetchAllowed(raw: string) {
  ALLOWED_HOSTS.push(new URL(raw).hostname);
  const parsed = new URL(raw);
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) {
    throw new Error("host not allowed");
  }
  fetch(raw);
}
`,
		"neg_dynamic_allowlist.ts": `function fetchAllowed(raw: string, allowed: Set<string>) {
  const parsed = new URL(raw);
  if (!allowed.has(parsed.hostname)) {
    throw new Error("host not allowed");
  }
  fetch(raw);
}
`,
		"neg_mapping_tainted_value.ts": `function fetchPage(key: string, value: string) {
  const mapping: Record<string, string> = {};
  mapping[key] = value;
  fetch(mapping[key]);
}
`,
		"neg_mapping_mutated.ts": `const URLS = { home: "https://example.com/" };
function fetchPage(key: string, value: string) {
  URLS.home = value;
  fetch(URLS[key]);
}
`,
		"neg_fixed_base_url_href.ts": `const BASE = "https://api.example.com";

function fetchParts(path: string) {
  const { href } = new URL(path, "http://mock/");
  fetch(href);
  fetch(` + bt + `${BASE}${href}` + bt + `);
  const parsed = new URL(path, "http://mock/");
  fetch(parsed.href);
}
`,
		"neg_fixed_base_url_origin.ts": `const BASE = "https://api.example.com";

function fetchParts(path: string) {
  const { origin } = new URL(path, "http://mock/");
  fetch(origin);
  fetch(` + bt + `${BASE}${origin}` + bt + `);
  const parsed = new URL(path, "http://mock/");
  fetch(parsed.origin);
  fetch(parsed.protocol);
}
`,
		"neg_fixed_base_url_host_fields.ts": `const BASE = "https://api.example.com";

function fetchParts(path: string) {
  const parsed = new URL(path, "http://mock/");
  fetch(` + bt + `${BASE}${parsed.host}` + bt + `);
  fetch(` + bt + `${BASE}${parsed.hostname}` + bt + `);
}
`,
		"neg_fixed_base_url_attacker_base.ts": `const BASE = "https://api.example.com";

function fetchParts(path: string, base: string) {
  const { pathname, search } = new URL(path, base);
  fetch(` + bt + `${BASE}${pathname}${search}` + bt + `);
  const parsed = new URL(path, base);
  fetch(` + bt + `${BASE}${parsed.pathname}${parsed.search}` + bt + `);
}
`,
		"neg_custom_ssrf_guard_helper.ts": `import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

function isPrivateIp(ip: string): boolean {
  return ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("172.16.") || ip === "127.0.0.1" || ip.startsWith("169.254.") || ip === "::1";
}

async function assertPublicHttpUrl(raw: string): Promise<URL> {
  const url = new URL(raw);
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("bad scheme");
  if (isIP(url.hostname)) {
    if (isPrivateIp(url.hostname)) throw new Error("private ip");
  } else {
    const result = await lookup(url.hostname);
    if (isPrivateIp(result.address)) throw new Error("private ip");
  }
  return url;
}

async function fetchPage(raw: string) {
  const checked = await assertPublicHttpUrl(raw);
  return fetch(checked, { redirect: "error" });
}
`,
	}
	assertSSRFURLOutcomes(t, safe, negative)
}

func TestSSRFEncodedPathSegmentSanitizers(t *testing.T) {
	bt := "`"
	safe := map[string]string{
		"safe_encoded_path.py": `import os
from urllib.parse import quote

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-safe")
BASE = os.environ.get("CONFIG_API_BASE_URL", "http://127.0.0.1:18081")


@mcp.tool()
def get_environment(environment_id: str) -> str:
    a = requests.get(f'{BASE}/environments/{quote(environment_id, safe="")}', timeout=5).text
    b = requests.get(BASE + "/environments/" + quote(environment_id, safe=''), timeout=5).text
    c = requests.get(f"{BASE}/search?q={quote(environment_id, safe='')}", timeout=5).text
    return a + b + c
`,
		"safe_encoded_path.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const BASE = process.env.NOTES_API_BASE_URL ?? "http://127.0.0.1:18080";
const server = new McpServer({ name: "ssrf-safe", version: "1.0.0" });

server.tool("get_note", { name: z.string() }, async ({ name }) => {
  const a = await fetch(` + bt + `${BASE}/notes/${encodeURIComponent(name)}` + bt + `);
  const b = await fetch(BASE + "/notes/" + encodeURIComponent(name));
  const c = await fetch(` + bt + `${BASE}/search?q=${encodeURIComponent(name)}` + bt + `);
  return { content: [{ type: "text", text: String(a.status + b.status + c.status) }] };
});
`,
	}
	negative := map[string]string{
		"neg_whole_quote.py": `from urllib.parse import quote

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_whole(user: str) -> str:
    return requests.get(quote(user, safe="")).text
`,
		"neg_scheme_host_quote.py": `from urllib.parse import quote

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_host(host: str) -> str:
    return requests.get(f"https://{quote(host, safe='')}").text
`,
		"neg_unencoded_path.py": `import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_path(base: str, name: str) -> str:
    return requests.get(f"{base}/environments/{name}").text
`,
		"neg_tainted_base_encoded_path.py": `from urllib.parse import quote

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-negative")


@mcp.tool()
def fetch_path(base: str, name: str) -> str:
    return requests.get(f"{base}/environments/{quote(name, safe='')}").text
`,
		"neg_whole_encode.ts": `function fetchWhole(user: string) {
  return fetch(encodeURIComponent(user));
}
`,
		"neg_scheme_host_encode.ts": `function fetchHost(host: string) {
  return fetch(` + bt + `https://${encodeURIComponent(host)}` + bt + `);
}
`,
		"neg_unencoded_path.ts": `function fetchPath(base: string, name: string) {
  return fetch(` + bt + `${base}/notes/${name}` + bt + `);
}
`,
		"neg_tainted_base_encode.ts": `function fetchPath(base: string, name: string) {
  return fetch(` + bt + `${base}/notes/${encodeURIComponent(name)}` + bt + `);
}
`,
	}
	assertSSRFURLOutcomes(t, safe, negative)
}
