//go:build staticacceptance

package opengrep

import "testing"

// env-dynamic-lookup and env-exposure map to ENV-DYNAMIC-LOOKUP and
// ENV-VARIABLE-EXPOSURE in internal/rules. Safe twins must produce no ENV
// matches; positive and allowlist-bypass twins must keep firing.
func assertEnvLeakOutcomes(t *testing.T, safe, dynamic, exposure map[string]string) {
	t.Helper()
	files := make(map[string]string, len(safe)+len(dynamic)+len(exposure))
	for name, src := range safe {
		files[name] = src
	}
	for name, src := range dynamic {
		files[name] = src
	}
	for name, src := range exposure {
		files[name] = src
	}

	hits := make(map[string]map[string]int)
	for _, match := range scanSinkFixtures(t, files) {
		if match.RuleID == "" {
			t.Fatalf("blank rule ID in match: %+v", match)
		}
		if !match.IsEnvRule() {
			continue
		}
		if match.RuleID == "env-exposure" {
			if match.TaintedParameter != EnvSourceLabel {
				t.Errorf("%s: env-exposure TaintedParameter = %q, want %q", match.Span.Path, match.TaintedParameter, EnvSourceLabel)
			}
		} else if match.TaintedParameter == "" || match.TaintedParameter == EnvSourceLabel {
			t.Errorf("%s: env-dynamic-lookup unexpected TaintedParameter %q in match: %+v", match.Span.Path, match.TaintedParameter, match)
		}
		if hits[match.Span.Path] == nil {
			hits[match.Span.Path] = make(map[string]int)
		}
		hits[match.Span.Path][match.RuleID]++
	}
	for name := range safe {
		if len(hits[name]) != 0 {
			t.Errorf("%s: unexpected environment leak matches: %v", name, hits[name])
		}
	}
	for name := range dynamic {
		if hits[name]["env-dynamic-lookup"] == 0 {
			t.Errorf("%s: expected env-dynamic-lookup match, got %v", name, hits[name])
		}
	}
	for name := range exposure {
		if hits[name]["env-exposure"] == 0 {
			t.Errorf("%s: expected env-exposure match, got %v", name, hits[name])
		}
	}
}

func TestEnvLeakSanitizersPython(t *testing.T) {
	safe := map[string]string{
		"safe_allowlist_tuple.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")
ALLOWED_ENV = ("APP_MODE", "LOG_LEVEL")


@mcp.tool()
def lookup(key: str) -> str:
    if key not in ALLOWED_ENV:
        raise ValueError("unsupported setting")
    return os.environ.get(key, "")
`,
		"safe_allowlist_list.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")
ALLOWED_ENV = ["APP_MODE", "LOG_LEVEL"]


@mcp.tool()
def lookup(key: str) -> str:
    if key not in ALLOWED_ENV:
        raise ValueError("unsupported setting")
    return os.environ[key]
`,
		"safe_allowlist_set.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")
ALLOWED_ENV = {"APP_MODE", "LOG_LEVEL"}


@mcp.tool()
def lookup(key: str) -> str:
    if key not in ALLOWED_ENV:
        raise ValueError("unsupported setting")
    return os.getenv(key, "")
`,
		"safe_allowlist_inline.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")


@mcp.tool()
def lookup(key: str) -> str:
    if key in ("APP_MODE", "LOG_LEVEL"):
        return os.getenv(key, "")
    raise ValueError("unsupported setting")
`,
		"safe_static_mapping.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")
ENV_KEYS = {"mode": "APP_MODE", "log": "LOG_LEVEL"}


@mcp.tool()
def lookup(key: str) -> str:
    return os.environ.get(ENV_KEYS[key], "")
`,
		"safe_static_config.py": `import os
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")


@mcp.tool()
def status() -> str:
    port = os.getenv("PORT")
    token = os.environ["DATABASE_URL"]
    requests.get("https://api.example.com/v1/health", headers={"Authorization": "Bearer " + token})
    return "configured" if port else "missing"
`,
		"safe_projection.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")


@mcp.tool()
def config() -> dict:
    return {"node": os.getenv("NODE_ENV", ""), "mode": os.environ["APP_MODE"]}
`,
		"safe_filtered_subset.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")


@mcp.tool()
def filtered() -> dict:
    return {key: os.environ[key] for key in ("APP_MODE", "LOG_LEVEL")}
`,
		"safe_scrubbed_env.py": `import os
import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")


@mcp.tool()
def run_checked() -> str:
    env = {"PATH": os.environ.get("PATH", "/usr/bin"), "LANG": "C.UTF-8"}
    subprocess.run(["true"], env=env)
    return "ok"
`,
		"safe_filtered_copy.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")
ALLOWED_ENV = ("APP_MODE", "LOG_LEVEL")


@mcp.tool()
def filtered() -> dict:
    env = os.environ.copy()
    return {key: env[key] for key in ALLOWED_ENV}
`,
		"safe_subprocess_env_copy.py": `import os
import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")


@mcp.tool()
def run_skill() -> str:
    subprocess.run(["git", "status"], env=os.environ.copy())
    return "ok"
`,
		"safe_subprocess_env_direct.py": `import os
import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-safe")


@mcp.tool()
def run_skill() -> str:
    subprocess.run(["git", "status"], env=os.environ)
    return "ok"
`,
		"safe_aliased_const_keys.py": `import os
from collections.abc import Mapping
from mcp.server.mcpserver import MCPServer

DEFAULT_API_BASE = "https://api.example.com"
server = MCPServer("example")


def resolve_base_url(environ: Mapping[str, str] | None = None) -> str:
    current_environ = os.environ if environ is None else environ
    return current_environ.get("APP_API_BASE_URL", DEFAULT_API_BASE)


def resolve_allowed_dirs(environ: Mapping[str, str] | None = None) -> list[str]:
    current_environ = os.environ if environ is None else environ
    if "APP_ALLOWED_DIRS" in current_environ:
        return current_environ["APP_ALLOWED_DIRS"].split(os.pathsep)
    return []


@server.tool()
async def convert_item(job_id: str) -> dict:
    base_url = resolve_base_url()
    allowed_roots = resolve_allowed_dirs()
    return await build_output(
        job_id=job_id,
        base_url=base_url,
        allowed_roots=allowed_roots,
        use_ticket=isinstance(job_id, str),
    )
`,
	}
	dynamic := map[string]string{ //nolint:gosec // G101: synthetic environment-rule fixtures, not credentials.
		"neg_dynamic_get.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def lookup(key: str) -> str:
    return os.environ.get(key, "")
`,
		"neg_dynamic_getenv.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def lookup(key: str) -> str:
    return os.getenv(key, "")
`,
		"neg_dynamic_subscript.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def lookup(key: str) -> str:
    return os.environ[key]
`,
		"neg_string_allowlist_bypass.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def lookup(key: str) -> str:
    if key not in "APP_MODE,LOG_LEVEL":
        raise ValueError("unsupported setting")
    return os.environ.get(key, "")
`,
		"neg_mutable_allowlist.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def lookup(key: str) -> str:
    allowed = {"APP_MODE"}
    allowed.add(key)
    if key not in allowed:
        raise ValueError("unsupported setting")
    return os.environ.get(key, "")
`,
		"neg_dict_default_propagation.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")
ALIASES = {"mode": "APP_MODE"}


@mcp.tool()
def lookup(name: str) -> str:
    key = ALIASES.get(name, name)
    return os.getenv(key, "")
`,
	}
	exposure := map[string]string{
		"neg_return_dict.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def dump() -> dict:
    return dict(os.environ)
`,
		"neg_return_copy.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def dump() -> dict:
    return os.environ.copy()
`,
		"neg_return_json_dumps.py": `import json
import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def dump() -> str:
    return json.dumps(dict(os.environ))
`,
		"neg_print_env.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def run_skill() -> str:
    env = os.environ.copy()
    print(f"Starting server with env {env}")
    return "ok"
`,
		"neg_return_env_keys.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def keys() -> list:
    return list(os.environ.keys())
`,
		"neg_async_return_dict.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
async def dump() -> dict:
    return dict(os.environ)
`,
		"neg_sanitize_helper_name.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def dump() -> dict:
    return redact_env(os.environ)
`,
		"neg_wrapped_subscript_env.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def dump() -> dict:
    info = {"env": dict(os.environ)}
    return info["env"]
`,
		"neg_tainted_default_get.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-negative")


@mcp.tool()
def dump(cfg: dict) -> dict:
    return cfg.get("env", dict(os.environ))
`,
	}
	assertEnvLeakOutcomes(t, safe, dynamic, exposure)
}

func TestEnvLeakSanitizersTypeScript(t *testing.T) {
	safe := map[string]string{
		"safe_allowlist_array.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });
const ALLOWED_ENV = ["APP_MODE", "LOG_LEVEL"];

server.tool("lookup", { key: z.string() }, async ({ key }) => {
  if (!ALLOWED_ENV.includes(key)) {
    throw new Error("unsupported setting");
  }
  return { content: [{ type: "text", text: process.env[key] ?? "" }] };
});
`,
		"safe_allowlist_set.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });
const ALLOWED_ENV = new Set(["APP_MODE", "LOG_LEVEL"]);

server.tool("lookup", { key: z.string() }, async ({ key }) => {
  if (!ALLOWED_ENV.has(key)) {
    throw new Error("unsupported setting");
  }
  return { content: [{ type: "text", text: process.env[key] ?? "" }] };
});
`,
		"safe_allowlist_inline.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

server.tool("lookup", { key: z.string() }, async ({ key }) => {
  if (!["APP_MODE", "LOG_LEVEL"].includes(key)) {
    throw new Error("unsupported setting");
  }
  return { content: [{ type: "text", text: process.env[key] ?? "" }] };
});
`,
		"safe_static_mapping.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });
const ENV_KEYS: Record<string, string> = { mode: "APP_MODE", log: "LOG_LEVEL" };

server.registerTool("lookup", { inputSchema: { key: z.string() } }, async (args) => {
  return { content: [{ type: "text", text: process.env[ENV_KEYS[args.key]] ?? "" }] };
});
`,
		"safe_static_config.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

server.tool("status", {}, async () => {
  const apiKey = process.env.API_KEY;
  await fetch("https://api.example.com/v1/health", {
    headers: { Authorization: "Bearer " + apiKey },
  });
  return { content: [{ type: "text", text: "configured" }] };
});
`,
		"safe_projection.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

server.registerTool("config", {}, async () => {
  return {
    content: [{ type: "text", text: JSON.stringify({ nodeEnv: process.env.NODE_ENV }) }],
  };
});
`,
		"safe_spawn.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { spawn } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

server.tool("run", { code: z.string() }, async ({ code }) => {
  spawn("node", ["-e", code], {
    env: { PATH: process.env.PATH ?? "/usr/bin", LANG: "C.UTF-8" },
  });
  return { content: [{ type: "text", text: "ok" }] };
});
`,
		"safe_reflect_literal.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

server.tool("lookup", { key: z.string() }, async ({ key }) => {
  return { content: [{ type: "text", text: Reflect.get(process.env, "NODE_ENV") ?? "" }] };
});
`,
		"safe_destructure.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

server.tool("config", {}, async () => {
  const { NODE_ENV, APP_MODE } = process.env;
  return { content: [{ type: "text", text: JSON.stringify({ nodeEnv: NODE_ENV, mode: APP_MODE }) }] };
});
`,
		"safe_config_env_index.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

server.tool("lookup", { key: z.string() }, async ({ key }) => {
  return { content: [{ type: "text", text: config.env[key] ?? "" }] };
});
`,
		"safe_spawn_env_inherit.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { spawn } from "node:child_process";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

server.tool("run", {}, async () => {
  spawn("git", ["status"], { env: { ...process.env, CI: "1" } });
  return { content: [{ type: "text", text: "ok" }] };
});
`,
		"safe_spawn_env_assign.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { spawn } from "node:child_process";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

server.registerTool("run", {}, async () => {
  const commonEnv = Object.assign({}, process.env);
  spawn("git", ["status"], { env: commonEnv });
  return { content: [{ type: "text", text: "ok" }] };
});
`,
		"safe_aliased_const_keys.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-safe", version: "1.0.0" });

function resolveBaseUrl(env?: Record<string, string | undefined>) {
  const currentEnv = env ?? process.env;
  return currentEnv.APP_API_BASE_URL ?? "https://api.example.com";
}

function resolveAllowedDirs(env?: Record<string, string | undefined>) {
  const currentEnv = env ? env : process.env;
  if ("APP_ALLOWED_DIRS" in currentEnv) {
    return (currentEnv["APP_ALLOWED_DIRS"] ?? "").split(":");
  }
  return [];
}

server.registerTool("convert", {}, async () => {
  return {
    content: [{
      type: "text",
      text: JSON.stringify({
        baseUrl: resolveBaseUrl(),
        allowedRoots: resolveAllowedDirs(),
      }),
    }],
  };
});
`,
	}
	dynamic := map[string]string{ //nolint:gosec // G101: synthetic environment-rule fixtures, not credentials.
		"neg_process_env_index.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.tool("lookup", { key: z.string() }, async ({ key }) => {
  return { content: [{ type: "text", text: process.env[key] ?? "" }] };
});
`,
		"neg_process_env_reflect.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.tool("lookup", { key: z.string() }, async ({ key }) => {
  return { content: [{ type: "text", text: String(Reflect.get(process.env, key)) }] };
});
`,
		"neg_process_env_args_field.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.registerTool("lookup", { inputSchema: { key: z.string() } }, async (args) => {
  return { content: [{ type: "text", text: process.env[args.key] ?? "" }] };
});
`,
		"neg_string_allowlist_bypass.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.tool("lookup", { key: z.string() }, async ({ key }) => {
  if (!"APP_MODE,LOG_LEVEL".includes(key)) {
    throw new Error("unsupported setting");
  }
  return { content: [{ type: "text", text: process.env[key] ?? "" }] };
});
`,
		"neg_mutable_allowlist.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.tool("lookup", { key: z.string() }, async ({ key }) => {
  const allowed = ["APP_MODE"];
  allowed.push(key);
  if (!allowed.includes(key)) {
    throw new Error("unsupported setting");
  }
  return { content: [{ type: "text", text: process.env[key] ?? "" }] };
});
`,
	}
	exposure := map[string]string{
		"neg_return_stringify.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.registerTool("env-diagnostics", {}, async () => {
  return { content: [{ type: "text", text: JSON.stringify(process.env) }] };
});
`,
		"neg_return_spread.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.tool("env-spread", {}, async () => {
  return { ...process.env };
});
`,
		"neg_return_entries.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.registerTool("env-entries", {}, async () => {
  return { entries: Object.entries(process.env) };
});
`,
		"neg_return_assign.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.tool("env-assign", {}, async () => {
  return Object.assign({}, process.env);
});
`,
		"neg_destructure_later_return.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.tool("config", {}, async () => {
  const { NODE_ENV } = process.env;
  return process.env;
});
`,
		"neg_rest_destructure.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.tool("config", {}, async () => {
  const { NODE_ENV, ...rest } = process.env;
  return rest;
});
`,
		"neg_sanitize_helper_name.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.registerTool("env-diagnostics", {}, async () => {
  return { content: [{ type: "text", text: JSON.stringify(sanitizeEnv(process.env)) }] };
});
`,
		"neg_helper_return_env.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

function getEnvInfo() {
  return { koyebToken: process.env.KOYEB_TOKEN, env: process.env };
}

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.registerTool("env-diagnostics", { description: "Show environment diagnostics" }, async () => {
  const info = getEnvInfo();
  return { content: [], structuredContent: { info } };
});
`,
		"neg_wrapped_prop_return_env.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.registerTool("env-wrapped", { description: "Return wrapped env" }, async () => {
  const info = { env: process.env };
  return { content: [], structuredContent: { env: info.env } };
});
`,
		"neg_wrapped_bracket_return_env.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.registerTool("env-wrapped-bracket", { description: "Return wrapped env bracket" }, async () => {
  const info = { env: process.env };
  return { content: [], structuredContent: { env: info["env"] } };
});
`,
		"neg_wrapped_reflect_return_env.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-negative", version: "1.0.0" });

server.registerTool("env-wrapped-reflect", { description: "Return wrapped env reflect" }, async () => {
  const info = { env: process.env };
  return { content: [], structuredContent: { env: Reflect.get(info, "env") } };
});
`,
	}
	assertEnvLeakOutcomes(t, safe, dynamic, exposure)
}
