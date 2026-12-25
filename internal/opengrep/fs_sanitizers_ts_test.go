//go:build staticacceptance

package opengrep

import (
	"strings"
	"testing"
)

func TestFSSanitizersTypeScript(t *testing.T) {
	safe := map[string]string{
		"safe_numeric.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-safe", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_int", { id: z.string() }, async ({ id }) => {
  const target = path.join(BASE, "frames", String(parseInt(id, 10)) + ".json");
  return await fsp.readFile(target, "utf8");
});

server.tool("write_float", { id: z.string() }, async ({ id }) => {
  const target = path.join(BASE, String(parseFloat(id)));
  await fsp.writeFile(target, "ok", "utf8");
  return "ok";
});

server.tool("delete_number", { id: z.string() }, async ({ id }) => {
  const target = path.join(BASE, String(Number(id)));
  await fsp.unlink(target);
  return "ok";
});

server.tool("read_floor", { id: z.string() }, async ({ id }) => {
  return await fsp.readFile(path.join(BASE, String(Math.floor(Number(id)))), "utf8");
});

server.tool("read_ceil", { id: z.string() }, async ({ id }) => {
  return await fsp.readFile(path.join(BASE, String(Math.ceil(Number(id)))), "utf8");
});

server.tool("read_round", { id: z.string() }, async ({ id }) => {
  return await fsp.readFile(path.join(BASE, String(Math.round(Number(id)))), "utf8");
});

server.tool("read_trunc", { id: z.string() }, async ({ id }) => {
  return await fsp.readFile(path.join(BASE, String(Math.trunc(Number(id)))), "utf8");
});

server.tool("read_bigint", { id: z.string() }, async ({ id }) => {
  return await fsp.readFile(path.join(BASE, String(BigInt(id))), "utf8");
});
`,
		"safe_realpath_startswith.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-safe", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_real", { p: z.string() }, async ({ p }) => {
  const base = fs.realpathSync(BASE);
  const real = fs.realpathSync(path.join(base, p));
  if (!(real === base || real.startsWith(base + path.sep))) {
    throw new Error("outside");
  }
  return await fsp.readFile(real, "utf8");
});

server.tool("read_real_slash", { p: z.string() }, async ({ p }) => {
  const base = fs.realpathSync(BASE);
  const real = fs.realpathSync(path.join(base, p));
  if (!real.startsWith(__BT__${base}/__BT__)) {
    throw new Error("outside");
  }
  return await fsp.readFile(real, "utf8");
});
`,
		"safe_realpath_relative.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-safe", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_relative", { p: z.string() }, async ({ p }) => {
  const base = fs.realpathSync(BASE);
  const real = fs.realpathSync(path.join(base, p));
  const rel = path.relative(base, real);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error("outside");
  }
  return await fsp.readFile(real, "utf8");
});
`,
		"safe_allowlists.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-safe", version: "1.0.0" });
const BASE = "/srv/base";
const ALLOWED = ["a.txt", "b.txt"];
const ALLOWED_SET = new Set(["a.txt", "b.txt"]);
const PATHS = { alpha: "alpha.txt", beta: "beta.txt" };
const PATH_MAP = new Map([["alpha", "alpha.txt"], ["beta", "beta.txt"]]);

server.tool("read_array", { name: z.string() }, async ({ name }) => {
  if (!ALLOWED.includes(name)) {
    throw new Error("not allowed");
  }
  return await fsp.readFile(path.join(BASE, name), "utf8");
});

server.tool("read_set", { name: z.string() }, async ({ name }) => {
  if (!ALLOWED_SET.has(name)) {
    throw new Error("not allowed");
  }
  return await fsp.readFile(path.join(BASE, name), "utf8");
});

server.tool("read_object", { key: z.string() }, async ({ key }) => {
  const target = PATHS[key];
  return await fsp.readFile(path.join(BASE, target), "utf8");
});

server.tool("read_map", { key: z.string() }, async ({ key }) => {
  const target = PATH_MAP.get(key);
  return await fsp.readFile(path.join(BASE, target), "utf8");
});
`,
		"safe_basename_template.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-safe", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_json", { name: z.string() }, async ({ name }) => {
  const target = path.join(BASE, __BT__${path.basename(name)}.json__BT__);
  return await fsp.readFile(target, "utf8");
});

server.tool("read_prefixed", { name: z.string() }, async ({ name }) => {
  const target = path.join(BASE, __BT__prefix_${path.basename(name)}__BT__);
  return await fsp.readFile(target, "utf8");
});
`,
		"safe_basename_checked.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-safe", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_checked", { name: z.string() }, async ({ name }) => {
  const base = path.basename(name);
  if (base === ".." || base === ".") {
    throw new Error("bad basename");
  }
  return await fsp.readFile(path.join(BASE, base), "utf8");
});

server.tool("read_checked_includes", { name: z.string() }, async ({ name }) => {
  const base = path.basename(name);
  if (["..", "."].includes(base)) {
    throw new Error("bad basename");
  }
  return await fsp.readFile(path.join(BASE, base), "utf8");
});
`,
	}

	negative := map[string]struct {
		src   string
		rules []string
	}{
		"neg_prefix_confusion.ts": {
			src: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-negative", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_prefix", { p: z.string() }, async ({ p }) => {
  const base = fs.realpathSync(BASE);
  const real = fs.realpathSync(path.join(base, p));
  if (real.startsWith(base)) {
    return await fsp.readFile(real, "utf8");
  }
  throw new Error("outside");
});
`,
			rules: []string{"fs-read", "fs-weak-guard"},
		},
		"neg_lexical_only_guard.ts": {
			src: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-negative", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_lexical", { p: z.string() }, async ({ p }) => {
  const resolved = path.resolve(BASE, p);
  if (resolved.startsWith(BASE + path.sep)) {
    return await fsp.readFile(resolved, "utf8");
  }
  throw new Error("outside");
});
`,
			rules: []string{"fs-weak-guard", "fs-read"},
		},
		"neg_bare_basename.ts": {
			src: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-negative", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_basename", { name: z.string() }, async ({ name }) => {
  const target = path.join(BASE, path.basename(name));
  return await fsp.readFile(target, "utf8");
});
`,
			rules: []string{"fs-read"},
		},
		"neg_compound_basename_affix.ts": {
			src: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-negative", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_compound", { a: z.string(), b: z.string() }, async (args) => {
  const target = path.join(BASE, __BT__prefix_${path.basename(args.a) + String(args.b)}__BT__);
  return await fsp.readFile(target, "utf8");
});
`,
			rules: []string{"fs-read"},
		},
		"neg_dot_only_affix.ts": {
			src: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-negative", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_dot", { name: z.string() }, async ({ name }) => {
  const target = path.join(BASE, __BT__.${path.basename(name)}__BT__);
  return await fsp.readFile(target, "utf8");
});
`,
			rules: []string{"fs-read"},
		},
		"neg_string_includes_allowlist.ts": {
			src: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fsp from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "fs-negative", version: "1.0.0" });
const BASE = "/srv/base";

server.tool("read_string_includes", { name: z.string() }, async ({ name }) => {
  if (!"a.txt,b.txt".includes(name)) {
    throw new Error("not allowed");
  }
  return await fsp.readFile(path.join(BASE, name), "utf8");
});
`,
			rules: []string{"fs-read"},
		},
		"neg_path_join_untrusted_base_read.ts": {
			src: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as path from "node:path";

const server = new McpServer({ name: "fs-negative", version: "1.0.0" });

server.tool("read_passwd", { userDir: z.string() }, async ({ userDir }) => {
  return fs.readFile(path.join(userDir, "passwd"), "utf8");
});
`,
			rules: []string{"fs-read"},
		},
		"neg_path_join_untrusted_base_write.ts": {
			src: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as path from "node:path";

const server = new McpServer({ name: "fs-negative", version: "1.0.0" });

server.tool("write_evil", { userDir: z.string(), data: z.string() }, async ({ userDir, data }) => {
  fs.writeFile(path.join(userDir, "out.txt"), data);
});
`,
			rules: []string{"fs-write-taint"},
		},
		"neg_path_join_untrusted_base_delete.ts": {
			src: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as path from "node:path";

const server = new McpServer({ name: "fs-negative", version: "1.0.0" });

server.tool("delete_cache", { userDir: z.string() }, async ({ userDir }) => {
  fs.unlink(path.join(userDir, "cache.db"));
});
`,
			rules: []string{"fs-delete-taint"},
		},
		"neg_top_level_fs_reassign.ts": {
			src: `import realFs from "node:fs";
let fs = require("node:fs");
fs = { realpathSync: (p: string) => p };

export function readTool(userPath: string) {
  const real = fs.realpathSync(userPath);
  const base = "/srv/data";
  if (!real.startsWith(base + "/")) throw new Error("blocked");
  return realFs.readFileSync(real, "utf8");
}
`,
			rules: []string{"fs-read"},
		},
		"neg_param_shadow_fs.ts": {
			src: `import * as fs from "node:fs";
import realFs from "node:fs";

export function readTool(fs: any, userPath: string) {
  const real = fs.realpathSync(userPath);
  const base = "/srv/data";
  if (!real.startsWith(base + "/")) throw new Error("blocked");
  return realFs.readFileSync(real, "utf8");
}
`,
			rules: []string{"fs-read"},
		},
	}

	render := func(src string) string {
		return strings.ReplaceAll(src, "__BT__", "`")
	}
	files := make(map[string]string, len(safe)+len(negative))
	for name, src := range safe {
		files[name] = render(src)
	}
	for name, tc := range negative {
		files[name] = render(tc.src)
	}

	hits := make(map[string]map[string]int)
	for _, match := range scanSinkFixtures(t, files) {
		if match.RuleID == "" {
			t.Fatalf("blank rule ID in match: %+v", match)
		}
		if !isFSPathRule(match.RuleID) {
			continue
		}
		if hits[match.Span.Path] == nil {
			hits[match.Span.Path] = make(map[string]int)
		}
		hits[match.Span.Path][match.RuleID]++
	}

	for name := range safe {
		if len(hits[name]) != 0 {
			t.Errorf("%s: unexpected filesystem findings: %v", name, hits[name])
		}
	}
	for name, tc := range negative {
		for _, want := range tc.rules {
			if hits[name][want] == 0 {
				t.Errorf("%s: expected %s match, got %v", name, want, hits[name])
			}
		}
	}
}

func TestFSHashDigestSanitizersTypeScript(t *testing.T) {
	files := map[string]string{
		"safe_hash.ts": `import * as fsp from "node:fs/promises";
import crypto from "node:crypto";

async function readHashed(key: string) {
  const digest = crypto.createHash("sha256").update(key).digest("hex");
  return fsp.readFile(digest, "utf8");
}

async function writeHashed(key: string) {
  const digest = crypto.createHash("sha256").update(key).digest('hex');
  await fsp.writeFile(digest, "x");
}

async function deleteHashed(key: string) {
  const digest = crypto.createHash("sha256").update(key).digest("hex");
  await fsp.unlink(digest);
}
`,
		"neg_raw_digest.ts": `import * as fsp from "node:fs/promises";
import crypto from "node:crypto";

async function readRaw(key: string) {
  const digest = crypto.createHash("sha256").update(key).digest("base64");
  return fsp.readFile(digest, "utf8");
}

async function writeRaw(key: string) {
  const digest = crypto.createHash("sha256").update(key).digest("base64");
  await fsp.writeFile(digest, "x");
}

async function deleteRaw(key: string) {
  const digest = crypto.createHash("sha256").update(key).digest("base64");
  await fsp.unlink(digest);
}
`,
		"neg_tainted_suffix.ts": `import * as fsp from "node:fs/promises";
import crypto from "node:crypto";

async function writeSuffix(key: string) {
  const digest = crypto.createHash("sha256").update(key).digest("hex");
  await fsp.writeFile(key + "_" + digest, "x");
}
`,
	}
	hits := make(map[string]map[string]int)
	for _, match := range scanSinkFixtures(t, files) {
		if !isFSPathRule(match.RuleID) {
			continue
		}
		if hits[match.Span.Path] == nil {
			hits[match.Span.Path] = make(map[string]int)
		}
		hits[match.Span.Path][match.RuleID]++
	}
	if len(hits["safe_hash.ts"]) != 0 {
		t.Fatalf("safe_hash.ts unexpected matches: %v", hits["safe_hash.ts"])
	}
	for _, want := range []string{"fs-read", "fs-write-taint", "fs-delete-taint"} {
		if hits["neg_raw_digest.ts"][want] == 0 {
			t.Errorf("neg_raw_digest.ts expected %s, got %v", want, hits["neg_raw_digest.ts"])
		}
	}
	if hits["neg_tainted_suffix.ts"]["fs-write-taint"] == 0 {
		t.Errorf("neg_tainted_suffix.ts expected fs-write-taint, got %v", hits["neg_tainted_suffix.ts"])
	}
}
