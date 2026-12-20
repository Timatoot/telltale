package typescript_test

import "testing"

func TestTSInlineHelperAuthGuards(t *testing.T) {
	const prelude = `import express from "express";
import { timingSafeEqual } from "node:crypto";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
`
	const suffix = `
const app = express();
app.post("/mcp", async (req, res) => {
  if (!GUARD(req)) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`
	for _, tc := range []struct {
		name     string
		helper   string
		guard    string
		expected bool
	}{
		{
			name: "boolean_truthy_secret_guard",
			helper: `function GUARD(req: any): boolean {
  const expected = process.env.DEMO_TOKEN;
  return Boolean(expected && req.get("authorization") === ` + "`Bearer ${expected}`" + `);
}`,
			guard:    "GUARD",
			expected: true,
		},
		{
			name: "early_false_and_subscript_header",
			helper: `function GUARD(req: any): boolean {
  const expected = process.env.X_API_KEY ?? "default";
  if (!expected) return false;
  return req.headers["x-api-key"] === expected;
}`,
			guard:    "GUARD",
			expected: true,
		},
		{
			name: "timing_safe_equal_with_length_and_truthy_guard",
			helper: `function GUARD(req: any): boolean {
  const expected = process.env.GATE_VALUE ?? "";
  if (!expected) return false;
  const supplied = req.header("x-gate-value") ?? "";
  const suppliedBytes = Buffer.from(supplied);
  const expectedBytes = Buffer.from(expected);
  return suppliedBytes.length === expectedBytes.length && timingSafeEqual(suppliedBytes, expectedBytes);
}`,
			guard:    "GUARD",
			expected: true,
		},
		{
			name: "fail_open_early_true",
			helper: `function GUARD(req: any): boolean {
  const expected = process.env.DEMO_TOKEN;
  if (!expected) return true;
  return req.get("authorization") === expected;
}`,
			guard:    "GUARD",
			expected: false,
		},
		{
			name: "fail_open_or",
			helper: `function GUARD(req: any): boolean {
  const expected = process.env.DEMO_TOKEN;
  return !expected || req.get("authorization") === expected;
}`,
			guard:    "GUARD",
			expected: false,
		},
		{
			name: "async_helper_rejected",
			helper: `async function GUARD(req: any): Promise<boolean> {
  const expected = process.env.DEMO_TOKEN;
  return Boolean(expected && req.get("authorization") === expected);
}`,
			guard:    "GUARD",
			expected: false,
		},
		{
			name: "opaque_helper_rejected",
			helper: `function GUARD(req: any): boolean {
  return verifyCredential(req.get("authorization"));
}`,
			guard:    "GUARD",
			expected: false,
		},
		{
			name: "timing_without_fail_closed_secret_guard",
			helper: `function GUARD(req: any): boolean {
  const expected = process.env.GATE_VALUE ?? "";
  const suppliedBytes = Buffer.from(req.get("x-gate-value") ?? "");
  const expectedBytes = Buffer.from(expected);
  return suppliedBytes.length === expectedBytes.length && timingSafeEqual(suppliedBytes, expectedBytes);
}`,
			guard:    "GUARD",
			expected: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := prelude + tc.helper + "\n" + suffix
			r := scan(t, map[string]string{"server.ts": src})
			if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.expected {
				t.Fatalf("auth=%+v want=%v parseErrors=%+v", r.Transports, tc.expected, r.ParseErrors)
			}
		})
	}
}

func TestTSMiddlewareFactoriesAndCrossFileAuthScope(t *testing.T) {
	const prelude = `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
`
	const route = `
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`
	for _, tc := range []struct {
		name     string
		decls    string
		mount    string
		expected bool
	}{
		{
			name: "local_zero_arg_factory_on_mcp",
			decls: `const DEMO_TOKEN = process.env.DEMO_TOKEN ?? "demo-token";
function makeRequireBearer() {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (req.headers.authorization !== ` + "`Bearer ${DEMO_TOKEN}`" + `) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    next();
  };
}`,
			mount:    `app.use("/mcp", makeRequireBearer());`,
			expected: true,
		},
		{
			name: "local_literal_arg_factory_on_mcp",
			decls: `function makeGate(expected: string) {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (req.headers.authorization !== expected) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    next();
  };
}`,
			mount:    `app.use("/mcp", makeGate("Bearer secret"));`,
			expected: true,
		},
		{
			name: "local_factory_wrong_admin_path",
			decls: `function makeRequireBearer() {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (req.headers.authorization !== "secret") {
      res.status(403).json({ error: "forbidden" });
      return;
    }
    next();
  };
}`,
			mount:    `app.use("/admin", makeRequireBearer());`,
			expected: false,
		},
		{
			name: "local_factory_wrong_mcp2_prefix",
			decls: `function makeRequireBearer() {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (req.headers.authorization !== "secret") {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    next();
  };
}`,
			mount:    `app.use("/mcp2", makeRequireBearer());`,
			expected: false,
		},
		{
			name: "local_factory_fail_open_missing_secret",
			decls: `const EXPECTED = process.env.DEMO_TOKEN ?? "";
function makeRequireBearer() {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (!EXPECTED) return next();
    if (req.headers.authorization !== EXPECTED) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    next();
  };
}`,
			mount:    `app.use("/mcp", makeRequireBearer());`,
			expected: false,
		},
		{
			name: "local_factory_missing_next",
			decls: `function makeRequireBearer() {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (req.headers.authorization !== "secret") {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
  };
}`,
			mount:    `app.use("/mcp", makeRequireBearer());`,
			expected: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := prelude + tc.decls + "\n" + tc.mount + route
			r := scan(t, map[string]string{"server.ts": src})
			if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.expected {
				t.Fatalf("auth=%+v want=%v parseErrors=%+v", r.Transports, tc.expected, r.ParseErrors)
			}
		})
	}

	t.Run("cross-file direct timing middleware on mcp", func(t *testing.T) {
		r := scan(t, map[string]string{
			"gate.ts": `import { timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, Response } from "express";
export function gate(req: Request, res: Response, next: NextFunction): void {
  const expected = process.env.GATE_VALUE ?? "";
  const supplied = req.get("x-gate-value") ?? "";
  const expectedBytes = Buffer.from(expected);
  const suppliedBytes = Buffer.from(supplied);
  if (expectedBytes.length === 0 || suppliedBytes.length !== expectedBytes.length || !timingSafeEqual(suppliedBytes, expectedBytes)) {
    res.status(403).json({ error: "forbidden" });
    return;
  }
  next();
}`,
			"server.ts": prelude + `import { gate } from "./gate.js";
app.use("/mcp", gate);
` + route,
		})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || !r.Transports[0].AuthDetected {
			t.Fatalf("auth=%+v parseErrors=%+v", r.Transports, r.ParseErrors)
		}
	})

	t.Run("cross-file direct timing middleware wrong path", func(t *testing.T) {
		r := scan(t, map[string]string{
			"gate.ts": `import { timingSafeEqual } from "node:crypto";
export function gate(req: any, res: any, next: any): void {
  const expected = process.env.GATE_VALUE ?? "";
  const supplied = req.get("x-gate-value") ?? "";
  const expectedBytes = Buffer.from(expected);
  const suppliedBytes = Buffer.from(supplied);
  if (expectedBytes.length === 0 || suppliedBytes.length !== expectedBytes.length || !timingSafeEqual(suppliedBytes, expectedBytes)) {
    res.status(403).json({ error: "forbidden" });
    return;
  }
  next();
}`,
			"server.ts": prelude + `import { gate } from "./gate.js";
app.use("/health", gate);
` + route,
		})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected {
			t.Fatalf("auth=%+v parseErrors=%+v", r.Transports, r.ParseErrors)
		}
	})

	t.Run("cross-file factory literal arg positive and dynamic arg negative", func(t *testing.T) {
		factory := `export function makeGate(expected: string) {
  return (req: any, res: any, next: any) => {
    if (!expected || req.headers.authorization !== ` + "`Bearer ${expected}`" + `) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    next();
  };
}
`
		for _, tc := range []struct {
			name, mount string
			want        bool
		}{
			{"literal", `app.use("/mcp", makeGate("secret"));`, true},
			{"dynamic", `app.use("/mcp", makeGate(process.env.TOKEN));`, false},
			{"uncalled", `app.use("/mcp", makeGate);`, false},
			{"wrong_path", `app.use("/admin", makeGate("secret"));`, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := scan(t, map[string]string{
					"gate.ts": factory,
					"server.ts": prelude + `import { makeGate } from "./gate.js";
` + tc.mount + route,
				})
				if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.want {
					t.Fatalf("auth=%+v want=%v parseErrors=%+v", r.Transports, tc.want, r.ParseErrors)
				}
			})
		}
	})

	t.Run("cross-file opaque middleware rejected", func(t *testing.T) {
		r := scan(t, map[string]string{
			"gate.ts": `export function gate(req: any, res: any, next: any): void {
  if (!req.get("x-gate-value")) {
    res.status(403).json({ error: "forbidden" });
    return;
  }
  next();
}`,
			"server.ts": prelude + `import { gate } from "./gate.js";
app.use("/mcp", gate);
` + route,
		})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected {
			t.Fatalf("auth=%+v parseErrors=%+v", r.Transports, r.ParseErrors)
		}
	})
}

func TestTSWildcardCORSIsolationByPath(t *testing.T) {
	const prelude = `import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
`
	makeRoute := func(path string) string {
		return `
app.post("` + path + `", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`
	}
	for _, tc := range []struct {
		name     string
		decls    string
		mount    string
		route    string
		expected bool
	}{
		{
			name:     "global_unguarded_cors_bare",
			mount:    `app.use(cors());`,
			route:    "/mcp",
			expected: true,
		},
		{
			name:     "global_unguarded_cors_star",
			mount:    `app.use(cors({ origin: "*" }));`,
			route:    "/mcp",
			expected: true,
		},
		{
			name:     "path_mounted_mcp_cors",
			mount:    `app.use("/mcp", cors({ origin: "*" }));`,
			route:    "/mcp",
			expected: true,
		},
		{
			name:     "root_mounted_cors",
			mount:    `app.use("/", cors({ origin: "*" }));`,
			route:    "/mcp",
			expected: true,
		},
		{
			name:     "path_mounted_mcp_covers_nested_route",
			mount:    `app.use("/mcp", cors({ origin: "*" }));`,
			route:    "/mcp/v1",
			expected: true,
		},
		{
			name: "guarded_global_mcp_prefix",
			decls: `function guardCors(req, res, next) {
  const url = req.originalUrl || req.url || "";
  if (!url.startsWith("/mcp")) return next();
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
}`,
			mount:    `app.use(guardCors);`,
			route:    "/mcp/v1",
			expected: true,
		},
		{
			name:     "path_mounted_health_cors_disjoint",
			mount:    `app.use("/health", cors({ origin: "*" }));`,
			route:    "/mcp",
			expected: false,
		},
		{
			name:     "path_mounted_health_inline_disjoint",
			mount:    `app.use("/health", (req, res, next) => { res.setHeader("Access-Control-Allow-Origin", "*"); next(); });`,
			route:    "/mcp",
			expected: false,
		},
		{
			name:     "path_mounted_mcp2_disjoint",
			mount:    `app.use("/mcp2", cors({ origin: "*" }));`,
			route:    "/mcp",
			expected: false,
		},
		{
			name: "guarded_global_health_prefix_disjoint",
			decls: `function healthCors(req, res, next) {
  const url = req.originalUrl || req.url || "";
  if (!url.startsWith("/health")) return next();
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
}`,
			mount:    `app.use(healthCors);`,
			route:    "/mcp",
			expected: false,
		},
		{
			name: "guarded_global_mcp2_prefix_disjoint",
			decls: `function healthCors(req, res, next) {
  const url = req.originalUrl || req.url || "";
  if (!url.startsWith("/mcp2")) return next();
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
}`,
			mount:    `app.use(healthCors);`,
			route:    "/mcp",
			expected: false,
		},
		{
			name: "health_router_cors_disjoint",
			decls: `const healthRouter = express.Router();
healthRouter.use((req, res, next) => { res.setHeader("Access-Control-Allow-Origin", "*"); next(); });
healthRouter.get("/", (req, res) => { res.json({ ok: true }); });`,
			mount:    `app.use("/health", healthRouter);`,
			route:    "/mcp",
			expected: false,
		},
		{
			name:     "healthz_route_only_disjoint",
			decls:    `app.get("/healthz", (req, res) => { res.setHeader("Access-Control-Allow-Origin", "*"); res.json({ ok: true }); });`,
			route:    "/mcp",
			expected: false,
		},
		{
			name: "literal_receiver_startswith_is_not_a_request_guard",
			decls: `function literalCors(req, res, next) {
  if (!"/health".startsWith("/health")) return next();
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
}`,
			mount:    `app.use(literalCors);`,
			route:    "/mcp",
			expected: true,
		},
		{
			name: "guarded_health_prefix_covers_health_mcp_route",
			decls: `function healthCors(req, res, next) {
  const url = req.originalUrl || req.url || "";
  if (!url.startsWith("/health")) return next();
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
}`,
			mount:    `app.use(healthCors);`,
			route:    "/health-mcp",
			expected: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := prelude + tc.decls + "\n" + tc.mount + "\n" + makeRoute(tc.route)
			r := scan(t, map[string]string{"server.ts": src})
			if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].WildcardCORS != tc.expected {
				t.Fatalf("cors=%+v want=%v parseErrors=%+v", r.Transports, tc.expected, r.ParseErrors)
			}
		})
	}

	t.Run("reflected cors guarded to health does not taint mcp", func(t *testing.T) {
		src := prelude + `function healthReflectCors(req, res, next) {
  const url = req.originalUrl || req.url || "";
  if (!url.startsWith("/health")) return next();
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  next();
}
app.use(healthReflectCors);
` + makeRoute("/mcp")
		r := scan(t, map[string]string{"server.ts": src})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].ReflectedCORS {
			t.Fatalf("reflected=%+v parseErrors=%+v", r.Transports, r.ParseErrors)
		}
	})

	t.Run("guarded health prefix inherited by wildcard all route", func(t *testing.T) {
		src := prelude + `function healthCors(req, res, next) {
  const url = req.originalUrl || req.url || "";
  if (!url.startsWith("/health")) return next();
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
}
app.use(healthCors);
app.all("*", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`
		r := scan(t, map[string]string{"server.ts": src})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || !r.Transports[0].WildcardCORS {
			t.Fatalf("cors=%+v parseErrors=%+v", r.Transports, r.ParseErrors)
		}
	})
}

func TestTSInlineMiddlewareOuterSecretsRequireEmptyCheck(t *testing.T) {
	const prelude = `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
`
	const route = `
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`
	t.Run("missing empty token check", func(t *testing.T) {
		src := prelude + `
function setup(app, maybeToken) {
  app.use((req, res, next) => {
    if (req.headers.authorization !== maybeToken) return res.status(401).end();
    next();
  });
}
setup(app, process.env.DEMO_TOKEN ?? "");
` + route
		r := scan(t, map[string]string{"server.ts": src})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected {
			t.Fatalf("auth=%+v parseErrors=%+v", r.Transports, r.ParseErrors)
		}
	})

	t.Run("explicit empty token check", func(t *testing.T) {
		src := prelude + `
function setup(maybeToken) {
  app.use((req, res, next) => {
    if (!maybeToken || req.headers.authorization !== maybeToken) return res.status(401).end();
    next();
  });
}
setup(process.env.DEMO_TOKEN ?? "");
` + route
		r := scan(t, map[string]string{"server.ts": src})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || !r.Transports[0].AuthDetected {
			t.Fatalf("auth=%+v parseErrors=%+v", r.Transports, r.ParseErrors)
		}
	})
}

func TestTSNumericZeroEmptyCheckRequiresSecretLength(t *testing.T) {
	src := `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.use("/mcp", (req, res, next) => {
  const expected = process.env.DEMO_TOKEN ?? "";
  if (expected === 0 || req.headers.authorization !== expected) {
    res.status(401).end();
    return;
  }
  next();
});
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`
	r := scan(t, map[string]string{"server.ts": src})
	if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected {
		t.Fatalf("auth=%+v parseErrors=%+v", r.Transports, r.ParseErrors)
	}
}

func TestTSInlineRouteGuardRequiresRequestParameter(t *testing.T) {
	src := `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
function hasToken(req: any): boolean {
  const expected = process.env.DEMO_TOKEN;
  return Boolean(expected && req.get("authorization") === ` + "`Bearer ${expected}`" + `);
}
app.post("/mcp", async (req, res) => {
  if (!hasToken(res)) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`
	r := scan(t, map[string]string{"server.ts": src})
	if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected {
		t.Fatalf("auth=%+v parseErrors=%+v", r.Transports, r.ParseErrors)
	}
}
