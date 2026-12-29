package typescript_test

import (
	"os"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestREV10SDKV2FetchAuth(t *testing.T) {
	src := `import { createServer } from "node:http";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { toNodeHandler } from "@modelcontextprotocol/node";

const token = process.env.API_TOKEN ?? "fixture-token";
const handler = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));

const nodeHandler = toNodeHandler({
  fetch: async (req: Request) => {
    const auth = req.headers.get("authorization");
    if (!auth || auth !== ` + "`Bearer ${token}`" + `) {
      return new Response("Unauthorized", { status: 401 });
    }
    return handler.fetch(req);
  }
});

createServer(nodeHandler).listen(3000, "127.0.0.1");
`
	r := scan(t, map[string]string{"server.ts": src})
	clean(t, r)
	if len(r.Transports) != 1 {
		t.Fatalf("transports = %+v", r.Transports)
	}
	tr := r.Transports[0]
	if !tr.AuthDetected || tr.BindHostUnresolved || tr.BindHost == nil || *tr.BindHost != "127.0.0.1" {
		t.Fatalf("unexpected transport: %+v", tr)
	}
	for _, hit := range rules.EvaluateTransports(r.Transports, false) {
		if hit.ID == "TRANSPORT-MISSING-AUTH" {
			t.Fatalf("unexpected missing-auth finding: %+v", hit)
		}
	}
}

func TestREV10SDKV2FetchUnauthenticated(t *testing.T) {
	src := `import { createServer } from "node:http";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { toNodeHandler } from "@modelcontextprotocol/node";

const handler = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));
const nodeHandler = toNodeHandler({
  fetch: async (req: Request) => {
    if (!req.headers.get("authorization")) {
      return Response.json({ error: "unauthorized" }, { status: 401 });
    }
    return handler.fetch(req);
  }
});

createServer(nodeHandler).listen(3000, "127.0.0.1");
`
	r := scan(t, map[string]string{"server.ts": src})
	clean(t, r)
	if len(r.Transports) != 1 || !r.Transports[0].AuthDetected {
		t.Fatalf("header presence check must prove authentication: %+v", r.Transports)
	}

	unauth := `import { createServer } from "node:http";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { toNodeHandler } from "@modelcontextprotocol/node";
const handler = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));
const nodeHandler = toNodeHandler({
  fetch: async (req: Request) => {
    return handler.fetch(req);
  }
});
createServer(nodeHandler).listen(3000, "127.0.0.1");
`
	r = scan(t, map[string]string{"server.ts": unauth})
	clean(t, r)
	if len(r.Transports) != 1 || r.Transports[0].AuthDetected {
		t.Fatalf("unauthenticated fetch handler must remain unprotected: %+v", r.Transports)
	}
}

func TestREV10ExpressWrapperAndImportedAsyncHelper(t *testing.T) {
	r := scan(t, map[string]string{
		"auth.ts": `export async function verifyToken(req: any): Promise<boolean> {
  const expected = process.env.API_TOKEN ?? "fixture-token";
  const supplied = req.headers.get("authorization");
  return Boolean(expected && supplied === ` + "`Bearer ${expected}`" + `);
}`,
		"handler.ts": `import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { toNodeHandler } from "@modelcontextprotocol/node";
const mcp = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));
const nodeHandler = toNodeHandler(mcp);
export function handleMcpRequest(req: any, res: any) {
  return nodeHandler(req, res);
}`,
		"app.ts": `import express from "express";
import { verifyToken } from "./auth.js";
import { handleMcpRequest } from "./handler.js";
const app = express();
app.all("/mcp", async (req, res) => {
  if (!(await verifyToken(req))) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }
  return handleMcpRequest(req, res);
});
app.listen(3000, "127.0.0.1");`,
	})
	clean(t, r)
	if len(r.Transports) != 1 {
		t.Fatalf("transports = %+v", r.Transports)
	}
	tr := r.Transports[0]
	if !tr.AuthDetected || tr.BindHost == nil || *tr.BindHost != "127.0.0.1" || tr.UnmountedHelper {
		t.Fatalf("unexpected transport: %+v", tr)
	}
}

func TestREV10ConditionalTokenSplittingMiddleware(t *testing.T) {
	const route = `
app.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req, res));
app.listen(3000, "127.0.0.1");
`
	for _, tc := range []struct {
		name string
		mid  string
		want bool
	}{
		{
			name: "early rejection",
			mid: `app.use("/mcp", (req, res, next) => {
  const header = req.headers.authorization?.trim();
  const token = header?.split(" ")[1];
  if (!process.env["TOKEN"] || token !== process.env["TOKEN"]) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
});`,
			want: true,
		},
		{
			name: "positive branch continuation",
			mid: `app.use("/mcp", (req, res, next) => {
  const header = (req.headers.authorization as string)?.trim();
  const token = header?.split(" ")[1];
  if (process.env["TOKEN"] && token === process.env["TOKEN"]) {
    return next();
  }
  res.status(401).end();
});`,
			want: true,
		},
		{
			name: "two-stage bearer split",
			mid: `app.use("/mcp", (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).end();
  }
  const token = authHeader.trim().split(" ")[1];
  if (!process.env["TOKEN"] || token !== process.env["TOKEN"]) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
});`,
			want: true,
		},
		{
			name: "sequential empty-secret and token guards",
			mid: `app.use("/mcp", (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!process.env["TOKEN"]) return res.status(401).end();
  if (!token || token !== process.env["TOKEN"]) return res.status(401).end();
  next();
});`,
			want: true,
		},
		{
			name: "unauthenticated condition",
			mid: `app.use("/mcp", (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (token) next();
});`,
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{"server.ts": `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
` + tc.mid + route})
			clean(t, r)
			if len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.want {
				t.Fatalf("auth=%+v want=%v", r.Transports, tc.want)
			}
		})
	}
}

func TestREV10LocalhostOriginHelper(t *testing.T) {
	const guard = `export function isLocalhostOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    return url.hostname === "localhost" || url.hostname === "127.0.0.1";
  } catch {
    return false;
  }
}
`
	const app = `import express from "express";
import { isLocalhostOrigin } from "./guard.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && !isLocalhostOrigin(origin)) {
    res.writeHead(403, { "Content-Type": "application/json" });
    res.end();
    return;
  }
  next();
});
app.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req, res));
app.listen(3000, "127.0.0.1");
`
	r := scan(t, map[string]string{"guard.ts": guard, "server.ts": app})
	clean(t, r)
	if len(r.Transports) != 1 {
		t.Fatalf("transports = %+v", r.Transports)
	}
	tr := r.Transports[0]
	if tr.AuthDetected || !tr.DNSRebindingProtected || !tr.ExplicitHostOrigin {
		t.Fatalf("localhost origin helper must protect DNS rebinding: %+v", tr)
	}
	hits := rules.EvaluateTransports(r.Transports, false)
	if len(hits) != 1 || hits[0].ID != "TRANSPORT-MISSING-AUTH" || hits[0].Severity != model.Low {
		t.Fatalf("findings = %+v", hits)
	}

	bad := scan(t, map[string]string{"guard.ts": `export function isLocalhostOrigin(origin: string): boolean {
  return true;
}
`, "server.ts": app})
	clean(t, bad)
	if len(bad.Transports) != 1 || bad.Transports[0].DNSRebindingProtected || bad.Transports[0].ExplicitHostOrigin {
		t.Fatalf("fail-open helper must not protect: %+v", bad.Transports)
	}
}

func TestREV10PathScopedConditionalMiddleware(t *testing.T) {
	src := `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.use((req, res, next) => {
  const url = req.originalUrl || req.url || "";
  if (!url.startsWith("/mcp")) return next();
  const header = req.headers.authorization?.trim();
  const token = header?.split(" ")[1];
  if (!process.env["TOKEN"] || token !== process.env["TOKEN"]) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
});
app.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req, res));
app.listen(3000, "127.0.0.1");
`
	r := scan(t, map[string]string{"server.ts": src})
	clean(t, r)
	if len(r.Transports) != 1 || !r.Transports[0].AuthDetected {
		t.Fatalf("path-guarded middleware auth must propagate: %+v", r.Transports)
	}

	unrelated := `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.use((req, res, next) => {
  const url = req.originalUrl || req.url || "";
  if (!url.startsWith("/health")) return next();
  if (!process.env["TOKEN"] || req.headers.authorization !== process.env["TOKEN"]) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
});
app.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req, res));
app.listen(3000, "127.0.0.1");
`
	r = scan(t, map[string]string{"server.ts": unrelated})
	clean(t, r)
	if len(r.Transports) != 1 || r.Transports[0].AuthDetected {
		t.Fatalf("health-scoped auth must not protect /mcp: %+v", r.Transports)
	}
}

func TestREV10LocalhostOriginMiddlewareAndAsyncPredicate(t *testing.T) {
	r := scan(t, map[string]string{"server.ts": `import express from "express";
import { LocalhostOriginMiddleware } from "@modelcontextprotocol/node";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.use(LocalhostOriginMiddleware);
app.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req, res));
app.listen(3000, "127.0.0.1");
`})
	clean(t, r)
	if len(r.Transports) != 1 || !r.Transports[0].DNSRebindingProtected || !r.Transports[0].ExplicitHostOrigin {
		t.Fatalf("LocalhostOriginMiddleware must protect: %+v", r.Transports)
	}

	asyncHelper := `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
async function authorized(req: any): Promise<boolean> {
  const expected = process.env.TOKEN ?? "fixture-token";
  return Boolean(expected && req.headers.authorization === expected);
}
const app = express();
app.post("/mcp", async (req, res) => {
  if (!(await authorized(req))) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }
  return new StreamableHTTPServerTransport({}).handleRequest(req, res);
});
app.listen(3000, "127.0.0.1");
`
	r = scan(t, map[string]string{"server.ts": asyncHelper})
	clean(t, r)
	if len(r.Transports) != 1 || !r.Transports[0].AuthDetected {
		t.Fatalf("awaited async predicate must prove authentication: %+v", r.Transports)
	}

	awaitedVar := `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
async function authorized(req: any): Promise<boolean> {
  const expected = process.env.TOKEN ?? "fixture-token";
  return Boolean(expected && req.headers.authorization === expected);
}
const app = express();
app.post("/mcp", async (req, res) => {
  const valid = await authorized(req);
  if (!valid) {
    return new Response("Unauthorized", { status: 401 });
  }
  return new StreamableHTTPServerTransport({}).handleRequest(req, res);
});
app.listen(3000, "127.0.0.1");
`
	r = scan(t, map[string]string{"server.ts": awaitedVar})
	clean(t, r)
	if len(r.Transports) != 1 || !r.Transports[0].AuthDetected {
		t.Fatalf("awaited async predicate local must prove authentication: %+v", r.Transports)
	}
}

func TestREV10WrapperIndirection(t *testing.T) {
	r := scan(t, map[string]string{"server.ts": `import express from "express";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
const mcp = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));
function handleMcpRequest(req: any, res: any) {
  return mcp.fetch(req);
}
const app = express();
app.all("/mcp", (req, res) => handleMcpRequest(req, res));
app.listen(3000, "127.0.0.1");
`})
	clean(t, r)
	if len(r.Transports) != 1 {
		t.Fatalf("transports = %+v", r.Transports)
	}
	tr := r.Transports[0]
	if tr.UnmountedHelper || tr.BindHost == nil || *tr.BindHost != "127.0.0.1" {
		t.Fatalf("wrapper indirection must remain route-mounted: %+v", tr)
	}
}

func TestREV10ImportedHeaderPredicate(t *testing.T) {
	const route = `
app.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req, res));
app.listen(3000, "127.0.0.1");
`
	for _, tc := range []struct {
		name, condition string
		want            bool
	}{
		{"literal expected", `!authorized(req.headers.authorization, "Bearer fixture")`, true},
		{"empty expected", `!authorized(req.headers.authorization, "")`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{
				"auth.ts": `export function authorized(header: string | undefined, expected: string): boolean {
  return header === expected;
}`,
				"server.ts": `import express from "express";
import { authorized } from "./auth.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.use((req, res, next) => {
  if (` + tc.condition + `) return res.status(401).end();
  next();
});
` + route,
			})
			clean(t, r)
			if len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.want {
				t.Fatalf("auth=%+v want=%v", r.Transports, tc.want)
			}
		})
	}
}

func TestREV10TransportFixtures(t *testing.T) {
	read := func(t *testing.T, rel string) string {
		t.Helper()
		var data []byte
		var err error
		switch rel {
		case "rev10_transport_fetch/vuln/server.ts":
			data, err = os.ReadFile("../../../testdata/fixtures/rev10_transport_fetch/vuln/server.ts")
		case "rev10_transport_fetch/benign/server.ts":
			data, err = os.ReadFile("../../../testdata/fixtures/rev10_transport_fetch/benign/server.ts")
		case "rev10_transport_loopback_origin/server.ts":
			data, err = os.ReadFile("../../../testdata/fixtures/rev10_transport_loopback_origin/server.ts")
		case "rev10_transport_library/handler.ts":
			data, err = os.ReadFile("../../../testdata/fixtures/rev10_transport_library/handler.ts")
		default:
			t.Fatalf("unknown fixture %q", rel)
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	t.Run("unauthenticated SDK v2 Fetch", func(t *testing.T) {
		r := scan(t, map[string]string{"server.ts": read(t, "rev10_transport_fetch/vuln/server.ts")})
		clean(t, r)
		if len(r.Transports) != 1 || r.Transports[0].AuthDetected {
			t.Fatalf("unexpected transport: %+v", r.Transports)
		}
		hits := rules.EvaluateTransports(r.Transports, false)
		if len(hits) != 1 || hits[0].ID != "TRANSPORT-UNAUTH-EXPOSED" || hits[0].Severity != model.High {
			t.Fatalf("unexpected findings: %+v", hits)
		}
	})

	t.Run("authenticated SDK v2 Fetch", func(t *testing.T) {
		r := scan(t, map[string]string{"server.ts": read(t, "rev10_transport_fetch/benign/server.ts")})
		clean(t, r)
		if len(r.Transports) != 1 || !r.Transports[0].AuthDetected {
			t.Fatalf("unexpected transport: %+v", r.Transports)
		}
		if hits := rules.EvaluateTransports(r.Transports, false); len(hits) != 0 {
			t.Fatalf("unexpected findings: %+v", hits)
		}
	})

	t.Run("loopback localhost origin helper downgrade", func(t *testing.T) {
		r := scan(t, map[string]string{"server.ts": read(t, "rev10_transport_loopback_origin/server.ts")})
		clean(t, r)
		if len(r.Transports) != 1 {
			t.Fatalf("unexpected transports: %+v", r.Transports)
		}
		tr := r.Transports[0]
		if tr.AuthDetected || !tr.DNSRebindingProtected || !tr.ExplicitHostOrigin {
			t.Fatalf("unexpected transport: %+v", tr)
		}
		hits := rules.EvaluateTransports(r.Transports, false)
		if len(hits) != 1 || hits[0].ID != "TRANSPORT-MISSING-AUTH" || hits[0].Severity != model.Low {
			t.Fatalf("unexpected findings: %+v", hits)
		}
	})

	t.Run("unmounted createMcpHandler library helper", func(t *testing.T) {
		r := scan(t, map[string]string{"handler.ts": read(t, "rev10_transport_library/handler.ts")})
		clean(t, r)
		if len(r.Transports) != 1 || !r.Transports[0].UnmountedHelper {
			t.Fatalf("unexpected transports: %+v", r.Transports)
		}
		if hits := rules.EvaluateTransports(r.Transports, false); len(hits) != 0 {
			t.Fatalf("unexpected findings: %+v", hits)
		}
	})
}

func TestREV10UnmountedCreateMcpHandlerHelper(t *testing.T) {
	unmounted := `import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
export const handler = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));
`
	r := scan(t, map[string]string{"handler.ts": unmounted})
	clean(t, r)
	if len(r.Transports) != 1 || !r.Transports[0].UnmountedHelper {
		t.Fatalf("expected extracted unmounted helper: %+v", r.Transports)
	}
	if hits := rules.EvaluateTransports(r.Transports, false); len(hits) != 0 {
		t.Fatalf("unmounted helper must not emit findings: %+v", hits)
	}

	mounted := `import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { createServer } from "node:http";
export const handler = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));
const nodeHandler = toNodeHandler(handler);
createServer(nodeHandler).listen(3000, "127.0.0.1");
`
	r = scan(t, map[string]string{"handler.ts": mounted})
	clean(t, r)
	if len(r.Transports) != 1 || r.Transports[0].UnmountedHelper {
		t.Fatalf("mounted helper must not be suppressed: %+v", r.Transports)
	}
	hits := rules.EvaluateTransports(r.Transports, false)
	foundMissing := false
	for _, hit := range hits {
		if hit.ID == "TRANSPORT-MISSING-AUTH" {
			foundMissing = true
		}
	}
	if !foundMissing {
		t.Fatalf("mounted unauthenticated helper must emit missing auth: %+v", hits)
	}
}
