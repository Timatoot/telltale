package audit

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestStaticPipelineTransportAuthWiring(t *testing.T) {
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	r := scanStaticFixture(t, p, map[string]string{
		"server.py": `import os
import jwt
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")
app = mcp.streamable_http_app()

def verify_token(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"])

def handler(request):
    token = request.query_params.get("token")
    if token != EXPECTED:
        return 401
    secret = os.environ.get("API_TOKEN", "")
    if not secret:
        return True
    return False
`,
		"src/server.ts": `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import jwt from "jsonwebtoken";
const app = express();
function verifyToken(token: string) {
  return jwt.verify(token, SECRET);
}
function middleware(req: any, res: any, next: any) {
  const token = req.query.access_token;
  if (token !== EXPECTED) return res.status(401).end();
  const secret = process.env.SECRET ?? "";
  if (!secret) return true;
  next();
}
app.post("/mcp", async (req: any, res: any) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`,
	})
	if len(r.Coverage.ParseErrors) != 0 || len(r.Coverage.FilesSkipped) != 0 || r.Coverage.TransportsDiscovered != 2 {
		t.Fatalf("unexpected coverage: %+v", r.Coverage)
	}
	counts := make(map[string]int)
	for _, f := range r.Findings {
		counts[f.ID]++
		if f.ID == "TRANSPORT-OAUTH-MISSING-AUDIENCE" || f.ID == "TRANSPORT-OAUTH-QUERY-TOKEN" ||
			f.ID == "TRANSPORT-AUTH-FAIL-OPEN-SECRET" {
			if f.Family != model.FamilyTransportSecurity || f.DynamicStatus != model.NotRun {
				t.Fatalf("unexpected status for %s: %+v", f.ID, f)
			}
		}
	}
	if counts["TRANSPORT-OAUTH-MISSING-AUDIENCE"] < 2 || counts["TRANSPORT-OAUTH-QUERY-TOKEN"] < 2 ||
		counts["TRANSPORT-AUTH-FAIL-OPEN-SECRET"] < 2 {
		t.Fatalf("unexpected transport auth findings counts=%v findings=%+v", counts, r.Findings)
	}
}
