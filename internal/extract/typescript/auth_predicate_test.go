package typescript_test

import "testing"

func TestAuthPredicateRequiresProof(t *testing.T) {
	for _, tc := range []struct {
		definition, condition string
		auth                  bool
	}{
		{`function authorized(header, expected) { return header === expected; }`, `!authorized(req.headers.authorization,"Bearer fixture")`, true},
		{`function authorized(header, expected) { return header === expected; }`, `enabled && !authorized(req.headers.authorization,"Bearer fixture")`, false},
		{`function authorized(header, expected) { return true; }`, `!authorized(req.headers.authorization,"Bearer fixture")`, false},
		{`async function authorized(header, expected) { return header === expected; }`, `!authorized(req.headers.authorization,"Bearer fixture")`, false},
		{``, `!authorized(req.headers.authorization,"Bearer fixture")`, false},
		{`function authorized(header, expected) { return header === expected; }`, `!authorized(req.headers.authorization,"")`, false},
	} {
		r := scan(t, map[string]string{"server.ts": `import express from "express";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
` + tc.definition + `
const app = express();
app.use((req,res,next) => { if (` + tc.condition + `) return res.sendStatus(401); next(); });
app.post("/mcp",(req,res) => new StreamableHTTPServerTransport({}).handleRequest(req,res));
app.listen(3000,"0.0.0.0");`})
		if len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.auth {
			t.Fatalf("%s %s: %+v", tc.definition, tc.condition, r.Transports)
		}
	}
}
