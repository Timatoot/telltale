package typescript_test

import "testing"

func TestSharedRouterAppIsolation(t *testing.T) {
	const router = `import express from "express";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
export const router = express.Router();
router.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req,res));
`
	for _, host := range []string{"127.0.0.1", "0.0.0.0"} {
		for _, local := range []bool{false, true} {
			app := `import express from "express";
import {router} from "./router.js";
const a = express(); const b = express();
a.use((req,res,next) => { if (req.headers.authorization !== "fixture-token") return res.sendStatus(401); next(); });
a.use("/", router); b.use("/", router);
a.listen(3000,"127.0.0.1"); b.listen(3001,"` + host + `");`
			files := map[string]string{"router.ts": router, "app.ts": app}
			if local {
				files = map[string]string{"app.ts": router + `
const a = express(); const b = express();
a.use((req,res,next) => { if (req.headers.authorization !== "fixture-token") return res.sendStatus(401); next(); });
a.use("/", router); b.use("/", router);
a.listen(3000,"127.0.0.1"); b.listen(3001,"` + host + `");`}
			}
			r := scan(t, files)
			if len(r.ParseErrors) != 0 || len(r.Transports) != 2 {
				t.Fatalf("local=%v host=%s: %+v", local, host, r)
			}
			protected, unprotected := 0, 0
			for _, tr := range r.Transports {
				if tr.BindHost == nil || tr.BindHostUnresolved {
					t.Fatalf("merged hosts: %+v", tr)
				}
				if tr.AuthDetected {
					protected++
					if *tr.BindHost != "127.0.0.1" {
						t.Fatal(tr)
					}
				} else {
					unprotected++
					if *tr.BindHost != host {
						t.Fatal(tr)
					}
				}
			}
			if protected != 1 || unprotected != 1 {
				t.Fatal(r.Transports)
			}
		}
	}
}

func TestImportedAppFactoryCallerIsolation(t *testing.T) {
	r := scan(t, map[string]string{
		"factory.ts": `import express from "express";
export function createApp() { const app = express(); return app; }`,
		"a.ts": `import {createApp} from "./factory.js";
const a = createApp();
a.use((req,res,next) => { if(req.headers.authorization !== "fixture-token") return res.sendStatus(401); next(); });
a.listen(3000,"0.0.0.0");`,
		"b.ts": `import {createApp} from "./factory.js";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const b = createApp();
b.post("/mcp",(req,res) => new StreamableHTTPServerTransport({}).handleRequest(req,res));
b.listen(3001,"127.0.0.1");`,
	})
	if len(r.Transports) != 1 {
		t.Fatalf("%+v", r)
	}
	tr := r.Transports[0]
	if tr.AuthDetected || tr.BindHostUnresolved || tr.BindHost == nil || *tr.BindHost != "127.0.0.1" {
		t.Fatalf("%+v", tr)
	}
}
