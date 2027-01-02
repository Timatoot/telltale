//go:build staticacceptance

package main

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func testStaticSemanticsE2E(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte)) {
	t.Run("sink fingerprint identity", func(t *testing.T) {
		testStaticFingerprintIdentity(t, audit)
	})
	t.Run("transport host and auth policy", func(t *testing.T) {
		testTransportHostAuthPolicy(t, audit)
	})
	t.Run("guarded URL forwarding", func(t *testing.T) {
		repo := t.TempDir()
		writeStaticFile(t, repo, "helper.py", []byte("import requests\ndef send_request(value):\n    return requests.get(value)\n"))
		base := string(readStaticFile(t, staticFixtures, "ssrf_source_benign/server.py"))
		base = strings.Replace(base, "import requests", "from helper import send_request", 1)
		base = strings.Replace(base, "requests.get(value)", "send_request(value)", 1)
		base, _, _ = strings.Cut(base, "\n@app.tool()\ndef fetch_path")
		for _, mode := range [][]string{{"--strict"}, {"--strict", "--interfile"}} {
			writeStaticFile(t, repo, "server.py", []byte(base))
			r, _ := audit(t, repo, 0, mode...)
			if len(r.Findings) != 0 || !r.Summary.CoverageComplete {
				t.Fatal(r)
			}
			writeStaticFile(t, repo, "server.py", []byte(base+`
@app.tool()
def unrestricted(value: str):
    """Forward the request."""
    return send_request(value)
`))
			r, _ = audit(t, repo, 1, mode...)
			if len(r.Findings) != 1 || r.Findings[0].ID != "SSRF-UNRESTRICTED-URL" ||
				r.Findings[0].ToolID != "py:server.py:unrestricted" || !r.Summary.CoverageComplete {
				t.Fatal(r)
			}
		}
	})
	t.Run("TypeScript guarded URL forwarding", func(t *testing.T) {
		repo := t.TempDir()
		writeStaticFile(t, repo, "helper.ts", []byte(`export function sendRequest(value: string) {
  return fetch(value);
}
`))
		base := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { sendRequest } from "./helper";
const app = new McpServer({name:"sample", version:"1"});
const ALLOWED = ["api.example.com"];
app.registerTool("exact", {inputSchema:{url:z.string()}}, ({url}) => {
  if (new URL(url).hostname !== "api.example.com") return;
  return sendRequest(url);
});
app.registerTool("allowlist", {inputSchema:{url:z.string()}}, ({url}) => {
  const parsed = new URL(url);
  if (!ALLOWED.includes(parsed.hostname)) throw new Error("invalid host");
  return sendRequest(url);
});
`
		const sibling = `app.registerTool("unrestricted", {inputSchema:{url:z.string()}}, ({url}) => sendRequest(url));
`
		for _, mode := range [][]string{{"--strict"}, {"--strict", "--interfile"}} {
			writeStaticFile(t, repo, "server.ts", []byte(base))
			r, _ := audit(t, repo, 0, mode...)
			if len(r.Findings) != 0 || !r.Summary.CoverageComplete {
				t.Fatal(r)
			}
			writeStaticFile(t, repo, "server.ts", []byte(base+sibling))
			r, _ = audit(t, repo, 1, mode...)
			if len(r.Findings) != 1 || r.Findings[0].ID != "SSRF-UNRESTRICTED-URL" ||
				r.Findings[0].ToolID != "ts:server.ts:unrestricted" || !r.Summary.CoverageComplete {
				t.Fatal(r)
			}
		}
	})
	t.Run("interfile evidence", func(t *testing.T) { testInterfileCallChainEvidence(t, audit) })
	t.Run("empty resource URI", func(t *testing.T) {
		repo := t.TempDir()
		writeStaticFile(t, repo, "server.py", []byte(`from mcp.server.fastmcp import FastMCP
app = FastMCP()
@app.resource("")
def sample():
    return "sample"
`))
		r, _ := audit(t, repo, 3, "--strict")
		if r.Summary.CoverageComplete || len(r.Resources) != 1 || len(r.Coverage.UnresolvedRegistrations) != 1 ||
			r.Coverage.UnresolvedRegistrations[0].Reason != "unresolved_resource" || r.Resources[0].URITemplate != "" {
			t.Fatal(r)
		}
	})
}

func testStaticFingerprintIdentity(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte)) {
	const v2Fingerprint = "08015c9441defcfb13965c9cae4f758aec1874a51209ec8d71ffac76e16a149a"
	const direct = `@app.tool()
def read_files(path: str):
    """Read a fixture."""
    read_helper(path)
    return open(path).read()
`
	const helper = `def read_helper(path):
    return open(path).read()

`
	const app = "from mcp.server.fastmcp import FastMCP\napp = FastMCP()\n\n"
	const resources = `
app.resource("review://one/{path}", name="display")(read_files)
app.resource("review://two/{path}", name="display")(read_files)
`
	for _, split := range []bool{false, true} {
		t.Run("cross-file="+strconv.FormatBool(split), func(t *testing.T) {
			repo := t.TempDir()
			prefix, helperPath := helper, "server.py"
			if split {
				prefix, helperPath = "from helper import read_helper\n", "helper.py"
			}
			var previous map[string]string
			for _, shift := range []string{"", "\n\n"} {
				if split {
					writeStaticFile(t, repo, helperPath, []byte(shift+helper))
				}
				source := shift + app + prefix + direct + resources
				writeStaticFile(t, repo, "server.py", []byte(source))
				directLine := strings.Count(source[:strings.LastIndex(source, "return open(path)")], "\n") + 1
				for _, opts := range [][]string{nil, {"--interfile"}} {
					dir := t.TempDir()
					flags := append([]string{"--strict", "--sarif", filepath.Join(dir, "report.sarif")}, opts...)
					r, _ := audit(t, repo, 1, flags...)
					got := make(map[string]string)
					unique := make(map[string]bool)
					for _, f := range r.Findings {
						if f.ID != "FS-PATH-TRAVERSAL" || f.Location == nil || unique[f.Fingerprint] {
							t.Fatal(f)
						}
						sink := "helper"
						if f.Location.Path == "server.py" && f.Location.StartLine == directLine {
							sink = "direct"
						} else if f.Location.Path != helperPath {
							t.Fatal(f)
						}
						got[f.SurfaceID+"/"+sink] = f.Fingerprint
						unique[f.Fingerprint] = true
					}
					if len(got) != 6 || got["py:server.py:read_files/direct"] != v2Fingerprint {
						t.Fatal(got)
					}
					for _, uri := range []string{"review://one/{path}", "review://two/{path}"} {
						for _, sink := range []string{"direct", "helper"} {
							if got["res:py:server.py:"+uri+"/"+sink] == "" {
								t.Fatal(got)
							}
						}
					}
					if previous != nil && !maps.Equal(previous, got) {
						t.Fatalf("fingerprint mapping changed: %v vs %v", previous, got)
					}
					previous = got
					checkSARIFResultParity(t, readStaticFile(t, dir, "report.sarif"), r.Findings)
				}
			}
		})
	}
}

func checkSARIFResultParity(t *testing.T, data []byte, findings []model.Finding) {
	t.Helper()
	var sarif struct {
		Runs []struct {
			Results []struct {
				RuleID              string            `json:"ruleId"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Locations           []struct {
					Physical struct {
						Artifact struct{ URI string } `json:"artifactLocation"`
						Region   struct{ StartLine int }
					} `json:"physicalLocation"`
				}
				Message struct{ Text string }
			}
		}
	}
	if err := json.Unmarshal(data, &sarif); err != nil {
		t.Fatal(err)
	}
	if len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != len(findings) {
		t.Fatal(sarif)
	}
	for i, result := range sarif.Runs[0].Results {
		f := findings[i]
		if result.RuleID != f.ID || result.PartialFingerprints["telltale/v1"] != f.Fingerprint ||
			len(result.Locations) != 1 || result.Locations[0].Physical.Artifact.URI != f.Location.Path ||
			result.Locations[0].Physical.Region.StartLine != f.Location.StartLine ||
			!strings.Contains(result.Message.Text, "("+f.SurfaceID+")") {
			t.Fatalf("SARIF result %+v does not match finding %+v", result, f)
		}
	}
}

func testTransportHostAuthPolicy(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte)) {
	const exposed = "TRANSPORT-UNAUTH-EXPOSED"
	ts := string(readStaticFile(t, staticFixtures, "transport_auth_benign/src/index.ts"))
	logOnly := strings.Replace(ts, "return res.sendStatus(401);", "console.log('missing authorization');", 1)
	mount := strings.Replace(ts, "app.use((req", "app.use('/api', (req", 1)
	mount = strings.Replace(mount, `app.post("/mcp"`, `app.post("/api/mcp"`, 1)
	at := strings.Index(mount, "app.use('/api'")
	routeAt := strings.Index(mount, `app.post("/api/mcp"`)
	listenAt := strings.Index(mount, "app.listen")
	const py = `from mcp.server.fastmcp import FastMCP
from starlette.responses import PlainTextResponse
import uvicorn
app = FastMCP()
api = app.streamable_http_app()

@api.middleware("http")
async def auth(request, call_next):
    if request.headers.get("Authorization") != expected:
        REJECT
    return await call_next(request)

uvicorn.run(api, host="0.0.0.0")
`
	unauthenticated, _, _ := strings.Cut(logOnly, "app.listen")
	unauthenticated = strings.Replace(unauthenticated, "enableDnsRebindingProtection: true", "enableDnsRebindingProtection: false", 1)
	for _, tc := range []struct {
		name, file, source, host string
		auth                     bool
		rules                    []string
		exit                     int
	}{
		{"omitted", "server.ts", unauthenticated + "app.listen(3000);", "::", false, []string{exposed, "TRANSPORT-DNS-REBINDING"}, 1},
		{"callback overload", "server.ts", unauthenticated + "app.listen(3000, () => {});", "::", false, []string{exposed, "TRANSPORT-DNS-REBINDING"}, 1},
		{"options overload", "server.ts", unauthenticated + "app.listen({port:3000});", "::", false, []string{exposed, "TRANSPORT-DNS-REBINDING"}, 1},
		{"explicit loopback", "server.ts", unauthenticated + "app.listen(3000, '127.0.0.1');", "127.0.0.1", false, []string{"TRANSPORT-DNS-REBINDING", "TRANSPORT-MISSING-AUTH"}, 0},
		{"explicit wildcard logging guard", "server.ts", logOnly, "0.0.0.0", false, []string{exposed}, 1},
		{"unresolved", "server.ts", unauthenticated + "app.listen(3000, host);", "", false, []string{"TRANSPORT-DNS-REBINDING", "TRANSPORT-MISSING-AUTH"}, 0},
		{"enforcing", "server.ts", ts, "0.0.0.0", true, nil, 0},
		{"chained JSON rejection", "server.ts", strings.Replace(ts, "return res.sendStatus(401);", `return res.status(401).json({error: "unauthorized"});`, 1), "0.0.0.0", true, nil, 0},
		{"send rejection then return", "server.ts", strings.Replace(ts, "return res.sendStatus(401);", `res.status(401).json({error: "unauthorized"}); return;`, 1), "0.0.0.0", true, nil, 0},
		{"continuation before guard", "server.ts", strings.Replace(ts, "  if (!req", "  next();\n  if (!req", 1), "0.0.0.0", false, []string{exposed}, 1},
		{"matching mount", "server.ts", mount, "0.0.0.0", true, nil, 0},
		{"sibling mount", "server.ts", strings.Replace(mount, "/api/mcp", "/api-other", 1), "0.0.0.0", false, []string{exposed}, 1},
		{"late mount", "server.ts", mount[:at] + mount[routeAt:listenAt] + mount[at:routeAt] + mount[listenAt:], "0.0.0.0", false, []string{exposed}, 1},
		{"python logging guard", "server.py", strings.Replace(py, "REJECT", "print('missing authorization')", 1), "0.0.0.0", false, []string{exposed}, 1},
		{"python enforcing guard", "server.py", strings.Replace(py, "REJECT", "return PlainTextResponse('unauthorized', status_code=401)", 1), "0.0.0.0", true, nil, 0},
		{"python checking for missing credentials", "server.py", strings.NewReplacer(
			`if request.headers.get("Authorization") != expected:`,
			"header = request.headers.get('Authorization')\n    if header is None:",
			"REJECT", "return PlainTextResponse('unauthorized', status_code=401)",
		).Replace(py), "0.0.0.0", true, nil, 0},
		{"python rejection on present credentials", "server.py", strings.NewReplacer(
			"!= expected", "is not None", "REJECT", "return PlainTextResponse('unauthorized', status_code=401)",
		).Replace(py), "0.0.0.0", false, []string{exposed}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			writeStaticFile(t, repo, tc.file, []byte(tc.source))
			code := tc.exit
			if code == 0 {
				code = 3
			}
			r, _ := audit(t, repo, code, "--strict")
			if r.Summary.CoverageComplete || len(r.Transports) != 1 {
				t.Fatal(r)
			}
			tr := r.Transports[0]
			wantGaps := []model.UnresolvedRegistration{{Path: tc.file, Line: tr.Location.StartLine, Reason: "transport_without_surfaces"}}
			if !slices.Equal(r.Coverage.UnresolvedRegistrations, wantGaps) ||
				len(r.Coverage.FilesSkipped)+len(r.Coverage.ParseErrors) != 0 {
				t.Fatalf("coverage: %+v", r.Coverage)
			}
			if tr.AuthDetected != tc.auth || (tc.host == "" && tr.BindHost != nil) ||
				(tc.host != "" && (tr.BindHost == nil || *tr.BindHost != tc.host)) {
				t.Fatal(tr)
			}
			var ids []string
			for _, f := range r.Findings {
				ids = append(ids, f.ID)
			}
			if !slices.Equal(ids, tc.rules) {
				t.Fatalf("got %v, want %v (findings=%+v)", ids, tc.rules, r.Findings)
			}
		})
	}
}

func testInterfileCallChainEvidence(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte)) {
	repo := t.TempDir()
	for name, source := range map[string]string{
		"server.py": `from mcp.server.fastmcp import FastMCP
from helper import read_file
app = FastMCP()
@app.tool()
def transformed(path: str):
    """Read a file."""
    return read_file(f"{path}.txt")
@app.tool()
def direct(path: str):
    """Read a file."""
    return read_file(path)
`,
		"helper.py": "def read_file(value):\n    return open(value).read()\n",
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { readFile } from "./helper";
const app = new McpServer({name:"sample", version:"1"});
app.registerTool("transformed", {inputSchema:{path:z.string()}}, ({path}) => readFile(path + ".txt"));
app.registerTool("direct", {inputSchema:{path:z.string()}}, ({path}) => readFile(path));
`,
		"helper.ts": `import * as fs from "node:fs";
export function readFile(value: string) {
  return fs.readFileSync(value);
}
`,
	} {
		writeStaticFile(t, repo, name, []byte(source))
	}
	base, _ := audit(t, repo, 1, "--strict")
	withEngine, _ := audit(t, repo, 1, "--strict", "--interfile")
	if !base.Summary.CoverageComplete || !withEngine.Summary.CoverageComplete ||
		len(base.Findings) != 2 || len(withEngine.Findings) != 4 {
		t.Fatalf("default findings %+v, interfile findings %+v", base.Findings, withEngine.Findings)
	}
	direct := make(map[string]string)
	for _, f := range base.Findings {
		direct[f.SurfaceID] = f.Fingerprint
	}
	for _, f := range withEngine.Findings {
		if f.ID != "FS-PATH-TRAVERSAL" || f.Location == nil {
			t.Fatal(f)
		}
		if fp, exists := direct[f.SurfaceID]; exists {
			if fp != f.Fingerprint || !slices.ContainsFunc(f.Evidence, func(e model.EvidenceItem) bool {
				return e.Source == model.SourceCallChain && e.Detail == "call_chain"
			}) {
				t.Fatal(f)
			}
			delete(direct, f.SurfaceID)
			continue
		}
		entry := ""
		switch f.SurfaceID {
		case "py:server.py:transformed":
			entry = "server.py:"
		case "ts:server.ts:transformed":
			entry = "server.ts:"
		default:
			t.Fatal(f)
		}
		if !slices.ContainsFunc(f.Evidence, func(e model.EvidenceItem) bool {
			sink := f.Location.Path + ":" + strconv.Itoa(f.Location.StartLine) + ":" + strconv.Itoa(f.Location.StartColumn)
			return e.Source == model.SourceOpengrep && e.Detail == "call_chain" &&
				strings.HasPrefix(e.RedactedExcerpt, entry) && strings.HasSuffix(e.RedactedExcerpt, " -> "+sink) &&
				!strings.Contains(e.RedactedExcerpt, repo)
		}) {
			t.Fatal(f)
		}
	}
	if len(direct) != 0 {
		t.Fatal(direct)
	}
}
