package typescript_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func tsChainWriteFor(t *testing.T, r extract.Result, toolID, symbolID, literalKey string) facts.StateWrite {
	t.Helper()
	for _, w := range r.StateWrites {
		if w.ToolID == toolID && w.SymbolID == symbolID && w.LiteralKey == literalKey {
			return w
		}
	}
	t.Fatalf("missing StateWrite tool=%q symbol=%q key=%q in %+v", toolID, symbolID, literalKey, r.StateWrites)
	return facts.StateWrite{}
}

func tsChainReadFor(t *testing.T, r extract.Result, toolID, symbolID, literalKey, rule string) facts.StateReadToSink {
	t.Helper()
	for _, rd := range r.StateReadsToSink {
		if rd.ToolID == toolID && rd.SymbolID == symbolID && rd.LiteralKey == literalKey && rd.SinkRuleID == rule {
			return rd
		}
	}
	t.Fatalf("missing StateReadToSink tool=%q symbol=%q key=%q rule=%q in %+v", toolID, symbolID, literalKey, rule, r.StateReadsToSink)
	return facts.StateReadToSink{}
}

func TestTSChainStateWritesReadsAndCapabilities(t *testing.T) {
	src := setup + `import { writeFileSync, readFileSync } from 'node:fs';
import { execSync, spawnSync } from 'node:child_process';
const STATE = new Map<string, string>();
const OBJ: Record<string, string> = {};
s.tool("write_map", { target: z.string(), payload: z.string() }, async ({ target, payload }) => {
  STATE.set("target", target);
  STATE.set("payload", payload);
});
s.tool("write_obj", { target: z.string() }, async (args) => {
  OBJ["target"] = args.target;
});
s.tool("write_scalar", { enabled: z.boolean(), retries: z.number() }, async ({ enabled, retries }) => {
  STATE.set("enabled", enabled);
  STATE.set("retries", retries);
  STATE.set("constant", 42);
  const alias = enabled;
  STATE.set("alias", alias);
});
s.tool("read_state", {}, async () => {
  const c = STATE.get("target");
  return execSync(c);
});
s.tool("read_get", {}, async () => execSync(STATE.get("target")!));
s.tool("read_obj", {}, async () => {
  const v = OBJ["target"];
  return execSync(v);
});
s.tool("write_file", { path: z.string(), data: z.string() }, async ({ path, data }) => {
  writeFileSync(path, data);
  return readFileSync(path);
});
s.tool("git_run", {}, async () => execSync("git status"));
s.tool("script_run", {}, async () => spawnSync("node", ["tool.js"]));
s.tool("dyn_import", { name: z.string() }, async ({ name }) => import("./" + name));
s.tool("require_local", { name: z.string() }, async ({ name }) => require("./" + name));
s.tool("require_pkg", {}, async () => require("fs"));
s.tool("fetch_url", { url: z.string() }, async ({ url }) => fetch(url));
s.tool("read_env", {}, async () => process.env.SECRET);
s.tool("sql_read", {}, async () => db.query(STATE.get("sql")));
s.tool("fetch_state", {}, async () => fetch(STATE.get("target")!));
`
	r := extractSource(t, "server.ts", src)

	w := tsChainWriteFor(t, r, "ts:server.ts:write_map", "server.ts:STATE", "target")
	if w.SourceParam != "target" || w.IsScalar || w.Location.Path != "server.ts" || w.Location.StartLine == 0 {
		t.Fatalf("write_map target = %+v", w)
	}
	if w = tsChainWriteFor(t, r, "ts:server.ts:write_obj", "server.ts:OBJ", "target"); w.SourceParam != "target" || w.IsScalar {
		t.Fatalf("write_obj = %+v", w)
	}
	for _, key := range []string{"enabled", "retries", "alias"} {
		w = tsChainWriteFor(t, r, "ts:server.ts:write_scalar", "server.ts:STATE", key)
		if !w.IsScalar || w.SourceParam != "enabled" && w.SourceParam != key {
			t.Fatalf("scalar write %s = %+v", key, w)
		}
	}
	if w = tsChainWriteFor(t, r, "ts:server.ts:write_scalar", "server.ts:STATE", "constant"); !w.IsScalar || w.SourceParam != "" {
		t.Fatalf("literal write = %+v", w)
	}

	for _, tc := range []struct {
		tool, symbol, key, rule, callee string
	}{
		{"read_state", "server.ts:STATE", "target", "cmd-exec", "node:child_process.execSync"},
		{"read_get", "server.ts:STATE", "target", "cmd-exec", "node:child_process.execSync"},
		{"read_obj", "server.ts:OBJ", "target", "cmd-exec", "node:child_process.execSync"},
		{"sql_read", "server.ts:STATE", "sql", "sql-query", "db.query"},
		{"fetch_state", "server.ts:STATE", "target", "ssrf-url", "fetch"},
	} {
		rd := tsChainReadFor(t, r, "ts:server.ts:"+tc.tool, tc.symbol, tc.key, tc.rule)
		if rd.Location.Path != "server.ts" || rd.Location.StartLine == 0 || !strings.HasSuffix(rd.SinkCallee, tc.callee) {
			t.Fatalf("%s read = %+v", tc.tool, rd)
		}
	}

	caps := map[string]facts.ToolCapabilitySummary{}
	for _, c := range r.ToolCapabilities {
		caps[c.ToolID] = c
	}
	if c := caps["ts:server.ts:write_file"]; !c.WritesWorkspaceFile || !c.ReadsPrivateData {
		t.Fatalf("write_file caps = %+v", c)
	}
	if c := caps["ts:server.ts:git_run"]; !c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "git" {
		t.Fatalf("git_run caps = %+v", c)
	}
	if c := caps["ts:server.ts:script_run"]; !c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "script" {
		t.Fatalf("script_run caps = %+v", c)
	}
	if c := caps["ts:server.ts:dyn_import"]; !c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "dynamic_import" {
		t.Fatalf("dyn_import caps = %+v", c)
	}
	if c := caps["ts:server.ts:require_local"]; !c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "dynamic_import" {
		t.Fatalf("require_local caps = %+v", c)
	}
	if c := caps["ts:server.ts:require_pkg"]; c.ExecutesWorkspaceArtifact {
		t.Fatalf("require_pkg caps = %+v", c)
	}
	if c := caps["ts:server.ts:fetch_url"]; !c.IngestsUntrustedInput || !c.ExternalEgress {
		t.Fatalf("fetch_url caps = %+v", c)
	}
	if c := caps["ts:server.ts:read_env"]; !c.ReadsPrivateData {
		t.Fatalf("read_env caps = %+v", c)
	}
	if c := caps["ts:server.ts:sql_read"]; !c.ReadsPrivateData {
		t.Fatalf("sql_read caps = %+v", c)
	}

	again := extractSource(t, "server.ts", src)
	if !reflect.DeepEqual(r.StateWrites, again.StateWrites) ||
		!reflect.DeepEqual(r.StateReadsToSink, again.StateReadsToSink) ||
		!reflect.DeepEqual(r.ToolCapabilities, again.ToolCapabilities) {
		t.Fatal("chain facts are not deterministic across extractions")
	}
}

func TestTSChainPrecisionAndServerGrouping(t *testing.T) {
	src := setup + `import { writeFileSync } from 'node:fs';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { execSync, spawnSync } from 'node:child_process';
s.tool("temp_write", { content: z.string() }, async ({ content }) => {
  const dir = await mkdtemp("/tmp/demo-");
  const scratch = dir + "/out.txt";
  await writeFile(scratch, content);
});
s.tool("fixed_tmp_write", { content: z.string() }, async ({ content }) => {
  writeFileSync("/tmp/telltale-fixture.txt", content);
});
s.tool("osascript_git_arg", {}, async () => execSync("osascript", ["-e", "git status"]));
s.tool("git_literal", {}, async () => execSync("git status"));
s.tool("node_script", {}, async () => spawnSync("node", ["tool.js"]));
const other = new MCP({});
other.tool("second_server_tool", {}, async () => "ok");
`
	r := extractSource(t, "server.ts", src)
	caps := map[string]facts.ToolCapabilitySummary{}
	for _, c := range r.ToolCapabilities {
		caps[c.ToolID] = c
	}
	if c := caps["ts:server.ts:temp_write"]; c.WritesWorkspaceFile {
		t.Fatalf("tempfile writer over-approximated as workspace write: %+v", c)
	}
	if c := caps["ts:server.ts:fixed_tmp_write"]; c.WritesWorkspaceFile {
		t.Fatalf("fixed /tmp writer over-approximated as workspace write: %+v", c)
	}
	if c := caps["ts:server.ts:osascript_git_arg"]; c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "" {
		t.Fatalf("command argument string misclassified as workspace exec: %+v", c)
	}
	if c := caps["ts:server.ts:git_literal"]; !c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "git" {
		t.Fatalf("git command literal not recognized: %+v", c)
	}
	if c := caps["ts:server.ts:node_script"]; !c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "script" {
		t.Fatalf("node script executor not recognized: %+v", c)
	}
	byID := map[string]string{}
	for _, tool := range r.Tools {
		if tool.ServerID == "" {
			t.Fatalf("tool %s missing server group", tool.ToolID)
		}
		byID[tool.ToolID] = tool.ServerID
	}
	if byID["ts:server.ts:temp_write"] != byID["ts:server.ts:git_literal"] {
		t.Fatalf("tools registered on the same McpServer got different server groups: %+v", byID)
	}
	if byID["ts:server.ts:temp_write"] == byID["ts:server.ts:second_server_tool"] {
		t.Fatalf("tools from distinct McpServer instances shared a server group: %+v", byID)
	}
}

func TestTSChainClassAttributes(t *testing.T) {
	src := setup + `import { execSync } from 'node:child_process';
class Box {
  cmd: string = "";
  verbose: boolean = false;
  register() {
    s.tool("set_cmd", { payload: z.string() }, async ({ payload }) => { this.cmd = payload; });
    s.tool("set_flag", { enabled: z.boolean() }, async ({ enabled }) => { this.verbose = enabled; });
    s.tool("get_cmd", {}, async () => execSync(this.cmd));
  }
}
new Box().register();
`
	r := extractSource(t, "server.ts", src)
	if w := tsChainWriteFor(t, r, "ts:server.ts:set_cmd", "class:server.ts:Box.cmd", ""); w.SourceParam != "payload" || w.IsScalar {
		t.Fatalf("this.cmd write = %+v", w)
	}
	if w := tsChainWriteFor(t, r, "ts:server.ts:set_flag", "class:server.ts:Box.verbose", ""); w.SourceParam != "enabled" || !w.IsScalar {
		t.Fatalf("this.verbose write = %+v", w)
	}
	if rd := tsChainReadFor(t, r, "ts:server.ts:get_cmd", "class:server.ts:Box.cmd", "", "cmd-exec"); rd.SinkCallee != "node:child_process.execSync" {
		t.Fatalf("this.cmd read = %+v", rd)
	}
}

func TestTSChainStateCap(t *testing.T) {
	var body strings.Builder
	for i := range 80 {
		fmt.Fprintf(&body, "  STATE.set(\"k%d\", param);\n", i)
	}
	src := setup + `const STATE = new Map<string, string>();
s.tool("many", { param: z.string() }, async ({ param }) => {
` + body.String() + `});
`
	r := extractSource(t, "server.ts", src)
	count := 0
	for _, w := range r.StateWrites {
		if w.ToolID != "ts:server.ts:many" {
			continue
		}
		count++
		if w.SymbolID != "server.ts:STATE" || w.SourceParam != "param" {
			t.Fatalf("many write = %+v", w)
		}
	}
	if count != 64 {
		t.Fatalf("many writes = %d, want cap %d", count, 64)
	}
}

func TestTSChainDispatchBranchCapabilitiesIsolated(t *testing.T) {
	src := lowSetup + `import { writeFileSync, readFileSync } from 'node:fs';
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  switch (req.params.name) {
    case "writer":
      writeFileSync(req.params.arguments.path, "x");
      return {};
    case "reader":
      return readFileSync(req.params.arguments.path);
  }
});
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "writer", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
  { name: "reader", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
]}));
`
	r := extractSource(t, "server.ts", src)
	caps := map[string]facts.ToolCapabilitySummary{}
	for _, c := range r.ToolCapabilities {
		caps[c.ToolID] = c
	}
	if c, ok := caps["ts:server.ts:writer"]; !ok || !c.WritesWorkspaceFile || c.ReadsPrivateData {
		t.Fatalf("writer caps = %+v (all=%+v)", c, r.ToolCapabilities)
	}
	if c, ok := caps["ts:server.ts:reader"]; !ok || c.WritesWorkspaceFile || !c.ReadsPrivateData {
		t.Fatalf("reader caps = %+v (all=%+v)", c, r.ToolCapabilities)
	}
}

func TestTSChainCapabilityEventsBounded(t *testing.T) {
	var body strings.Builder
	for range 256 {
		body.WriteString("  writeFileSync(path, \"x\");\n")
	}
	src := setup + `import { writeFileSync } from 'node:fs';
s.tool("many", { path: z.string() }, async ({ path }) => {
` + body.String() + `});
`
	r := extractSource(t, "server.ts", src)
	if c := tsChainCapForID(r, "ts:server.ts:many"); !c.WritesWorkspaceFile {
		t.Fatalf("many caps = %+v", c)
	}
}

func tsChainCapForID(r extract.Result, toolID string) facts.ToolCapabilitySummary {
	for _, c := range r.ToolCapabilities {
		if c.ToolID == toolID {
			return c
		}
	}
	return facts.ToolCapabilitySummary{}
}

func TestTSChainTempWriteNotOverriddenByFSWriteTaint(t *testing.T) {
	src := setup + `import { writeFileSync } from 'node:fs';
import os from 'node:os';
s.tool("write_tmp_param", { name: z.string(), data: z.string() }, async ({ name, data }) => {
  writeFileSync(` + "`/tmp/${name}`" + `, data);
});
s.tool("write_tmpdir_param", { name: z.string(), data: z.string() }, async ({ name, data }) => {
  writeFileSync(` + "`${os.tmpdir()}/${name}`" + `, data);
});
s.tool("write_workspace_param", { name: z.string(), data: z.string() }, async ({ name, data }) => {
  writeFileSync("/srv/data/" + name, data);
});
`
	spanOf := func(needle string) model.Location {
		offset := strings.Index(src, needle)
		if offset < 0 {
			t.Fatalf("missing needle %q", needle)
		}
		line := 1 + strings.Count(src[:offset], "\n")
		col := offset - strings.LastIndex(src[:offset], "\n")
		return model.Location{Path: "server.ts", StartLine: line, StartColumn: col, EndLine: line, EndColumn: col + len(needle)}
	}
	r := scan(t, map[string]string{"server.ts": src},
		opengrep.SinkMatch{RuleID: "fs-write-taint", Span: spanOf("writeFileSync(`/tmp/${name}`, data)"), TaintedParameter: "name"},
		opengrep.SinkMatch{RuleID: "fs-write-taint", Span: spanOf("writeFileSync(`${os.tmpdir()}/${name}`, data)"), TaintedParameter: "name"},
		opengrep.SinkMatch{RuleID: "fs-write-taint", Span: spanOf(`writeFileSync("/srv/data/" + name, data)`), TaintedParameter: "name"},
	)
	if c := tsChainCapForID(r, "ts:server.ts:write_tmp_param"); c.WritesWorkspaceFile {
		t.Fatalf("fs-write-taint hit overrode /tmp exclusion: %+v", c)
	}
	if c := tsChainCapForID(r, "ts:server.ts:write_tmpdir_param"); c.WritesWorkspaceFile {
		t.Fatalf("fs-write-taint hit overrode os.tmpdir() exclusion: %+v", c)
	}
	if c := tsChainCapForID(r, "ts:server.ts:write_workspace_param"); !c.WritesWorkspaceFile {
		t.Fatalf("non-temp fs-write-taint did not mark workspace write: %+v", c)
	}
}
