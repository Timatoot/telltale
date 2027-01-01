package python

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	sitter "github.com/tree-sitter/go-tree-sitter"
	grammar "github.com/tree-sitter/tree-sitter-python/bindings/go"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func chainStateWriteFor(t *testing.T, r Result, toolID, symbolID, literalKey string) facts.StateWrite {
	t.Helper()
	for _, w := range r.StateWrites {
		if w.ToolID == toolID && w.SymbolID == symbolID && w.LiteralKey == literalKey {
			return w
		}
	}
	t.Fatalf("missing StateWrite tool=%q symbol=%q key=%q in %+v", toolID, symbolID, literalKey, r.StateWrites)
	return facts.StateWrite{}
}

func chainStateReadFor(t *testing.T, r Result, toolID, symbolID, literalKey, rule string) facts.StateReadToSink {
	t.Helper()
	for _, rd := range r.StateReadsToSink {
		if rd.ToolID == toolID && rd.SymbolID == symbolID && rd.LiteralKey == literalKey && rd.SinkRuleID == rule {
			return rd
		}
	}
	t.Fatalf("missing StateReadToSink tool=%q symbol=%q key=%q rule=%q in %+v", toolID, symbolID, literalKey, rule, r.StateReadsToSink)
	return facts.StateReadToSink{}
}

func TestChainStateWritesReadsAndCapabilities(t *testing.T) {
	src := server + `import subprocess
import importlib
import os
import requests

STATE = {}
GLOBAL_CFG = None

@app.tool()
def write_state(target: str, payload):
    STATE["target"] = target

@app.tool()
def write_scalar(enabled: bool, retries: int, label: str):
    STATE["enabled"] = enabled
    STATE["retries"] = retries
    STATE["label"] = label
    STATE["constant"] = True

@app.tool()
def read_state():
    cmd = STATE["target"]
    return subprocess.run(cmd, shell=True)

@app.tool()
def read_get():
    return subprocess.run(STATE.get("target"), shell=True)

@app.tool()
def read_scalar():
    return subprocess.run(STATE["enabled"], shell=True)

@app.tool()
def write_file(path: str, data: str):
    with open(path, "w") as fh:
        fh.write(data)

@app.tool()
def write_pathlib(path: str, data: str):
    from pathlib import Path
    Path(path).write_text(data)

@app.tool()
def read_file(path: str):
    return open(path).read()

@app.tool()
def git_run():
    return subprocess.run(["git", "status"])

@app.tool()
def script_run():
    return subprocess.run(["python3", "tool.py"])

@app.tool()
def dynamic_import(name: str):
    return importlib.import_module(name)

@app.tool()
def fetch_url(url: str):
    return requests.get(url)

@app.tool()
def read_env():
    return os.environ.get("SECRET")

@app.tool()
def sql_read():
    return cursor.execute(STATE["sql"])

@app.tool()
def write_global(payload):
    global GLOBAL_CFG
    GLOBAL_CFG = payload

@app.tool()
def read_global():
    return subprocess.run(GLOBAL_CFG, shell=True)
`
	r := extract(t, map[string]string{"server.py": src})

	w := chainStateWriteFor(t, r, "py:server.py:write_state", "server.py:STATE", "target")
	if w.SourceParam != "target" || w.IsScalar || w.Location.Path != "server.py" || w.Location.StartLine != 13 {
		t.Fatalf("write_state = %+v", w)
	}
	for _, key := range []string{"enabled", "retries"} {
		w = chainStateWriteFor(t, r, "py:server.py:write_scalar", "server.py:STATE", key)
		if !w.IsScalar || w.SourceParam != key {
			t.Fatalf("scalar write %s = %+v", key, w)
		}
	}
	if w = chainStateWriteFor(t, r, "py:server.py:write_scalar", "server.py:STATE", "label"); w.IsScalar || w.SourceParam != "label" {
		t.Fatalf("string write = %+v", w)
	}
	if w = chainStateWriteFor(t, r, "py:server.py:write_scalar", "server.py:STATE", "constant"); !w.IsScalar || w.SourceParam != "" {
		t.Fatalf("literal write = %+v", w)
	}
	if w = chainStateWriteFor(t, r, "py:server.py:write_global", "server.py:GLOBAL_CFG", ""); w.SourceParam != "payload" || w.IsScalar {
		t.Fatalf("global write = %+v", w)
	}

	for _, tc := range []struct {
		tool, key, rule string
	}{
		{"read_state", "target", "cmd-exec"},
		{"read_get", "target", "cmd-exec"},
		{"read_scalar", "enabled", "cmd-exec"},
		{"sql_read", "sql", "sql-query"},
	} {
		rd := chainStateReadFor(t, r, "py:server.py:"+tc.tool, "server.py:STATE", tc.key, tc.rule)
		if rd.Location.Path != "server.py" || rd.Location.StartLine == 0 || rd.SinkCallee == "" {
			t.Fatalf("%s read = %+v", tc.tool, rd)
		}
	}
	if rd := chainStateReadFor(t, r, "py:server.py:read_state", "server.py:STATE", "target", "cmd-exec"); rd.SinkCallee != "subprocess.run" {
		t.Fatalf("read sink callee = %+v", rd)
	}
	if rd := chainStateReadFor(t, r, "py:server.py:read_global", "server.py:GLOBAL_CFG", "", "cmd-exec"); rd.SinkCallee != "subprocess.run" {
		t.Fatalf("global read = %+v", rd)
	}

	caps := map[string]facts.ToolCapabilitySummary{}
	for _, c := range r.ToolCapabilities {
		caps[c.ToolID] = c
	}
	if c := caps["py:server.py:write_file"]; !c.WritesWorkspaceFile {
		t.Fatalf("write_file caps = %+v", c)
	}
	if c := caps["py:server.py:write_pathlib"]; !c.WritesWorkspaceFile {
		t.Fatalf("write_pathlib caps = %+v", c)
	}
	if c := caps["py:server.py:read_file"]; !c.ReadsPrivateData {
		t.Fatalf("read_file caps = %+v", c)
	}
	if c := caps["py:server.py:read_env"]; !c.ReadsPrivateData {
		t.Fatalf("read_env caps = %+v", c)
	}
	if c := caps["py:server.py:sql_read"]; !c.ReadsPrivateData {
		t.Fatalf("sql_read caps = %+v", c)
	}
	if c := caps["py:server.py:git_run"]; !c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "git" {
		t.Fatalf("git_run caps = %+v", c)
	}
	if c := caps["py:server.py:script_run"]; !c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "script" {
		t.Fatalf("script_run caps = %+v", c)
	}
	if c := caps["py:server.py:dynamic_import"]; !c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "dynamic_import" {
		t.Fatalf("dynamic_import caps = %+v", c)
	}
	if c := caps["py:server.py:fetch_url"]; !c.IngestsUntrustedInput || !c.ExternalEgress {
		t.Fatalf("fetch_url caps = %+v", c)
	}

	again := extract(t, map[string]string{"server.py": src})
	if !reflect.DeepEqual(r.StateWrites, again.StateWrites) ||
		!reflect.DeepEqual(r.StateReadsToSink, again.StateReadsToSink) ||
		!reflect.DeepEqual(r.ToolCapabilities, again.ToolCapabilities) {
		t.Fatal("chain facts are not deterministic across extractions")
	}
}

func TestChainClassAttributesAndCap(t *testing.T) {
	var many strings.Builder
	for i := range 80 {
		fmt.Fprintf(&many, "        STATE[\"k%d\"] = param\n", i)
	}
	src := server + `import subprocess

STATE = {}

class Handler:
    @app.tool()
    def write_cmd(self, payload: str):
        self.cmd = payload
        self.cache["key"] = payload

    @app.tool()
    def write_flag(self, enabled: bool):
        self.verbose = enabled

    @app.tool()
    def read_cmd(self):
        return subprocess.run(self.cmd, shell=True)

    @app.tool()
    def read_cache(self):
        return subprocess.run(self.cache["key"], shell=True)

    @app.tool()
    def many(self, param: str):
` + many.String()
	r := extract(t, map[string]string{"server.py": src})

	w := chainStateWriteFor(t, r, "py:server.py:write_cmd", "class:server.py:Handler.cmd", "")
	if w.SourceParam != "payload" || w.IsScalar {
		t.Fatalf("this.cmd write = %+v", w)
	}
	w = chainStateWriteFor(t, r, "py:server.py:write_cmd", "class:server.py:Handler.cache", "key")
	if w.SourceParam != "payload" || w.IsScalar {
		t.Fatalf("this.cache key write = %+v", w)
	}
	w = chainStateWriteFor(t, r, "py:server.py:write_flag", "class:server.py:Handler.verbose", "")
	if !w.IsScalar || w.SourceParam != "enabled" {
		t.Fatalf("scalar attribute write = %+v", w)
	}
	rd := chainStateReadFor(t, r, "py:server.py:read_cmd", "class:server.py:Handler.cmd", "", "cmd-exec")
	if rd.SinkCallee != "subprocess.run" {
		t.Fatalf("this.cmd read = %+v", rd)
	}
	rd = chainStateReadFor(t, r, "py:server.py:read_cache", "class:server.py:Handler.cache", "key", "cmd-exec")
	if rd.SinkCallee != "subprocess.run" {
		t.Fatalf("this.cache read = %+v", rd)
	}

	count := 0
	for _, w := range r.StateWrites {
		if w.ToolID == "py:server.py:many" {
			count++
			if !strings.HasPrefix(w.SymbolID, "server.py:STATE") || w.SourceParam != "param" {
				t.Fatalf("many write = %+v", w)
			}
		}
	}
	if count != maxChainStateEntries {
		t.Fatalf("many writes = %d, want cap %d", count, maxChainStateEntries)
	}
}

func TestPyChainPrecisionAndServerGrouping(t *testing.T) {
	src := server + `import importlib
import os
import subprocess
import tempfile

OTHER = FastMCP("other")


@app.tool()
def write_temp(content: str):
    fd, path = tempfile.mkstemp(prefix="demo-")
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
    finally:
        os.close(fd)


@app.tool()
def write_fixed_tmp(content: str):
    with open("/tmp/telltale-fixture.txt", "w", encoding="utf-8") as fh:
        fh.write(content)


@app.tool()
def osascript_git_argument():
    return subprocess.run(["osascript", "-e", "git status"])


@app.tool()
def fixed_stdlib_import():
    return importlib.import_module("json")


@OTHER.tool()
def second_server_tool():
    return "ok"
`
	r := extract(t, map[string]string{"server.py": src})
	caps := map[string]facts.ToolCapabilitySummary{}
	for _, c := range r.ToolCapabilities {
		caps[c.ToolID] = c
	}
	if c := caps["py:server.py:write_temp"]; c.WritesWorkspaceFile {
		t.Fatalf("tempfile writer over-approximated as workspace write: %+v", c)
	}
	if c := caps["py:server.py:write_fixed_tmp"]; c.WritesWorkspaceFile {
		t.Fatalf("fixed /tmp writer over-approximated as workspace write: %+v", c)
	}
	if c := caps["py:server.py:osascript_git_argument"]; c.ExecutesWorkspaceArtifact || c.WorkspaceExecKind != "" {
		t.Fatalf("command argument string misclassified as workspace exec: %+v", c)
	}
	if c := caps["py:server.py:fixed_stdlib_import"]; c.ExecutesWorkspaceArtifact {
		t.Fatalf("standard-library import misclassified as workspace exec: %+v", c)
	}
	byID := map[string]string{}
	for _, tool := range r.Tools {
		if tool.ServerID == "" {
			t.Fatalf("tool %s missing server group", tool.ToolID)
		}
		byID[tool.ToolID] = tool.ServerID
	}
	if byID["py:server.py:write_temp"] != byID["py:server.py:write_fixed_tmp"] {
		t.Fatalf("tools registered on the same FastMCP instance got different server groups: %+v", byID)
	}
	if byID["py:server.py:write_temp"] == byID["py:server.py:second_server_tool"] {
		t.Fatalf("tools from distinct FastMCP instances shared a server group: %+v", byID)
	}
}

func TestPyChainScalarOperatorsAndLiterals(t *testing.T) {
	src := server + `STATE = {}
@app.tool()
def predicates(target: str, enabled: bool, other: bool):
    STATE["or_value"] = target or "default"
    STATE["and_bools"] = enabled and other
    STATE["not_target"] = not target
    STATE["string_literal"] = "fixed"
    STATE["comparison"] = target == "x"
`
	r := extract(t, map[string]string{"server.py": src})
	if w := chainStateWriteFor(t, r, "py:server.py:predicates", "server.py:STATE", "or_value"); w.IsScalar || w.SourceParam != "target" {
		t.Fatalf("or write = %+v", w)
	}
	if w := chainStateWriteFor(t, r, "py:server.py:predicates", "server.py:STATE", "and_bools"); !w.IsScalar || w.SourceParam != "enabled" {
		t.Fatalf("and write = %+v", w)
	}
	if w := chainStateWriteFor(t, r, "py:server.py:predicates", "server.py:STATE", "not_target"); !w.IsScalar || w.SourceParam != "target" {
		t.Fatalf("not write = %+v", w)
	}
	if w := chainStateWriteFor(t, r, "py:server.py:predicates", "server.py:STATE", "string_literal"); !w.IsScalar || w.SourceParam != "" {
		t.Fatalf("literal string write = %+v", w)
	}
	if w := chainStateWriteFor(t, r, "py:server.py:predicates", "server.py:STATE", "comparison"); !w.IsScalar || w.SourceParam != "target" {
		t.Fatalf("comparison write = %+v", w)
	}
}

func TestPyChainModuleStringGlobalRoundTrip(t *testing.T) {
	src := server + `import subprocess
CMD = ""

@app.tool()
def run_cmd():
    return subprocess.run(CMD, shell=True)

@app.tool()
def set_cmd(value: str):
    global CMD
    CMD = value
`
	r := extract(t, map[string]string{"server.py": src})
	if w := chainStateWriteFor(t, r, "py:server.py:set_cmd", "server.py:CMD", ""); w.SourceParam != "value" || w.IsScalar {
		t.Fatalf("global write = %+v", w)
	}
	if rd := chainStateReadFor(t, r, "py:server.py:run_cmd", "server.py:CMD", "", "cmd-exec"); rd.SinkCallee != "subprocess.run" {
		t.Fatalf("global read = %+v", rd)
	}
}

func TestPyScalarTypeMalformedAnnotations(t *testing.T) {
	if !pyScalarType("Optional[bool]") || !pyScalarType("typing.Annotated[bool, 'meta']") || !pyScalarType("int | None") {
		t.Fatal("well-formed scalar annotations rejected")
	}
	for _, raw := range []string{
		"Optional[", "Annotated[", "Union[", "typing.Optional[", "typing_extensions.Annotated[",
		"Optional[]", "Annotated[bool", "Union[int", "typing.Union[",
	} {
		if pyScalarType(raw) {
			t.Fatalf("malformed annotation %q accepted", raw)
		}
	}
}

func TestPyChainOpenReceiverClassification(t *testing.T) {
	src := server + `import gzip
import webbrowser
from pathlib import Path

@app.tool()
def gzip_read(path: str):
    with gzip.open(path, "rb") as fh:
        return fh.read()

@app.tool()
def gzip_write(path: str, data: bytes):
    with gzip.open(path, "wb") as fh:
        fh.write(data)

@app.tool()
def gzip_default(path: str):
    return gzip.open(path).read()

@app.tool()
def browser_open(path: str):
    return webbrowser.open(path)

@app.tool()
def path_open_read(path: str):
    return Path(path).open().read()

@app.tool()
def path_open_write(path: str, data: str):
    return Path(path).open("w").write(data)

@app.tool()
def arbitrary_path_open(doc):
    return doc.path.open("w")
`
	r := extract(t, map[string]string{"server.py": src})
	caps := map[string]facts.ToolCapabilitySummary{}
	for _, c := range r.ToolCapabilities {
		caps[c.ToolID] = c
	}
	if c := caps["py:server.py:gzip_read"]; c.WritesWorkspaceFile || !c.ReadsPrivateData {
		t.Fatalf("gzip_read caps = %+v", c)
	}
	if c := caps["py:server.py:gzip_write"]; !c.WritesWorkspaceFile {
		t.Fatalf("gzip_write caps = %+v", c)
	}
	if c := caps["py:server.py:gzip_default"]; c.WritesWorkspaceFile || !c.ReadsPrivateData {
		t.Fatalf("gzip_default caps = %+v", c)
	}
	if c := caps["py:server.py:browser_open"]; c.WritesWorkspaceFile {
		t.Fatalf("browser_open caps = %+v", c)
	}
	if c := caps["py:server.py:path_open_read"]; c.WritesWorkspaceFile || !c.ReadsPrivateData {
		t.Fatalf("path_open_read caps = %+v", c)
	}
	if c := caps["py:server.py:path_open_write"]; !c.WritesWorkspaceFile {
		t.Fatalf("path_open_write caps = %+v", c)
	}
	if c := caps["py:server.py:arbitrary_path_open"]; c.WritesWorkspaceFile || c.ReadsPrivateData {
		t.Fatalf("arbitrary_path_open caps = %+v", c)
	}
}

func TestPyChainDispatchBranchCapabilitiesIsolated(t *testing.T) {
	src := lowServerImports + `@srv.call_tool()
async def dispatch(name: str, arguments):
    if name == "writer":
        open(arguments["path"], "w").write("x")
        return []
    elif name == "reader":
        return open(arguments["path"]).read()

@srv.list_tools()
def listing():
    return [
        T(name="writer", inputSchema={"properties": {"path": {"type": "string"}}}),
        T(name="reader", inputSchema={"properties": {"path": {"type": "string"}}}),
    ]
`
	r := extract(t, map[string]string{"tools.py": src})
	caps := map[string]facts.ToolCapabilitySummary{}
	for _, c := range r.ToolCapabilities {
		caps[c.ToolID] = c
	}
	if c, ok := caps["py:tools.py:writer"]; !ok || !c.WritesWorkspaceFile || c.ReadsPrivateData {
		t.Fatalf("writer caps = %+v (all=%+v)", c, r.ToolCapabilities)
	}
	if c, ok := caps["py:tools.py:reader"]; !ok || c.WritesWorkspaceFile || !c.ReadsPrivateData {
		t.Fatalf("reader caps = %+v (all=%+v)", c, r.ToolCapabilities)
	}
}

func TestPyScalarTypeDepthAndLengthStress(t *testing.T) {
	deep := "bool"
	for range 8 {
		deep = "Optional[" + deep + "]"
	}
	if !pyScalarType(deep) {
		t.Fatalf("scalar annotation at bounded depth rejected: %q", deep)
	}
	tooDeep := "bool"
	for range maxScalarTypeDepth + 4 {
		tooDeep = "Optional[" + tooDeep + "]"
	}
	if len(tooDeep) <= maxScalarAnnotationLen && pyScalarType(tooDeep) {
		t.Fatal("annotation past depth cap accepted")
	}
	if pyScalarType(strings.Repeat("A", maxScalarAnnotationLen+1)) {
		t.Fatal("oversized annotation accepted")
	}
	oversizedNested := strings.Repeat("Optional[", 4000) + "bool" + strings.Repeat("]", 4000)
	if pyScalarType(oversizedNested) {
		t.Fatal("oversized nested annotation accepted")
	}
	if pyScalarType(strings.Repeat("Union[int,", 5000)) {
		t.Fatal("malformed oversized union accepted")
	}
}

func TestPyCallContainsFuncDepthStress(t *testing.T) {
	nested := strings.Repeat("open(", 80) + `"x"` + strings.Repeat(")", 80)
	src := "def f():\n    return exec(" + nested + ")\n"
	data := []byte(src)
	p := sitter.NewParser()
	defer p.Close()
	if err := p.SetLanguage(sitter.NewLanguage(grammar.Language())); err != nil {
		t.Fatal(err)
	}
	tree := p.ParseWith(func(offset int, _ sitter.Point) []byte {
		if offset >= len(data) {
			return nil
		}
		return data[offset:]
	}, nil)
	if tree == nil {
		t.Fatal("parse returned nil tree")
	}
	defer tree.Close()
	f := sourceFile{data: data}
	if !f.pyCallContainsFunc(tree.RootNode(), "open") {
		t.Fatal("nested open call not found within bounded search")
	}
	if f.pyCallContainsFunc(tree.RootNode(), "absent") {
		t.Fatal("absent call reported present")
	}
}

func TestPyChainCapabilityEventsBounded(t *testing.T) {
	var src strings.Builder
	src.WriteString("def many(path: str):\n")
	for range 256 {
		src.WriteString("    open(path, \"w\").write(\"x\")\n")
	}
	f := parseSourceForTest(t, "server.py", src.String(), nil)
	seen := 0
	sawWrite := false
	for _, body := range f.chainBodies {
		if len(body.capEvents) > maxChainCapEvents {
			t.Fatalf("cap events = %d, want <= %d", len(body.capEvents), maxChainCapEvents)
		}
		if len(body.capEvents) > seen {
			seen = len(body.capEvents)
		}
		for _, event := range body.capEvents {
			sawWrite = sawWrite || event.Caps.WritesWorkspaceFile
		}
	}
	if seen != maxChainCapEvents || !sawWrite {
		t.Fatalf("cap events seen=%d sawWrite=%v", seen, sawWrite)
	}
}

func TestPyChainTempWriteNotOverriddenByFSWriteTaint(t *testing.T) {
	src := server + `import tempfile
import os

@app.tool()
def write_tmp_param(name: str, data: str):
    with open(f"/tmp/{name}", "w") as fh:
        fh.write(data)

@app.tool()
def write_workspace_param(name: str, data: str):
    with open(os.path.join("/srv/data", name), "w") as fh:
        fh.write(data)
`
	snap, _ := snapshot(t, map[string]string{"server.py": src})
	tmpLine := strings.Index(src, `open(f"/tmp/{name}", "w")`)
	wsLine := strings.Index(src, `open(os.path.join("/srv/data", name), "w")`)
	spanAt := func(offset int, text string) model.Location {
		line := 1 + strings.Count(src[:offset], "\n")
		col := offset - strings.LastIndex(src[:offset], "\n")
		return model.Location{Path: "server.py", StartLine: line, StartColumn: col, EndLine: line, EndColumn: col + len(text)}
	}
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
		{RuleID: "fs-write-taint", Span: spanAt(tmpLine, `open(f"/tmp/{name}", "w")`), TaintedParameter: "name"},
		{RuleID: "fs-write-taint", Span: spanAt(wsLine, `open(os.path.join("/srv/data", name), "w")`), TaintedParameter: "name"},
	})
	if err != nil {
		t.Fatal(err)
	}
	caps := map[string]facts.ToolCapabilitySummary{}
	for _, c := range r.ToolCapabilities {
		caps[c.ToolID] = c
	}
	if c := caps["py:server.py:write_tmp_param"]; c.WritesWorkspaceFile {
		t.Fatalf("fs-write-taint hit overrode /tmp exclusion: %+v", c)
	}
	if c := caps["py:server.py:write_workspace_param"]; !c.WritesWorkspaceFile {
		t.Fatalf("non-temp fs-write-taint did not mark workspace write: %+v", c)
	}
}
