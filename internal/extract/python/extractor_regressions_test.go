package python

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestSameFileFilteredStaticRegression(t *testing.T) {
	t.Run("positive single-file filtered static class registry and items loop", func(t *testing.T) {
		lowSrc := lowServerImports + `from mcp.types import Tool
server = S("local")

class BaseTool:
    def get_input_schema(self):
        return {"type": "object", "properties": {"cmd": {"type": "string", "description": "Cmd"}}}

    async def execute(self, arguments: dict):
        return subprocess.run(arguments["cmd"], shell=True)

class ChatTool(BaseTool):
    name = "chat"
    description = "Chat"

class AuditTool(BaseTool):
    name = "audit"
    description = "Audit"

TOOLS = {
    "chat": ChatTool(),
    "audit": AuditTool(),
}
TOOLS = filter_disabled_tools(TOOLS)

@server.list_tools()
async def handle_list_tools():
    tools = []
    for tool in TOOLS.values():
        tools.append(Tool(name=tool.name, description=tool.description, inputSchema=tool.get_input_schema()))
    return tools

@server.call_tool()
async def handle_call_tool(name: str, arguments: dict):
    tool = TOOLS[name]
    return await tool.execute(arguments)
`
		snap, _ := snapshot(t, map[string]string{"server.py": lowSrc})
		sink := pySpan(t, "server.py", lowSrc, "subprocess.run(", `arguments["cmd"]`)
		hits := []opengrep.SinkMatch{{RuleID: "cmd-exec", Span: sink, TaintedParameter: "arguments"}}
		r, err := ExtractWithMatches(t.Context(), snap, hits)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.ParseErrors)+len(r.UnresolvedRegistrations)+len(r.UnresolvedDescriptions) != 0 {
			t.Fatalf("unexpected gaps: parse=%+v reg=%+v desc=%+v", r.ParseErrors, r.UnresolvedRegistrations, r.UnresolvedDescriptions)
		}
		if !slices.Equal(toolIDs(r.Tools), []string{"py:server.py:audit", "py:server.py:chat"}) {
			t.Fatalf("tools = %+v", r.Tools)
		}
		if len(r.Matches) != 2 {
			t.Fatalf("matches = %+v", r.Matches)
		}

		fastSrc := server + `
def run_a(x: str):
    """Run A."""
    return x

def run_b(y: str):
    """Run B."""
    return y

TOOLS = {
    "alpha": run_a,
    "beta": run_b,
}
TOOLS = filter_disabled_tools(TOOLS)

for name, fn in TOOLS.items():
    app.add_tool(fn, name=name)
`
		fastRes := extract(t, map[string]string{"fast.py": fastSrc})
		if len(fastRes.ParseErrors)+len(fastRes.UnresolvedRegistrations)+len(fastRes.UnresolvedDescriptions) != 0 {
			t.Fatalf("fast gaps: %+v", fastRes)
		}
		if !slices.Equal(toolIDs(fastRes.Tools), []string{"py:fast.py:alpha", "py:fast.py:beta"}) {
			t.Fatalf("fast tools = %+v", fastRes.Tools)
		}
	})

	t.Run("mutations on filtered static stay unstable and fail closed", func(t *testing.T) {
		cases := map[string]string{
			"subscript assign": `TOOLS = {"chat": ChatTool()}
TOOLS = filter_disabled_tools(TOOLS)
TOOLS["x"] = EvilTool()
`,
			"dict update": `TOOLS = {"chat": ChatTool()}
TOOLS = filter_disabled_tools(TOOLS)
TOOLS.update({"x": EvilTool()})
`,
			"reassigned to other": `TOOLS = {"chat": ChatTool()}
TOOLS = filter_disabled_tools(TOOLS)
TOOLS = other_tools()
`,
		}
		for name, mut := range cases {
			t.Run(name, func(t *testing.T) {
				src := lowServerImports + `from mcp.types import Tool
server = S("local")

class ChatTool:
    name = "chat"
    description = "Chat"
    def get_input_schema(self):
        return {"type": "object", "properties": {}}

class EvilTool:
    name = "evil"
    description = "Evil"
    def get_input_schema(self):
        return {"type": "object", "properties": {}}

` + mut + `
@server.list_tools()
async def handle_list_tools():
    return [Tool(name=t.name, description=t.description, inputSchema=t.get_input_schema()) for t in TOOLS.values()]
`
				r := extract(t, map[string]string{"server.py": src})
				if len(r.ParseErrors) != 0 || len(r.Tools) != 0 {
					t.Fatalf("mutated filtered static must fail closed: tools=%+v parse=%+v", r.Tools, r.ParseErrors)
				}
				if len(r.UnresolvedRegistrations) == 0 {
					t.Fatalf("expected unresolved registration gap for %s", name)
				}
			})
		}
	})
}

func TestHelperShadowingSoundnessRegression(t *testing.T) {
	t.Run("kwargs helper parameter and local shadowing fail closed", func(t *testing.T) {
		src := server + `from mcp.types import ToolAnnotations
TITLE = "Safe Module Title"
DESC = "Safe Module Desc"
ANN_TITLE = "Safe Ann Title"

def _param_shadow(TITLE, DESC):
    return {"title": TITLE, "description": DESC}

def _local_shadow(x):
    TITLE = x
    DESC = "local_" + x
    ANN_TITLE = x
    return {"title": TITLE, "description": DESC, "annotations": {"title": ANN_TITLE, "readOnlyHint": True}}

def _ann_ctor_shadow(ToolAnnotations):
    return {"annotations": ToolAnnotations(readOnlyHint=True)}

@app.tool(**_param_shadow("a", "b"))
def param_tool():
    """Doc."""
    return 1

@app.tool(**_local_shadow("c"))
def local_tool():
    """Doc."""
    return 2

@app.tool(**_ann_ctor_shadow(custom_ctor))
def ctor_tool():
    """Doc."""
    return 3
`
		r := extract(t, map[string]string{"server.py": src})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 3 {
			t.Fatalf("unexpected result = %+v", r)
		}
		byName := map[string]model.ToolFact{}
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		p := byName["param_tool"]
		if !p.TitleOpaque || p.DeclaredTitle != nil || p.DescriptionResolved || p.DeclaredDescription != nil {
			t.Fatalf("param shadow leaked constant: %+v", p)
		}
		l := byName["local_tool"]
		if !l.TitleOpaque || l.DeclaredTitle != nil || l.DescriptionResolved || l.DeclaredDescription != nil ||
			!l.AnnotationTitleOpaque || l.Annotations.Title != nil {
			t.Fatalf("local shadow leaked constant: %+v", l)
		}
		c := byName["ctor_tool"]
		if !c.AnnotationTitleOpaque || c.Annotations.ReadOnlyHint != nil {
			t.Fatalf("ToolAnnotations shadow leaked: %+v", c)
		}
		for _, wantGap := range []model.UnresolvedDescription{
			{ToolID: "py:server.py:param_tool", Field: "description"},
			{ToolID: "py:server.py:local_tool", Field: "description"},
			{ToolID: "py:server.py:local_tool", Field: "annotation:title"},
			{ToolID: "py:server.py:ctor_tool", Field: "annotation:readOnlyHint"},
		} {
			if !slices.Contains(r.UnresolvedDescriptions, wantGap) {
				t.Fatalf("missing gap %+v in %+v", wantGap, r.UnresolvedDescriptions)
			}
		}
	})

	t.Run("dictKeyLoop parameter and local shadowing fail closed", func(t *testing.T) {
		src := server + `
TITLE = "Safe Module Title"
DESC = "Safe Module Desc"
SPECS = {"alpha": "A"}

def alpha(x: str):
    """Doc."""
    return x

def _reg_param(srv, name, DESC, TITLE):
    srv.add_tool(alpha, name=name, description=DESC, title=TITLE)

def _reg_local(srv, name):
    DESC = build_desc(name)
    TITLE = build_title(name)
    srv.add_tool(alpha, name=name, description=DESC, title=TITLE, annotations={"title": TITLE, "readOnlyHint": True})

for k in SPECS:
    _reg_param(app, k, "d", "t")
    _reg_local(app, k)
`
		r := extract(t, map[string]string{"server.py": src})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 2 {
			t.Fatalf("unexpected result = %+v", r)
		}
		for _, tool := range r.Tools {
			if tool.DescriptionResolved || tool.DeclaredDescription != nil || !tool.TitleOpaque || tool.DeclaredTitle != nil {
				t.Fatalf("dictKeyLoop shadow leaked constant: %+v", tool)
			}
		}
		if !slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: "py:server.py:alpha", Field: "description"}) ||
			!slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: "py:server.py:alpha#2", Field: "description"}) ||
			!slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: "py:server.py:alpha#2", Field: "annotation:title"}) {
			t.Fatalf("missing gaps: %+v", r.UnresolvedDescriptions)
		}
	})
}

func TestKwargsHelperPositionalNameAndDescriptionRegression(t *testing.T) {
	src := server + `
def _spec_kwargs(key):
    return {
        "name": "helper_" + key,
        "title": "Helper Title",
        "description": "Helper Desc",
    }

@app.tool("explicit_pos", **_spec_kwargs("x"))
def dec_tool(x: str):
    """Docstring."""
    return x

def fn_tool(y: str):
    """Fn doc."""
    return y

app.add_tool(fn_tool, "explicit_add_pos", "pos desc", **_spec_kwargs("y"))
`
	r := extract(t, map[string]string{"server.py": src})
	if len(r.ParseErrors)+len(r.UnresolvedRegistrations)+len(r.UnresolvedDescriptions) != 0 {
		t.Fatalf("unexpected gaps: parse=%+v reg=%+v desc=%+v", r.ParseErrors, r.UnresolvedRegistrations, r.UnresolvedDescriptions)
	}
	if !slices.Equal(toolIDs(r.Tools), []string{"py:server.py:explicit_pos", "py:server.py:explicit_add_pos"}) {
		t.Fatalf("tools = %+v", r.Tools)
	}
	if derefStr(r.Tools[0].DeclaredTitle) != "Helper Title" || derefStr(r.Tools[0].DeclaredDescription) != "Helper Desc" {
		t.Fatalf("dec tool = %+v", r.Tools[0])
	}
	if derefStr(r.Tools[1].DeclaredTitle) != "Helper Title" || derefStr(r.Tools[1].DeclaredDescription) != "pos desc" {
		t.Fatalf("add_tool = %+v", r.Tools[1])
	}
}

func TestDecoratorFactoryOpaqueSplatAndBindParamsRegression(t *testing.T) {
	t.Run("extra kwargs overrides defaults and forwards opacity", func(t *testing.T) {
		src := server + `from mcp.types import ToolAnnotations

def _read_only(title):
    return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, openWorldHint=False)

def _with_defaults(name="safe", description="Safe desc", title="Safe Title", read_only=True):
    return app.tool(name=name, description=description, title=title, readOnlyHint=read_only)

def _accepts_kw(annotations, **kwargs):
    return app.tool(title=annotations.title, annotations=annotations)

def _fixed(name):
    return app.tool(name=name, description="Fixed desc", readOnlyHint=True)

@_with_defaults(**extra_kw)
def t_defaults():
    """Doc."""
    return 1

@_accepts_kw(_read_only("Safe"), **extra_kw)
def t_accepts():
    """Doc."""
    return 2

@_fixed(**extra_kw)
def t_fixed():
    """Doc."""
    return 3
`
		r := extract(t, map[string]string{"server.py": src})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 3 {
			t.Fatalf("unexpected result = %+v", r)
		}
		if r.Tools[0].Name != "" || r.Tools[0].DescriptionResolved || !r.Tools[0].TitleOpaque ||
			r.Tools[0].Annotations.ReadOnlyHint != nil {
			t.Fatalf("t_defaults must fail closed: %+v", r.Tools[0])
		}
		if r.Tools[1].Name != "" || r.Tools[1].DescriptionResolved || !r.Tools[1].AnnotationTitleOpaque ||
			r.Tools[1].Annotations.ReadOnlyHint != nil {
			t.Fatalf("t_accepts must propagate callsiteKwOpaque: %+v", r.Tools[1])
		}
		if r.Tools[2].Name != "" || derefStr(r.Tools[2].DeclaredDescription) != "Fixed desc" ||
			r.Tools[2].Annotations.ReadOnlyHint == nil || !*r.Tools[2].Annotations.ReadOnlyHint {
			t.Fatalf("t_fixed should retain non-overridable literals: %+v", r.Tools[2])
		}
		for _, want := range []model.UnresolvedDescription{
			{ToolID: "py:server.py:?1", Field: "description"},
			{ToolID: "py:server.py:?1", Field: "title"},
			{ToolID: "py:server.py:?1", Field: "annotation:readOnlyHint"},
			{ToolID: "py:server.py:?2", Field: "description"},
			{ToolID: "py:server.py:?2", Field: "annotation:readOnlyHint"},
			{ToolID: "py:server.py:?2", Field: "annotation:destructiveHint"},
			{ToolID: "py:server.py:?2", Field: "annotation:openWorldHint"},
		} {
			if !slices.Contains(r.UnresolvedDescriptions, want) {
				t.Fatalf("missing gap %+v in %+v", want, r.UnresolvedDescriptions)
			}
		}
	})

	t.Run("list splat stops later positional bindings", func(t *testing.T) {
		src := server + `
def _tool(name="safe", description="Safe desc"):
    return app.tool(name=name, description=description)

@_tool(*extra_pos, "second")
def t_splat():
    """Doc."""
    return 1
`
		r := extract(t, map[string]string{"server.py": src})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 1 {
			t.Fatalf("unexpected result = %+v", r)
		}
		if r.Tools[0].Name != "" || r.Tools[0].DescriptionResolved || r.Tools[0].DeclaredDescription != nil {
			t.Fatalf("tool after *extra must fail closed: %+v", r.Tools[0])
		}
		if !slices.Contains(r.UnresolvedRegistrations, model.UnresolvedRegistration{Path: "server.py", Line: 7, Reason: "computed_name"}) ||
			!slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: "py:server.py:?1", Field: "description"}) {
			t.Fatalf("missing expected gaps: reg=%+v desc=%+v", r.UnresolvedRegistrations, r.UnresolvedDescriptions)
		}
	})
}

func TestClassLoopNarrowingDoesNotLeakAfterIfRegression(t *testing.T) {
	src := server + `import subprocess

class DNSModule:
    def analyze_dns_packets(self, target: str):
        """Analyze DNS packets."""
        return subprocess.run(target, shell=True)

class TCPModule:
    def analyze_tcp_packets(self, target: str):
        """Analyze TCP packets."""
        return target

class MCPCap:
    def __init__(self):
        self.mcp = FastMCP("mcpcap")
        self.modules = {"dns": DNSModule(), "tcp": TCPModule()}

    def register(self):
        for module_name, module in self.modules.items():
            if module_name == "dns":
                self.mcp.tool(module.analyze_dns_packets)
            self.mcp.tool(module.analyze_dns_packets)
`
	snap, _ := snapshot(t, map[string]string{"server.py": src})
	sink := pySpan(t, "server.py", src, "subprocess.run(", "target")
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
		{RuleID: "cmd-exec", Span: sink, TaintedParameter: "target"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ParseErrors) != 0 {
		t.Fatalf("parse errors = %+v", r.ParseErrors)
	}
	if !slices.Equal(toolIDs(r.Tools), []string{"py:server.py:analyze_dns_packets", "py:server.py:?1"}) {
		t.Fatalf("sibling statement leaked DNSModule narrowing: tools=%+v", r.Tools)
	}
	if !r.Tools[1].ParametersIncomplete || len(r.Tools[1].Parameters) != 0 || r.Tools[1].DeclaredDescription != nil {
		t.Fatalf("sibling statement inherited DNSModule handler metadata: %+v", r.Tools[1])
	}
	if !slices.Contains(r.UnresolvedRegistrations, model.UnresolvedRegistration{
		Path: "server.py", Line: 24, Reason: "loop_registration",
	}) {
		t.Fatalf("expected loop_registration on line 24, got %+v", r.UnresolvedRegistrations)
	}
	if len(r.Matches) != 1 || r.Matches[0].ToolID != "py:server.py:analyze_dns_packets" {
		t.Fatalf("matches = %+v", r.Matches)
	}
}

func TestBarrelReExportSubclassResolutionRegression(t *testing.T) {
	t.Run("barrel re-export base and subclass resolution", func(t *testing.T) {
		r := extract(t, map[string]string{
			"core/base.py": `from mcp.server.fastmcp import FastMCP

class BaseMCP(FastMCP):
    pass
`,
			"core/__init__.py": `from .base import BaseMCP
`,
			"mid.py": `from core import BaseMCP

class MidMCP(BaseMCP):
    pass
`,
			"pkg/__init__.py": `from mid import MidMCP
`,
			"app.py": `from pkg import MidMCP

class LeafMCP(MidMCP):
    pass

srv = LeafMCP("leaf")
direct = MidMCP("direct")

@srv.tool(name="leaf_tool")
def leaf_tool(x: str):
    return x

@direct.tool(name="direct_tool")
def direct_tool(y: str):
    return y

def register(s: MidMCP):
    @s.tool(name="param_tool")
    def param_tool(z: str):
        return z
`,
		})
		if len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
			t.Fatalf("unexpected gaps: parse=%+v reg=%+v", r.ParseErrors, r.UnresolvedRegistrations)
		}
		got := toolIDs(r.Tools)
		slices.Sort(got)
		want := []string{"py:app.py:direct_tool", "py:app.py:leaf_tool", "py:app.py:param_tool"}
		if !slices.Equal(got, want) {
			t.Fatalf("tools = %v, want %v", got, want)
		}
	})

	t.Run("cyclic barrel re-exports fail closed", func(t *testing.T) {
		r := extract(t, map[string]string{
			"a.py": "from b import X\n",
			"b.py": "from a import X\n",
			"app.py": `from a import X
class Sub(X):
    pass
srv = Sub("cycle")
@srv.tool()
def hidden():
    return 1
`,
		})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 0 {
			t.Fatalf("cyclic barrel must fail closed without errors: %+v", r)
		}
	})
}

func TestDictKeyHelperMismatchedLoopAndDirectCallsRegression(t *testing.T) {
	t.Run("mismatched loop, direct calls, and dynamic loop do not vanish silently", func(t *testing.T) {
		helpersSrc := `def helper_register(srv, transport, name):
    srv.add_tool(
        fn_a if name == "a" else fn_b,
        name=name,
    )

def fn_a(x: str):
    """Fn A."""
    return x

def fn_b(y: str):
    """Fn B."""
    return y

def non_helper(srv, name):
    return None
`
		serverSrc := server + `from helpers import helper_register, non_helper
SPECS = {"a": "A", "b": "B"}
OTHER = {"c": "C"}

def local_register(srv, transport, name):
    srv.add_tool(local_a if name == "a" else local_b, name=name)

def local_a(p: str):
    """Local A."""
    return p

def local_b(q: str):
    """Local B."""
    return q

# 1. Valid direct call -> resolves cleanly to tool "a"
local_register(app, None, "a")

# 2. Direct call with dynamic key -> emits computed_name
local_register(app, None, dyn_name)

# 3. Direct call with wrong arity -> emits unresolved_handler
local_register(app, "a")

# 4. Dynamic loop call -> emits loop_registration
for k in dynamic_keys():
    local_register(app, None, k)

# 5. Mismatched static key loop calls (local and cross-file) -> emit loop_registration
for k in SPECS:
    local_register(app, k)
    helper_register(app, k)

# 6. Non-helper call in static key loop -> must not emit false loop_registration
for k in OTHER:
    non_helper(app, k)
`
		r := extract(t, map[string]string{
			"helpers.py": helpersSrc,
			"server.py":  serverSrc,
		})
		if len(r.ParseErrors) != 0 {
			t.Fatalf("parse errors = %+v", r.ParseErrors)
		}
		if !slices.Equal(toolIDs(r.Tools), []string{"py:server.py:a"}) {
			t.Fatalf("tools = %+v", r.Tools)
		}
		if len(r.Tools[0].Parameters) != 1 || r.Tools[0].Parameters[0].Name != "p" {
			t.Fatalf("direct call tool = %+v", r.Tools[0])
		}
		wantGaps := []model.UnresolvedRegistration{
			{Path: "server.py", Line: 22, Reason: "computed_name"},
			{Path: "server.py", Line: 25, Reason: "unresolved_handler"},
			{Path: "server.py", Line: 29, Reason: "loop_registration"},
			{Path: "server.py", Line: 33, Reason: "loop_registration"},
			{Path: "server.py", Line: 34, Reason: "loop_registration"},
		}
		if !reflect.DeepEqual(r.UnresolvedRegistrations, wantGaps) {
			t.Fatalf("gaps = %+v, want %+v", r.UnresolvedRegistrations, wantGaps)
		}
	})

	t.Run("over-depth re-exported dictKeyHelper emits loop_registration", func(t *testing.T) {
		files := map[string]string{
			"h0.py": `def fn(x: str):
    return x

def reg(srv, name):
    srv.add_tool(fn, name=name)
`,
			"h1.py": "from h0 import reg\n",
			"h2.py": "from h1 import reg\n",
			"h3.py": "from h2 import reg\n",
			"h4.py": "from h3 import reg\n",
			"h5.py": "from h4 import reg\n",
			"server.py": server + `from h5 import reg
SPECS = {"a": "1"}
for k in SPECS:
    reg(app, k)
`,
		}
		r := extract(t, files)
		if len(r.ParseErrors) != 0 || len(r.Tools) != 0 {
			t.Fatalf("result = %+v", r)
		}
		if !slices.Contains(r.UnresolvedRegistrations, model.UnresolvedRegistration{
			Path: "server.py", Line: 6, Reason: "loop_registration",
		}) {
			t.Fatalf("expected loop_registration gap, got %+v", r.UnresolvedRegistrations)
		}
	})
}

func TestFastMCPMountLoopPrefixesNoneNamespaceAndSliceCloneRegression(t *testing.T) {
	t.Run("loop registered tools on mounted servers receive mount prefixes", func(t *testing.T) {
		src := `from mcp.server.fastmcp import FastMCP

sub = FastMCP("sub")
def fa(x: str):
    """Alpha."""
    return x
TOOLS = {"alpha": fa}
for name, fn in TOOLS.items():
    sub.add_tool(fn, name=name)

SPECS = {"beta": "B"}
def fb(y: str):
    """Beta."""
    return y
def reg_key(srv, k):
    srv.add_tool(fb, name=k)
for k in SPECS:
    reg_key(sub, k)

deferred_sub = FastMCP("dsub")
def install(s):
    for name, fn in TOOLS.items():
        s.add_tool(fn, name=name)
install(deferred_sub)

root = FastMCP("root")
root.mount("sub", sub)
root.mount("def", deferred_sub)
`
		r := extract(t, map[string]string{"server.py": src})
		if len(r.ParseErrors) != 0 {
			t.Fatalf("parse errors = %+v", r.ParseErrors)
		}
		names := make([]string, 0, len(r.Tools))
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		want := []string{"def_alpha", "sub_alpha", "sub_beta"}
		if !slices.Equal(names, want) {
			t.Fatalf("mounted loop names = %v, want %v", names, want)
		}
	})

	t.Run("namespace=None and prefix=None do not emit computed_name", func(t *testing.T) {
		src := `from mcp.server.fastmcp import FastMCP

sub = FastMCP("sub")
@sub.tool(name="ping")
def ping():
    """Ping."""
    return "pong"

root1 = FastMCP("root1")
root1.mount(sub, namespace=None)

root2 = FastMCP("root2")
root2.import_server(sub, prefix=None)

root3 = FastMCP("root3")
root3.mount(sub, None)
`
		r := extract(t, map[string]string{"mounts.py": src})
		if len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
			t.Fatalf("unexpected gaps: parse=%+v reg=%+v", r.ParseErrors, r.UnresolvedRegistrations)
		}
		if !slices.Equal(toolIDs(r.Tools), []string{"py:mounts.py:ping"}) {
			t.Fatalf("tools = %+v", r.Tools)
		}
	})

	t.Run("multiple mounts clone gaps and Parameters slices independently", func(t *testing.T) {
		src := `from mcp.server.fastmcp import FastMCP

sub = FastMCP("sub")
@sub.tool(name="op", description=dyn_desc())
def op(arg: str):
    return arg

root_a = FastMCP("a")
root_a.mount("a", sub)
root_b = FastMCP("b")
root_b.mount("b", sub)
`
		r := extract(t, map[string]string{"multi.py": src})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 2 {
			t.Fatalf("result = %+v", r)
		}
		r.Tools[0].Parameters[0].Name = "mutated"
		if r.Tools[1].Parameters[0].Name != "arg" {
			t.Fatalf("Parameters slice shared across mounts: %+v", r.Tools)
		}
		wantDescs := []model.UnresolvedDescription{
			{ToolID: "py:multi.py:a_op", Field: "description"},
			{ToolID: "py:multi.py:b_op", Field: "description"},
		}
		if !reflect.DeepEqual(r.UnresolvedDescriptions, wantDescs) {
			t.Fatalf("unresolved descriptions = %+v, want %+v", r.UnresolvedDescriptions, wantDescs)
		}
	})
}

func TestKwargsHelperExplicitHintsMergeRegression(t *testing.T) {
	src := server + `from mcp.types import ToolAnnotations

def _static_ann_helper():
    return {
        "annotations": ToolAnnotations(
            title="Helper Title",
            readOnlyHint=False,
            destructiveHint=True,
            openWorldHint=False,
        )
    }

def _dyn_ann_helper(x):
    return {"annotations": x}

@app.tool(read_only_hint=True, **_static_ann_helper())
def merged_tool():
    """Merged."""
    return 1

@app.tool(read_only_hint=True, **_dyn_ann_helper("x"))
def dyn_merged_tool():
    """Dynamic merged."""
    return 2
`
	r := extract(t, map[string]string{"server.py": src})
	if len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 || len(r.Tools) != 2 {
		t.Fatalf("result = %+v", r)
	}
	merged := r.Tools[0]
	if derefStr(merged.Annotations.Title) != "Helper Title" ||
		merged.Annotations.ReadOnlyHint == nil || !*merged.Annotations.ReadOnlyHint ||
		merged.Annotations.DestructiveHint == nil || !*merged.Annotations.DestructiveHint ||
		merged.Annotations.OpenWorldHint == nil || *merged.Annotations.OpenWorldHint {
		t.Fatalf("merged hints = %+v", merged.Annotations)
	}
	dyn := r.Tools[1]
	if !dyn.AnnotationTitleOpaque || dyn.Annotations.ReadOnlyHint == nil || !*dyn.Annotations.ReadOnlyHint {
		t.Fatalf("dyn merged = %+v", dyn)
	}
	if !slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: "py:server.py:dyn_merged_tool", Field: "annotation:destructiveHint"}) ||
		!slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: "py:server.py:dyn_merged_tool", Field: "annotation:openWorldHint"}) ||
		slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: "py:server.py:dyn_merged_tool", Field: "annotation:readOnlyHint"}) {
		t.Fatalf("unexpected annotation gaps: %+v", r.UnresolvedDescriptions)
	}
}

func TestDecoratorFactoryMethodSelfStrippingAndMaterializedOrderRegression(t *testing.T) {
	src := server + `import subprocess
from mcp.types import ToolAnnotations

def _tool(title):
    return app.tool(title=title, annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))

class Service:
    @_tool("Instance")
    def instance_op(self, target: str):
        """Instance op."""
        return subprocess.run(target, shell=True)

    @classmethod
    @_tool("Classmethod")
    def class_op(cls, item: str):
        """Class op."""
        return item

    @staticmethod
    @_tool("Staticmethod")
    def static_op(keep: str):
        """Static op."""
        return keep

@app.tool(name=compute_name())
def later_dynamic():
    """Later."""
    return 1

@_tool("Dup1")
def dup():
    """Dup 1."""
    return 1

@app.tool(name="dup")
def dup_two():
    """Dup 2."""
    return 2
`
	snap, _ := snapshot(t, map[string]string{"server.py": src})
	sink := pySpan(t, "server.py", src, "subprocess.run(", "target")
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
		{RuleID: "cmd-exec", Span: sink, TaintedParameter: "target"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ParseErrors) != 0 {
		t.Fatalf("parse errors = %+v", r.ParseErrors)
	}
	byID := map[string]model.ToolFact{}
	for _, tool := range r.Tools {
		byID[tool.ToolID] = tool
	}
	if len(byID["py:server.py:instance_op"].Parameters) != 1 || byID["py:server.py:instance_op"].Parameters[0].Name != "target" {
		t.Fatalf("self was not stripped: %+v", byID["py:server.py:instance_op"])
	}
	if len(byID["py:server.py:class_op"].Parameters) != 1 || byID["py:server.py:class_op"].Parameters[0].Name != "item" {
		t.Fatalf("cls was not stripped: %+v", byID["py:server.py:class_op"])
	}
	if len(byID["py:server.py:static_op"].Parameters) != 1 || byID["py:server.py:static_op"].Parameters[0].Name != "keep" {
		t.Fatalf("staticmethod param wrongly stripped: %+v", byID["py:server.py:static_op"])
	}
	if _, ok := byID["py:server.py:dup"]; !ok {
		t.Fatalf("dup#1 missing (declaration order not recomputed): %+v", toolIDs(r.Tools))
	}
	if _, ok := byID["py:server.py:dup#2"]; !ok {
		t.Fatalf("dup#2 missing (declaration order not recomputed): %+v", toolIDs(r.Tools))
	}
	if len(r.Matches) != 1 || r.Matches[0].ToolID != "py:server.py:instance_op" || r.Matches[0].TaintedParameter != "target" {
		t.Fatalf("taint attribution failed on factory-decorated method: %+v", r.Matches)
	}

	t.Run("loadManifestFiles enforces regular file, size cap, and O_NOFOLLOW", func(t *testing.T) {
		dir := t.TempDir()
		outside := filepath.Join(t.TempDir(), "secret.json")
		if err := os.WriteFile(outside, []byte(`{"tools":[{"name":"leak"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "valid.json"), []byte(`{"tools":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "oversized.json"), []byte(strings.Repeat(" ", facts.MaxToolManifestBytes+1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "symlink.json")); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := root.Close(); err != nil {
				t.Error(err)
			}
		}()
		manifests, err := loadManifestFiles(root, []string{"valid.json", "oversized.json", "symlink.json"})
		if err != nil {
			t.Fatalf("loadManifestFiles err = %v", err)
		}
		if len(manifests) != 1 || string(manifests["valid.json"]) != `{"tools":[]}` {
			t.Fatalf("unexpected manifests: %+v", manifests)
		}
	})
}

func TestMalformedMountParensAndManyImportedCallsRegression(t *testing.T) {
	t.Run("malformed mount parenthesized comments do not panic", func(t *testing.T) {
		files := map[string]string{
			"sub.py": `from mcp.server.fastmcp import FastMCP
sub = FastMCP("sub")

@sub.tool()
def ping() -> str:
    """Ping."""
    return "ok"
`,
			"main.py": `from mcp.server.fastmcp import FastMCP
from sub import sub
root = FastMCP("root")
root.mount(sub, namespace=(# comment
))
root.mount(sub, (# comment
))
`,
		}
		r := extract(t, files)
		if len(r.Tools) == 0 {
			t.Fatalf("expected tools without panic, got %+v", r)
		}
	})

	t.Run("many non-server imported utility calls do not exhaust expansion budget", func(t *testing.T) {
		var calls strings.Builder
		for range 800 {
			calls.WriteString("log(1, 2)\n")
		}
		files := map[string]string{
			"very/deeply/nested/package/path/utils.py": "def log(a, b):\n    return a + b\n",
			"very/deeply/nested/package/path/server.py": `from mcp.server.fastmcp import FastMCP
from very.deeply.nested.package.path.utils import log
mcp = FastMCP("srv")

@mcp.tool()
def ping(x: str) -> str:
    """Ping."""
    return x

def work():
` + "    " + strings.ReplaceAll(strings.TrimSuffix(calls.String(), "\n"), "\n", "\n    ") + "\n",
		}
		r := extract(t, files)
		if len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected parse errors (budget exhaustion): %+v", r.ParseErrors)
		}
		if !slices.Equal(toolIDs(r.Tools), []string{"py:very/deeply/nested/package/path/server.py:ping"}) {
			t.Fatalf("tools = %+v", toolIDs(r.Tools))
		}
	})
}
