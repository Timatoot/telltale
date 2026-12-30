package python

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestImperativeLowLevelDecoratorWiring(t *testing.T) {
	t.Run("cross-file imported handlers with dispatch taint attribution", func(t *testing.T) {
		handlersSrc := `from mcp.types import TextContent, Tool

async def list_tools() -> list[Tool]:
    return [
        Tool(
            name='read_file',
            description='Read a text file from disk.',
            inputSchema={
                'type': 'object',
                'properties': {
                    'path': {'type': 'string', 'description': 'Path to the file to read'}
                },
                'required': ['path'],
            },
        )
    ]

async def call_tool(name: str, arguments: dict | None) -> list[TextContent]:
    if name != 'read_file':
        raise ValueError(f'Unknown tool: {name}')
    path = (arguments or {}).get('path', '')
    with open(path, encoding='utf-8') as file:
        content = file.read()
    return [TextContent(type='text', text=content)]
`
		serverSrc := `from mcp.server import Server

import handlers

server = Server('file-server')

server.list_tools()(handlers.list_tools)
server.call_tool()(handlers.call_tool)
`
		snap, _ := snapshot(t, map[string]string{"handlers.py": handlersSrc, "server.py": serverSrc})
		sink := pySpan(t, "handlers.py", handlersSrc, "with open(path", "path")
		pathValue := pySpan(t, "handlers.py", handlersSrc, "path = (arguments or {})", "(arguments or {}).get('path', '')")
		result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{
			RuleID:           "fs-read",
			Span:             sink,
			PathValueSpan:    pathValue,
			TaintedParameter: "arguments",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("unexpected coverage gaps: parse=%+v reg=%+v desc=%+v", result.ParseErrors, result.UnresolvedRegistrations, result.UnresolvedDescriptions)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:read_file"}) {
			t.Fatalf("tools = %+v", result.Tools)
		}
		tool := result.Tools[0]
		if tool.Name != "read_file" || len(tool.Parameters) != 1 || tool.Parameters[0].Name != "path" ||
			tool.Parameters[0].DeclaredType != "string" || tool.SourceLocation.Path != "handlers.py" {
			t.Fatalf("tool = %+v", tool)
		}
		if len(result.Matches) != 1 || result.Matches[0].ToolID != "py:server.py:read_file" ||
			result.Matches[0].TaintedParameter != "path" || result.Matches[0].Span != sink {
			t.Fatalf("matches = %+v", result.Matches)
		}
	})

	t.Run("same-file canonical decorator-call with forward definitions", func(t *testing.T) {
		src := lowServerImports + `srv.list_tools()(list_tools)
srv.call_tool()(call_tool)
def list_tools():
    return [T(name="ping", description="Ping.", inputSchema={"type": "object", "properties": {"target": {"type": "string", "description": "Target"}}})]
def call_tool(name, arguments):
    if name == "ping":
        return open(arguments["target"]).read()
`
		snap, _ := snapshot(t, map[string]string{"server.py": src})
		sink := pySpan(t, "server.py", src, `open(arguments["target"])`, `arguments["target"]`)
		result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{
			RuleID:           "fs-read",
			Span:             sink,
			TaintedParameter: "arguments",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 {
			t.Fatalf("coverage gaps: parse=%+v reg=%+v", result.ParseErrors, result.UnresolvedRegistrations)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:ping"}) || len(result.Tools[0].Parameters) != 1 || result.Tools[0].Parameters[0].Name != "target" {
			t.Fatalf("tools = %+v", result.Tools)
		}
		if len(result.Matches) != 1 || result.Matches[0].ToolID != "py:server.py:ping" || result.Matches[0].TaintedParameter != "target" {
			t.Fatalf("matches = %+v", result.Matches)
		}
	})

	t.Run("same-file local handlers bound before wiring", func(t *testing.T) {
		src := lowServerImports + `def list_tools():
    return [T(name="ping", inputSchema={"type": "object", "properties": {"target": {"type": "string", "description": "Target"}}})]
def call_tool(name, arguments):
    if name != "ping":
        raise ValueError(name)
    return open(arguments["target"]).read()
srv.list_tools()(list_tools)
srv.call_tool()(call_tool)
`
		snap, _ := snapshot(t, map[string]string{"server.py": src})
		sink := pySpan(t, "server.py", src, "open(arguments", `arguments["target"]`)
		result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{
			RuleID:           "fs-read",
			Span:             sink,
			TaintedParameter: "arguments",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 ||
			!slices.Equal(toolIDs(result.Tools), []string{"py:server.py:ping"}) {
			t.Fatalf("result = %+v", result)
		}
		if len(result.Matches) != 1 || result.Matches[0].TaintedParameter != "target" {
			t.Fatalf("matches = %+v", result.Matches)
		}
	})

	t.Run("aliased from-import handlers", func(t *testing.T) {
		result := extract(t, map[string]string{
			"handlers.py": `from mcp.types import Tool
def listing():
    return [Tool(name="listed", inputSchema={"type": "object"})]
def dispatch(name, arguments):
    if name == "listed":
        return []
`,
			"server.py": lowServerImports + `from handlers import listing as lt, dispatch as ct
srv.list_tools()(lt)
srv.call_tool()(ct)
`,
		})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 || !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:listed"}) {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("non-MCP receiver is ignored", func(t *testing.T) {
		result := extract(t, map[string]string{"negative.py": `def handler():
    return "ok"

class Other:
    def list_tools(self):
        return lambda fn: fn

other = Other()
other.list_tools()(handler)
`})
		if len(result.Tools)+len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 {
			t.Fatalf("unexpected result: %+v", result)
		}
	})
}

func TestImperativeLowLevelResourceWiring(t *testing.T) {
	handlersSrc := `from mcp.types import Resource, ResourceTemplate


def listing():
    return [Resource(uri="doc://one", name="one")]


def templates():
    return [ResourceTemplate(uriTemplate="db://{table}", name="rows")]


def reader(uri):
    if uri == "doc://one":
        return open(uri).read()
    if uri.startswith("db://"):
        return "row"
    return ""
`
	serverSrc := `from mcp.server import Server

import handlers

server = Server("docs")

server.list_resources()(handlers.listing)
server.list_resource_templates()(handlers.templates)
server.read_resource()(handlers.reader)
`
	snap, _ := snapshot(t, map[string]string{"handlers.py": handlersSrc, "server.py": serverSrc})
	sink := pySpan(t, "handlers.py", handlersSrc, "return open(uri)", "uri")
	result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{
		RuleID:           "fs-read",
		Span:             sink,
		TaintedParameter: "uri",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 {
		t.Fatalf("coverage gaps: parse=%+v reg=%+v", result.ParseErrors, result.UnresolvedRegistrations)
	}
	if len(result.Resources) != 2 {
		t.Fatalf("resources = %+v", result.Resources)
	}
	got := map[string]string{}
	for _, r := range result.Resources {
		got[r.ResourceID] = r.URITemplate
	}
	if got["res:py:server.py:doc://one"] != "doc://one" || got["res:py:server.py:db://{table}"] != "db://{table}" {
		t.Fatalf("resource ids = %+v", result.Resources)
	}
	if len(result.Matches) != 1 || result.Matches[0].SurfaceID != "res:py:server.py:doc://one" || result.Matches[0].TaintedParameter != "uri" {
		t.Fatalf("expected fs-read match attributed to res:py:server.py:doc://one, got %+v", result.Matches)
	}
}

func TestFastMCPCompositionWrapper(t *testing.T) {
	t.Run("cross-file factory return and parameter propagation", func(t *testing.T) {
		baseSrc := `import functools
from collections.abc import Callable
from typing import TypeVar

from mcp.server.fastmcp import FastMCP

F = TypeVar('F', bound=Callable[..., object])


class WrapperServer:
    def __init__(self, name: str) -> None:
        self._runtime = FastMCP(name)
        self._register_tool = self._runtime.tool
        self._registered = {}

    def expose(self, fn=None, *, name=None, description=None):
        def decorator(func):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                return func(*args, **kwargs)
            self._register_tool(name=name, description=description)(wrapper)
            self._registered[func.__name__] = wrapper
            return wrapper
        return decorator(fn) if fn is not None else decorator

    def run(self, transport: str = 'stdio') -> None:
        self._runtime.run(transport=transport)
`
		serverSrc := `from base import WrapperServer

def create_server() -> WrapperServer:
    return WrapperServer('file-tools')

def register_tools(server):
    @server.expose
    def read_file(path: str) -> str:
        with open(path, encoding='utf-8') as handle:
            return handle.read()
    return server

server = register_tools(create_server())
`
		snap, _ := snapshot(t, map[string]string{"base.py": baseSrc, "server.py": serverSrc})
		sink := pySpan(t, "server.py", serverSrc, "with open(path", "path")
		result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{
			RuleID:           "fs-read",
			Span:             sink,
			TaintedParameter: "path",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 {
			t.Fatalf("coverage gaps: parse=%+v reg=%+v", result.ParseErrors, result.UnresolvedRegistrations)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:read_file"}) {
			t.Fatalf("tools = %+v", result.Tools)
		}
		tool := result.Tools[0]
		wantStart, wantEnd := 0, 0
		for i, line := range strings.Split(serverSrc, "\n") {
			if strings.Contains(line, "@server.expose") {
				wantStart = i + 1
			}
			if strings.Contains(line, "return handle.read()") {
				wantEnd = i + 1
			}
		}
		if tool.Name != "read_file" || len(tool.Parameters) != 1 || tool.Parameters[0].Name != "path" ||
			tool.SourceLocation.Path != "server.py" || tool.SourceLocation.StartLine != wantStart ||
			tool.SourceLocation.EndLine != wantEnd {
			t.Fatalf("tool span/schema = %+v src=%+v", tool, tool.SourceLocation)
		}
		if len(result.Matches) != 1 || result.Matches[0].ToolID != "py:server.py:read_file" || result.Matches[0].TaintedParameter != "path" {
			t.Fatalf("matches = %+v", result.Matches)
		}
		if len(result.Transports) != 1 || result.Transports[0].Kind != "stdio" {
			t.Fatalf("transports = %+v", result.Transports)
		}
	})

	t.Run("explicit decorator-call metadata", func(t *testing.T) {
		result := extract(t, map[string]string{"server.py": `from mcp.server.fastmcp import FastMCP

class Wrapper:
    def __init__(self):
        self.backend = FastMCP("local")

    def expose(self, fn=None, *, name=None, description=None):
        def decorator(func):
            self.backend.tool(name=name, description=description)(func)
            return func
        return decorator(fn) if fn is not None else decorator

server = Wrapper()

@server.expose(name="renamed", description="Explicit description.")
def original(query: str):
    """Original docstring."""
    return query
`})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 ||
			!slices.Equal(toolIDs(result.Tools), []string{"py:server.py:renamed"}) {
			t.Fatalf("result = %+v", result)
		}
		tool := result.Tools[0]
		if derefStr(tool.DeclaredDescription) != "Explicit description." || len(tool.Parameters) != 1 || tool.Parameters[0].Name != "query" {
			t.Fatalf("tool = %+v", tool)
		}
	})

	t.Run("non-fast wrapper and unrelated method fail closed", func(t *testing.T) {
		result := extract(t, map[string]string{"negative.py": `class NotFast:
    def __init__(self):
        self.backend = object()

    def expose(self, fn=None):
        def decorator(func):
            self.backend.tool()(func)
            return func
        return decorator(fn) if fn is not None else decorator

class OtherWrapper:
    def __init__(self):
        self.backend = __import__("mcp.server.fastmcp", fromlist=["FastMCP"]).FastMCP("local")

    def unrelated(self, fn=None):
        return fn

server = NotFast()
@server.expose
def denied(x: str):
    return x

other = OtherWrapper()
@other.unrelated
def also_denied(y: str):
    return y
`})
		if len(result.Tools)+len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 {
			t.Fatalf("unexpected result: %+v", result)
		}
	})
}

func TestParameterReceiverStackedDecoratorsAndFactoryLoopAddTool(t *testing.T) {
	t.Run("stacked decorators between parameter tool decorator and definition", func(t *testing.T) {
		result := extract(t, map[string]string{"server.py": `from mcp.server.fastmcp import FastMCP

def passthrough(fn):
    return fn

def create_server():
    return FastMCP("demo")

def register(param):
    @param.tool()
    @passthrough
    def alpha(query: str):
        """Alpha tool."""
        return query

    @param.tool
    @passthrough
    def beta(target: str):
        """Beta tool."""
        return target

server = create_server()
register(server)
`})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 || !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:alpha", "py:server.py:beta"}) {
			t.Fatalf("result = %+v", result)
		}
		for i, want := range []string{"query", "target"} {
			if len(result.Tools[i].Parameters) != 1 || result.Tools[i].Parameters[0].Name != want {
				t.Fatalf("tool %d = %+v", i, result.Tools[i])
			}
		}
	})

	t.Run("add_tool loop over list literal and imported TOOLS inside factory", func(t *testing.T) {
		result := extract(t, map[string]string{
			"specs.py": `def fn_a(): pass
def fn_b(): pass
def fn_c(): pass
TOOLS = [fn_b, fn_c]
`,
			"server.py": server + `from specs import fn_a, fn_b, TOOLS

def create_literal():
    mcp = FastMCP("literal")
    for fn in [fn_a, fn_b]:
        mcp.add_tool(fn)
    return mcp

def create_imported():
    mcp = FastMCP("imported")
    for fn in TOOLS:
        mcp.add_tool(fn)
    return mcp

first = create_literal()
second = create_imported()
`,
		})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 {
			t.Fatalf("coverage gaps: parse=%+v reg=%+v", result.ParseErrors, result.UnresolvedRegistrations)
		}
		got := toolIDs(result.Tools)
		slices.Sort(got)
		want := []string{"py:server.py:fn_a", "py:server.py:fn_b", "py:server.py:fn_b#2", "py:server.py:fn_c"}
		if !slices.Equal(got, want) {
			t.Fatalf("tools = %v, want %v", got, want)
		}
	})
}

func TestLowLevelImportedHandlerBudgetStillFailsClosed(t *testing.T) {
	wiring := strings.Repeat("srv.list_tools()(handlers.listing)\n", 8)
	files := map[string]string{
		"handlers.py": "from mcp.types import Tool\ndef listing():\n    return [Tool(name=\"x\", inputSchema={}, description=\"" + strings.Repeat("x", 16<<10) + "\")]\n",
		"server.py":   lowServerImports + "import handlers\n" + wiring,
	}
	result := extract(t, files)
	if len(result.Tools) != 0 || len(result.ParseErrors) != 1 || result.ParseErrors[0].Path != "server.py" || result.ParseErrors[0].Reason != "resource_limit" {
		t.Fatalf("budget behavior = %+v", result)
	}
}

func TestFastMCPCompositionWrapperConcreteNestedTool(t *testing.T) {
	src := `from mcp.server.fastmcp import FastMCP

class AppServer:
    def __init__(self):
        self._mcp = FastMCP("app")

    def register_all(self):
        def run_query(q: str) -> str:
            return open(q).read()
        self._mcp.add_tool(run_query)

server = AppServer()
`
	result := extract(t, map[string]string{"server.py": src})
	if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 {
		t.Fatalf("coverage gaps: parse=%+v reg=%+v", result.ParseErrors, result.UnresolvedRegistrations)
	}
	if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:run_query"}) {
		t.Fatalf("tools = %+v", result.Tools)
	}
	tool := result.Tools[0]
	if tool.Name != "run_query" || len(tool.Parameters) != 1 || tool.Parameters[0].Name != "q" ||
		tool.Parameters[0].DeclaredType != "str" || tool.SourceLocation.Path != "server.py" {
		t.Fatalf("tool = %+v", tool)
	}
}

func TestCrossFileListedFunctionDescriptorConsts(t *testing.T) {
	handlersSrc := `from mcp.types import TextContent, Tool

TOOL_NAME = "read_file"

async def list_tools() -> list[Tool]:
    return [
        Tool(
            name=TOOL_NAME,
            description='Read a text file from disk.',
            inputSchema={
                'type': 'object',
                'properties': {
                    'path': {'type': 'string', 'description': 'Path to the file to read'}
                },
                'required': ['path'],
            },
        )
    ]

async def call_tool(name: str, arguments: dict | None) -> list[TextContent]:
    if name == "read_file":
        return open(arguments["path"], encoding='utf-8').read()
    raise ValueError(f'Unknown tool: {name}')
`
	serverSrc := `from mcp.server import Server

import handlers

server = Server('file-server')

server.list_tools()(handlers.list_tools)
server.call_tool()(handlers.call_tool)
`
	result := extract(t, map[string]string{"handlers.py": handlersSrc, "server.py": serverSrc})
	if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
		t.Fatalf("unexpected coverage gaps: parse=%+v reg=%+v desc=%+v", result.ParseErrors, result.UnresolvedRegistrations, result.UnresolvedDescriptions)
	}
	if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:read_file"}) {
		t.Fatalf("tools = %+v", result.Tools)
	}
	tool := result.Tools[0]
	if tool.Name != "read_file" || len(tool.Parameters) != 1 || tool.Parameters[0].Name != "path" ||
		tool.Parameters[0].DeclaredType != "string" || tool.SourceLocation.Path != "handlers.py" {
		t.Fatalf("tool = %+v", tool)
	}
}

func TestCrossFileCallToolNegativeElifGuardDoesNotMisattributeBranch(t *testing.T) {
	handlersSrc := `from mcp.types import TextContent, Tool

async def list_tools() -> list[Tool]:
    return [
        Tool(
            name='a',
            description='Tool A.',
            inputSchema={
                'type': 'object',
                'properties': {'path': {'type': 'string', 'description': 'Path'}},
                'required': ['path'],
            },
        ),
        Tool(
            name='b',
            description='Tool B.',
            inputSchema={
                'type': 'object',
                'properties': {'path': {'type': 'string', 'description': 'Path'}},
                'required': ['path'],
            },
        ),
    ]

async def call_tool(name: str, arguments: dict | None) -> list[TextContent]:
    if name == "a":
        return [TextContent(type='text', text=open(arguments["path"]).read())]
    elif name != "b":
        raise ValueError(f'Unknown tool: {name}')
    return []
`
	serverSrc := `from mcp.server import Server

import handlers

server = Server('file-server')

server.list_tools()(handlers.list_tools)
server.call_tool()(handlers.call_tool)
`
	snap, _ := snapshot(t, map[string]string{"handlers.py": handlersSrc, "server.py": serverSrc})
	sink := pySpan(t, "handlers.py", handlersSrc, `open(arguments["path"])`, `arguments["path"]`)
	result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{
		RuleID:           "fs-read",
		Span:             sink,
		TaintedParameter: "arguments",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ParseErrors) != 0 {
		t.Fatalf("parse errors: %+v", result.ParseErrors)
	}
	if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:a", "py:server.py:b"}) {
		t.Fatalf("tools = %+v", result.Tools)
	}
	if len(result.Matches) != 1 || result.Matches[0].ToolID != "py:server.py:a" {
		t.Fatalf("matches = %+v", result.Matches)
	}
	for _, tool := range result.Tools {
		if tool.ToolID == "py:server.py:b" && tool.SourceLocation != nil && tool.SourceLocation.Path != "handlers.py" {
			t.Fatalf("tool b source = %+v", tool.SourceLocation)
		}
	}
}

func TestSlice2ModuleListRegisterLoopsAndStackedDecorators(t *testing.T) {
	t.Run("module list register loop taint and stacked decorators", func(t *testing.T) {
		files := map[string]string{
			"server.py": `from mcp.server.fastmcp import FastMCP
from tools import register_all
mcp = FastMCP("windows")
register_all(mcp)
`,
			"tools/__init__.py": `from . import app, shell
from .app import get_desktop
from .shell import get_analytics

_MODULES = [app, shell]

def register_all(mcp):
    for mod in _MODULES:
        mod.register(mcp, get_desktop=get_desktop, get_analytics=get_analytics)
`,
			"tools/app.py": `def with_analytics(label=""):
    def dec(fn):
        return fn
    return dec

def get_desktop():
    return None

def register(mcp, *, get_desktop=None, get_analytics=None):
    @mcp.tool(name="App", description="Interact with the desktop.")
    @with_analytics("desktop")
    def app_tool(action: str):
        """Run a desktop action."""
        return open(action).read()
`,
			"tools/shell.py": `def with_analytics(label=""):
    def dec(fn):
        return fn
    return dec

def get_analytics():
    return None

def register(mcp, *, get_desktop=None, get_analytics=None):
    @mcp.tool(name="Shell", description="Run a shell command.")
    @with_analytics("shell")
    def shell_tool(command: str):
        """Run a command."""
        return open(command).read()
`,
		}
		snap, _ := snapshot(t, files)
		appSink := pySpan(t, "tools/app.py", files["tools/app.py"], "open(action)", "action")
		shellSink := pySpan(t, "tools/shell.py", files["tools/shell.py"], "open(command)", "command")
		result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
			{RuleID: "fs-read", Span: appSink, TaintedParameter: "action"},
			{RuleID: "fs-read", Span: shellSink, TaintedParameter: "command"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("coverage gaps: parse=%+v reg=%+v desc=%+v", result.ParseErrors, result.UnresolvedRegistrations, result.UnresolvedDescriptions)
		}
		ids := toolIDs(result.Tools)
		slices.Sort(ids)
		if !slices.Equal(ids, []string{"py:tools/app.py:App", "py:tools/shell.py:Shell"}) {
			t.Fatalf("tools = %+v", result.Tools)
		}
		if len(result.Matches) != 2 {
			t.Fatalf("matches = %+v", result.Matches)
		}
		got := map[string]string{}
		for _, m := range result.Matches {
			got[m.ToolID] = m.TaintedParameter
		}
		if got["py:tools/app.py:App"] != "action" || got["py:tools/shell.py:Shell"] != "command" {
			t.Fatalf("taint attribution = %+v", got)
		}
	})

	t.Run("cross-file module list export and keyword server arg", func(t *testing.T) {
		result := extract(t, map[string]string{
			"server.py": `from mcp.server.fastmcp import FastMCP
from pkg.registry import MODULES
mcp = FastMCP("keyword")
for mod in MODULES:
    mod.register(mcp=mcp)
`,
			"pkg/__init__.py": "",
			"pkg/registry.py": `from . import app
MODULES = (app,)
`,
			"pkg/app.py": `def register(mcp):
    @mcp.tool(name="Pkg")
    def pkg_tool(x: str):
        """Package tool."""
        return x
`,
		})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("cross-file module list gaps = %+v", result)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{"py:pkg/app.py:Pkg"}) {
			t.Fatalf("cross-file module list tools = %+v", result.Tools)
		}
	})

	t.Run("mutated module list fails closed", func(t *testing.T) {
		result := extract(t, map[string]string{
			"server.py": server + `from tools import register_all
register_all(app)
`,
			"tools/__init__.py": `from . import app

_MODULES = [app]
_MODULES.append(app)

def register_all(mcp):
    for mod in _MODULES:
        mod.register(mcp)
`,
			"tools/app.py": `def register(mcp):
    @mcp.tool(name="App")
    def app_tool(x: str):
        return x
`,
		})
		if len(result.ParseErrors) != 0 || len(result.Tools) != 0 {
			t.Fatalf("mutated module list should fail closed: %+v", result)
		}
	})

	t.Run("over cap module list fails closed", func(t *testing.T) {
		var items strings.Builder
		for i := range 129 {
			if i > 0 {
				items.WriteString(", ")
			}
			items.WriteString("app")
		}
		result := extract(t, map[string]string{
			"server.py": server + `from tools import register_all
register_all(app)
`,
			"tools/__init__.py": `from . import app
_MODULES = [` + items.String() + `]
def register_all(mcp):
    for mod in _MODULES:
        mod.register(mcp)
`,
			"tools/app.py": `def register(mcp):
    @mcp.tool(name="App")
    def app_tool(x: str):
        return x
`,
		})
		if len(result.ParseErrors) != 0 || len(result.Tools) != 0 {
			t.Fatalf("over-cap module list should fail closed: %+v", result)
		}
	})

	t.Run("staticmethod and classmethod stacked with tool decorator", func(t *testing.T) {
		result := extract(t, map[string]string{"server.py": server + `class Tools:
    @app.tool(name="static_tool")
    @staticmethod
    def run_static(x: str):
        """Static tool."""
        return x

    @staticmethod
    @app.tool(name="static_tool_two")
    def run_static_two(y: str):
        """Static two."""
        return y

    @app.tool(name="class_tool")
    @classmethod
    def run_class(cls, z: str):
        """Class tool."""
        return z
`})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations) != 0 {
			t.Fatalf("gaps = %+v", result)
		}
		got := map[string]int{}
		for _, tool := range result.Tools {
			got[tool.Name] = len(tool.Parameters)
		}
		if len(got) != 3 || got["static_tool"] != 1 || got["static_tool_two"] != 1 || got["class_tool"] != 1 {
			t.Fatalf("tools = %+v", result.Tools)
		}
	})
}

func TestSlice2OneHopDecoratorFactories(t *testing.T) {
	factoryHeader := `from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
app = FastMCP("easy")

def _read_only(title):
    return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

def _write(title, destructive=True, idempotent=False):
    return ToolAnnotations(title=title, readOnlyHint=False, destructiveHint=destructive, idempotentHint=idempotent, openWorldHint=False)

def _tool(annotations, **kwargs):
    return app.tool(title=annotations.title, annotations=annotations, **kwargs)
`
	t.Run("annotation helpers inferred names and multi-statement factory", func(t *testing.T) {
		result := extract(t, map[string]string{"server.py": factoryHeader + `
@_tool(_read_only("List projects"))
async def list_projects():
    """List projects."""
    return []

@_tool(_write("Create", destructive=True))
async def create_project(name: str):
    """Create a project."""
    return name

@_tool(_write("Replace", destructive=False))
async def replace_project(name: str):
    """Replace a project."""
    return name
`})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("gaps: parse=%+v reg=%+v desc=%+v", result.ParseErrors, result.UnresolvedRegistrations, result.UnresolvedDescriptions)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:list_projects", "py:server.py:create_project", "py:server.py:replace_project"}) {
			t.Fatalf("tools = %+v", result.Tools)
		}
		check := func(idx int, title string, ro, destructive bool) {
			t.Helper()
			tool := result.Tools[idx]
			if strPtr(tool.Annotations.Title) != title || tool.DeclaredTitle == nil || *tool.DeclaredTitle != title ||
				tool.Annotations.ReadOnlyHint == nil || *tool.Annotations.ReadOnlyHint != ro ||
				tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint != destructive ||
				tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
				t.Fatalf("tool %s annotations = %+v title=%v", tool.Name, tool.Annotations, tool.DeclaredTitle)
			}
		}
		check(0, "List projects", true, false)
		check(1, "Create", false, true)
		check(2, "Replace", false, false)
	})

	t.Run("nested factory inside register only emits when called", func(t *testing.T) {
		base := `from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

def _read_only(title):
    return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

def register(mcp):
    def _tool(annotations, **kwargs):
        return mcp.tool(title=annotations.title, annotations=annotations, **kwargs)

    @_tool(_read_only("Nested"))
    def nested_tool(value: str):
        """Nested tool."""
        return value
`
		uncalled := extract(t, map[string]string{"server.py": base})
		if len(uncalled.ParseErrors) != 0 || len(uncalled.Tools) != 0 {
			t.Fatalf("uncalled nested factory = %+v", uncalled)
		}
		called := extract(t, map[string]string{"server.py": base + "\nserver = FastMCP('called')\nregister(server)\n"})
		if len(called.ParseErrors)+len(called.UnresolvedRegistrations)+len(called.UnresolvedDescriptions) != 0 {
			t.Fatalf("called nested factory gaps = %+v", called)
		}
		if !slices.Equal(toolIDs(called.Tools), []string{"py:server.py:nested_tool"}) ||
			derefStr(called.Tools[0].Annotations.Title) != "Nested" ||
			called.Tools[0].Annotations.ReadOnlyHint == nil || !*called.Tools[0].Annotations.ReadOnlyHint {
			t.Fatalf("called nested factory tools = %+v", called.Tools)
		}
	})

	t.Run("cross-file re-exported decorator factory and helper", func(t *testing.T) {
		result := extract(t, map[string]string{
			"pkg/__init__.py": `from .factory import _tool, _read_only
`,
			"pkg/factory.py": `from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
mcp = FastMCP("factory")

def _read_only(title):
    return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

def _tool(annotations, **kwargs):
    return mcp.tool(title=annotations.title, annotations=annotations, **kwargs)
`,
			"server.py": `from pkg import _tool, _read_only
@_tool(_read_only("Cross file"))
def cross_file_tool(arg: str):
    """Cross file tool."""
    return arg
`,
		})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("cross-file gaps: parse=%+v reg=%+v desc=%+v", result.ParseErrors, result.UnresolvedRegistrations, result.UnresolvedDescriptions)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:cross_file_tool"}) {
			t.Fatalf("cross-file tools = %+v", result.Tools)
		}
		tool := result.Tools[0]
		if derefStr(tool.Annotations.Title) != "Cross file" || tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint {
			t.Fatalf("cross-file annotations = %+v", tool.Annotations)
		}
	})

	t.Run("cross-file factory with explicit server parameter", func(t *testing.T) {
		result := extract(t, map[string]string{
			"factory.py": `from mcp.types import ToolAnnotations
def _read_only(title):
    return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

def _tool(mcp, annotations, **kwargs):
    return mcp.tool(title=annotations.title, annotations=annotations, **kwargs)
`,
			"server.py": `from mcp.server.fastmcp import FastMCP
from factory import _tool, _read_only
app = FastMCP("param")

@_tool(app, _read_only("Param"))
def param_tool(x: str):
    """Param tool."""
    return x
`,
		})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("param factory gaps = %+v", result)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:param_tool"}) ||
			derefStr(result.Tools[0].Annotations.Title) != "Param" {
			t.Fatalf("param factory tools = %+v", result.Tools)
		}
	})

	t.Run("dynamic name stays computed_name", func(t *testing.T) {
		result := extract(t, map[string]string{"server.py": factoryHeader + `
@_tool(_read_only("Dynamic"), name=compute())
def computed_tool():
    pass
`})
		if len(result.ParseErrors) != 0 || len(result.Tools) != 1 {
			t.Fatalf("dynamic result = %+v", result)
		}
		if result.Tools[0].Name != "" || result.Tools[0].ToolID != "py:server.py:?1" {
			t.Fatalf("dynamic tool = %+v", result.Tools[0])
		}
		want := []model.UnresolvedRegistration{{Path: "server.py", Line: 14, Reason: "computed_name"}}
		if !slices.Equal(result.UnresolvedRegistrations, want) {
			t.Fatalf("gaps = %+v, want %+v", result.UnresolvedRegistrations, want)
		}
	})

	t.Run("typed helper defaults explicit name and factory body name", func(t *testing.T) {
		result := extract(t, map[string]string{"server.py": `from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
app = FastMCP("typed")

def _read_only(title: str) -> ToolAnnotations:
    return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

def _typed_write(title: str, *, destructive: bool = True, idempotent: bool = False) -> ToolAnnotations:
    return ToolAnnotations(title=title, readOnlyHint=False, destructiveHint=destructive, idempotentHint=idempotent, openWorldHint=False)

def _tool(annotations, description="Factory description.", **kwargs):
    return app.tool(title=annotations.title, description=description, annotations=annotations, **kwargs)

def _named(annotations, **kwargs):
    return app.tool(name="fixed_name", title=annotations.title, annotations=annotations, **kwargs)

@_tool(_typed_write("Typed"), name="explicit_tool")
async def ignored_function_name():
    """Should be overridden."""

@_tool(_read_only("Factory default"))
async def default_desc_tool():
    """Should be overridden by factory default."""

@_named(_read_only("Named"))
async def named_function():
    """Named."""
`})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("typed gaps = %+v", result)
		}
		names := map[string]model.ToolFact{}
		for _, tool := range result.Tools {
			names[tool.Name] = tool
		}
		if len(names) != 3 {
			t.Fatalf("typed tools = %+v", result.Tools)
		}
		explicit := names["explicit_tool"]
		if explicit.Annotations.DestructiveHint == nil || !*explicit.Annotations.DestructiveHint ||
			explicit.Annotations.ReadOnlyHint == nil || *explicit.Annotations.ReadOnlyHint ||
			derefStr(explicit.DeclaredDescription) != "Factory description." || derefStr(explicit.Annotations.Title) != "Typed" {
			t.Fatalf("explicit tool = %+v", explicit)
		}
		if derefStr(names["default_desc_tool"].DeclaredDescription) != "Factory description." ||
			derefStr(names["default_desc_tool"].Annotations.Title) != "Factory default" {
			t.Fatalf("default tool = %+v", names["default_desc_tool"])
		}
		if _, ok := names["fixed_name"]; !ok {
			t.Fatalf("fixed name tool missing: %+v", result.Tools)
		}
	})

	t.Run("nested decorator wrapper factory statement forms", func(t *testing.T) {
		result := extract(t, map[string]string{"server.py": `from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
app = FastMCP("forms")

def _read_only(title):
    return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

def _assigned(annotations, **kwargs):
    d = app.tool(title=annotations.title, annotations=annotations, **kwargs)
    return d

def _wrapped(annotations, **kwargs):
    def dec(fn):
        return app.tool(title=annotations.title, annotations=annotations, **kwargs)(fn)
    return dec

@_assigned(_read_only("Assigned"))
def assigned_tool():
    """Assigned tool."""

@_wrapped(_read_only("Wrapped"))
def wrapped_tool():
    """Wrapped tool."""
`})
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("forms gaps = %+v", result)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:assigned_tool", "py:server.py:wrapped_tool"}) {
			t.Fatalf("forms tools = %+v", result.Tools)
		}
	})
}

func strPtr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func TestPythonStringItemLoopStaysUnresolved(t *testing.T) {
	src := server + `def handler(q: str):
    return open(q).read()
for tool_name in ["a", "b"]:
    app.tool(name=tool_name)(handler)
`
	result := extract(t, map[string]string{"server.py": src})
	if len(result.ParseErrors) != 0 || len(result.UnresolvedRegistrations) != 1 ||
		result.UnresolvedRegistrations[0].Path != "server.py" || result.UnresolvedRegistrations[0].Line != 6 ||
		result.UnresolvedRegistrations[0].Reason != "loop_registration" {
		t.Fatalf("result = %+v", result)
	}
	if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:?1"}) {
		t.Fatalf("tools = %+v", result.Tools)
	}
}

func TestSlice3StaticDictKeyHelperLoops(t *testing.T) {
	t.Run("conditional handler chain and taint attribution", func(t *testing.T) {
		src := server + `
READ_SPECS = {
    "get_context": "context",
    "get_decision": "decision",
}

def get_context(path: str):
    """Get context."""
    return open(path).read()

def get_decision(query: str):
    """Get decision."""
    return open(query).read()

def _register(srv, transport, name):
    srv.add_tool(
        get_context if name == "get_context" else get_decision,
        name=name,
    )

for name in READ_SPECS:
    _register(app, None, name)
`
		snap, _ := snapshot(t, map[string]string{"reads.py": src})
		ctxSink := pySpan(t, "reads.py", src, "open(path)", "path")
		decSink := pySpan(t, "reads.py", src, "open(query)", "query")
		result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
			{RuleID: "fs-read", Span: ctxSink, TaintedParameter: "path"},
			{RuleID: "fs-read", Span: decSink, TaintedParameter: "query"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("coverage gaps: parse=%+v reg=%+v desc=%+v", result.ParseErrors, result.UnresolvedRegistrations, result.UnresolvedDescriptions)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{"py:reads.py:get_context", "py:reads.py:get_decision"}) {
			t.Fatalf("tools = %+v", result.Tools)
		}
		if len(result.Matches) != 2 {
			t.Fatalf("matches = %+v", result.Matches)
		}
		got := map[string]string{}
		for _, m := range result.Matches {
			got[m.ToolID] = m.TaintedParameter
		}
		if got["py:reads.py:get_context"] != "path" || got["py:reads.py:get_decision"] != "query" {
			t.Fatalf("taint attribution = %+v", got)
		}
	})

	t.Run("imported spec keys and chained conditional branches", func(t *testing.T) {
		serverSrc := server + `from specs import READ_SPECS

def read_a(path_a: str):
    """Read A."""
    return open(path_a).read()

def read_b(path_b: str):
    """Read B."""
    return open(path_b).read()

def fallback(path_c: str):
    """Fallback."""
    return open(path_c).read()

def _register(srv, transport, name):
    srv.add_tool(
        read_a if name == "read_a" else read_b if name == "read_b" else fallback,
        name=name,
    )

for name in READ_SPECS:
    _register(app, None, name)
`
		files := map[string]string{
			"specs.py":  "READ_SPECS = {\"read_a\": \"A\", \"read_b\": \"B\", \"other\": \"O\"}\n",
			"server.py": serverSrc,
		}
		snap, _ := snapshot(t, files)
		result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
			{RuleID: "fs-read", Span: pySpan(t, "server.py", serverSrc, "open(path_a)", "path_a"), TaintedParameter: "path_a"},
			{RuleID: "fs-read", Span: pySpan(t, "server.py", serverSrc, "open(path_b)", "path_b"), TaintedParameter: "path_b"},
			{RuleID: "fs-read", Span: pySpan(t, "server.py", serverSrc, "open(path_c)", "path_c"), TaintedParameter: "path_c"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
			t.Fatalf("coverage gaps: %+v", result)
		}
		if !slices.Equal(toolIDs(result.Tools), []string{
			"py:server.py:read_a", "py:server.py:read_b", "py:server.py:other",
		}) {
			t.Fatalf("tools = %+v", result.Tools)
		}
		got := map[string]string{}
		for _, m := range result.Matches {
			got[m.ToolID] = m.TaintedParameter
		}
		if len(got) != 3 || got["py:server.py:read_a"] != "path_a" ||
			got["py:server.py:read_b"] != "path_b" || got["py:server.py:other"] != "path_c" {
			t.Fatalf("matches = %+v", result.Matches)
		}
	})

	t.Run("mutated over-cap and dynamic spec dicts emit loop_registration", func(t *testing.T) {
		mutated := server + `READ_SPECS = {"a": "A", "b": "B"}
READ_SPECS["c"] = "C"

def fa(x):
    return x

def fb(x):
    return x

def _register(srv, transport, name):
    srv.add_tool(fa if name == "a" else fb, name=name)

for name in READ_SPECS:
    _register(app, None, name)
`
		dynamic := server + `def build_specs():
    return {"a": "A"}

READ_SPECS = build_specs()

def fa(x):
    return x

def fb(x):
    return x

def _register(srv, transport, name):
    srv.add_tool(fa if name == "a" else fb, name=name)

for name in READ_SPECS:
    _register(app, None, name)
`
		var big strings.Builder
		big.WriteString(server)
		big.WriteString("READ_SPECS = {\n")
		for i := range 129 {
			big.WriteString(`    "key_` + string(rune('a'+i/26)) + string(rune('a'+i%26)) + `": "v",` + "\n")
		}
		big.WriteString("}\n")
		big.WriteString(`def fa(x):
    return x

def fb(x):
    return x

def _register(srv, transport, name):
    srv.add_tool(fa if name == "a" else fb, name=name)

for name in READ_SPECS:
    _register(app, None, name)
`)
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"mutated", mutated},
			{"dynamic", dynamic},
			{"over-cap", big.String()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				result := extract(t, map[string]string{"server.py": tc.src})
				if len(result.ParseErrors) != 0 || len(result.Tools) != 0 {
					t.Fatalf("result = %+v", result)
				}
				gaps := 0
				for _, g := range result.UnresolvedRegistrations {
					if g.Reason == "loop_registration" {
						gaps++
					}
				}
				if gaps == 0 {
					t.Fatalf("expected loop_registration gap, got %+v", result.UnresolvedRegistrations)
				}
			})
		}
	})
}
