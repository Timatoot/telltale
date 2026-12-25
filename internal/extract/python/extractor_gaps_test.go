package python

import (
	"slices"
	"strings"
	"testing"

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
