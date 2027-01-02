package python

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func snapshot(t *testing.T, files map[string]string) (*ingest.Snapshot, string) {
	t.Helper()
	repo := t.TempDir()
	for path, data := range files {
		dest := filepath.Join(repo, path)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	return snap, repo
}

const server = "from mcp.server.fastmcp import FastMCP\napp = FastMCP('local')\n"

func extract(t *testing.T, files map[string]string) Result {
	t.Helper()
	snap, _ := snapshot(t, files)
	result, err := Extract(t.Context(), snap)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestImportedListedToolDispatch(t *testing.T) {
	snap, _ := snapshot(t, map[string]string{
		"pkg/server.py": lowServerImports + `from .tools import exported as read_tool
from .tools import descriptors as impl
from .helper import load
@srv.list_tools()
def listing():
    return [read_tool, T(name="read", inputSchema={}), impl.other_tool]
@srv.call_tool()
def dispatch(name, args):
    if name == "read":
        return load(args["path"])
    elif name == "other":
        return load("fixed")
`,
		"pkg/tools/__init__.py": "from .descriptors import read_tool as exported\n",
		"pkg/tools/descriptors.py": `import mcp.types as types
read_tool = types.Tool(name="read", description="Read note", inputSchema={"properties": {"path": {"type": "string"}}})
other_tool = types.Tool(name="other", inputSchema={})
`,
		"pkg/helper.py": "def load(p):\n    return open(p)\n",
	})
	sink := model.Location{Path: "pkg/helper.py", StartLine: 2, EndLine: 2, StartColumn: 17, EndColumn: 18}
	result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{RuleID: "fs-read", Span: sink, TaintedParameter: "p"}})
	ids := []string{"py:pkg/server.py:read", "py:pkg/server.py:read#2", "py:pkg/server.py:other"}
	if err != nil || !slices.Equal(toolIDs(result.Tools), ids) ||
		len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
		t.Fatalf("extraction = %+v, error = %v", result, err)
	}
	first := result.Tools[0]
	if first.SourceLocation.Path != "pkg/server.py" || first.SourceLocation.StartLine != 13 ||
		first.DeclarationLocation == nil || first.DeclarationLocation.StartLine != 9 ||
		derefStr(first.DeclaredDescription) != "Read note" || len(first.Parameters) != 1 || first.Parameters[0].Name != "path" {
		t.Fatalf("first tool = %+v", first)
	}
	if len(result.Matches) != 1 {
		t.Fatalf("matches = %+v", result.Matches)
	}
	m := result.Matches[0]
	if m.ToolID != ids[0] || m.TaintedParameter != "path" || m.Span != sink || m.HandlerSpan != *first.SourceLocation ||
		!slices.Equal(m.CallChain, []string{"dispatch(path)", "pkg/helper.py:load(p)", "open"}) {
		t.Fatalf("match = %+v", m)
	}
}

func TestListedToolImportLimits(t *testing.T) {
	result := extract(t, map[string]string{
		"pkg/server.py": lowServerImports + `from .a import tool as within
from .extra import tool as beyond
from .cycle import tool as cyclic
from .impl import fn, changed
from .bad import tool as rebound
@srv.list_tools()
def listing():
    return [within, beyond, cyclic, fn, changed, rebound]
@srv.call_tool()
def dispatch(name, args):
    if name == "known": return []
`,
		"pkg/extra.py": "from .a import tool\n",
		"pkg/a.py":     "from .b import tool\n",
		"pkg/b.py":     "from .c import tool\n",
		"pkg/c.py":     "from .d import tool\n",
		"pkg/d.py":     "from .impl import tool\n",
		"pkg/cycle.py": "from .other import tool\n",
		"pkg/other.py": "from .cycle import tool\n",
		"pkg/bad.py":   "from .impl import fn as tool\nfrom .impl import tool\n",
		"pkg/impl.py": `from mcp.types import Tool
tool = Tool(name="known", inputSchema={})
def fn(): pass
changed = Tool(name="first", inputSchema={})
changed = Tool(name="second", inputSchema={})
`,
	})
	if !slices.Equal(toolIDs(result.Tools), []string{"py:pkg/server.py:known"}) || len(result.ParseErrors) != 0 ||
		len(result.UnresolvedRegistrations) != 5 {
		t.Fatalf("extraction = %+v", result)
	}
	want := model.UnresolvedRegistration{Path: "pkg/server.py", Line: 11, Reason: "dynamic_listing"}
	for _, gap := range result.UnresolvedRegistrations {
		if gap != want {
			t.Errorf("gap = %+v, want %+v", gap, want)
		}
	}
}

func TestImportedListedToolExpansionBudget(t *testing.T) {
	result := extract(t, map[string]string{
		"server.py": lowServerImports + "from descriptors import tool\n@srv.list_tools()\ndef listing(): return [" +
			strings.Repeat("tool,", 20) + "]\n",
		"descriptors.py": `from mcp.types import Tool
tool = Tool(name="large", inputSchema={}, description="` + strings.Repeat("x", 8192) + `")`,
	})
	want := []model.ParseError{{Path: "server.py", Engine: "tree-sitter", Reason: "resource_limit"}}
	if len(result.Tools)+len(result.UnresolvedRegistrations) != 0 || !slices.Equal(result.ParseErrors, want) {
		t.Fatalf("extraction = %+v", result)
	}
}

func TestImportedListedToolGaps(t *testing.T) {
	result := extract(t, map[string]string{
		"server.py": lowServerImports + `from descriptors import computed, named
@srv.list_tools()
def listing(): return [computed, named]
for _ in servers:
    @srv.list_tools()
    def loop_listing(): return [named]
`,
		"descriptors.py": `from mcp.types import Tool
computed = Tool(name=get_name(), description=get_description(), inputSchema=get_schema())
named = Tool(name="name", inputSchema={})
`,
	})
	want := []model.UnresolvedRegistration{
		{Path: "server.py", Line: 6, Reason: "computed_name"},
		{Path: "server.py", Line: 6, Reason: "unresolved_input_schema"},
		{Path: "server.py", Line: 6, Reason: "unresolved_dispatch"},
		{Path: "server.py", Line: 9, Reason: "loop_registration"},
	}
	if !slices.Equal(toolIDs(result.Tools), []string{"py:server.py:?1", "py:server.py:name", "py:server.py:?2"}) ||
		len(result.ParseErrors) != 0 || !slices.Equal(result.UnresolvedRegistrations, want) ||
		!slices.Equal(result.UnresolvedDescriptions, []model.UnresolvedDescription{{ToolID: "py:server.py:?1", Field: "description"}}) {
		t.Fatalf("extraction = %+v", result)
	}
}

func TestDecoratorsAndSourceLocations(t *testing.T) {
	for _, tc := range []struct{ importLine, constructor string }{
		{"from mcp.server.fastmcp import FastMCP", "FastMCP"},
		{"from mcp.server.fastmcp import FastMCP as FM", "FM"},
		{"from mcp.server import MCPServer", "MCPServer"},
		{"from mcp.server import MCPServer as Server", "Server"},
		{"import fastmcp as fm", "fm.FastMCP"},
	} {
		t.Run(tc.constructor, func(t *testing.T) {
			source := tc.importLine + "\napp = " + tc.constructor + `("local")
from typing import Annotated
from pydantic import Field

@app.tool(name="search")
async def lookup(query: Annotated[str, Field(description="Search terms")], /,
                 *, limit: Annotated[int, "Result count"] = 1):
    # A comment may precede the docstring.
    """Look up a café.
    Return matches."""
    return query
`
			result := extract(t, map[string]string{"pkg/tools.py": source})
			if len(result.Tools) != 1 || len(result.ParseErrors)+len(result.UnresolvedDescriptions) != 0 {
				t.Fatalf("%+v", result)
			}
			tool := result.Tools[0]
			loc := model.Location{Path: "pkg/tools.py", StartLine: 6, StartColumn: 1, EndLine: 12, EndColumn: 17}
			if tool.ToolID != "py:pkg/tools.py:search" || tool.Name != "search" ||
				tool.SourceLocation == nil || *tool.SourceLocation != loc ||
				!tool.DescriptionResolved || tool.DeclaredDescription == nil ||
				*tool.DeclaredDescription != "Look up a café.\n    Return matches." {
				t.Fatalf("tool = %+v, location = %+v", tool, tool.SourceLocation)
			}
			q, count := "Search terms", "Result count"
			params := []model.Parameter{
				{Name: "query", DeclaredType: "str", Description: &q, DescriptionResolved: true},
				{Name: "limit", DeclaredType: "int", Description: &count, DescriptionResolved: true},
			}
			if !reflect.DeepEqual(tool.Parameters, params) {
				t.Fatalf("parameters = %+v", tool.Parameters)
			}
		})
	}
}

func TestSnapshotOnlyAndLiteralOverride(t *testing.T) {
	src := server + `@app.tool(description="explicit\n\u200b\xE9")
def original():
    """fallback"""
`
	snap, repo := snapshot(t, map[string]string{"server.py": src})
	if err := os.WriteFile(filepath.Join(repo, "server.py"), []byte("raise Exception()"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Extract(t.Context(), snap)
	if err != nil || len(result.Tools) != 1 {
		t.Fatalf("extract = %+v, %v", result, err)
	}
	tool := result.Tools[0]
	if tool.Name != "original" || !tool.DescriptionResolved || tool.DeclaredDescription == nil || *tool.DeclaredDescription != "explicit\n\u200bé" {
		t.Fatalf("tool = %+v", tool)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Extract(ctx, snap); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled extraction = %v", err)
	}
}

func TestUnrelatedDecorators(t *testing.T) {
	result := extract(t, map[string]string{"negative.py": server + `
from unrelated import FastMCP as Other
other = Other()
@other.tool()
def foreign(): pass

def local(app):
    @app.tool()
    def shadowed(): pass

def factory():
    inner = FastMCP()
@inner.tool()
def outside(): pass

app = object()
@app.tool()
def rebound(): pass
`})
	if len(result.Tools)+len(result.ParseErrors) != 0 {
		t.Fatalf("unexpected result %+v", result)
	}
}

func TestDynamicDescriptions(t *testing.T) {
	for _, expr := range []string{`f"hello"`, `f"hello {who}"`, "MESSAGE", `"a" + "b"`, `"a" "b"`} {
		t.Run(expr, func(t *testing.T) {
			src := server + "from typing import Annotated\nfrom pydantic import Field\n" +
				"@app.tool(description=" + expr + ")\ndef find(term: Annotated[str, Field(description=" + expr + ")]):\n    \"fallback\"\n"
			result := extract(t, map[string]string{"a.py": src})
			if len(result.Tools) != 1 || len(result.Tools[0].Parameters) != 1 {
				t.Fatalf("%+v", result)
			}
			tool := result.Tools[0]
			param := tool.Parameters[0]
			gaps := []model.UnresolvedDescription{{ToolID: "py:a.py:find", Field: "description"}, {ToolID: "py:a.py:find", Field: "param:term.description"}}
			if tool.DeclaredDescription != nil || tool.DescriptionResolved || param.Description != nil ||
				param.DescriptionResolved || !reflect.DeepEqual(result.UnresolvedDescriptions, gaps) {
				t.Fatalf("tool = %+v, gaps = %+v", tool, result.UnresolvedDescriptions)
			}
		})
	}
}

func TestAnnotations(t *testing.T) {
	yes, no := true, false
	all := model.Annotations{ReadOnlyHint: &yes, DestructiveHint: &no, OpenWorldHint: &no}
	allKeys := []string{"readOnlyHint", "destructiveHint", "openWorldHint"}
	for _, tc := range []struct {
		name, args string
		want       model.Annotations
		unknown    []string
	}{
		{"missing", "", model.Annotations{}, nil},
		{"direct", "readOnlyHint=True, destructiveHint=False, openWorldHint=False", all, nil},
		{"constructor", "annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)", all, nil},
		{"annotations none", "annotations=None", model.Annotations{}, nil},
		{"hint none", "annotations=ToolAnnotations(readOnlyHint=None, destructiveHint=False)", model.Annotations{DestructiveHint: &no}, nil},
		{"variable", "annotations=hints", model.Annotations{}, allKeys},
		{"dict", "annotations={'readOnlyHint':True}", model.Annotations{}, allKeys},
		{"imported", "annotations=IMPORTED", model.Annotations{}, allKeys},
		{"splat", "description='Known', **options", model.Annotations{}, allKeys},
		{"constructor splat", "annotations=ToolAnnotations(**options)", model.Annotations{}, allKeys},
		{"mixed", "annotations=ToolAnnotations(readOnlyHint=IMPORTED, destructiveHint=False)", model.Annotations{DestructiveHint: &no}, []string{"readOnlyHint"}},
		{"nonboolean", "readOnlyHint=1", model.Annotations{}, []string{"readOnlyHint"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := server + "from mcp.types import ToolAnnotations\nfrom config import IMPORTED\n@app.tool(" + tc.args + ")\ndef tool(): pass\n"
			result := extract(t, map[string]string{"a.py": src})
			if len(result.Tools) != 1 || !reflect.DeepEqual(result.Tools[0].Annotations, tc.want) {
				t.Fatalf("%+v", result)
			}
			if len(result.UnresolvedDescriptions) != len(tc.unknown) {
				t.Fatalf("coverage = %+v", result.UnresolvedDescriptions)
			}
			for i, key := range tc.unknown {
				toolID := "py:a.py:tool"
				if tc.name == "splat" {
					toolID = "py:a.py:?1"
				}
				want := model.UnresolvedDescription{ToolID: toolID, Field: "annotation:" + key}
				if got := result.UnresolvedDescriptions[i]; got != want {
					t.Fatalf("coverage record = %+v, want %+v", got, want)
				}
			}
		})
	}
}

func TestUnpackedDescription(t *testing.T) {
	result := extract(t, map[string]string{"tools.py": server + `@app.tool(**options)
def search():
    """Default description."""
`})
	if len(result.Tools) != 1 || result.Tools[0].ToolID != "py:tools.py:?1" || result.Tools[0].Name != "" ||
		result.Tools[0].DeclaredDescription != nil || result.Tools[0].DescriptionResolved {
		t.Fatalf("unpacked description: %+v", result)
	}
	wantRegs := []model.UnresolvedRegistration{{Path: "tools.py", Line: 3, Reason: "computed_name"}}
	if !reflect.DeepEqual(result.UnresolvedRegistrations, wantRegs) {
		t.Fatalf("unpacked registration gaps = %+v, want %+v", result.UnresolvedRegistrations, wantRegs)
	}
	var want []model.UnresolvedDescription
	for _, field := range []string{"description", "annotation:readOnlyHint", "annotation:destructiveHint", "annotation:openWorldHint"} {
		want = append(want, model.UnresolvedDescription{ToolID: "py:tools.py:?1", Field: field})
	}
	if !reflect.DeepEqual(result.UnresolvedDescriptions, want) {
		t.Fatalf("unpacked keyword gaps = %+v, want %+v", result.UnresolvedDescriptions, want)
	}
}

func TestBareToolDecoratorAndParenthesizedStatements(t *testing.T) {
	result := extract(t, map[string]string{"bare.py": server + `
@app.tool
def bare(path: str):
    """Read a file."""
    return path

@app.tool()
def expr_first(x: int):
    (x + 1)
    return x

@app.tool()
def concat_paren():
    ("a" "b")
`})
	if len(result.ParseErrors) != 0 || len(result.UnresolvedRegistrations) != 0 || len(result.Tools) != 3 {
		t.Fatalf("unexpected extraction: %+v", result)
	}
	bare := result.Tools[0]
	if bare.ToolID != "py:bare.py:bare" || bare.Name != "bare" || !bare.DescriptionResolved ||
		bare.DeclaredDescription == nil || *bare.DeclaredDescription != "Read a file." ||
		len(bare.Parameters) != 1 || bare.Parameters[0].Name != "path" || bare.Parameters[0].DeclaredType != "str" {
		t.Fatalf("bare tool = %+v", bare)
	}
	expr := result.Tools[1]
	if expr.ToolID != "py:bare.py:expr_first" || !expr.DescriptionResolved || expr.DeclaredDescription != nil {
		t.Fatalf("expr_first = %+v", expr)
	}
	concat := result.Tools[2]
	if concat.ToolID != "py:bare.py:concat_paren" || concat.DescriptionResolved || concat.DeclaredDescription != nil {
		t.Fatalf("concat_paren = %+v", concat)
	}
	wantGaps := []model.UnresolvedDescription{{ToolID: "py:bare.py:concat_paren", Field: "description"}}
	if !reflect.DeepEqual(result.UnresolvedDescriptions, wantGaps) {
		t.Fatalf("gaps = %+v, want %+v", result.UnresolvedDescriptions, wantGaps)
	}
}

func TestHostileInputs(t *testing.T) {
	result := extract(t, map[string]string{
		"deep.py":    server + "@app.tool()\ndef early(): pass\nx = " + strings.Repeat("(", 10_000) + "1" + strings.Repeat(")", 10_000) + "\n",
		"invalid.py": "# \xff\n",
		"nul.py":     "# \x00\n",
		"syntax.py":  "def missing(:\n",
		"valid.py":   "\ufeff" + strings.ReplaceAll(server+"@app.tool()\ndef healthy(): pass\n", "\n", "\r\n"),
		"wide.py":    "#" + strings.Repeat("x", (1<<20)-1),
	})
	expected := []model.ParseError{
		{Path: "deep.py", Engine: "tree-sitter", Reason: "depth_exceeded"},
		{Path: "invalid.py", Engine: "tree-sitter", Reason: "invalid_utf8"},
		{Path: "nul.py", Engine: "tree-sitter", Reason: "nul_byte"},
		{Path: "syntax.py", Engine: "tree-sitter", Reason: "syntax_error"},
	}
	if !reflect.DeepEqual(result.ParseErrors, expected) || len(result.Tools) != 1 || result.Tools[0].ToolID != "py:valid.py:healthy" {
		t.Fatalf("%+v", result)
	}
	loc := result.Tools[0].SourceLocation
	if loc == nil || loc.StartLine != 3 || loc.StartColumn != 1 || loc.EndLine != 4 || loc.EndColumn != 20 {
		t.Fatalf("BOM/CRLF location = %+v", loc)
	}
}

func TestRepeatedDeclarationBudget(t *testing.T) {
	result := extract(t, map[string]string{
		"stacked.py": server + strings.Repeat("@app.tool()\n", 32) +
			"def hello():\n    \"" + strings.Repeat("x", 16<<10) + "\"\n",
		"imports.py": "from " + strings.Repeat("x", 16<<10) +
			" import a,b,c,d,e,f,g,h,i,j\n",
	})
	if len(result.Tools) != 0 || len(result.ParseErrors) != 2 {
		t.Fatalf("unexpected partial inventory or coverage: %+v", result)
	}
	for _, gap := range result.ParseErrors {
		if gap.Reason != "resource_limit" || gap.Engine != "tree-sitter" {
			t.Fatalf("unexpected gap: %+v", gap)
		}
	}
}

func TestAnnotatedMetadataAndTitleVariants(t *testing.T) {
	result := extract(t, map[string]string{
		"a.py": server + `from typing import Annotated
from pydantic import Field
from mcp.server import Server
from mcp.types import Tool, ToolAnnotations

class MyMarker:
    pass

@app.tool(title="Direct title")
def multi_meta(
    a: Annotated[str, MyMarker, Field(description="From field")],
    b: Annotated[str, 10, "From string"],
    c: Annotated[str, Field(**opts)],
):
    return a + b + c

@app.tool(annotations=ToolAnnotations(title="Safe", **extra))
def splat_title():
    pass

@app.tool(title="Literal title", annotations=opaque_var)
def opaque_ann_title():
    pass

@app.tool(title="Literal with splat", **opts)
def literal_splat_title():
    pass

@app.tool(**opts)
def all_splat_title():
    pass

low = Server("low")
@low.list_tools()
async def listing():
    return [Tool(name="both", title="Top", annotations=ToolAnnotations(title="Ann"), inputSchema={})]
`,
	})
	if len(result.ParseErrors) != 0 || len(result.Tools) != 6 {
		t.Fatalf("extract = %+v", result)
	}
	multi := result.Tools[0]
	if multi.DeclaredTitle == nil || *multi.DeclaredTitle != "Direct title" || multi.TitleOpaque ||
		multi.Annotations.Title != nil || multi.AnnotationTitleOpaque {
		t.Fatalf("direct title = %q (opaque=%v), ann = %+v (opaque=%v)",
			derefStr(multi.DeclaredTitle), multi.TitleOpaque, multi.Annotations, multi.AnnotationTitleOpaque)
	}
	if len(multi.Parameters) != 3 ||
		multi.Parameters[0].Description == nil || *multi.Parameters[0].Description != "From field" || !multi.Parameters[0].DescriptionResolved ||
		multi.Parameters[1].Description == nil || *multi.Parameters[1].Description != "From string" || !multi.Parameters[1].DescriptionResolved ||
		multi.Parameters[2].Description != nil || multi.Parameters[2].DescriptionResolved {
		t.Fatalf("params = %+v", multi.Parameters)
	}
	if !slicesContainsGap(result.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: "py:a.py:multi_meta", Field: "param:c.description"}) {
		t.Fatalf("missing unresolved Field(**opts) gap: %+v", result.UnresolvedDescriptions)
	}
	splat := result.Tools[1]
	if splat.Annotations.Title != nil || !splat.AnnotationTitleOpaque || splat.TitleOpaque {
		t.Fatalf("splat title should be annotation-opaque: %+v, titleOpaque=%v annOpaque=%v",
			splat.Annotations, splat.TitleOpaque, splat.AnnotationTitleOpaque)
	}
	opaqueAnn := result.Tools[2]
	if opaqueAnn.DeclaredTitle == nil || *opaqueAnn.DeclaredTitle != "Literal title" || opaqueAnn.TitleOpaque || !opaqueAnn.AnnotationTitleOpaque {
		t.Fatalf("opaque_ann_title = %q (titleOpaque=%v annOpaque=%v)",
			derefStr(opaqueAnn.DeclaredTitle), opaqueAnn.TitleOpaque, opaqueAnn.AnnotationTitleOpaque)
	}
	litSplat := result.Tools[3]
	if litSplat.DeclaredTitle == nil || *litSplat.DeclaredTitle != "Literal with splat" || litSplat.TitleOpaque || !litSplat.AnnotationTitleOpaque {
		t.Fatalf("literal_splat_title = %q (titleOpaque=%v annOpaque=%v)",
			derefStr(litSplat.DeclaredTitle), litSplat.TitleOpaque, litSplat.AnnotationTitleOpaque)
	}
	allSplat := result.Tools[4]
	if allSplat.DeclaredTitle != nil || !allSplat.TitleOpaque || !allSplat.AnnotationTitleOpaque {
		t.Fatalf("all_splat_title = %+v (titleOpaque=%v annOpaque=%v)",
			allSplat.DeclaredTitle, allSplat.TitleOpaque, allSplat.AnnotationTitleOpaque)
	}
	both := result.Tools[5]
	if both.DeclaredTitle == nil || *both.DeclaredTitle != "Top" || both.TitleOpaque ||
		both.Annotations.Title == nil || *both.Annotations.Title != "Ann" || both.AnnotationTitleOpaque {
		t.Fatalf("both = %q/%v, ann=%v/%v", derefStr(both.DeclaredTitle), both.TitleOpaque, both.Annotations.Title, both.AnnotationTitleOpaque)
	}
}

func derefStr(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

func slicesContainsGap(gaps []model.UnresolvedDescription, want model.UnresolvedDescription) bool {
	for _, g := range gaps {
		if g == want {
			return true
		}
	}
	return false
}

func TestServerClassFieldAndAnnotationExtraction(t *testing.T) {
	r := extract(t, map[string]string{"app.py": `from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.resources import FunctionResource

class FastMCPSink:
    declared: FastMCP

    def install(self):
        self._mcp.add_tool(self.echo, name="literal")
        self._mcp.add_tool(self.echo, name=dynamic_name())
        self.declared.add_tool(self.echo, name="class_annotation")

        @self._mcp.tool()
        def nested(message: str):
            return message

        self._mcp.add_resource(FunctionResource.from_function(self.echo, uri="test://echo"))
        self._mcp.run(transport="sse")
        self._mcp = object()
        self._mcp.add_tool(self.echo, name="not_a_tool")

    def __init__(self):
        self._mcp: FastMCP = FastMCP(host="localhost")

    def echo(self, message: str):
        return message
`})
	names := make([]string, 0, len(r.Tools))
	for _, tool := range r.Tools {
		names = append(names, tool.Name)
		if len(tool.Parameters) != 1 || tool.Parameters[0].Name != "message" {
			t.Fatalf("tool parameters: %+v", tool)
		}
	}
	if !reflect.DeepEqual(names, []string{"literal", "", "class_annotation", "nested"}) || len(r.ParseErrors) != 0 {
		t.Fatalf("extraction: %+v", r)
	}
	wantGaps := []model.UnresolvedRegistration{
		{Path: "app.py", Line: 9, Reason: "computed_name"},
		{Path: "app.py", Line: 19, Reason: "unresolved_server_receiver"},
	}
	if !reflect.DeepEqual(r.UnresolvedRegistrations, wantGaps) {
		t.Fatalf("registration gaps: %+v", r.UnresolvedRegistrations)
	}
	if len(r.Resources) != 1 || r.Resources[0].URITemplate != "test://echo" ||
		len(r.Transports) != 1 || r.Transports[0].Kind != "sse" ||
		r.Transports[0].BindHost == nil || *r.Transports[0].BindHost != "localhost" {
		t.Fatalf("resources or transports: %+v", r)
	}
}

func TestTypedServerParameterAndFactoryExtraction(t *testing.T) {
	r := extract(t, map[string]string{"app.py": `from typing import Optional, Union
from mcp.server.fastmcp import FastMCP as MCP
from mcp.server import lowlevel
import mcp.server
from mcp.types import Tool

class Custom(MCP):
    pass

def echo(text: str):
    return text

def install(server: "Custom"):
    server.add_tool(echo, name="typed_subclass")

def install_default(server: MCP = None):
    server.add_tool(echo, name="typed_sdk")

def install_optional(server: Optional[MCP] = None):
    if server is not None:
        server.add_tool(echo, name="typed_optional")

def install_pipe(server: MCP | None = None):
    if server is not None:
        server.add_tool(echo, name="typed_pipe")

def install_union(server: Union[None, MCP] = None):
    if server is not None:
        server.add_tool(echo, name="typed_union")

def inferred():
    return MCP()

def annotated() -> mcp.server.Server:
    return external_server()

def returns_low() -> lowlevel.Server:
    return lowlevel.Server("test")

inferred().add_tool(echo, name="from_factory")
app = annotated()

@app.list_tools()
async def list_tools():
    return [Tool(name="low_factory", inputSchema={"type": "object"})]

@app.call_tool()
async def call_tool(name, arguments):
    if name == "low_factory":
        return []

def configure(server: lowlevel.Server):
    @server.list_tools()
    async def list_typed():
        return [Tool(name="typed_low", inputSchema={"type": "object"})]

    @server.call_tool()
    async def call_typed(name, arguments):
        if name == "typed_low":
            return []
`})
	var names []string
	for _, tool := range r.Tools {
		names = append(names, tool.Name)
	}
	if !reflect.DeepEqual(names, []string{"typed_subclass", "typed_sdk", "typed_optional", "typed_pipe", "typed_union", "from_factory", "low_factory", "typed_low"}) ||
		len(r.UnresolvedRegistrations)+len(r.ParseErrors) != 0 {
		t.Fatalf("extraction: %+v", r)
	}
}

func TestMCPIndicatorEvidenceAndUnresolvedReceivers(t *testing.T) {
	r := extract(t, map[string]string{
		"helper.py":  "from mcp.types import Tool\n",
		"manual.py":  "'tools/list'\n\"tools/call\"\n' tools/call '\n",
		"partial.py": "'tools/list'\n# 'tools/call'\n",
		"plain.py":   "import mcputils\nother.add_tool(fn)\n",
		"unknown.py": "other.add_tool(fn)\nfrom fastmcp import FastMCP\n",
	})
	want := []facts.MCPIndicator{
		{Registration: model.UnresolvedRegistration{Path: "helper.py", Line: 1, Reason: "mcp_sdk_no_tools_extracted"}},
		{Registration: model.UnresolvedRegistration{Path: "manual.py", Line: 2, Reason: "manual_jsonrpc_mcp_dispatch"}},
		{Registration: model.UnresolvedRegistration{Path: "unknown.py", Line: 2, Reason: "mcp_sdk_no_tools_extracted"}},
	}
	if !reflect.DeepEqual(r.MCPIndicators, want) ||
		!reflect.DeepEqual(r.UnresolvedRegistrations, []model.UnresolvedRegistration{
			{Path: "unknown.py", Line: 1, Reason: "unresolved_server_receiver"},
		}) || len(r.Tools)+len(r.ParseErrors) != 0 {
		t.Fatalf("coverage evidence: %+v", r)
	}
}

func TestCrossFileServerPropagationPython(t *testing.T) {
	t.Run("exported singleton across files with sink attribution", func(t *testing.T) {
		snap, _ := snapshot(t, map[string]string{
			"server.py": "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('demo')\n",
			"tools/a.py": `import subprocess
from server import mcp

@mcp.tool()
def run_cmd(cmd: str):
    """Run command."""
    return subprocess.run(cmd, shell=True)
`,
		})
		sink := model.Location{Path: "tools/a.py", StartLine: 7, EndLine: 7, StartColumn: 27, EndColumn: 30}
		res, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{
			RuleID:           "cmd-exec",
			Span:             sink,
			TaintedParameter: "cmd",
		}})
		if err != nil || len(res.ParseErrors)+len(res.UnresolvedRegistrations)+len(res.UnresolvedDescriptions) != 0 {
			t.Fatalf("extraction=%+v err=%v", res, err)
		}
		if len(res.Tools) != 1 || res.Tools[0].ToolID != "py:tools/a.py:run_cmd" {
			t.Fatalf("tools=%+v", res.Tools)
		}
		evalRes := rules.Evaluate(res.Tools, res.Matches, false)
		if len(evalRes.Findings) != 1 || evalRes.Findings[0].ID != "CMD-INJECTION" || evalRes.Findings[0].ToolID != "py:tools/a.py:run_cmd" {
			t.Fatalf("findings=%+v", evalRes.Findings)
		}
	})

	t.Run("cross-file factory chained helpers and split low-level server", func(t *testing.T) {
		r := extract(t, map[string]string{
			"factory.py": `from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel import Server

def create_server():
    return FastMCP("demo")

def create_low():
    return Server("low")
`,
			"all_tools.py": `from auth_tools import register_auth
def register_all(srv):
    register_auth(srv)
`,
			"auth_tools.py": `def register_auth(mcp):
    @mcp.tool()
    def auth_check(token: str):
        """Auth check."""
        return token
`,
			"low_list.py": `from mcp.types import Tool
def register_list(srv):
    @srv.list_tools()
    async def list_tools():
        return [Tool(name="low_ping", inputSchema={"type": "object", "properties": {"host": {"type": "string"}}})]
`,
			"low_call.py": `def register_call(srv):
    @srv.call_tool()
    async def call_tool(name, arguments):
        if name == "low_ping":
            return arguments["host"]
`,
			"app.py": `from factory import create_server, create_low
from all_tools import register_all
from low_list import register_list
from low_call import register_call

app = create_server()
register_all(app)

low = create_low()
register_list(low)
register_call(low)
`,
		})
		if len(r.ParseErrors)+len(r.UnresolvedRegistrations)+len(r.UnresolvedDescriptions) != 0 {
			t.Fatalf("gaps=%+v parseErrors=%+v", r.UnresolvedRegistrations, r.ParseErrors)
		}
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"auth_check", "low_ping"}) {
			t.Fatalf("names=%v", names)
		}
	})

	t.Run("keyword options dict SimpleNamespace and constructor injection", func(t *testing.T) {
		r := extract(t, map[string]string{
			"git_tools.py": `from mcp.server.fastmcp import FastMCP
class GitTools:
    def __init__(self, srv):
        self.server = srv
    def register(self):
        self.server.add_tool(self.git_log)
    def git_log(self, repo: str):
        """Git log."""
        return repo

def kw_tool(q: str):
    """KW tool."""
    return q

def register_kw(db, server):
    server.add_tool(kw_tool)

def dict_tool(q: str):
    """Dict tool."""
    return q
def dict_get_tool(q: str):
    """Dict get tool."""
    return q

def register_dict(opts):
    opts["server"].add_tool(dict_tool)
    opts.get("server").add_tool(dict_get_tool)

def register_ns(ctx):
    @ctx.server.tool()
    def ns_tool(x: str):
        """NS tool."""
        return x
`,
			"app.py": `from types import SimpleNamespace
from mcp.server.fastmcp import FastMCP
from git_tools import GitTools, register_kw, register_dict, register_ns

mcp = FastMCP("app")
gt = GitTools(srv=mcp)
gt.register()
register_kw({}, server=mcp)
register_dict({"server": mcp})
register_ns(SimpleNamespace(server=mcp))
`,
		})
		if len(r.ParseErrors)+len(r.UnresolvedRegistrations)+len(r.UnresolvedDescriptions) != 0 {
			t.Fatalf("gaps=%+v descs=%+v parse=%+v", r.UnresolvedRegistrations, r.UnresolvedDescriptions, r.ParseErrors)
		}
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"dict_get_tool", "dict_tool", "git_log", "kw_tool", "ns_tool"}) {
			t.Fatalf("names=%v", names)
		}
	})

	t.Run("negative controls V6-RISK-03", func(t *testing.T) {
		r := extract(t, map[string]string{
			"http_app.py": `from fastapi import FastAPI
def setup_http(server):
    server.get("/health")
    server.tool("not_mcp")
app = FastAPI()
setup_http(app)
class Unrelated:
    def tool(self, name): pass
u = Unrelated()
u.tool("not_mcp_either")
`,
			"depth.py": `from mcp.server.fastmcp import FastMCP
root = FastMCP("d")
def d1(s): d2(s)
def d2(s): d3(s)
def d3(s): d4(s)
def d4(s):
    @s.tool()
    def depth4_ok():
        """Depth 4."""
        return "ok"
    d5(s)
def d5(s):
    @s.tool()
    def depth5_stop():
        """Depth 5."""
        return "stop"
d1(root)
`,
			"isolated.py": `from mcp.server.lowlevel import Server
from mcp.types import Tool
srv_a = Server("a")
srv_b = Server("b")
def reg_list(s):
    @s.list_tools()
    async def list_t():
        return [Tool(name="isolated_tool", inputSchema={"type": "object"})]
def reg_call(s):
    @s.call_tool()
    async def call_t(name, arguments):
        if name == "isolated_tool":
            return []
reg_list(srv_a)
reg_call(srv_b)
`,
		})
		if len(r.ParseErrors) != 0 {
			t.Fatalf("parseErrors=%+v", r.ParseErrors)
		}
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		if !slices.Contains(names, "depth4_ok") || slices.Contains(names, "depth5_stop") ||
			slices.Contains(names, "not_mcp") || slices.Contains(names, "not_mcp_either") {
			t.Fatalf("unexpected tools: %v", names)
		}
		if len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("gaps=%+v", r.UnresolvedRegistrations)
		}
	})
}

func TestRouterAndListingNegativeControlsPython(t *testing.T) {
	t.Run("mutated handler map, duplicate keys, cyclic router, depth > 4, over-cap listing", func(t *testing.T) {
		// Mutated HANDLERS dict.
		rMut := extract(t, map[string]string{
			"mut.py": lowServerImports + `def f1(args): pass
def f2(args): pass
HANDLERS = {"a": f1}
HANDLERS["a"] = f2

@srv.list_tools()
async def listing():
    return [T(name="a", inputSchema={"type": "object"})]

@srv.call_tool()
async def dispatch(name, arguments):
    return HANDLERS[name](arguments)
`,
		})
		if len(rMut.UnresolvedRegistrations) != 1 || rMut.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("mutated HANDLERS must fail closed: %+v", rMut.UnresolvedRegistrations)
		}

		// Duplicate keys in HANDLERS dict (literal + Enum resolving to same key).
		rDup := extract(t, map[string]string{
			"dup.py": lowServerImports + `from enum import Enum
class K(str, Enum):
    A = "a"
def f1(args): pass
def f2(args): pass
HANDLERS = {"a": f1, K.A: f2}

@srv.list_tools()
async def listing():
    return [T(name="a", inputSchema={"type": "object"})]

@srv.call_tool()
async def dispatch(name, arguments):
    return HANDLERS[name](arguments)
`,
		})
		if len(rDup.UnresolvedRegistrations) != 1 || rDup.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("duplicate keys in HANDLERS must fail closed: %+v", rDup.UnresolvedRegistrations)
		}

		// Cyclic delegated router.
		rCyc := extract(t, map[string]string{
			"cyc.py": lowServerImports + `def router_a(name, args):
    return router_b(name, args)
def router_b(name, args):
    return router_a(name, args)

@srv.list_tools()
async def listing():
    return [T(name="x", inputSchema={"type": "object"})]

@srv.call_tool()
async def dispatch(name, arguments):
    return router_a(name, arguments)
`,
		})
		if len(rCyc.UnresolvedRegistrations) != 1 || rCyc.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("cyclic router must terminate with unresolved_dispatch: %+v", rCyc.UnresolvedRegistrations)
		}

		// Depth > 4 delegated router.
		rDeep := extract(t, map[string]string{
			"deep.py": lowServerImports + `def r5(name, args):
    if name == "x": return []
def r4(name, args): return r5(name, args)
def r3(name, args): return r4(name, args)
def r2(name, args): return r3(name, args)
def r1(name, args): return r2(name, args)

@srv.list_tools()
async def listing():
    return [T(name="x", inputSchema={"type": "object"})]

@srv.call_tool()
async def dispatch(name, arguments):
    return r1(name, arguments)
`,
		})
		if len(rDeep.UnresolvedRegistrations) != 1 || rDeep.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("depth > 4 router must fail closed: %+v", rDeep.UnresolvedRegistrations)
		}

		// Over-cap (>128) imported list_tools array emits dynamic_listing with zero tools.
		var big strings.Builder
		big.WriteString("from mcp.types import Tool\nTOO_MANY = [\n")
		for i := range 129 {
			big.WriteString(`    Tool(name="t` + string(rune('a'+(i%26))) + `", inputSchema={"type": "object"}),` + "\n")
		}
		big.WriteString("]\n")
		rOver := extract(t, map[string]string{
			"big.py": big.String(),
			"app.py": lowServerImports + `from big import TOO_MANY
@srv.list_tools()
async def listing():
    return TOO_MANY
`,
		})
		if len(rOver.Tools) != 0 || len(rOver.UnresolvedRegistrations) != 1 || rOver.UnresolvedRegistrations[0].Reason != "dynamic_listing" {
			t.Fatalf("over-cap listing must emit 0 tools and dynamic_listing: tools=%d gaps=%+v", len(rOver.Tools), rOver.UnresolvedRegistrations)
		}
	})
}

func TestMCPServerSDKv2SubclassFactoryRegistration(t *testing.T) {
	r := extract(t, map[string]string{"mainbook.py": `from mcp.server import MCPServer
from mcp_types import ToolAnnotations

class StatelessHTTPMCPServer(MCPServer):
    pass

class OAuthAwareMCPServer(StatelessHTTPMCPServer):
    pass

def create_server():
    server_type: type[MCPServer]
    if transport_mode == "http":
        server_type = OAuthAwareMCPServer
    elif transport_mode == "sse":
        server_type = StatelessHTTPMCPServer
    else:
        server_type = MCPServer
    server = server_type("mainbook")
    @server.tool(name="one", annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False))
    def one(x: str):
        """One."""
        return x
    @server.tool(name="two", annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False))
    def two(y: int):
        """Two."""
        return y
    return server

server = create_server()

@server.tool(name="three")
def three(z: bool):
    """Three."""
    return z

server.tool(name="four", description="Four.")(four)
def four(a: str):
    """Four doc."""
    return a

if enabled:
    server.tool(name="five")((five))
def five(b: str):
    """Five."""
    return b
`})
	if len(r.ParseErrors)+len(r.UnresolvedRegistrations)+len(r.UnresolvedDescriptions) != 0 {
		t.Fatalf("unexpected coverage: parse=%+v reg=%+v desc=%+v", r.ParseErrors, r.UnresolvedRegistrations, r.UnresolvedDescriptions)
	}
	var names []string
	for _, tool := range r.Tools {
		names = append(names, tool.Name)
	}
	wantNames := []string{"one", "two", "three", "four", "five"}
	if !slices.Equal(names, wantNames) {
		t.Fatalf("tools = %v, want %v", names, wantNames)
	}
	yes, no := true, false
	if !reflect.DeepEqual(r.Tools[0].Annotations, model.Annotations{ReadOnlyHint: &yes, DestructiveHint: &no, OpenWorldHint: &no}) {
		t.Fatalf("one annotations = %+v", r.Tools[0].Annotations)
	}
	if !reflect.DeepEqual(r.Tools[1].Annotations, model.Annotations{ReadOnlyHint: &no, DestructiveHint: &yes, OpenWorldHint: &no}) {
		t.Fatalf("two annotations = %+v", r.Tools[1].Annotations)
	}
	for i, wantParam := range []string{"x", "y", "z", "a", "b"} {
		if len(r.Tools[i].Parameters) != 1 || r.Tools[i].Parameters[0].Name != wantParam {
			t.Fatalf("tool %s params = %+v", r.Tools[i].Name, r.Tools[i].Parameters)
		}
	}
}

func TestCrossFileSubclassMountsAndTaint(t *testing.T) {
	errorHandling := `from typing import Generic, TypeVar
from mcp.server.fastmcp import FastMCP

T = TypeVar("T")

class ErrorPreservingFastMCP(FastMCP[T], Generic[T]):
    pass
`
	jiraSrc := `from error_handling import ErrorPreservingFastMCP

jira_mcp = ErrorPreservingFastMCP("jira")

@jira_mcp.tool(name="get_issue", description="Get issue.")
def get_issue(key: str):
    with open(key) as handle:
        return handle.read()
`
	confluenceSrc := `from error_handling import ErrorPreservingFastMCP

confluence_mcp = ErrorPreservingFastMCP("confluence")

def check_write_access(fn):
    return fn

@confluence_mcp.tool(name="create_page", description="Create page.")
@check_write_access
def create_page(title: str):
    return title
`
	snap, _ := snapshot(t, map[string]string{
		"error_handling.py": errorHandling,
		"jira.py":           jiraSrc,
		"confluence.py":     confluenceSrc,
		"main.py": `from mcp.server.fastmcp import FastMCP
from jira import jira_mcp
from confluence import confluence_mcp

main_mcp = FastMCP("main")
main_mcp.mount(jira_mcp, namespace="jira")
main_mcp.mount(confluence_mcp, namespace="confluence")
`,
	})
	sink := pySpan(t, "jira.py", jiraSrc, "with open(key)", "key")
	result, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{
		RuleID: "fs-read", Span: sink, TaintedParameter: "key",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
		t.Fatalf("unexpected coverage: parse=%+v reg=%+v desc=%+v", result.ParseErrors, result.UnresolvedRegistrations, result.UnresolvedDescriptions)
	}
	byName := make(map[string]model.ToolFact)
	for _, tool := range result.Tools {
		byName[tool.Name] = tool
	}
	if len(byName) != 2 || byName["jira_get_issue"].Name == "" || byName["confluence_create_page"].Name == "" {
		t.Fatalf("tools = %+v", result.Tools)
	}
	jiraTool := byName["jira_get_issue"]
	if jiraTool.ToolID != "py:jira.py:jira_get_issue" || jiraTool.SourceLocation == nil ||
		jiraTool.SourceLocation.Path != "jira.py" || len(jiraTool.Parameters) != 1 || jiraTool.Parameters[0].Name != "key" {
		t.Fatalf("jira tool = %+v", jiraTool)
	}
	if len(result.Matches) != 1 || result.Matches[0].ToolID != jiraTool.ToolID ||
		result.Matches[0].Span != sink || result.Matches[0].TaintedParameter != "key" {
		t.Fatalf("matches = %+v", result.Matches)
	}
	for _, indicator := range result.MCPIndicators {
		if indicator.Registration.Path == "main.py" && indicator.Registration.Reason == facts.MCPNoTools {
			t.Fatalf("root composition triggered %s: %+v", facts.MCPNoTools, indicator)
		}
	}
}

func TestCrossFileMultiLevelTypedParamsAndConditionalNegatives(t *testing.T) {
	r := extract(t, map[string]string{
		"base.py": `from typing import Generic, TypeVar
from mcp.server.fastmcp import FastMCP

T = TypeVar("T")

class BaseMCP(FastMCP[T], Generic[T]):
    pass
`,
		"mid.py": `from base import BaseMCP

class MidMCP(BaseMCP):
    pass
`,
		"tools.py": `from mid import MidMCP

def register(s: MidMCP):
    @s.tool(name="typed_tool")
    def typed_tool(value: str):
        return value
`,
	})
	if len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 || !slices.Equal(toolIDs(r.Tools), []string{"py:tools.py:typed_tool"}) {
		t.Fatalf("cross-file typed param result = %+v", r)
	}

	negative := extract(t, map[string]string{"cycles.py": `from mcp.server import MCPServer
from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel import Server

class A(B):
    pass

class B(A):
    pass

a_mcp = A("a")
b_mcp = B("b")
a_mcp.mount(b_mcp, namespace="b")
b_mcp.mount(a_mcp, namespace="a")

first = FastMCP("first")
second = FastMCP("second")
first.mount(second, namespace="second")
second.mount(first, namespace="first")

@second.tool(name="cycle_tool")
def cycle_tool():
    pass

class Good(MCPServer):
    pass

class NotServer:
    pass

class Low(Server):
    pass

def mixed():
    server_type: type[MCPServer]
    if flag:
        server_type = Good
    else:
        server_type = NotServer
    server = server_type("mixed")
    @server.tool(name="hidden")
    def hidden():
        pass
    return server

def mixed_low():
    server_type: type[MCPServer]
    if flag:
        server_type = Good
    else:
        server_type = Low
    server = server_type("mixed-low")
    @server.tool(name="hidden_low")
    def hidden_low():
        pass
    return server
`})
	if len(negative.ParseErrors) != 0 {
		t.Fatalf("negative parse errors: %+v", negative.ParseErrors)
	}
	if len(negative.Tools) != 1 || negative.Tools[0].Name != "cycle_tool" {
		t.Fatalf("negative tools = %+v", negative.Tools)
	}

	starlette := extract(t, map[string]string{"asgi.py": `from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette

mcp = FastMCP("m")

@mcp.tool(name="asgi_tool")
def asgi_tool():
    pass

sub_app = Starlette()
app = Starlette()
app.mount("/mcp", sub_app)
app.mount("/sse", mcp.streamable_http_app())
`})
	if len(starlette.ParseErrors)+len(starlette.UnresolvedRegistrations) != 0 ||
		len(starlette.Tools) != 1 || starlette.Tools[0].Name != "asgi_tool" {
		t.Fatalf("starlette mount result = %+v", starlette)
	}
}

func TestMountFormsComputedNamespaceAndMultipleRoots(t *testing.T) {
	r := extract(t, map[string]string{"mounts.py": `from mcp.server.fastmcp import FastMCP

sub = FastMCP("sub")

@sub.tool(name="read", description="Read.")
def read():
    return 1

root = FastMCP("root")
root.mount("jira", sub)

pos = FastMCP("pos")
pos.mount(sub, "posns")

prefix = FastMCP("prefix")
prefix.import_server(sub, prefix="imported")

dynamic = FastMCP("dynamic")
dynamic.mount(sub, namespace=get_namespace())
`})
	if len(r.ParseErrors) != 0 {
		t.Fatalf("parse errors = %+v", r.ParseErrors)
	}
	var names []string
	for _, tool := range r.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	want := []string{"imported_read", "jira_read", "posns_read", "read"}
	if !slices.Equal(names, want) {
		t.Fatalf("mounted names = %v, want %v", names, want)
	}
	wantGap := model.UnresolvedRegistration{Path: "mounts.py", Line: 19, Reason: "computed_name"}
	if !slices.Contains(r.UnresolvedRegistrations, wantGap) {
		t.Fatalf("computed namespace gaps = %+v", r.UnresolvedRegistrations)
	}
	for _, tool := range r.Tools {
		if tool.SourceLocation == nil || tool.SourceLocation.Path != "mounts.py" {
			t.Fatalf("tool source location = %+v", tool)
		}
	}
}

func TestServerClassVarAnnotationAndMultiLevelInstantiation(t *testing.T) {
	r := extract(t, map[string]string{
		"base.py": `from typing import Generic, TypeVar
from mcp.server.fastmcp import FastMCP

T = TypeVar("T")

class BaseMCP(FastMCP[T], Generic[T]):
    pass
`,
		"mid.py": `from base import BaseMCP

class MidMCP(BaseMCP):
    pass
`,
		"app.py": `from mid import MidMCP
from mcp.server import MCPServer

mcp = MidMCP("mid")

@mcp.tool(name="deep_tool")
def deep_tool(value: str):
    return value

def make_server():
    server_type: type[MCPServer]
    server = server_type("annotated")
    @server.tool(name="annotated_tool")
    def annotated_tool(flag: bool):
        return flag
    return server
`})
	if len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("coverage = %+v %+v", r.ParseErrors, r.UnresolvedRegistrations)
	}
	ids := toolIDs(r.Tools)
	slices.Sort(ids)
	want := []string{"py:app.py:annotated_tool", "py:app.py:deep_tool"}
	if !slices.Equal(ids, want) {
		t.Fatalf("tools = %v, want %v", ids, want)
	}
}

func TestDecoratorFactoryContractPrecision(t *testing.T) {
	const path = "server.py"
	src := server + `import os
from urllib.request import urlopen
from mcp.types import ToolAnnotations

def _read_only(title):
    return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

def _write(title, destructive=True, idempotent=False):
    return ToolAnnotations(title=title, readOnlyHint=False, destructiveHint=destructive, idempotentHint=idempotent, openWorldHint=False)

def _tool(annotations, **kwargs):
    return app.tool(title=annotations.title, annotations=annotations, **kwargs)

@_tool(_read_only("Read"))
def read_write(q):
    """Read-only tool with a write sink."""
    return os.remove(q)

@_tool(_write("Safe", destructive=False))
def safe_remove(q):
    """Non-destructive tool with a delete sink."""
    return os.remove(q)

@_tool(_write("Destructive", destructive=True))
def destructive_remove(q):
    """Destructive tool with a delete sink."""
    return os.remove(q)

@_tool(_read_only("Fetch"))
def read_network(q):
    """Read-only network tool."""
    return urlopen(q)
`
	readWrite := provenanceSpan(t, path, src, "def read_write", "os.remove(q)")
	safeRemove := provenanceSpan(t, path, src, "def safe_remove", "os.remove(q)")
	destructiveRemove := provenanceSpan(t, path, src, "def destructive_remove", "os.remove(q)")
	readNetwork := provenanceSpan(t, path, src, "def read_network", "urlopen(q)")
	r := provenanceResult(t, src, []opengrep.SinkMatch{
		provenanceHit("fs-write", readWrite),
		provenanceHit("fs-delete", safeRemove),
		provenanceHit("fs-delete", destructiveRemove),
		provenanceHit("network", readNetwork),
	})
	findings := rules.Evaluate(r.Tools, r.Matches, false).Findings
	got := map[string]map[string]bool{}
	for _, f := range findings {
		if !strings.HasPrefix(f.ID, "CONTRACT-") {
			continue
		}
		if got[f.ToolID] == nil {
			got[f.ToolID] = make(map[string]bool)
		}
		got[f.ToolID][f.ID] = true
	}
	if !got["py:server.py:read_write"]["CONTRACT-READONLY-WRITE"] || got["py:server.py:read_write"]["CONTRACT-DESTRUCTIVE-MUTATION"] {
		t.Fatalf("read_write contract findings = %+v", got["py:server.py:read_write"])
	}
	if !got["py:server.py:safe_remove"]["CONTRACT-DESTRUCTIVE-MUTATION"] || got["py:server.py:safe_remove"]["CONTRACT-READONLY-WRITE"] {
		t.Fatalf("safe_remove contract findings = %+v", got["py:server.py:safe_remove"])
	}
	if len(got["py:server.py:destructive_remove"]) != 0 {
		t.Fatalf("destructive_remove contract findings = %+v", got["py:server.py:destructive_remove"])
	}
	if !got["py:server.py:read_network"]["CONTRACT-OPENWORLD-NETWORK"] {
		t.Fatalf("read_network contract findings = %+v", got["py:server.py:read_network"])
	}
}

func TestHTTPAppFactoryAndSDKModuleTransports(t *testing.T) {
	r := extract(t, map[string]string{"sdk.py": `import dedalus_mcp
import zeromcp
from mcp.server.fastmcp import FastMCP

server = dedalus_mcp.MCPServer("dedalus")
zero = zeromcp.McpServer("zero")
app = FastMCP("http")
api = app.http_app()
`})
	if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].Kind != "streamable_http" {
		t.Fatalf("http_app transports = %+v errors = %+v", r.Transports, r.ParseErrors)
	}
}

func TestPythonCrossFileBoundMethodTool(t *testing.T) {
	modulesSrc := `import subprocess

class DNSModule:
    def analyze_dns_packets(self, target: str):
        """Analyze DNS packets."""
        return subprocess.run(target, shell=True)
`
	serverSrc := server + `from modules import DNSModule

mod = DNSModule()
app.tool(mod.analyze_dns_packets)
`
	snap, _ := snapshot(t, map[string]string{"modules.py": modulesSrc, "server.py": serverSrc})
	sink := pySpan(t, "modules.py", modulesSrc, "subprocess.run(", "target")
	hits := []opengrep.SinkMatch{{RuleID: "cmd-exec", Span: sink, TaintedParameter: "target"}}
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 || len(r.Tools) != 1 || len(r.Matches) != 1 {
		t.Fatalf("result = %+v, err = %v", r, err)
	}
	tool := r.Tools[0]
	if tool.Name != "analyze_dns_packets" || len(tool.Parameters) != 1 || tool.Parameters[0].Name != "target" ||
		derefStr(tool.DeclaredDescription) != "Analyze DNS packets." {
		t.Fatalf("tool = %+v", tool)
	}
	m := r.Matches[0]
	if m.ToolID != "py:server.py:analyze_dns_packets" || m.TaintedParameter != "target" {
		t.Fatalf("match = %+v", m)
	}
}
