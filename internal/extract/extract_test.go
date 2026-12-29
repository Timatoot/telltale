package extract_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestSplitFileFindings(t *testing.T) {
	repo := t.TempDir()
	const decl = "server.py"
	const handler = "tools.py"
	const id = "py:server.py:read_doc"
	files := map[string]string{
		decl: "from fastmcp import FastMCP\nfrom .tools import read_doc\napp = FastMCP()\napp.add_tool(read_doc, readOnlyHint=True)\n",
		handler: `import helper, os
def read_doc(path: str):
    """Read\u200b text."""
    helper.log()
    os.mkdir(path)
    return open(path)
def unregistered(path):
    return open(path)
`,
		"helper.py": "def log(): pass\n",
		"other.ts":  "\x00", "other.js": "\xff",
	}
	for path, data := range files {
		if err := os.WriteFile(filepath.Join(repo, path), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	}()
	// Both passes must use the private copy, even if the checkout changes.
	if err := os.Remove(filepath.Join(repo, handler)); err != nil {
		t.Fatal(err)
	}
	loc := func(path string, line, col, end int) model.Location {
		return model.Location{Path: path, StartLine: line, EndLine: line, StartColumn: col, EndColumn: end}
	}
	matches := []opengrep.SinkMatch{
		{RuleID: "fs-read", Span: loc(handler, 6, 17, 21), TaintedParameter: "path"},
		{RuleID: "fs-read", Span: loc(handler, 8, 17, 21), TaintedParameter: "path"},
		{RuleID: "fs-read", Span: loc("other.ts", 1, 1, 2), TaintedParameter: "path"},
		{RuleID: "fs-read", Span: loc("missing.py", 1, 1, 2), TaintedParameter: "path"},
		{RuleID: "fs-write", Span: loc(handler, 5, 5, 19)},
	}
	run := func() extract.Result {
		t.Helper()
		result, err := extract.ExtractWithMatches(t.Context(), snap, matches)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	result := run()
	if !reflect.DeepEqual(result, run()) {
		t.Fatal("repeated extraction produced different results")
	}
	wantErrors := []model.ParseError{
		{Path: "other.ts", Engine: string(model.SourceTreeSitter), Reason: "nul_byte"},
		{Path: "other.js", Engine: string(model.SourceTreeSitter), Reason: "invalid_utf8"},
	}
	if !reflect.DeepEqual(result.ParseErrors, wantErrors) || len(result.Tools) != 1 || len(result.Matches) != 2 || len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
		t.Fatalf("extracted %+v", result)
	}
	tool := result.Tools[0]
	if tool.ToolID != id || tool.MetadataLocation().Path != decl || tool.MetadataLocation().StartLine != 4 ||
		tool.SourceLocation.Path != handler || tool.SourceLocation.StartLine != 2 || tool.SourceLocation.EndLine != 6 ||
		tool.ParametersIncomplete || len(tool.Parameters) != 1 || tool.Parameters[0].Name != "path" || tool.Parameters[0].DeclaredType != "str" {
		t.Fatalf("imported tool %+v", tool)
	}
	if !reflect.DeepEqual(result.CrossFileHelperCalls, []model.HelperCall{{ToolID: id, CalleeModule: "helper.py"}}) {
		t.Fatalf("helper calls = %+v", result.CrossFileHelperCalls)
	}
	want := map[string]struct {
		loc model.Location
		fp  string
	}{
		"POISON-INVISIBLE-UNICODE": {*tool.MetadataLocation(), model.PoisonFingerprint("POISON-INVISIBLE-UNICODE", decl, "read_doc", "description", "U+200B")},
		"CONTRACT-READONLY-WRITE":  {matches[4].Span, model.ContractFingerprint("CONTRACT-READONLY-WRITE", handler, "read_doc", "readOnlyHint", "fs_write", "os.mkdir", 1)},
		"FS-PATH-TRAVERSAL":        {matches[0].Span, model.FSFingerprint("FS-PATH-TRAVERSAL", handler, "read_doc", "path", "open", 1)},
	}
	for _, finding := range rules.Evaluate(result.Tools, result.Matches, false).Findings {
		w, ok := want[finding.ID]
		if !ok || finding.ToolID != id || finding.Location == nil || *finding.Location != w.loc || finding.Fingerprint != w.fp {
			t.Fatalf("unexpected finding %+v, want %+v", finding, w)
		}
		delete(want, finding.ID)
	}
	if len(want) != 0 {
		t.Fatalf("missing findings %v", want)
	}
}

func TestResourcePartitions(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{"server.py": "from fastmcp import FastMCP\ns=FastMCP()\n@s.resource('data://one')\ndef one(): pass\n",
		"a.ts": "import {McpServer} from '@modelcontextprotocol/sdk/server/mcp.js'; const s=new McpServer({}); s.resource('one','data://one',()=>1);",
		"b.js": "const {FastMCP}=require('fastmcp'); const s=new FastMCP({}); s.addResource({name:'one',uri:'data://one',load(){return 1}});"}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), dir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	r, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations)+len(r.Tools) != 0 || len(r.Resources) != 3 {
		t.Fatalf("%+v, %v", r, err)
	}
	for i, want := range []string{"res:py:server.py:data://one", "res:ts:a.ts:data://one", "res:js:b.js:data://one"} {
		if r.Resources[i].ResourceID != want {
			t.Fatal(r.Resources)
		}
	}
}
