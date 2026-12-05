package typescript_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestHandlerImportForms(t *testing.T) {
	for _, tc := range []struct{ label, decl, handler, file, source string }{
		{"named", "import {run} from './handler.js'", "run", "handler.ts", "export function run(){}"},
		{"aliased", "import {run as h} from './handler.mjs'", "h", "handler.mts", "export const run=()=>0"},
		{"tsx", "import {run} from './handler.js'", "run", "handler.tsx", "export function run(){return <p/>}"},
		{"namespace", "import * as actions from './handler'", "actions.run", "handler/index.ts", "function local(){}; export {local as run}"},
		{"default", "import h from './handler'", "h", "handler/index.js", "export default function run(){}"},
		{"anonymous", "import h from './handler'", "h", "handler.ts", "export default function(){}"},
		{"cjs namespace", "const h=require('./handler.cjs')", "h.run", "handler.cts", "module.exports.run=()=>0"},
		{"cjs destructure", "const {run:h}=require('./handler')", "h", "handler.js", "function run(){}; module.exports={run}"},
		{"cjs default", "const h=require('./handler')", "h", "handler.cjs", "module.exports=function(){}"},
		{"cjs property", "", "require('./handler').run", "handler.cjs", "exports.run=()=>0"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			r := scan(t, map[string]string{"app.ts": setup + tc.decl + ";\ns.tool('example'," + tc.handler + ");", tc.file: tc.source})
			clean(t, r)
			if len(r.Tools) != 1 || r.Tools[0].SourceLocation.Path != tc.file || r.Tools[0].MetadataLocation().Path != "app.ts" {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestSnapshotImportOrder(t *testing.T) {
	r := scan(t, map[string]string{"sub/app.ts": setup + `
import {run} from "../handler.js";
import {run as other} from "../handler";
s.tool("exact",run);
s.tool("extensionless",other);`, "handler.js": "export const run=()=>1", "handler.ts": "export const run=()=>2", "handler/index.ts": "export const run=()=>3"})
	clean(t, r)
	if len(r.Tools) != 2 || r.Tools[0].SourceLocation.Path != "handler.js" || r.Tools[1].SourceLocation.Path != "handler.ts" {
		t.Fatalf("%+v", r)
	}
}

func TestBoundedBarrels(t *testing.T) {
	for _, depth := range []int{1, 4, 5} {
		t.Run(fmt.Sprint(depth), func(t *testing.T) {
			files := map[string]string{"app.ts": setup + "import {run} from './a0'; s.tool('listed',run);", "leaf.js": "export default () => 1;"}
			for i := range depth {
				src := fmt.Sprintf("export * from './a%d.js';", i+1)
				if i%2 == 1 {
					src = fmt.Sprintf("export {run} from './a%d.js';", i+1)
				}
				if i == depth-1 {
					src = "export {default as run} from './leaf.js';"
				}
				files[fmt.Sprintf("a%d.ts", i)] = src
			}
			r := scan(t, files)
			if len(r.Tools) != 1 {
				t.Fatal(r)
			}
			if depth <= 4 {
				clean(t, r)
				if r.Tools[0].SourceLocation.Path != "leaf.js" {
					t.Fatal(r)
				}
			} else if len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_handler" || r.Tools[0].SourceLocation.Path != "app.ts" {
				t.Fatal(r)
			}
		})
	}
}

func TestUnresolvedHandlerImports(t *testing.T) {
	for _, tc := range []struct{ name, decl, expr string }{
		{"alias", "import {run} from '@/handler';", "run"},
		{"bare", "import {run} from 'handler';", "run"},
		{"escape", "import {run} from '../handler';", "run"},
		{"dynamic", "const h=require(spec);", "h.run"},
		{"cycle", "import {run} from './a';", "run"},
		{"ambiguous stars", "import {run} from './ambiguous';", "run"},
		{"type only", "import type {run} from './handler';", "run"},
		{"excluded default", "import h from './star';", "h"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"app.ts": setup + tc.decl + "s.tool('listed'," + tc.expr + ");", "handler.ts": "export function run(){}; export default run;", "other.ts": "export const run=()=>2", "a.ts": "export {run} from './b';", "b.ts": "export * from './a';", "ambiguous.ts": "export * from './handler';export * from './other';", "star.ts": "export * from './handler';"}
			r := scan(t, files)
			if len(r.ParseErrors) != 0 || len(r.Tools) != 1 || len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_handler" || *r.Tools[0].SourceLocation != *r.Tools[0].MetadataLocation() {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestImportedHandlerFindings(t *testing.T) {
	const file = "actions/read.js"
	src := `import * as files from "node:fs";
const {exec: invoke}=require("child_process");
import {log} from "./util";
export function handler({path:p}){
 log(); log();
 invoke("sample");
 return files.readFileSync(p);
}
function unused({path:p}) {return files.readFileSync(p);}
`
	const id = "ts:app.ts:read"
	files := map[string]string{file: src, "actions/util.ts": "export function log(){}", "app.ts": setup + `
import {handler as read} from "./actions/read.js";
s.registerTool("read",{description:"read\u200b",annotations:{readOnlyHint:true},inputSchema:{path:z.string()}},read);`}
	read := sourceSpan(t, file, src, "return files", "readFileSync(p)")
	read.StartColumn = read.EndColumn - 2
	read.EndColumn--
	exec := sourceSpan(t, file, src, "invoke(\"sample\")", "invoke(\"sample\")")
	unused := sourceSpan(t, file, src, "function unused", "readFileSync(p)")
	unused.StartColumn = unused.EndColumn - 2
	unused.EndColumn--
	r := scan(t, files, opengrep.SinkMatch{RuleID: "exec", Span: exec}, opengrep.SinkMatch{RuleID: "fs-read", Span: read, TaintedParameter: "{path p}"}, opengrep.SinkMatch{RuleID: "fs-read", Span: unused, TaintedParameter: "{path p}"})
	clean(t, r)
	if len(r.Tools) != 1 || len(r.Matches) != 2 || !slices.Equal(r.CrossFileHelperCalls, []model.HelperCall{{ToolID: id, CalleeModule: "actions/util.ts"}}) {
		t.Fatalf("%+v", r)
	}
	tl := r.Tools[0]
	want := map[string]struct {
		span        model.Location
		fingerprint string
	}{
		"POISON-INVISIBLE-UNICODE": {*tl.DeclarationLocation, model.PoisonFingerprint("POISON-INVISIBLE-UNICODE", "app.ts", "read", "description", "U+200B")},
		"CONTRACT-READONLY-WRITE":  {exec, model.ContractFingerprint("CONTRACT-READONLY-WRITE", file, "read", "readOnlyHint", "exec", "node:child_process.exec", 1)},
		"FS-PATH-TRAVERSAL":        {read, model.FSFingerprint("FS-PATH-TRAVERSAL", file, "read", "path", "node:fs.readFileSync", 1)},
	}
	for _, finding := range rules.Evaluate(r.Tools, r.Matches, false).Findings {
		w, ok := want[finding.ID]
		if !ok || finding.ToolID != id || *finding.Location != w.span || finding.Fingerprint != w.fingerprint {
			t.Fatalf("%+v", finding)
		}
		delete(want, finding.ID)
	}
	if len(want) != 0 {
		t.Fatalf("missing findings %v", want)
	}
}

func TestBrokenExactFileAndDetachedCommonJSExports(t *testing.T) {
	r := scan(t, map[string]string{
		"app.ts": setup + `import {run} from "./handler.js";
const {other}=require("./other");
s.tool("broken",run);
s.tool("detached",other);`,
		"handler.js": "const = ;", "handler.ts": "export function run(){}",
		"other.cjs": "module.exports={}; exports.other=()=>1;",
	})
	if len(r.Tools) != 2 || len(r.ParseErrors) != 1 || r.ParseErrors[0].Path != "handler.js" || len(r.UnresolvedRegistrations) != 2 {
		t.Fatalf("%+v", r)
	}
	for _, tool := range r.Tools {
		if *tool.SourceLocation != *tool.DeclarationLocation {
			t.Fatalf("%+v", tool)
		}
	}
}

func TestDottedFilenameImportAndDefaultHelperObject(t *testing.T) {
	r := scan(t, map[string]string{
		"app.ts": setup + `import {run} from "./read.tool";
import {run as missing} from "./missing.ts";
import helper from "./util";
s.tool("dotted", () => { helper.log(); return run(); });
s.tool("directDotted", run);
s.tool("badDefaultMember", helper.log);
s.tool("missing", missing);`,
		"read.tool.ts": "export function run(){ return 1; }\n",
		"util.ts":      "export default { log(){} };\n",
	})
	if len(r.Tools) != 4 || len(r.ParseErrors) != 0 {
		t.Fatalf("%+v", r)
	}
	if r.Tools[1].SourceLocation.Path != "read.tool.ts" || r.Tools[1].DeclarationLocation.Path != "app.ts" {
		t.Fatalf("directDotted=%+v", r.Tools[1])
	}
	if !slices.Equal(r.CrossFileHelperCalls, []model.HelperCall{
		{ToolID: "ts:app.ts:dotted", CalleeModule: "util.ts"},
		{ToolID: "ts:app.ts:dotted", CalleeModule: "read.tool.ts"},
	}) {
		t.Fatalf("helpers=%+v", r.CrossFileHelperCalls)
	}
	wantGaps := []model.UnresolvedRegistration{
		{Path: "app.ts", Line: 9, Reason: "unresolved_handler"},
		{Path: "app.ts", Line: 10, Reason: "unresolved_handler"},
	}
	if !slices.Equal(r.UnresolvedRegistrations, wantGaps) {
		t.Fatalf("gaps=%+v, want %+v", r.UnresolvedRegistrations, wantGaps)
	}
}

func TestExternalStarBarrelAndDestructuredExportConst(t *testing.T) {
	r := scan(t, map[string]string{
		"app.ts": setup + `import { run } from "./barrel.js";
import { aliased } from "./cjs_barrel.js";
s.tool("from_star", run);
s.tool("from_destructured", aliased);`,
		"barrel.ts":     `export * from "some-external-pkg"; export * from "./read.js";`,
		"read.ts":       `export function run() { return 1; }`,
		"cjs_barrel.ts": `export const { run: aliased } = require("./cjs_leaf.js");`,
		"cjs_leaf.js":   `exports.run = () => 2;`,
	})
	clean(t, r)
	if len(r.Tools) != 2 || r.Tools[0].SourceLocation.Path != "read.ts" || r.Tools[1].SourceLocation.Path != "cjs_leaf.js" {
		t.Fatalf("tools=%+v", r.Tools)
	}
}

func TestTSConfigHandlerAliases(t *testing.T) {
	files := map[string]string{
		"tsconfig.json": `{"compilerOptions":{"paths":{"@/*":["outer/*"]}}}`,
		"pkg/tsconfig.json": `{"compilerOptions":{"baseUrl":"src","paths":{
			"@/*":["fallback/*"], "@/tools/*":["missing/*","tools/*"],
			"@/tools/exact":["exact"], "escape/*":["../../../../*"], "capture/*":["*"]
		}}}`,
		"outer/tools/read.ts":            "export function run(){}",
		"pkg/src/tools/read.ts":          "export function run(){}",
		"pkg/src/exact.js":               "exports.run=()=>1",
		"pkg/src/fallback/tools/read.ts": "export function run(){}",
		"pkg/src/byBase/index.ts":        "export function run(){}",
		"pkg/app/main.ts": setup + `
import {run} from "@/tools/read.js";
import {run as exact} from "@/tools/exact";
const {run:byBase}=require("byBase");
s.tool("read",run);
s.tool("exact",exact);
s.tool("base",byBase);
`,
		"pkg2/main.ts": setup + `import {run} from "@/tools/read"; s.tool("outer",run);`,
	}
	r := scan(t, files)
	clean(t, r)
	var paths []string
	for _, tool := range r.Tools {
		paths = append(paths, tool.SourceLocation.Path)
	}
	if !slices.Equal(paths, []string{"pkg/src/tools/read.ts", "pkg/src/exact.js", "pkg/src/byBase/index.ts", "outer/tools/read.ts"}) {
		t.Fatal(paths)
	}
	for _, tc := range []struct{ paths, want string }{
		{`"@/*.js":["right/*"],"@/*":["wrong/*"]`, "right/lookup.ts"},
		{`"@/*":["wrong/*"],"@/*.js":["right/*"]`, "wrong/lookup.ts"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			r := scan(t, map[string]string{
				"tsconfig.json":   `{"compilerOptions":{"paths":{` + tc.paths + `}}}`,
				"app.ts":          setup + `import {lookup} from "@/lookup.js"; s.tool("lookup",lookup);`,
				"right/lookup.ts": "export function lookup(){}",
				"wrong/lookup.ts": "export function lookup(){}",
			})
			clean(t, r)
			if len(r.Tools) != 1 || r.Tools[0].SourceLocation.Path != tc.want {
				t.Fatal(r.Tools)
			}
		})
	}

	for _, spec := range []string{"escape/tools/read", "capture/../../../outer/tools/read", "/outer/tools/read", "unknown-package"} {
		files["pkg/app/main.ts"] = setup + fmt.Sprintf("import {run} from %q; s.tool('unknown',run);", spec)
		r := scan(t, files)
		if len(r.ParseErrors) != 0 || len(r.Tools) != 2 || len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_handler" {
			t.Fatalf("%s: %+v", spec, r)
		}
	}
}
