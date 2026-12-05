package typescript_test

import (
	"slices"
	"testing"
)

func TestResources(t *testing.T) {
	for _, lang := range []string{"ts", "js"} {
		path := "app." + lang
		r := scan(t, map[string]string{path: setup + `import {ResourceTemplate as Template} from '@modelcontextprotocol/sdk/server/mcp.js'
import {FastMCP} from 'fastmcp'
import {load} from './reader'
const template = new Template("file://{+path}", {})
s.registerResource("docs",template,{},load)
s.resource("docs","file://{+path}",load)
const fast = new FastMCP({})
fast.addResource({uri:"data://one",name:"one",load})
fast.addResourceTemplate({uriTemplate:"db://{table}/{id}",name:"rows",load})
unrelated.resource("no","no://",load)
s.resource(compute(),dynamic,load)
s.resource(compute(),dynamic,load)
`, "reader.js": "export function load(uri){return uri}"})
		want := []string{"file://{+path}", "file://{+path}#2", "data://one", "db://{table}/{id}", "?1", "?2"}
		if len(r.Resources) != len(want) || len(r.ParseErrors)+len(r.Tools) != 0 || len(r.UnresolvedRegistrations) != 2 {
			t.Fatalf("%+v", r)
		}
		for i, id := range want {
			res := r.Resources[i]
			if res.ResourceID != "res:"+lang+":"+path+":"+id || res.SourceLocation.Path != "reader.js" {
				t.Fatalf("%+v", res)
			}
		}
		if !slices.Equal(r.Resources[0].Parameters, []string{"path"}) || !slices.Equal(r.Resources[3].Parameters, []string{"id", "table"}) || r.Resources[3].Name != "rows" {
			t.Fatalf("%+v", r.Resources)
		}
	}
}

func TestLowResourceDispatch(t *testing.T) {
	const src = `import {Server} from '@modelcontextprotocol/sdk/server/index.js'
import * as S from '@modelcontextprotocol/sdk/types.js'
import {read} from './reader'
const low = new Server({})
low.setRequestHandler(S.ReadResourceRequestSchema, read)
low.setRequestHandler(S.ListResourcesRequestSchema, () => ({resources:[
    {uri:"doc://one",name:"one"}, {uri:"doc://missing",name:"missing"}
]}))
low.setRequestHandler(S.ListResourceTemplatesRequestSchema, () => {
    return {resourceTemplates:[{uriTemplate:"db://{table}/{id}",name:"rows"}]}
})
const other = new Server({})
other.setRequestHandler(S.ListResourcesRequestSchema, () => getResources())
`
	r := scan(t, map[string]string{"server.ts": src, "reader.ts": `export function read(req) {
  const uri = req.params.uri;
  if (uri.startsWith("db://")) return "row";
  switch (req.params.uri) {
    case "doc://one": return "one";
  }
  return dispatch(uri);
}`})
	if len(r.Resources) != 4 || len(r.Tools)+len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 2 {
		t.Fatalf("%+v", r)
	}
	for i, want := range []struct {
		path string
		line int
	}{{"reader.ts", 5}, {"server.ts", 7}, {"reader.ts", 3}, {"server.ts", 13}} {
		if loc := r.Resources[i].SourceLocation; loc.Path != want.path || loc.StartLine != want.line {
			t.Fatalf("resource %d: %+v", i, loc)
		}
	}
	if !slices.Equal(r.Resources[0].Parameters, []string{"uri"}) || !slices.Equal(r.Resources[2].Parameters, []string{"id", "table", "uri"}) ||
		r.Resources[3].ResourceID != "res:ts:server.ts:?1" {
		t.Fatalf("%+v", r.Resources)
	}
	for _, gap := range r.UnresolvedRegistrations {
		if gap.Reason != "unresolved_resource" {
			t.Fatal(gap)
		}
	}
}

func TestUntypedReceiverResourceRequestsRecordGaps(t *testing.T) {
	r := scan(t, map[string]string{"server.ts": `import * as S from '@modelcontextprotocol/sdk/types.js'
export function attach(srv: any) {
  srv.setRequestHandler(S.ListResourcesRequestSchema, () => ({ resources: [{ uri: "doc://a", name: "a" }] }));
  srv.setRequestHandler(S.ListResourceTemplatesRequestSchema, () => ({ resourceTemplates: [] }));
  srv.setRequestHandler(S.ReadResourceRequestSchema, (req: any) => req.params.uri);
}`})
	if len(r.ParseErrors) != 0 || len(r.Resources) != 3 || len(r.UnresolvedRegistrations) != 3 {
		t.Fatalf("%+v", r)
	}
	for _, gap := range r.UnresolvedRegistrations {
		if gap.Reason != "unresolved_resource" {
			t.Fatal(gap)
		}
	}
}
