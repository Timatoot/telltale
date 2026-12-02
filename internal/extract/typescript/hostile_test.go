package typescript_test

import (
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestHostileInputs(t *testing.T) {
	for _, ext := range []string{".ts", ".js"} {
		for _, tc := range []struct{ name, input, reason string }{
			{"deep", strings.Repeat("[", 10000) + "0" + strings.Repeat("]", 10000), "depth_exceeded"},
			{"parentheses", strings.Repeat("(", 10000) + "0" + strings.Repeat(")", 10000), "depth_exceeded"},
			{"syntax", "const = ;", "syntax_error"}, {"nul", "/*\x00*/", "nul_byte"}, {"utf8", "/*\xff*/", "invalid_utf8"},
			{"expansion", strings.Repeat("s.tool('x',()=>0);", 1000), "resource_limit"},
		} {
			t.Run(ext+"/"+tc.name, func(t *testing.T) {
				path := "file" + ext
				r := extractSource(t, path, setup+"s.tool('first',()=>1);\n"+tc.input)
				want := model.ParseError{Path: path, Engine: string(model.SourceTreeSitter), Reason: tc.reason}
				if len(r.ParseErrors) != 1 || r.ParseErrors[0] != want || len(r.Tools)+len(r.UnresolvedDescriptions)+len(r.UnresolvedRegistrations) != 0 {
					t.Fatalf("errors=%+v, tools=%d", r.ParseErrors, len(r.Tools))
				}
			})
		}
	}
}

func TestBOMAndCRLF(t *testing.T) {
	r := extractSource(t, "app.ts", "\ufeff"+strings.ReplaceAll(setup, "\n", "\r\n")+"s.tool('bom',()=>1);\r\n")
	clean(t, r)
	if len(r.Tools) != 1 || r.Tools[0].MetadataLocation().StartLine != 4 || r.Tools[0].MetadataLocation().StartColumn != 1 {
		t.Fatalf("%+v", r.Tools)
	}
}

func TestSingleLineMinifiedJS(t *testing.T) {
	prefix := strings.ReplaceAll(setup, "\n", "") + "s.tool('large',()=>'"
	suffix := "');"
	r := extractSource(t, "app.min.js", prefix+strings.Repeat("x", (1<<20)-len(prefix)-len(suffix))+suffix)
	clean(t, r)
	if len(r.Tools) != 1 || r.Tools[0].ToolID != "js:app.min.js:large" || r.Tools[0].SourceLocation.StartLine != 1 {
		t.Fatalf("%+v", r.Tools)
	}
}
