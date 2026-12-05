package verify

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/mcpclient"
)

func TestMatchLiveResource(t *testing.T) {
	const uri = "doc://catalog/guide"
	const template = "doc://catalog/{name}"
	resource := mcpclient.LiveResource{URI: uri, Name: "Guide"}
	resourceTemplate := mcpclient.LiveResourceTemplate{URITemplate: template, Name: "Catalog document"}
	tests := []struct {
		name      string
		staticURI string
		resources []mcpclient.LiveResource
		templates []mcpclient.LiveResourceTemplate
		want      string
		found     bool
		ambiguous bool
	}{
		{
			name: "exact template", staticURI: template,
			resources: []mcpclient.LiveResource{resource}, templates: []mcpclient.LiveResourceTemplate{resourceTemplate},
			want: template, found: true,
		},
		{
			name: "exact concrete URI", staticURI: uri,
			resources: []mcpclient.LiveResource{resource}, templates: []mcpclient.LiveResourceTemplate{resourceTemplate},
			want: uri, found: true,
		},
		{
			name: "missing", staticURI: "doc://catalog/other",
			resources: []mcpclient.LiveResource{resource}, templates: []mcpclient.LiveResourceTemplate{resourceTemplate},
		},
		{
			name: "template cannot match a concrete URI by expansion", staticURI: uri,
			templates: []mcpclient.LiveResourceTemplate{resourceTemplate},
		},
		{
			name: "unknown static URI", resources: []mcpclient.LiveResource{{}}, templates: []mcpclient.LiveResourceTemplate{{}},
		},
		{
			name: "duplicate concrete URI", staticURI: uri,
			resources: []mcpclient.LiveResource{resource, resource}, found: true, ambiguous: true,
		},
		{
			name: "duplicate template", staticURI: template,
			templates: []mcpclient.LiveResourceTemplate{resourceTemplate, resourceTemplate}, found: true, ambiguous: true,
		},
		{
			name: "same URI in both inventories", staticURI: uri,
			resources: []mcpclient.LiveResource{resource},
			templates: []mcpclient.LiveResourceTemplate{{URITemplate: uri, Name: "Guide"}},
			found:     true, ambiguous: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, found, ambiguous := matchLiveResource(tt.staticURI, tt.resources, tt.templates)
			if got != tt.want || found != tt.found || ambiguous != tt.ambiguous {
				t.Errorf("matchLiveResource(%q) = (%q, %t, %t), want (%q, %t, %t)",
					tt.staticURI, got, found, ambiguous, tt.want, tt.found, tt.ambiguous)
			}
		})
	}
}

func TestSynthesizeResourceURI(t *testing.T) {
	tests := []struct{ name, template, param, payload, want string }{
		{"simple", "file://{path}", "path", "../restricted/id", "file://..%2Frestricted%2Fid"},
		{"reserved", "file://{+path}", "path", "../restricted/id", "file://../restricted/id"},
		{"other variables", "doc://{tenant}/{+path}", "path", "/restricted/id", "doc://telltale//restricted/id"},
		{"repeated variable", "{path}/{+path}", "path", "a/b", "a%2Fb/a/b"},
		{"unreserved", "{path}", "path", "AZaz09-._~", "AZaz09-._~"},
		{"simple reserved characters", "{path}", "path", ":/?#[]@!$&'()*+,;=", "%3A%2F%3F%23%5B%5D%40%21%24%26%27%28%29%2A%2B%2C%3B%3D"},
		{"all reserved characters", "{+path}", "path", ":/?#[]@!$&'()*+,;=", ":/?#[]@!$&'()*+,;="},
		{"simple percent", "{path}", "path", "%2f%zz%2g%", "%252f%25zz%252g%25"},
		{"reserved percent", "{+path}", "path", "%2f%zz%2g%", "%2f%25zz%252g%25"},
		{"unicode and whitespace", "{+path}", "path", "café 空\n", "caf%C3%A9%20%E7%A9%BA%0A"},
		{"unicode literal", "doc://café/{path}", "path", "x", "doc://caf%C3%A9/x"},
		{"literal percent", "doc://a%2fb/{path}", "path", "x", "doc://a%2fb/x"},
		{"empty payload", "doc://{path}", "path", "", "doc://"},
		{"dotted name", "doc://{user.path}", "user.path", "a/b", "doc://a%2Fb"},
		{"encoded name", "doc://{p%61th}", "p%61th", "a/b", "doc://a%2Fb"},
		{"low level template", "file://{+path}", "uri", "../restricted/id", "file://../restricted/id"},
		{"low level concrete", "file://workspace/example", "uri", "/restricted/id", "file:///restricted/id"},
		{"low level opaque scheme", "doc:guide", "uri", "a b", "doc:a%20b"},
		{"explicit uri variable", "doc://{uri}", "uri", "a/b", "doc://a%2Fb"},
		{"low level defaults discarded", "doc://{tenant}/{path}", "uri", "a/b", "doc://a/b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SynthesizeResourceURI(tt.template, tt.param, tt.payload)
			if err != nil || got != tt.want {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestSynthesizeResourceURIUnsupported(t *testing.T) {
	for _, template := range []string{
		"{?a}", "{#frag}", "{.path}", "{/path}", "{;path}", "{&path}", "{=path}",
		"{a,b}", "{+a,b}", "{path:3}", "{path*}", "{+path*}", "{}", "{+}",
		"{path", "path}", "{{path}}", "{path}}", "{path}{bad", "{path}{?a}",
		"{path-name}", "{path.}", "{.path}", "{path..name}", "{p%xx}", "{pa th}",
		"file://{other}", "file://plain", "", "file://a b/{path}", "file://%xx/{path}",
		"file://\x00/{path}", "file://\xff/{path}",
	} {
		t.Run(template, func(t *testing.T) {
			got, err := SynthesizeResourceURI(template, "path", "x")
			if got != "" || !errors.Is(err, ErrUnsupportedSchema) {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
	for _, tt := range []struct{ template, param, payload string }{
		{"{path}", "", "x"}, {"{path}", "Path", "x"}, {"{p%61th}", "path", "x"},
		{"{path}", "path", "\xff"}, {"file://{?a}", "uri", "x"},
		{"file://{path", "uri", "x"}, {"{path}", "uri", "x"},
	} {
		got, err := SynthesizeResourceURI(tt.template, tt.param, tt.payload)
		if got != "" || !errors.Is(err, ErrUnsupportedSchema) {
			t.Fatalf("%+v: got %q, %v", tt, got, err)
		}
	}
}

func TestSynthesizeResourceURILimits(t *testing.T) {
	tests := []struct {
		name, template, payload string
		supported               bool
	}{
		{"template at limit", strings.Repeat("a", 8192-6) + "{path}", "x", true},
		{"template over limit", strings.Repeat("a", 8192-5) + "{path}", "x", false},
		{"32 expressions", strings.Repeat("{path}", 32), "x", true},
		{"33 expressions", strings.Repeat("{path}", 33), "x", false},
		{"output at limit", "{path}", strings.Repeat("x", 2<<20), true},
		{"payload over limit", "{path}", strings.Repeat("x", (2<<20)+1), false},
		{"repeated output overflow", strings.Repeat("{path}", 32), strings.Repeat("x", (2<<20)/32+1), false},
		{"encoding overflow", "{path}", strings.Repeat("/", (2<<20)/3+1), false},
		{"literal overflow", "{path}x", strings.Repeat("x", 2<<20), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SynthesizeResourceURI(tt.template, "path", tt.payload)
			if tt.supported {
				if err != nil || len(got) > 2<<20 {
					t.Fatalf("length %d, error %v", len(got), err)
				}
			} else if got != "" || !errors.Is(err, ErrUnsupportedSchema) {
				t.Fatalf("length %d, error %v", len(got), err)
			}
		})
	}
}

func TestResourceURIPathDecoding(t *testing.T) {
	// A synthetic decoder demonstrates both wire forms recover the payload.
	// Actual server routing/decoding remains the resource integration suite's job.
	const payload = "../restricted/synthetic-id"
	for _, template := range []string{"file://{path}", "file://{+path}"} {
		uri, err := SynthesizeResourceURI(template, "path", payload)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := url.PathUnescape(strings.TrimPrefix(uri, "file://"))
		if err != nil || decoded != payload {
			t.Fatalf("decoded %q, error %v", decoded, err)
		}
	}
}

func TestMatchLiveResourceOrder(t *testing.T) {
	resources := []mcpclient.LiveResource{{URI: "doc:a"}, {URI: "doc:b"}}
	templates := []mcpclient.LiveResourceTemplate{{URITemplate: "doc:{name}"}, {URITemplate: "doc:{+name}"}}
	for _, uri := range []string{"doc:a", "doc:{name}", "missing"} {
		want, found, ambiguous := matchLiveResource(uri, resources, templates)
		slices.Reverse(resources)
		slices.Reverse(templates)
		got, gotFound, gotAmbiguous := matchLiveResource(uri, resources, templates)
		if got != want || gotFound != found || gotAmbiguous != ambiguous {
			t.Fatal("inventory order changed match")
		}
	}
}
