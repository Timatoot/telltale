package appaudit

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseHandlerExpressionForms(t *testing.T) {
	cases := []struct {
		name         string
		expr         string
		wantOK       bool
		wantParam    string
		wantBody     string
		wantConsumed int
	}{
		{name: "anonymous function", expr: "function (e) { return e; }", wantOK: true, wantParam: "e", wantBody: " return e; "},
		{name: "named function", expr: "function handler(event) { return event; }", wantOK: true, wantParam: "event", wantBody: " return event; "},
		{name: "padded named function", expr: "function   namedHandler  ( evt ) { body }", wantOK: true, wantParam: "evt", wantBody: " body "},
		{name: "function with underscore name", expr: "function  _x( ) {}", wantOK: true, wantParam: "", wantBody: ""},
		{name: "function with trailing text", expr: "function (e) { return e; } trailing", wantOK: true, wantParam: "e", wantBody: " return e; ", wantConsumed: strings.Index("function (e) { return e; } trailing", "}") + 1},
		{name: "async function", expr: "async function (e) { return e; }", wantOK: true, wantParam: "e", wantBody: " return e; "},
		{name: "named async function", expr: "async function foo(e) { return e; }", wantOK: true, wantParam: "e", wantBody: " return e; "},
		{name: "async arrow", expr: "async (e) => { await e; }", wantOK: true, wantParam: "e", wantBody: " await e; "},
		{name: "async arrow with tab", expr: "async\t(e) => 1", wantOK: true, wantParam: "e", wantBody: "1"},
		{name: "async arrow extra spaces", expr: "async   (e) => 1", wantOK: true, wantParam: "e", wantBody: "1"},
		{name: "leading spaces arrow", expr: "  (e) => 1", wantOK: true, wantParam: "e", wantBody: "1"},
		{name: "single ident arrow", expr: "e => 1", wantOK: true, wantParam: "e", wantBody: "1"},
		{name: "block arrow", expr: "event => { return event; }", wantOK: true, wantParam: "event", wantBody: " return event; "},
		{name: "no param arrow", expr: "() => 1", wantOK: true, wantParam: "", wantBody: "1"},
		{name: "spaced arrow body", expr: "e =>    1", wantOK: true, wantParam: "e", wantBody: "1"},
		{name: "multiple params first identifier", expr: "(a, b) => a", wantOK: true, wantParam: "a", wantBody: "a"},
		{name: "destructured param", expr: "({x}) => x", wantOK: true, wantParam: "", wantBody: "x"},
		{name: "block arrow with trailing text", expr: "(e) => { return e; } trailing", wantOK: true, wantParam: "e", wantBody: " return e; ", wantConsumed: strings.Index("(e) => { return e; } trailing", "}") + 1},
		{name: "empty", expr: "", wantOK: false},
		{name: "whitespace only", expr: "   ", wantOK: false},
		{name: "function keyword only", expr: "function", wantOK: false},
		{name: "function name only", expr: "function foo", wantOK: false},
		{name: "function missing body brace", expr: "function (e)", wantOK: false},
		{name: "function arrow body rejected", expr: "function (e) => 1", wantOK: false},
		{name: "function unmatched params", expr: "function (e { body }", wantOK: false},
		{name: "function unmatched body", expr: "function (e) { body", wantOK: false},
		{name: "function numeric name", expr: "function 123() {}", wantOK: false},
		{name: "arrow missing body", expr: "(e) =>", wantOK: false},
		{name: "arrow trailing spaces no body", expr: "(e) =>   ", wantOK: false},
		{name: "arrow wrong operator", expr: "(e) = x", wantOK: false},
		{name: "arrow truncated operator", expr: "(e) =", wantOK: false},
		{name: "paren params without arrow", expr: "(e)", wantOK: false},
		{name: "ident without arrow", expr: "e", wantOK: false},
		{name: "ident truncated arrow", expr: "e =", wantOK: false},
		{name: "arrow unmatched body brace", expr: "e => {", wantOK: false},
		{name: "arrow unmatched params paren", expr: "(e => {}", wantOK: false},
		{name: "bare arrow token", expr: "=>", wantOK: false},
		{name: "numeric param", expr: "1 => 1", wantOK: false},
		{name: "array param unsupported", expr: "[a] => a", wantOK: false},
		{name: "async keyword only", expr: "async", wantOK: false},
		{name: "async trailing spaces", expr: "async   ", wantOK: false},
		{name: "single paren missing arrow", expr: "()", wantOK: false},
		{name: "unmatched param list", expr: "(a, b", wantOK: false},
		{name: "expression body arrow", expr: "(e) => x", wantOK: true, wantParam: "e", wantBody: "x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseHandlerExpression(tc.expr)
			if got.ok != tc.wantOK {
				t.Fatalf("parseHandlerExpression(%q).ok = %v, want %v (%+v)", tc.expr, got.ok, tc.wantOK, got)
			}
			if !tc.wantOK {
				return
			}
			wantConsumed := tc.wantConsumed
			if wantConsumed == 0 {
				wantConsumed = len(tc.expr)
			}
			if got.param != tc.wantParam || got.body != tc.wantBody || got.consumed != wantConsumed {
				t.Fatalf("parseHandlerExpression(%q) = (param=%q body=%q consumed=%d), want (%q,%q,%d)",
					tc.expr, got.param, got.body, got.consumed, tc.wantParam, tc.wantBody, wantConsumed)
			}
		})
	}
}

func TestParseHandlerSubstringParensAndSemicolons(t *testing.T) {
	okCases := []struct {
		name  string
		expr  string
		param string
		body  string
	}{
		{name: "trailing semicolon", expr: "(e) => { return e; };", param: "e", body: " return e; "},
		{name: "multiple semicolons", expr: "(e) => { return e; };;;", param: "e", body: " return e; "},
		{name: "open paren without arrow", expr: "(e) => 1", param: "e", body: "1"},
		{name: "nested outer parens", expr: "((e) => { return e; });;", param: "e", body: " return e; "},
		{name: "paren wrapped expression arrow", expr: "( e => 1 );", param: "e", body: "1"},
		{name: "paren wrapped single", expr: "((e)=>1)", param: "e", body: "1"},
	}
	for _, tc := range okCases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseHandlerSubstring(tc.expr)
			if !got.ok || got.param != tc.param || got.body != tc.body {
				t.Fatalf("parseHandlerSubstring(%q) = %+v, want param=%q body=%q", tc.expr, got, tc.param, tc.body)
			}
		})
	}
	for _, expr := range []string{"((e)=>1))", "((e)=>1", "((e)=>1)(", ""} {
		t.Run("invalid/"+expr, func(t *testing.T) {
			if got := parseHandlerSubstring(expr); got.ok {
				t.Fatalf("parseHandlerSubstring(%q) = %+v, want not ok", expr, got)
			}
		})
	}
}

func TestResolveHandlerNamedAliasesAndDepth(t *testing.T) {
	inline := " (e) => { return e; } "
	got := resolveHandler("unused", inline, 2)
	if !got.ok || got.param != "e" {
		t.Fatalf("resolveHandler at depth 2 = %+v, want ok", got)
	}
	if got := resolveHandler("unused", inline, 3); got.ok {
		t.Fatalf("resolveHandler at depth 3 = %+v, want not ok", got)
	}
	if got := resolveHandler("unused", "   ", 0); got.ok {
		t.Fatalf("resolveHandler blank = %+v, want not ok", got)
	}

	aliasText := "const h1 = h2; const h2 = (e) => { return e; };"
	got = resolveHandler(aliasText, "h1", 0)
	if !got.ok || got.param != "e" || got.body != " return e; " {
		t.Fatalf("resolveHandler alias = %+v, want resolved arrow", got)
	}

	deepText := "const a = b; const b = c; const c = d; const d = (e) => { return e; };"
	if got := resolveHandler(deepText, "a", 0); got.ok {
		t.Fatalf("resolveHandler deep alias chain = %+v, want depth cap rejection", got)
	}
	if got := resolveNamedHandler(aliasText, "h2", 2); !got.ok {
		t.Fatalf("resolveNamedHandler at depth 2 = %+v, want ok", got)
	}
	if got := resolveNamedHandler(aliasText, "h2", 3); got.ok {
		t.Fatalf("resolveNamedHandler at depth 3 = %+v, want not ok", got)
	}
	if got := resolveNamedHandler("const h =   ", "h", 0); got.ok {
		t.Fatalf("resolveNamedHandler trailing spaces = %+v, want not ok", got)
	}
	if got := resolveNamedHandler("const h = other;", "h", 0); got.ok {
		t.Fatalf("resolveNamedHandler unresolved alias = %+v, want not ok", got)
	}
	fnText := "function handle(event) { return event; }"
	got = resolveHandler(fnText, "handle", 0)
	if !got.ok || got.param != "event" || got.body != " return event; " {
		t.Fatalf("resolveHandler function = %+v", got)
	}
}

func TestExtractHandlerParamCases(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"event", "event"},
		{"  event  ", "event"},
		{"event, other", "event"},
		{"event = 1", "event"},
		{"_$x1", "_$x1"},
		{"{x}", ""},
		{"{ origin, data }", ""},
		{"[x]", ""},
		{"...args", ""},
		{"/* c */ event", "event"},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			if got := extractHandlerParam(tc.raw); got != tc.want {
				t.Fatalf("extractHandlerParam(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestDestructureHelpers(t *testing.T) {
	entryCases := []struct {
		item        string
		wantKey     string
		wantBinding string
		wantOK      bool
	}{
		{item: "origin", wantKey: "origin", wantBinding: "origin", wantOK: true},
		{item: "origin: src", wantKey: "origin", wantBinding: "src", wantOK: true},
		{item: "origin : src", wantKey: "origin", wantBinding: "src", wantOK: true},
		{item: "origin = default", wantKey: "origin", wantBinding: "origin", wantOK: true},
		{item: "origin: src = null", wantKey: "origin", wantBinding: "src", wantOK: true},
		{item: "=origin", wantKey: "", wantBinding: "", wantOK: false},
		{item: "0bad: src", wantKey: "", wantBinding: "", wantOK: false},
		{item: "key: 0bad", wantKey: "", wantBinding: "", wantOK: false},
		{item: "a: b: c", wantKey: "", wantBinding: "", wantOK: false},
		{item: ":source", wantKey: "", wantBinding: "", wantOK: false},
		{item: "", wantKey: "", wantBinding: "", wantOK: false},
	}
	for _, tc := range entryCases {
		t.Run(tc.item, func(t *testing.T) {
			key, binding, ok := parseDestructureEntry(tc.item)
			if key != tc.wantKey || binding != tc.wantBinding || ok != tc.wantOK {
				t.Fatalf("parseDestructureEntry(%q) = (%q,%q,%v), want (%q,%q,%v)",
					tc.item, key, binding, ok, tc.wantKey, tc.wantBinding, tc.wantOK)
			}
		})
	}

	innerCases := []struct {
		inner       string
		wantOrigins []string
		wantSources []string
	}{
		{inner: "origin, source", wantOrigins: []string{"origin"}, wantSources: []string{"source"}},
		{inner: "origin: o, source: s", wantOrigins: []string{"o"}, wantSources: []string{"s"}},
		{inner: "..., origin, foo, source", wantOrigins: []string{"origin"}, wantSources: []string{"source"}},
		{inner: ", origin,, source", wantOrigins: []string{"origin"}, wantSources: []string{"source"}},
		{inner: "", wantOrigins: nil, wantSources: nil},
	}
	for _, tc := range innerCases {
		t.Run(tc.inner, func(t *testing.T) {
			origins, sources := extractDestructuredOriginSource(tc.inner)
			if !reflect.DeepEqual(origins, tc.wantOrigins) || !reflect.DeepEqual(sources, tc.wantSources) {
				t.Fatalf("extractDestructuredOriginSource(%q) = (%v,%v), want (%v,%v)",
					tc.inner, origins, sources, tc.wantOrigins, tc.wantSources)
			}
		})
	}
}

func TestCollectOriginSourceRefsClassification(t *testing.T) {
	refs := collectOriginSourceRefs("event", "const o = event.origin; const s = event.source; const { origin: destO, source: destS } = event;")
	kindCases := []struct {
		expr string
		kind string
		ok   bool
	}{
		{"event.origin", "origin", true},
		{"event?.origin", "origin", true},
		{`event["origin"]`, "origin", true},
		{"event.source", "source", true},
		{`event['source']`, "source", true},
		{"o", "origin", true},
		{"s", "source", true},
		{"destO", "origin", true},
		{"destS", "source", true},
		{"other", "", false},
	}
	for _, tc := range kindCases {
		t.Run(tc.expr, func(t *testing.T) {
			kind, ok := refs.matchKind(tc.expr)
			if kind != tc.kind || ok != tc.ok {
				t.Fatalf("matchKind(%q) = (%q,%v), want (%q,%v)", tc.expr, kind, ok, tc.kind, tc.ok)
			}
		})
	}

	destructRefs := collectOriginSourceRefs("{ origin, source: src }", "")
	if kind, ok := destructRefs.matchKind("origin"); kind != "origin" || !ok {
		t.Fatalf("destructured origin match = (%q,%v)", kind, ok)
	}
	if kind, ok := destructRefs.matchKind("src"); kind != "source" || !ok {
		t.Fatalf("destructured source match = (%q,%v)", kind, ok)
	}

	noParamRefs := collectOriginSourceRefs("", "")
	if kind, ok := noParamRefs.matchKind("event.origin"); kind != "origin" || !ok {
		t.Fatalf("no-param origin match = (%q,%v)", kind, ok)
	}
	if kind, ok := noParamRefs.matchKind("window.event.source"); kind != "source" || !ok {
		t.Fatalf("no-param source match = (%q,%v)", kind, ok)
	}

	multAlias := collectOriginSourceRefs("event", "const a = event.origin; const b = event.origin;")
	if kind, ok := multAlias.matchKind("b"); kind != "origin" || !ok {
		t.Fatalf("second origin alias match = (%q,%v)", kind, ok)
	}
	multDestruct := collectOriginSourceRefs("event", "const { origin: a } = event; const { origin: b } = event;")
	if kind, ok := multDestruct.matchKind("b"); kind != "origin" || !ok {
		t.Fatalf("second destructured alias match = (%q,%v)", kind, ok)
	}

	sourceOnly := collectOriginSourceRefs("{ source }", "")
	if len(sourceOnly.allCores()) != 1 {
		t.Fatalf("source-only core count = %d, want 1", len(sourceOnly.allCores()))
	}
	if kind, ok := sourceOnly.matchKind("source"); kind != "source" || !ok {
		t.Fatalf("source-only match = (%q,%v)", kind, ok)
	}

	malformed := collectOriginSourceRefs("}", "")
	if len(malformed.allCores()) != 0 {
		t.Fatalf("malformed params produced cores: %d", len(malformed.allCores()))
	}
}

func TestUnwrapOuterParensAndBrokenOriginValues(t *testing.T) {
	unwrapCases := []struct {
		in   string
		want string
	}{
		{"((x))", "x"},
		{"( x )", "x"},
		{"(x", "(x"},
		{"x)", "x)"},
		{"(x) + (y)", "(x) + (y)"},
		{"", ""},
		{"( )", ""},
		{"((x)", "((x)"},
		{")x(", ")x("},
	}
	for _, tc := range unwrapCases {
		t.Run(tc.in, func(t *testing.T) {
			if got := unwrapOuterParens(tc.in); got != tc.want {
				t.Fatalf("unwrapOuterParens(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	broken := []string{"", `""`, `''`, "``", `"*"`, `'*'`, "`*`", `"null"`, `'null'`, "`null`", "null", "undefined", "true", "false", "0", "1", "NaN"}
	for _, value := range broken {
		if !isBrokenOriginValue(value) {
			t.Errorf("isBrokenOriginValue(%q) = false, want true", value)
		}
	}
	for _, value := range []string{`"__STR__"`, "window.parent", "event.source", "(event.origin)", "2"} {
		if isBrokenOriginValue(value) {
			t.Errorf("isBrokenOriginValue(%q) = true, want false", value)
		}
	}
	if !isBrokenOriginValue("('')") {
		t.Fatal("isBrokenOriginValue(\"('')\") = false, want true")
	}
}

func TestHandlerValidatesMessageSourceCases(t *testing.T) {
	cases := []struct {
		name    string
		handler parsedHandler
		want    bool
	}{
		{name: "not ok", handler: parsedHandler{body: "if (event.origin !== x) return;"}, want: false},
		{name: "empty body", handler: parsedHandler{ok: true, rawParams: "event", body: "   "}, want: false},
		{name: "origin equality", handler: parsedHandler{ok: true, rawParams: "event", body: `if (event.origin !== "https://host.example") return;`}, want: true},
		{name: "source equality", handler: parsedHandler{ok: true, rawParams: "event", body: `if (event.source !== window.parent) return;`}, want: true},
		{name: "reversed comparison", handler: parsedHandler{ok: true, rawParams: "event", body: `if ("https://host.example" !== event.origin) return;`}, want: true},
		{name: "self comparison", handler: parsedHandler{ok: true, rawParams: "event", body: `if (event.origin === event.origin) return;`}, want: false},
		{name: "wildcard comparison", handler: parsedHandler{ok: true, rawParams: "event", body: `if (event.origin === "*") return;`}, want: false},
		{name: "empty literal comparison", handler: parsedHandler{ok: true, rawParams: "event", body: `if (event.origin === "") return;`}, want: false},
		{name: "null comparison", handler: parsedHandler{ok: true, rawParams: "event", body: `if (event.origin === null) return;`}, want: false},
		{name: "bare read", handler: parsedHandler{ok: true, rawParams: "event", body: `console.log(event.origin);`}, want: false},
		{name: "includes allowlist", handler: parsedHandler{ok: true, rawParams: "event", body: `if (!allowed.includes(event.origin)) return;`}, want: true},
		{name: "has allowlist", handler: parsedHandler{ok: true, rawParams: "event", body: `if (!allowed.has(event.origin)) return;`}, want: true},
		{name: "regex test", handler: parsedHandler{ok: true, rawParams: "event", body: `if (!/^https/.test(event.origin)) return;`}, want: true},
		{name: "indexOf check", handler: parsedHandler{ok: true, rawParams: "event", body: `if (allowed.indexOf(event.origin) !== -1) return;`}, want: true},
		{name: "startsWith valid", handler: parsedHandler{ok: true, rawParams: "event", body: `if (!event.origin.startsWith("https://host.example")) return;`}, want: true},
		{name: "startsWith empty invalid", handler: parsedHandler{ok: true, rawParams: "event", body: `if (event.origin.startsWith("")) return;`}, want: false},
		{name: "first startsWith empty second valid", handler: parsedHandler{ok: true, rawParams: "event", body: `if (event.origin.startsWith("") || event.origin.startsWith("https://host.example")) return;`}, want: true},
		{name: "endsWith valid", handler: parsedHandler{ok: true, rawParams: "event", body: `if (!event.origin.endsWith(".host.example")) return;`}, want: true},
		{name: "match valid", handler: parsedHandler{ok: true, rawParams: "event", body: `if (!event.origin.match(/^https/)) return;`}, want: true},
		{name: "new URL", handler: parsedHandler{ok: true, rawParams: "event", body: `const u = new URL(event.origin); if (u.hostname !== "host") return;`}, want: true},
		{name: "helper isAllowed", handler: parsedHandler{ok: true, rawParams: "event", body: `if (!isAllowed(event.origin)) return;`}, want: true},
		{name: "object helper validate", handler: parsedHandler{ok: true, rawParams: "event", body: `if (!validator.validateOrigin(event.origin)) return;`}, want: true},
		{name: "switch validation", handler: parsedHandler{ok: true, rawParams: "event", body: `switch (event.origin) { case "https://host.example": break; }`}, want: true},
		{name: "first self comparison then valid", handler: parsedHandler{ok: true, rawParams: "event", body: `event.origin === event.origin; if (event.origin !== "https://host.example") return;`}, want: true},
		{name: "destructured origin param", handler: parsedHandler{ok: true, rawParams: "{ origin, data }", body: `if (origin !== "https://host.example") return;`}, want: true},
		{name: "destructured renamed source param", handler: parsedHandler{ok: true, rawParams: "{ source: src }", body: `if (src !== window.parent) return;`}, want: true},
		{name: "destructured only source", handler: parsedHandler{ok: true, rawParams: "{ source }", body: `if (source !== window.parent) return;`}, want: true},
		{name: "no param event origin", handler: parsedHandler{ok: true, rawParams: "", body: `if (event.origin !== "https://host.example") return;`}, want: true},
		{name: "no param window event source", handler: parsedHandler{ok: true, rawParams: "", body: `if (window.event.source !== window.parent) return;`}, want: true},
		{name: "alias second origin used", handler: parsedHandler{ok: true, rawParams: "event", body: `const a = event.origin; const b = event.origin; if (b !== "https://host.example") return;`}, want: true},
		{name: "destruct alias second used", handler: parsedHandler{ok: true, rawParams: "event", body: `const { origin: a } = event; const { origin: b } = event; if (b !== "https://host.example") return;`}, want: true},
		{name: "dollar param", handler: parsedHandler{ok: true, rawParams: "$e", body: `if ($e.origin !== "https://host.example") return;`}, want: true},
		{name: "bracket origin", handler: parsedHandler{ok: true, rawParams: "event", body: `if (event["origin"] !== "https://host.example") return;`}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := handlerValidatesMessageSource(tc.handler); got != tc.want {
				t.Fatalf("handlerValidatesMessageSource(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestExtractOperandLeftCases(t *testing.T) {
	delimiterCases := []string{";", "{", "}", ",", ":", "=", "&", "|", "\n"}
	for _, sep := range delimiterCases {
		t.Run("delimiter/"+sep, func(t *testing.T) {
			text := "left" + sep + "right"
			if got := extractOperandLeft(text, len(text)); got != "right" {
				t.Fatalf("extractOperandLeft(%q, %d) = %q, want right", text, len(text), got)
			}
		})
	}
	cases := []struct {
		name    string
		text    string
		opStart int
		want    string
	}{
		{name: "simple", text: "event.origin === x", opStart: strings.Index("event.origin === x", "==="), want: "event.origin"},
		{name: "nested call left", text: "f(g(x)) === y", opStart: strings.Index("f(g(x)) === y", "==="), want: "f(g(x))"},
		{name: "nested call left after delimiter", text: "a; f(g(x)) === y", opStart: strings.Index("a; f(g(x)) === y", "==="), want: "f(g(x))"},
		{name: "inside call parens", text: "f(event.origin === x)", opStart: strings.Index("f(event.origin === x)", "==="), want: "event.origin"},
		{name: "brackets nested", text: "arr[i[0]] === x", opStart: strings.Index("arr[i[0]] === x", "==="), want: "arr[i[0]]"},
		{name: "inside brackets", text: "arr[event.origin === x]", opStart: strings.Index("arr[event.origin === x]", "==="), want: "event.origin"},
		{name: "semicolon before bracketed operand", text: "a; arr[0] === x", opStart: strings.Index("a; arr[0] === x", "==="), want: "arr[0]"},
		{name: "semicolon inside call", text: "f(a;b) === x", opStart: strings.Index("f(a;b) === x", "==="), want: "f(a;b)"},
		{name: "semicolon inside bracket", text: "arr[a;b] === x", opStart: strings.Index("arr[a;b] === x", "==="), want: "arr[a;b]"},
		{name: "ternary question", text: "cond ? right", opStart: len("cond ? right"), want: "right"},
		{name: "optional chain preserved", text: "cond?.right", opStart: len("cond?.right"), want: "cond?.right"},
		{name: "question at end", text: "cond?", opStart: len("cond?"), want: ""},
		{name: "question inside call", text: "f(a ? b) === x", opStart: strings.Index("f(a ? b) === x", "==="), want: "f(a ? b)"},
		{name: "question inside brackets", text: "arr[a ? b] === x", opStart: strings.Index("arr[a ? b] === x", "==="), want: "arr[a ? b]"},
		{name: "bang negation", text: "!x===y", opStart: strings.Index("!x===y", "==="), want: "x"},
		{name: "bang inside parens", text: "(!x) === y", opStart: strings.Index("(!x) === y", "==="), want: "(!x)"},
		{name: "bang inside brackets", text: "[!x] === y", opStart: strings.Index("[!x] === y", "==="), want: "[!x]"},
		{name: "paren stop at zero", text: "(x===y)", opStart: strings.Index("(x===y)", "==="), want: "x"},
		{name: "bracket stop", text: "arr[x===y]", opStart: strings.Index("arr[x===y]", "==="), want: "x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractOperandLeft(tc.text, tc.opStart); got != tc.want {
				t.Fatalf("extractOperandLeft(%q, %d) = %q, want %q", tc.text, tc.opStart, got, tc.want)
			}
		})
	}
}

func TestExtractOperandRightCases(t *testing.T) {
	delimiterCases := []string{";", "{", "}", ",", ":", "=", "&", "|", "\n"}
	for _, sep := range delimiterCases {
		t.Run("delimiter/"+sep, func(t *testing.T) {
			text := "x===right" + sep + "tail"
			if got := extractOperandRight(text, len("x===")); got != "right" {
				t.Fatalf("extractOperandRight(%q, %d) = %q, want right", text, len("x==="), got)
			}
		})
	}
	cases := []struct {
		name  string
		text  string
		opEnd int
		want  string
	}{
		{name: "simple", text: "x===b;c", opEnd: 4, want: "b"},
		{name: "end of text", text: "x===b", opEnd: 4, want: "b"},
		{name: "unmatched close paren", text: "x===b)", opEnd: 4, want: "b"},
		{name: "nested call right", text: "x===f(g(a))", opEnd: 4, want: "f(g(a))"},
		{name: "parens with semicolon", text: "x===(a;b);c", opEnd: 4, want: "(a;b)"},
		{name: "top level semicolon", text: "x===a;b", opEnd: 4, want: "a"},
		{name: "unmatched close bracket", text: "x===b]", opEnd: 4, want: "b"},
		{name: "nested brackets", text: "x===arr[i[0]]", opEnd: 4, want: "arr[i[0]]"},
		{name: "bracket with comma", text: "x===arr[a,b];c", opEnd: 4, want: "arr[a,b]"},
		{name: "optional chain right", text: "x===obj?.prop", opEnd: 4, want: "obj?.prop"},
		{name: "ternary question", text: "x===a ? b : c", opEnd: 4, want: "a"},
		{name: "question at end", text: "x===a?", opEnd: 4, want: "a"},
		{name: "question inside parens", text: "x===(a ? b)", opEnd: 4, want: "(a ? b)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractOperandRight(tc.text, tc.opEnd); got != tc.want {
				t.Fatalf("extractOperandRight(%q, %d) = %q, want %q", tc.text, tc.opEnd, got, tc.want)
			}
		})
	}
}
