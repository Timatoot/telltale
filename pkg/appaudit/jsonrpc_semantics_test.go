package appaudit

import (
	"strings"
	"testing"
)

func jsonrpcHandler(rawParams, body string) parsedHandler {
	return parsedHandler{rawParams: rawParams, body: body, ok: true}
}

func TestIsPureJSONRPCResponseDispatchCases(t *testing.T) {
	canonical := `const p = pendingRequests.get(event.data.id); if (p) p.resolve(event.data.result);`
	cases := []struct {
		name    string
		handler parsedHandler
		want    bool
	}{
		{name: "not ok", handler: parsedHandler{rawParams: "event", body: canonical}, want: false},
		{name: "empty body", handler: jsonrpcHandler("event", "   "), want: false},
		{name: "canonical id result", handler: jsonrpcHandler("event", canonical), want: true},
		{
			name:    "jsonrpc id result",
			handler: jsonrpcHandler("event", `if (event.data.jsonrpc !== "2.0") return; const p = pendingRequests.get(event.data.id); if (p) p.resolve(event.data.result);`),
			want:    true,
		},
		{
			name:    "jsonrpc with id only",
			handler: jsonrpcHandler("event", `if (event.data.jsonrpc === "2.0") { const id = event.data.id; }`),
			want:    true,
		},
		{
			name:    "jsonrpc with result only",
			handler: jsonrpcHandler("event", `if (event.data.jsonrpc === "2.0") { const r = event.data.result; }`),
			want:    true,
		},
		{
			name:    "jsonrpc with error only",
			handler: jsonrpcHandler("event", `if (event.data.jsonrpc) return; const e = event.data.error;`),
			want:    true,
		},
		{
			name:    "no jsonrpc id and error",
			handler: jsonrpcHandler("event", `const e = event.data.error; const i = event.data.id;`),
			want:    true,
		},
		{
			name:    "destructured data parameter",
			handler: jsonrpcHandler("{ data }", `const p = pendingRequests.get(data.id); if (p) p.resolve(data.result);`),
			want:    true,
		},
		{
			name:    "bracket data access",
			handler: jsonrpcHandler("event", `const p = pendingRequests.get(event["data"].id); if (p) p.resolve(event["data"].result);`),
			want:    true,
		},
		{
			name:    "destructured data declaration colon form",
			handler: jsonrpcHandler("event", `const { data: payload } = event; const p = pendingRequests.get(payload.id); if (p) p.resolve(payload.result);`),
			want:    true,
		},
		{
			name:    "optional data access",
			handler: jsonrpcHandler("event", `const p = pendingRequests.get(event?.data?.id); if (p) p.resolve(event?.data?.result);`),
			want:    true,
		},
		{
			name:    "new error allowed",
			handler: jsonrpcHandler("event", `if (!event.data) { throw new Error("bad"); } const p = pendingRequests.get(event.data.id); if (p) p.resolve(event.data.result);`),
			want:    true,
		},
		{
			name:    "sink in string literal rejected by code scan",
			handler: jsonrpcHandler("event", `const label = "innerHTML"; const p = pendingRequests.get(event.data.id); if (p) p.resolve(event.data.result);`),
			want:    false,
		},
		{
			name:    "forbidden identifier only",
			handler: jsonrpcHandler("event", `const doc = document; const p = pendingRequests.get(event.data.id); if (p) p.resolve(event.data.result);`),
			want:    false,
		},
		{
			name:    "forbidden attribute only",
			handler: jsonrpcHandler("event", `const u = target.href; const p = pendingRequests.get(event.data.id); if (p) p.resolve(event.data.result);`),
			want:    false,
		},
		{
			name:    "disallowed new expression",
			handler: jsonrpcHandler("event", `const w = new Widget(); const p = pendingRequests.get(event.data.id); if (p) p.resolve(event.data.result);`),
			want:    false,
		},
		{
			name:    "method word rejected",
			handler: jsonrpcHandler("event", `const method = event.data.id; const p = pendingRequests.get(event.data.result);`),
			want:    false,
		},
		{
			name:    "non declaration assignment",
			handler: jsonrpcHandler("event", `state = 1; const p = pendingRequests.get(event.data.id); if (p) p.resolve(event.data.result);`),
			want:    false,
		},
		{
			name:    "unknown call rejected",
			handler: jsonrpcHandler("event", `unknown(event.data.id); const p = pendingRequests.get(event.data.result);`),
			want:    false,
		},
		{
			name:    "jsonrpc without id result error",
			handler: jsonrpcHandler("event", `const x = event.data.jsonrpc;`),
			want:    false,
		},
		{
			name:    "no jsonrpc id only",
			handler: jsonrpcHandler("event", `const x = event.data.id;`),
			want:    false,
		},
		{
			name:    "no jsonrpc result only",
			handler: jsonrpcHandler("event", `const x = event.data.result;`),
			want:    false,
		},
		{
			name:    "destructured missing data key",
			handler: jsonrpcHandler("{ id }", canonical),
			want:    false,
		},
		{
			name:    "raw params prefix only not destructed",
			handler: jsonrpcHandler("{ data ,]", `const p = pendingRequests.get(data.id); if (p) p.resolve(data.result);`),
			want:    false,
		},
		{
			name:    "empty raw params",
			handler: jsonrpcHandler("", canonical),
			want:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPureJSONRPCResponseDispatch(tc.handler); got != tc.want {
				t.Fatalf("isPureJSONRPCResponseDispatch(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestHasDestructuredKeyCases(t *testing.T) {
	cases := []struct {
		inner  string
		target string
		want   bool
	}{
		{"data", "data", true},
		{" data ", "data", true},
		{"data: payload", "data", true},
		{"origin, data", "data", true},
		{"...rest", "rest", false},
		{"originalData", "data", false},
		{"datasource", "data", false},
		{"", "data", false},
		{",", "data", false},
		{"other", "data", false},
	}
	for _, tc := range cases {
		t.Run(tc.inner+"/"+tc.target, func(t *testing.T) {
			if got := hasDestructuredKey(tc.inner, tc.target); got != tc.want {
				t.Fatalf("hasDestructuredKey(%q, %q) = %v, want %v", tc.inner, tc.target, got, tc.want)
			}
		})
	}
}

func TestHasStructuralJSONRPCPropCases(t *testing.T) {
	cases := []struct {
		name string
		code string
		prop string
		want bool
	}{
		{name: "dot access", code: "event.data.result", prop: "result", want: true},
		{name: "optional dot access", code: "event.data?.result", prop: "result", want: true},
		{name: "bracket double", code: `event.data["result"]`, prop: "result", want: true},
		{name: "bracket single", code: `event.data['result']`, prop: "result", want: true},
		{name: "paren receiver", code: "(foo).result", prop: "result", want: true},
		{name: "bracket receiver", code: "arr[0].result", prop: "result", want: true},
		{name: "destructured prop", code: "{ result: r }", prop: "result", want: true},
		{name: "second destructured block", code: "foo({a}); bar({result})", prop: "result", want: true},
		{name: "property prefix only", code: "event.resultData", prop: "result", want: false},
		{name: "unrelated", code: "foo()", prop: "result", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasStructuralJSONRPCProp(tc.code, tc.prop); got != tc.want {
				t.Fatalf("hasStructuralJSONRPCProp(%q, %q) = %v, want %v", tc.code, tc.prop, got, tc.want)
			}
		})
	}
}

func TestHasDisallowedNewExpressionCases(t *testing.T) {
	cases := []struct {
		code string
		want bool
	}{
		{"new Widget()", true},
		{"new URL(x)", true},
		{"new\nWidget()", true},
		{"new Error('x'); new Widget()", true},
		{"new Error('x')", false},
		{"new Error ('x')", false},
		{"foo()", false},
		{"renew()", false},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			if got := hasDisallowedNewExpression(tc.code); got != tc.want {
				t.Fatalf("hasDisallowedNewExpression(%q) = %v, want %v", tc.code, got, tc.want)
			}
		})
	}
}

func TestHasNonDeclarationAssignmentCases(t *testing.T) {
	cases := []struct {
		code string
		want bool
	}{
		{code: "", want: false},
		{code: "const a = 1;", want: false},
		{code: "let b = 2;", want: false},
		{code: "var c = 3;", want: false},
		{code: "const { a } = obj;", want: false},
		{code: "let { a: b, c } = obj;", want: false},
		{code: "const x={ a: 1 };", want: false},
		{code: "const x=(1);", want: false},
		{code: "const a = 1; let b = 2;", want: false},
		{code: "foo(); const { a } = obj;", want: false},
		{code: "function f() { const { a } = obj; }", want: false},
		{code: "function f() { foo(); let x = 1; }", want: false},
		{code: "a == b", want: false},
		{code: "a === b", want: false},
		{code: "a != b", want: false},
		{code: "a !== b", want: false},
		{code: "a <= b", want: false},
		{code: "a >= b", want: false},
		{code: "a => b", want: false},
		{code: "if (a == b) {}", want: false},
		{code: "a = 1", want: true},
		{code: "obj.prop = 2", want: true},
		{code: "arr[0] = 1", want: true},
		{code: "a += 1", want: true},
		{code: "a -= 1", want: true},
		{code: "a *= 1", want: true},
		{code: "a /= 1", want: true},
		{code: "a %= 1", want: true},
		{code: "a &= 1", want: true},
		{code: "a |= 1", want: true},
		{code: "a ^= 1", want: true},
		{code: "a ?= 1", want: true},
		{code: "a =", want: true},
		{code: "= 1", want: true},
		{code: "({ a } = obj)", want: true},
		{code: "function f() { x = 1; }", want: true},
		{code: "a = b; const c = 2;", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			if got := hasNonDeclarationAssignment(tc.code); got != tc.want {
				t.Fatalf("hasNonDeclarationAssignment(%q) = %v, want %v", tc.code, got, tc.want)
			}
		})
	}
}

func TestHasAllowedJSONRPCCallsOnlyCases(t *testing.T) {
	cases := []struct {
		name string
		code string
		want bool
	}{
		{name: "empty", code: "", want: true},
		{name: "get method", code: "pendingRequests.get(id)", want: true},
		{name: "has method", code: "allowed.has(id)", want: true},
		{name: "delete method", code: "pendingRequests.delete(id)", want: true},
		{name: "optional call", code: "pendingRequests.get?.(id)", want: true},
		{name: "optional spaced call", code: "pendingRequests.get ?. (id)", want: true},
		{name: "spaced member call", code: "pendingRequests . get (id)", want: true},
		{name: "binding and resolve", code: "const pending = pendingRequests.get(id); pending.resolve(result)", want: true},
		{name: "binding and reject", code: "const pending = pendingRequests.get(id); pending.reject(error)", want: true},
		{name: "multiple pending bindings second used", code: "const a = pending.get(id); const b = pending.get(id); b(result)", want: true},
		{name: "multiple destruct pending bindings second used", code: "const { x: a } = pending.get(id); const { y: b } = pending.get(id); b(result)", want: true},
		{name: "destructured pending binding", code: "const { a, b: cb } = pendingRequests.get(id); a(result); cb(result)", want: true},
		{name: "optional resolve", code: "const p = pending.get(id); p?.resolve(x)", want: true},
		{name: "paren receiver resolve", code: "const p = pending.get(id); (p)?.resolve(x)", want: true},
		{name: "spaced resolve receiver", code: "const p = pending.get(id); p . resolve(x)", want: true},
		{name: "arrow function params", code: "const f = (e) => e", want: true},
		{name: "async arrow function params", code: "const f = async (e) => e", want: true},
		{name: "grouping leading spaces", code: "  (x)", want: true},
		{name: "parenthesized pending call", code: "const p = pending.get(id); p(result)", want: true},
		{name: "control keywords", code: "if (a) {} while (b) {} for (c) {} switch (d) {} catch (e) {} return (f); typeof (g); void (h); delete (i); await (j); throw (k);", want: true},
		{name: "new error", code: "new Error('x')", want: true},
		{name: "await new error", code: "await new Error('x')", want: true},
		{name: "assigned new error", code: "const x = new Error('x')", want: true},
		{name: "leading dot get parser edge", code: ".get(x)", want: true},
		{name: "forward pending declaration", code: "x.resolve(r); const x = pending.get(id)", want: true},
		{name: "unknown call", code: "foo()", want: false},
		{name: "unknown spaced call", code: "foo (x)", want: false},
		{name: "single char unknown call", code: "f(x)", want: false},
		{name: "resolve without binding", code: "pending.resolve(x)", want: false},
		{name: "resolve on unknown receiver", code: "x.resolve(y)", want: false},
		{name: "bare error call", code: "Error('x')", want: false},
		{name: "identifier ending in new before error", code: "xnew Error('x')", want: false},
		{name: "non identifier callee", code: "(0, eval)(x)", want: false},
		{name: "bracket callee", code: "arr[0](x)", want: false},
		{name: "optional chain at start", code: "?.(x)", want: false},
		{name: "dot resolve at start", code: ".resolve(x)", want: false},
		{name: "non paren receiver resolve", code: "foo.resolve(x)", want: false},
		{name: "unknown receiver reject", code: "foo.reject(x)", want: false},
		{name: "function constructor call", code: "new Function(x)", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasAllowedJSONRPCCallsOnly(tc.code); got != tc.want {
				t.Fatalf("hasAllowedJSONRPCCallsOnly(%q) = %v, want %v", tc.code, got, tc.want)
			}
		})
	}
}

func TestIsMessageObjNameCases(t *testing.T) {
	for _, name := range []string{"event", "evt", "e", "data", "msg", "payload", "EVENT", "event.data", "event?.data"} {
		if !isMessageObjName(name) {
			t.Errorf("isMessageObjName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "foo", "myevent", "events", "message"} {
		if isMessageObjName(name) {
			t.Errorf("isMessageObjName(%q) = true, want false", name)
		}
	}
}

func TestCoreExprFromAnchored(t *testing.T) {
	refs := collectOriginSourceRefs("event", "")
	if len(refs.originCores) == 0 {
		t.Fatal("expected origin core")
	}
	core := coreExprFromAnchored(refs.originCores[0])
	if strings.HasPrefix(core, "^") || strings.HasSuffix(core, "$") {
		t.Fatalf("core expression still anchored: %q", core)
	}
	if !strings.Contains(core, "origin") {
		t.Fatalf("core expression = %q, want origin pattern", core)
	}
}
