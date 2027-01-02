package appaudit

import (
	"slices"
	"strings"
	"testing"
)

func TestIsWildcardTargetOriginCases(t *testing.T) {
	cases := []struct {
		arg  string
		want bool
	}{
		{"'*'", true},
		{`"*"`, true},
		{"`*`", true},
		{"  '*'  ", true},
		{"('*')", true},
		{"(('*'))", true},
		{"( /* c */ '*' )", true},
		{"'*' /* trailing */", true},
		{"'https://example.com'", false},
		{`"https://example.com"`, false},
		{"*", false},
		{"'**'", false},
		{"('*'", false},
		{"'*')", false},
		{"(a)(b)", false},
		{"'* ${x}'", false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(tc.arg, func(t *testing.T) {
			if got := isWildcardTargetOrigin(tc.arg); got != tc.want {
				t.Fatalf("isWildcardTargetOrigin(%q) = %v, want %v", tc.arg, got, tc.want)
			}
		})
	}
}

func TestPostMessageReceiverExtraction(t *testing.T) {
	cases := []struct {
		name      string
		text      string
		callStart int
		autoStart bool
		want      string
	}{
		{name: "simple receiver", text: "foo.parent.postMessage", autoStart: true, want: "foo.parent"},
		{name: "chained receiver", text: "a.b.c.postMessage", autoStart: true, want: "a.b.c"},
		{name: "optional chain receiver", text: "a?.b.postMessage", autoStart: true, want: "a.b"},
		{name: "double optional chain", text: "a?.b?.c.postMessage", autoStart: true, want: "a.b.c"},
		{name: "space before dot", text: "foo . postMessage", autoStart: true, want: "foo"},
		{name: "space after dot", text: "foo. postMessage", autoStart: true, want: "foo"},
		{name: "spaces around dot", text: "foo  .  postMessage", autoStart: true, want: "foo"},
		{name: "newline around dot", text: "foo\n.\npostMessage", autoStart: true, want: "foo"},
		{name: "comment around dot", text: "foo /* c */ . /* c */ postMessage", autoStart: true, want: "foo"},
		{name: "line comment around dot", text: "foo // c\n.postMessage", autoStart: true, want: "foo"},
		{name: "call receiver", text: "foo().bar.postMessage", autoStart: true, want: "foo().bar"},
		{name: "bracket receiver", text: "arr[0].postMessage", autoStart: true, want: "arr[0]"},
		{name: "single char receiver", text: "a.postMessage", autoStart: true, want: "a"},
		{name: "leading dot receiver", text: ".a.postMessage", autoStart: true, want: "a"},
		{name: "bare dot", text: ".postMessage", autoStart: true, want: ""},
		{name: "bare call", text: "postMessage", autoStart: true, want: ""},
		{name: "callStart zero", text: ".postMessage", callStart: 0, want: ""},
		{name: "negative callStart", text: "foo.postMessage", callStart: -1, want: ""},
		{name: "callStart past end", text: "foo", callStart: 10, want: ""},
		{name: "callStart at end with dot", text: "foo.", callStart: 4, want: "foo"},
		{name: "no dot before call", text: "foo postMessage", autoStart: true, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := tc.callStart
			if tc.autoStart {
				start = strings.Index(tc.text, "postMessage")
			}
			if got := postMessageReceiver(tc.text, start); got != tc.want {
				t.Fatalf("postMessageReceiver(%q, %d) = %q, want %q", tc.text, start, got, tc.want)
			}
		})
	}
}

func TestPostMessageReceiverMaskedWhitespaceComments(t *testing.T) {
	text := "foo?. /* c */ parent.postMessage"
	masked := maskJSCommentsPreserveOffsets(text)
	if got := postMessageReceiverMasked(masked, strings.Index(text, "postMessage")); got != "foo.parent" {
		t.Fatalf("masked receiver = %q, want foo.parent", got)
	}
	if got := postMessageReceiver("foo?. parent.postMessage", strings.Index("foo?. parent.postMessage", "postMessage")); got != "foo.parent" {
		t.Fatalf("optional spaced receiver = %q, want foo.parent", got)
	}
	if got := postMessageReceiver("foo?.parent?.postMessage", strings.Index("foo?.parent?.postMessage", "postMessage")); got != "foo.parent" {
		t.Fatalf("optional property receiver = %q, want foo.parent", got)
	}
}

func TestScanReceiverSegmentBackwardCases(t *testing.T) {
	cases := []struct {
		name   string
		text   string
		endIdx int
		want   int
	}{
		{name: "single char at zero", text: "a", endIdx: 0, want: 0},
		{name: "identifier", text: "foo", endIdx: 2, want: 0},
		{name: "balanced parens at zero", text: "(a)", endIdx: 2, want: 0},
		{name: "nested parens", text: "((a))", endIdx: 4, want: 0},
		{name: "call expression", text: "foo(bar)", endIdx: 7, want: 0},
		{name: "nested brackets", text: "a[b[c]]", endIdx: 6, want: 0},
		{name: "nested braces", text: "x{y{z}}", endIdx: 6, want: 0},
		{name: "mixed nesting", text: "(a[b]{c})", endIdx: 8, want: 0},
		{name: "member starts after dot", text: "foo.bar", endIdx: 6, want: 4},
		{name: "stops at space", text: "a b", endIdx: 2, want: 2},
		{name: "unmatched paren", text: "a)", endIdx: 1, want: 2},
		{name: "unmatched bracket", text: "a]", endIdx: 1, want: 2},
		{name: "unmatched brace", text: "a}", endIdx: 1, want: 2},
		{name: "unmatched paren with bracket depth", text: "x[(]", endIdx: 3, want: 3},
		{name: "unmatched bracket with paren depth", text: "x([)", endIdx: 3, want: 3},
		{name: "unmatched brace with bracket depth", text: "x[{]", endIdx: 3, want: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanReceiverSegmentBackward(tc.text, tc.endIdx); got != tc.want {
				t.Fatalf("scanReceiverSegmentBackward(%q, %d) = %d, want %d", tc.text, tc.endIdx, got, tc.want)
			}
		})
	}
}

func TestIsParentPostMessageReceiverCases(t *testing.T) {
	parentCases := []string{
		"parent", "top", "window.parent", "window.top", "self.parent", "self.top",
		"globalThis.parent", "globalThis.top", "window.parent.top", "window?.parent",
		"window . parent", "window.parent?.top",
	}
	for _, receiver := range parentCases {
		if !isParentPostMessageReceiver(receiver) {
			t.Errorf("isParentPostMessageReceiver(%q) = false, want true", receiver)
		}
	}
	nonParentCases := []string{
		"", "   ", "iframe", "window", "self", "globalThis", "foo.parent",
		"window.parent.frame", "parent.top.other", "window.foo", "top.foo",
	}
	for _, receiver := range nonParentCases {
		if isParentPostMessageReceiver(receiver) {
			t.Errorf("isParentPostMessageReceiver(%q) = true, want false", receiver)
		}
	}
}

func TestFindWildcardPostMessagesCases(t *testing.T) {
	cases := []struct {
		name       string
		text       string
		wantCount  int
		wantDetail string
	}{
		{name: "parent exempt", text: `window.parent.postMessage(data, "*")`, wantCount: 0},
		{name: "top exempt", text: `top.postMessage(data, "*")`, wantCount: 0},
		{name: "self parent exempt", text: `self.parent.postMessage(data, "*")`, wantCount: 0},
		{name: "non-parent flagged", text: `iframe.postMessage(data, "*")`, wantCount: 1, wantDetail: "wildcard postMessage target origin for non-parent receiver in inline script"},
		{name: "bare flagged", text: `postMessage(data, "*")`, wantCount: 1, wantDetail: "wildcard postMessage target origin in inline script"},
		{name: "explicit origin safe", text: `iframe.postMessage(data, "https://host.example")`, wantCount: 0},
		{name: "single argument safe", text: `iframe.postMessage(data)`, wantCount: 0},
		{name: "unclosed call safe", text: `iframe.postMessage(data, "*"`, wantCount: 0},
		{name: "three arguments flagged", text: `iframe.postMessage(data, '*', [port])`, wantCount: 1},
		{name: "commented out call ignored", text: `/* iframe.postMessage(data, "*") */ window.parent.postMessage(data, "*")`, wantCount: 0},
		{name: "optional call flagged", text: `iframe.postMessage?.(data, '*')`, wantCount: 1},
		{name: "nested calls flagged", text: `iframe.postMessage(win.postMessage(data, "*"), "*")`, wantCount: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches := findWildcardPostMessages(tc.text)
			if len(matches) != tc.wantCount {
				t.Fatalf("findWildcardPostMessages(%q) = %+v, want %d matches", tc.text, matches, tc.wantCount)
			}
			for _, match := range matches {
				if match.name != "postMessage" || match.sink {
					t.Fatalf("unexpected match metadata: %+v", match)
				}
				if tc.wantDetail != "" && match.detail != tc.wantDetail {
					t.Fatalf("match detail = %q, want %q", match.detail, tc.wantDetail)
				}
			}
		})
	}
}

func TestSplitTopLevelArgsCases(t *testing.T) {
	cases := []struct {
		name string
		args string
		want []string
	}{
		{name: "empty", args: "", want: []string{""}},
		{name: "single", args: "a", want: []string{"a"}},
		{name: "plain split", args: "a, b", want: []string{"a", " b"}},
		{name: "nested containers", args: `a, b(c, d), [e, f], {g: h}, "i,j"`, want: []string{"a", " b(c, d)", " [e, f]", " {g: h}", ` "i,j"`}},
		{name: "regex with comma", args: `/a,b/, c`, want: []string{"/a,b/", " c"}},
		{name: "comment with comma", args: `a /* , */, b`, want: []string{"a /* , */", " b"}},
		{name: "unmatched closing paren before comma", args: "a),b", want: []string{"a)", "b"}},
		{name: "unmatched closing bracket before comma", args: "a],b", want: []string{"a]", "b"}},
		{name: "unmatched closing brace before comma", args: "a},b", want: []string{"a}", "b"}},
		{name: "single quoted comma", args: `'a,b', c`, want: []string{"'a,b'", " c"}},
		{name: "template comma", args: "`a,b`, c", want: []string{"`a,b`", " c"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := splitTopLevelArgs(tc.args); !slices.Equal(got, tc.want) {
				t.Fatalf("splitTopLevelArgs(%q) = %#v, want %#v", tc.args, got, tc.want)
			}
		})
	}

	spans := splitTopLevelArgSpans("a, b(c)")
	if len(spans) != 2 {
		t.Fatalf("spans = %+v, want 2", spans)
	}
	if spans[0].text != "a" || spans[0].start != 0 || spans[0].end != 1 {
		t.Fatalf("span[0] = %+v", spans[0])
	}
	if spans[1].text != " b(c)" || spans[1].start != 2 || spans[1].end != 7 {
		t.Fatalf("span[1] = %+v", spans[1])
	}
}
