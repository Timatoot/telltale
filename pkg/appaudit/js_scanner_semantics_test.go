package appaudit

import (
	"strings"
	"testing"
)

func TestSkipJSStringAndTemplateLiterals(t *testing.T) {
	cases := []struct {
		name string
		text string
		want int
	}{
		{name: "single quoted", text: "'abc'", want: 4},
		{name: "double quoted", text: `"abc"`, want: 4},
		{name: "empty quoted", text: "''", want: 1},
		{name: "escaped double quote", text: `"a\"b"`, want: 5},
		{name: "escaped single quote", text: `'a\'b'`, want: 5},
		{name: "escaped backtick", text: "`a\\`b`", want: 5},
		{name: "unclosed single quote", text: "'abc", want: 3},
		{name: "unclosed template", text: "`abc", want: 3},
		{name: "template expression", text: "`a${x}b`", want: 7},
		{name: "nested template expression", text: "`a${`x`}`", want: 8},
		{name: "template nested braces", text: "`a${ {x: 1} }b`", want: len("`a${ {x: 1} }b`") - 1},
		{name: "template expression string brace", text: "`a${ '}' }b`", want: len("`a${ '}' }b`") - 1},
		{name: "template expression double quote brace", text: "`a${ \"}\" }b`", want: len("`a${ \"}\" }b`") - 1},
		{name: "template expression comment brace", text: "`a${ /* } */ x }b`", want: len("`a${ /* } */ x }b`") - 1},
		{name: "template expression regex brace", text: "`a${ /}/.test(x) }b`", want: len("`a${ /}/.test(x) }b`") - 1},
		{name: "plain brace template closes early", text: "`x{`y`}`", want: 3},
		{name: "dollar at end", text: "`abc$", want: 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := skipJSString(tc.text, 0); got != tc.want {
				t.Fatalf("skipJSString(%q, 0) = %d, want %d", tc.text, got, tc.want)
			}
		})
	}
}

func TestSkipJSTemplateExprBranches(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		start int
		want  int
	}{
		{name: "closing brace", text: "x}", start: 0, want: 1},
		{name: "nested braces", text: "a{b}c}d", start: 0, want: 5},
		{name: "single quoted brace", text: "'}'}x", start: 0, want: 3},
		{name: "double quoted brace", text: "\"}\"}x", start: 0, want: 3},
		{name: "template quoted brace", text: "`}`}x", start: 0, want: 3},
		{name: "comment with brace", text: "/* } */ x}", start: 0, want: 9},
		{name: "regex with brace", text: "/}/.test(x)}", start: 0, want: 11},
		{name: "unclosed expression", text: "abc", start: 0, want: 2},
		{name: "empty expression", text: "}", start: 0, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := skipJSTemplateExpr(tc.text, tc.start, 0); got != tc.want {
				t.Fatalf("skipJSTemplateExpr(%q, %d, 0) = %d, want %d", tc.text, tc.start, got, tc.want)
			}
		})
	}
}

func TestSkipJSCommentBranches(t *testing.T) {
	cases := []struct {
		name   string
		text   string
		start  int
		end    int
		isLine bool
		ok     bool
	}{
		{name: "trailing slash", text: "a/", start: 1, end: 1, ok: false},
		{name: "single non-slash at end", text: "a", start: 0, end: 0, ok: false},
		{name: "plain letter", text: "abc", start: 1, end: 1, ok: false},
		{name: "slash not comment", text: "x/y", start: 1, end: 1, ok: false},
		{name: "line comment with newline", text: "// hi\nx", start: 0, end: 4, isLine: true, ok: true},
		{name: "line comment at eof", text: "//x", start: 0, end: 2, isLine: true, ok: true},
		{name: "empty line comment", text: "//", start: 0, end: 1, isLine: true, ok: true},
		{name: "block comment", text: "/*x*/y", start: 0, end: 4, ok: true},
		{name: "empty block comment", text: "/**/", start: 0, end: 3, ok: true},
		{name: "unclosed block comment", text: "/*abc", start: 0, end: 4, ok: true},
		{name: "unclosed block comment ending in star", text: "/*a*", start: 0, end: 3, ok: true},
		{name: "block with star and slash", text: "/* * / x */", start: 0, end: 10, ok: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			end, isLine, ok := skipJSComment(tc.text, tc.start)
			if end != tc.end || isLine != tc.isLine || ok != tc.ok {
				t.Fatalf("skipJSComment(%q, %d) = (%d,%v,%v), want (%d,%v,%v)",
					tc.text, tc.start, end, isLine, ok, tc.end, tc.isLine, tc.ok)
			}
		})
	}
}

func TestSkipJSRegexLiteralBranches(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		start int
		end   int
		ok    bool
	}{
		{name: "simple regex", text: "/abc/", start: 0, end: 4, ok: true},
		{name: "escaped slash", text: `/a\/b/`, start: 0, end: 5, ok: true},
		{name: "slash in char class", text: "/[/]/", start: 0, end: 4, ok: true},
		{name: "slash after class text", text: "/[a/]/", start: 0, end: 5, ok: true},
		{name: "escaped letter", text: `/a\x/`, start: 0, end: 4, ok: true},
		{name: "newline rejected", text: "/a\nb/", start: 0, end: -1, ok: false},
		{name: "carriage return rejected", text: "/a\rb/", start: 0, end: -1, ok: false},
		{name: "escaped newline rejected", text: "/a\\\nb/", start: 0, end: -1, ok: false},
		{name: "escaped carriage return rejected", text: "/a\\\rb/", start: 0, end: -1, ok: false},
		{name: "trailing backslash rejected", text: `/a\`, start: 0, end: -1, ok: false},
		{name: "unclosed regex", text: "/abc", start: 0, end: -1, ok: false},
		{name: "empty text", text: "", start: 0, end: -1, ok: false},
		{name: "non-slash start", text: "abc", start: 0, end: -1, ok: false},
		{name: "slash later but non-slash start", text: "a/b/", start: 0, end: -1, ok: false},
		{name: "start at end", text: "abc", start: 3, end: -1, ok: false},
		{name: "start past end", text: "abc", start: 10, end: -1, ok: false},
		{name: "line comment marker", text: "//", start: 0, end: -1, ok: false},
		{name: "block comment marker", text: "/*", start: 0, end: -1, ok: false},
		{name: "single slash", text: "/", start: 0, end: -1, ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			end, ok := skipJSRegexLiteral(tc.text, tc.start)
			if end != tc.end || ok != tc.ok {
				t.Fatalf("skipJSRegexLiteral(%q, %d) = (%d,%v), want (%d,%v)",
					tc.text, tc.start, end, ok, tc.end, tc.ok)
			}
		})
	}
}

func TestAdvanceJSNonCodeTokens(t *testing.T) {
	cases := []struct {
		name     string
		text     string
		start    int
		canStart bool
		wantNext int
		wantSkip bool
		wantCan  bool
	}{
		{name: "single string", text: "  'a b' x", start: 2, canStart: true, wantNext: 6, wantSkip: true, wantCan: false},
		{name: "double string", text: `"ab" x`, start: 0, canStart: true, wantNext: 3, wantSkip: true, wantCan: false},
		{name: "template string", text: "`ab` x", start: 0, canStart: true, wantNext: 3, wantSkip: true, wantCan: false},
		{name: "line comment", text: "// c\nx", start: 0, canStart: true, wantNext: 3, wantSkip: true, wantCan: true},
		{name: "block comment", text: "/* c */ x", start: 0, canStart: false, wantNext: 6, wantSkip: true, wantCan: false},
		{name: "division after expression", text: "a/b", start: 1, canStart: false, wantNext: 1, wantSkip: false, wantCan: true},
		{name: "regex literal", text: "/a/b", start: 0, canStart: true, wantNext: 2, wantSkip: true, wantCan: false},
		{name: "invalid regex falls through", text: "/=", start: 0, canStart: true, wantNext: 0, wantSkip: false, wantCan: true},
		{name: "keyword at start", text: "return /x/", start: 0, canStart: false, wantNext: 5, wantSkip: true, wantCan: true},
		{name: "keyword after space", text: " return", start: 1, canStart: false, wantNext: 6, wantSkip: true, wantCan: true},
		{name: "keyword after dot", text: "x.return", start: 2, canStart: true, wantNext: 7, wantSkip: true, wantCan: false},
		{name: "keyword followed by dot", text: "return.x", start: 0, canStart: false, wantNext: 5, wantSkip: true, wantCan: true},
		{name: "non-keyword identifier", text: "foo", start: 0, canStart: true, wantNext: 2, wantSkip: true, wantCan: false},
		{name: "zero digit", text: "0", start: 0, canStart: true, wantNext: 0, wantSkip: true, wantCan: false},
		{name: "nine digit", text: "9", start: 0, canStart: true, wantNext: 0, wantSkip: true, wantCan: false},
		{name: "multi digit", text: "123", start: 0, canStart: true, wantNext: 2, wantSkip: true, wantCan: false},
		{name: "digit stops at operator", text: "12+", start: 0, canStart: true, wantNext: 1, wantSkip: true, wantCan: false},
		{name: "number with decimal and exponent", text: "1.5e2", start: 0, canStart: true, wantNext: 4, wantSkip: true, wantCan: false},
		{name: "closing paren punct", text: ")", start: 0, canStart: true, wantNext: 0, wantSkip: false, wantCan: false},
		{name: "closing bracket punct", text: "]", start: 0, canStart: true, wantNext: 0, wantSkip: false, wantCan: false},
		{name: "plus punct", text: "=", start: 0, canStart: false, wantNext: 0, wantSkip: false, wantCan: true},
		{name: "space leaves flag", text: " ", start: 0, canStart: false, wantNext: 0, wantSkip: false, wantCan: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			can := tc.canStart
			next, skipped := advanceJSNonCode(tc.text, tc.start, &can)
			if next != tc.wantNext || skipped != tc.wantSkip || can != tc.wantCan {
				t.Fatalf("advanceJSNonCode(%q, %d, %v) = (%d,%v,can=%v), want (%d,%v,can=%v)",
					tc.text, tc.start, tc.canStart, next, skipped, can, tc.wantNext, tc.wantSkip, tc.wantCan)
			}
		})
	}
}

func TestRegexStateAfterPunct(t *testing.T) {
	cases := []struct {
		name string
		text string
		i    int
		c    byte
		want bool
	}{
		{name: "close paren", text: ")", i: 0, c: ')', want: false},
		{name: "close bracket", text: "]", i: 0, c: ']', want: false},
		{name: "plus at start", text: "+", i: 0, c: '+', want: true},
		{name: "binary plus", text: "a+", i: 1, c: '+', want: true},
		{name: "postfix plus", text: "++", i: 1, c: '+', want: false},
		{name: "minus at start", text: "-", i: 0, c: '-', want: true},
		{name: "binary minus", text: "a-", i: 1, c: '-', want: true},
		{name: "postfix minus", text: "--", i: 1, c: '-', want: false},
		{name: "default punct true", text: ",", i: 0, c: ',', want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := regexStateAfterPunct(tc.text, tc.i, tc.c); got != tc.want {
				t.Fatalf("regexStateAfterPunct(%q, %d, %q) = %v, want %v", tc.text, tc.i, tc.c, got, tc.want)
			}
		})
	}
}

func TestMatchingPairBoundariesAndScanning(t *testing.T) {
	cases := []struct {
		name string
		text string
		open int
		want int
	}{
		{name: "simple parens", text: "(a)", open: 0, want: 2},
		{name: "empty parens", text: "()", open: 0, want: 1},
		{name: "nested parens", text: "(a(b)c)", open: 0, want: 6},
		{name: "extra close ignores after match", text: "(a))", open: 0, want: 2},
		{name: "no open char", text: "abc", open: 0, want: -1},
		{name: "unclosed parens", text: "(abc", open: 0, want: -1},
		{name: "negative open index", text: "(a)", open: -1, want: -1},
		{name: "open index past end", text: "(a)", open: 5, want: -1},
		{name: "empty text", text: "", open: 0, want: -1},
		{name: "string with close paren", text: "(')')", open: 0, want: 4},
		{name: "comment with close paren", text: "(a /*)*/ )", open: 0, want: 9},
		{name: "nested close affects regex state", text: "((a)/)/x", open: 0, want: 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchingParen(tc.text, tc.open); got != tc.want {
				t.Fatalf("matchingParen(%q, %d) = %d, want %d", tc.text, tc.open, got, tc.want)
			}
		})
	}
	if got := matchingPair("{{a}/}/}", 0, '{', '}'); got != 7 {
		t.Fatalf("matchingPair nested braces = %d, want 7", got)
	}
	if got := matchingPair("abc", 0, '{', '}'); got != -1 {
		t.Fatalf("matchingPair wrong chars = %d, want -1", got)
	}
}

func TestTrimSpanBoundariesAndComments(t *testing.T) {
	cases := []struct {
		name       string
		text       string
		start, end int
		wantStart  int
		wantEnd    int
	}{
		{name: "plain", text: "abc", start: 0, end: 3, wantStart: 0, wantEnd: 3},
		{name: "surrounding spaces", text: "  abc  ", start: 0, end: 7, wantStart: 2, wantEnd: 5},
		{name: "all spaces", text: "   ", start: 0, end: 3, wantStart: 3, wantEnd: 3},
		{name: "empty span", text: "", start: 0, end: 0, wantStart: 0, wantEnd: 0},
		{name: "comment before token", text: "/*c*/ x", start: 0, end: 7, wantStart: 6, wantEnd: 7},
		{name: "comment then x", text: "/*c*/x", start: 0, end: 6, wantStart: 5, wantEnd: 6},
		{name: "comment only", text: "/*c*/", start: 0, end: 5, wantStart: 5, wantEnd: 5},
		{name: "string with trailing spaces", text: "'a'   ", start: 0, end: 6, wantStart: 0, wantEnd: 3},
		{name: "comment extends past end", text: "a/*x*/b", start: 0, end: 5, wantStart: 0, wantEnd: 1},
		{name: "token slash token", text: "a/b", start: 0, end: 3, wantStart: 0, wantEnd: 3},
		{name: "inner span", text: "xxabcxx", start: 2, end: 5, wantStart: 2, wantEnd: 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotStart, gotEnd := trimSpan(tc.text, tc.start, tc.end)
			if gotStart != tc.wantStart || gotEnd != tc.wantEnd {
				t.Fatalf("trimSpan(%q, %d, %d) = (%d,%d), want (%d,%d)",
					tc.text, tc.start, tc.end, gotStart, gotEnd, tc.wantStart, tc.wantEnd)
			}
		})
	}
}

func TestRewriteJSModesAndStringSanitization(t *testing.T) {
	if got := maskJSCommentsPreserveOffsets("a/*x\ny*/b"); got != "a   \n   b" {
		t.Fatalf("preserve block comment = %q", got)
	}
	if got := maskJSCommentsPreserveOffsets("a//x\nb"); got != "a   \nb" {
		t.Fatalf("preserve line comment = %q", got)
	}
	if got := maskJSCommentsPreserveOffsets("var s='/*x*/';"); got != "var s='/*x*/';" {
		t.Fatalf("string comment markers changed: %q", got)
	}
	if got := stripJSComments("a/*x*/b"); got != "a b" {
		t.Fatalf("strip block comment = %q", got)
	}
	if got := stripJSComments("a//x\nb"); got != "a\nb" {
		t.Fatalf("strip line comment = %q", got)
	}

	sanitizeCases := []struct {
		name string
		in   string
		want string
	}{
		{name: "double quoted string", in: `"abc"`, want: `"__STR__"`},
		{name: "single quoted string", in: `'abc'`, want: `"__STR__"`},
		{name: "plain template", in: "`abc`", want: `"__STR__"`},
		{name: "template expression", in: "`a${x}b`", want: `"__STR__"`},
		{name: "double quoted interpolation text", in: `"a${x}"`, want: `"__STR__"`},
		{name: "wildcard double", in: `"*"`, want: `"*"`},
		{name: "wildcard single", in: `'*'`, want: `"*"`},
		{name: "wildcard template", in: "`*`", want: `"*"`},
		{name: "empty string", in: `""`, want: `""`},
		{name: "null string", in: `"null"`, want: `"null"`},
		{name: "preserved bracket property", in: `event['origin']`, want: `event["origin"]`},
		{name: "preserved bracket property spaces", in: `event [ 'source' ]`, want: `event [ "source" ]`},
		{name: "non-preserved bracket property", in: `event['foo']`, want: `event["__STR__"]`},
		{name: "regex after return", in: "return /a/", want: "return /_RE_/"},
		{name: "regex after nested return", in: "if (x) return /a/", want: "if (x) return /_RE_/"},
		{name: "division after identifier", in: "foo /a/", want: "foo /a/"},
		{name: "member keyword is division", in: "x.return /a/", want: "x.return /a/"},
		{name: "zero digit prevents regex", in: "0 /a/", want: "0 /a/"},
		{name: "nine digit prevents regex", in: "9 /a/", want: "9 /a/"},
		{name: "regex after binary plus", in: "1 + /a/", want: "1 + /_RE_/"},
		{name: "decimal point consumed by number", in: "1. /a/", want: "1. /a/"},
		{name: "exponent number consumes identifier", in: "1e5 + /a/", want: "1e5 + /_RE_/"},
		{name: "multi digit number", in: "123 /a/", want: "123 /a/"},
		{name: "regex with flag", in: "return /a/g", want: "return /_RE_/g"},
		{name: "comments stripped before sanitize", in: "a/*x*/b", want: "a b"},
		{name: "property access preserved", in: "event.data.id", want: "event.data.id"},
	}
	for _, tc := range sanitizeCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeJSForAnalysis(tc.in); got != tc.want {
				t.Fatalf("sanitizeJSForAnalysis(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	for _, key := range []string{"origin", "source", "jsonrpc", "id", "result", "error", "data"} {
		in := "event['" + key + "']"
		want := "event[\"" + key + "\"]"
		if got := sanitizeJSForAnalysis(in); got != want {
			t.Fatalf("preserved property %q sanitized to %q, want %q", key, got, want)
		}
	}
	for _, modeInput := range []struct{ in, want string }{
		{`"a"`, `"__STR__"`},
		{`'a'`, `"__STR__"`},
		{"`a`", `"__STR__"`},
	} {
		if got := sanitizeJSForAnalysis(modeInput.in); got != modeInput.want {
			t.Fatalf("sanitize(%q) = %q, want %q", modeInput.in, got, modeInput.want)
		}
	}
	if got := sanitizeJSForAnalysis("0 /a/"); got != "0 /a/" {
		t.Fatalf("number zero regex state = %q", got)
	}
	if got := sanitizeJSForAnalysis("123"); got != "123" {
		t.Fatalf("number at end = %q", got)
	}
}

func TestUnquoteSimpleJSString(t *testing.T) {
	cases := []struct {
		name string
		lit  string
		want string
	}{
		{name: "empty literal", lit: "", want: "__STR__"},
		{name: "single char literal", lit: "x", want: "__STR__"},
		{name: "single quoted", lit: "'abc'", want: "abc"},
		{name: "double quoted", lit: `"abc"`, want: "abc"},
		{name: "template plain", lit: "`abc`", want: "abc"},
		{name: "template interpolation", lit: "`a${x}b`", want: "__TPL__"},
		{name: "double quoted interpolation", lit: `"a${x}b"`, want: "a${x}b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := unquoteSimpleJSString(tc.lit); got != tc.want {
				t.Fatalf("unquoteSimpleJSString(%q) = %q, want %q", tc.lit, got, tc.want)
			}
		})
	}
}

func TestIsPreservedBracketPropertyEdges(t *testing.T) {
	check := func(code, key string) bool {
		needle := "'" + key + "'"
		start := strings.Index(code, needle)
		if start < 0 {
			needle = `"` + key + `"`
			start = strings.Index(code, needle)
		}
		if start < 0 {
			return isPreservedBracketProperty(code, 0, 0, key)
		}
		return isPreservedBracketProperty(code, start, start+len(needle)-1, key)
	}
	cases := []struct {
		name string
		code string
		key  string
		want bool
	}{
		{name: "direct member", code: "event['data']", key: "data", want: true},
		{name: "space before bracket", code: "event ['data']", key: "data", want: true},
		{name: "space after bracket", code: "event[ 'data' ]", key: "data", want: true},
		{name: "newline before bracket", code: "event\n['data']", key: "data", want: true},
		{name: "call receiver", code: "foo()['id']", key: "id", want: true},
		{name: "bracket receiver", code: "arr[i]['result']", key: "result", want: true},
		{name: "single character receiver", code: "a['id']", key: "id", want: true},
		{name: "paren before bracket", code: "foo(['data'])", key: "data", want: false},
		{name: "call syntax not bracket", code: "event('data')", key: "data", want: false},
		{name: "invalid paren with trailing bracket", code: "event('data']", key: "data", want: false},
		{name: "unknown key", code: "event['foo']", key: "foo", want: false},
		{name: "missing closing bracket", code: "event['data'", key: "data", want: false},
		{name: "missing bracket trailing spaces", code: "event['data'  ", key: "data", want: false},
		{name: "trailing non-bracket", code: "event['data'  x", key: "data", want: false},
		{name: "trailing spaces before bracket", code: "event['data'  ]", key: "data", want: true},
		{name: "leading bracket no receiver", code: "['data']", key: "data", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := check(tc.code, tc.key); got != tc.want {
				t.Fatalf("isPreservedBracketProperty(%q, key=%q) = %v, want %v", tc.code, tc.key, got, tc.want)
			}
		})
	}
}

func TestStartsJSKeywordAndIdentifierClasses(t *testing.T) {
	keywordCases := []struct {
		name string
		text string
		kw   string
		want bool
	}{
		{name: "exact keyword", text: "return", kw: "return", want: true},
		{name: "followed by space", text: "return x", kw: "return", want: true},
		{name: "followed by paren", text: "async(x)", kw: "async", want: true},
		{name: "longer identifier", text: "returned", kw: "return", want: false},
		{name: "underscore suffix", text: "return_", kw: "return", want: false},
		{name: "shorter text", text: "ret", kw: "return", want: false},
		{name: "empty text", text: "", kw: "return", want: false},
		{name: "digit suffix", text: "return1", kw: "return", want: false},
	}
	for _, tc := range keywordCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := startsJSKeyword(tc.text, tc.kw); got != tc.want {
				t.Fatalf("startsJSKeyword(%q, %q) = %v, want %v", tc.text, tc.kw, got, tc.want)
			}
		})
	}

	identStartCases := []struct {
		c    byte
		want bool
	}{
		{'_', true}, {'$', true}, {'a', true}, {'z', true}, {'A', true}, {'Z', true},
		{'`', false}, {'{', false}, {'@', false}, {'[', false}, {'0', false}, {'9', false},
	}
	for _, tc := range identStartCases {
		if got := isJSIdentStart(tc.c); got != tc.want {
			t.Fatalf("isJSIdentStart(%q) = %v, want %v", tc.c, got, tc.want)
		}
	}
	identCharCases := []struct {
		c    byte
		want bool
	}{
		{'_', true}, {'$', true}, {'a', true}, {'z', true}, {'A', true}, {'Z', true},
		{'0', true}, {'9', true}, {'`', false}, {'{', false}, {':', false}, {'/', false},
	}
	for _, tc := range identCharCases {
		if got := isJSIdentChar(tc.c); got != tc.want {
			t.Fatalf("isJSIdentChar(%q) = %v, want %v", tc.c, got, tc.want)
		}
	}
}
