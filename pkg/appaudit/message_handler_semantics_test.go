package appaudit

import (
	"strings"
	"testing"
)

func TestIsMessageEventLiteralCases(t *testing.T) {
	cases := []struct {
		arg  string
		want bool
	}{
		{`"message"`, true},
		{`'message'`, true},
		{"`message`", true},
		{`"MESSAGE"`, true},
		{`"Message"`, true},
		{`( "message" )`, true},
		{`(('message'))`, true},
		{`( /* c */ "message" )`, true},
		{`"message" /* trailing */`, true},
		{`""`, false},
		{`"`, false},
		{`"click"`, false},
		{`|message|`, false},
		{`"message'`, false},
		{`xmessagex`, false},
		{`(a)(b)`, false},
		{`(message`, false},
		{``, false},
	}
	for _, tc := range cases {
		t.Run(tc.arg, func(t *testing.T) {
			if got := isMessageEventLiteral(tc.arg); got != tc.want {
				t.Fatalf("isMessageEventLiteral(%q) = %v, want %v", tc.arg, got, tc.want)
			}
		})
	}
}

func TestFindMessageHandlersDetectionAndOffsets(t *testing.T) {
	cases := []struct {
		name      string
		text      string
		wantCount int
		wantSink  bool
	}{
		{
			name:      "unvalidated listener",
			text:      `window.addEventListener("message", (e) => { console.log(e.data); });`,
			wantCount: 1,
			wantSink:  true,
		},
		{
			name:      "click listener ignored",
			text:      `window.addEventListener("click", (e) => { console.log(e.data); });`,
			wantCount: 0,
		},
		{
			name:      "listener single argument",
			text:      `window.addEventListener("message");`,
			wantCount: 0,
		},
		{
			name:      "listener empty handler argument",
			text:      `window.addEventListener("message", );`,
			wantCount: 0,
		},
		{
			name:      "listener unclosed",
			text:      `window.addEventListener("message", (e) => {`,
			wantCount: 0,
		},
		{
			name:      "onmessage assignment",
			text:      `window.onmessage = (e) => { console.log(e.data); };`,
			wantCount: 1,
			wantSink:  true,
		},
		{
			name:      "onmessage declaration ignored",
			text:      `const onmessage = (e) => { console.log(e.data); };`,
			wantCount: 0,
		},
		{
			name:      "function declaration ignored",
			text:      `function onmessage(e) { console.log(e.data); }`,
			wantCount: 0,
		},
		{
			name:      "onmessage property assignment flagged",
			text:      `obj.onmessage = (e) => { console.log(e.data); };`,
			wantCount: 1,
			wantSink:  true,
		},
		{
			name:      "onmessage at eof",
			text:      `window.onmessage`,
			wantCount: 0,
		},
		{
			name:      "onmessage followed by semicolon and call",
			text:      `window.onmessage; foo()`,
			wantCount: 0,
		},
		{
			name:      "onmessage assignment at eof",
			text:      `window.onmessage=`,
			wantCount: 0,
		},
		{
			name:      "onmessage equality comparison",
			text:      `onmessage == null`,
			wantCount: 0,
		},
		{
			name:      "onmessage arrow comparison",
			text:      `onmessage => 1`,
			wantCount: 0,
		},
		{
			name:      "onmessage trailing whitespace no rhs",
			text:      `onmessage=   `,
			wantCount: 0,
		},
		{
			name:      "onmessage empty expression",
			text:      `onmessage=;`,
			wantCount: 0,
		},
		{
			name:      "onmessage null handler",
			text:      `window.onmessage = null;`,
			wantCount: 0,
		},
		{
			name:      "onmessage undefined handler",
			text:      `window.onmessage = undefined;`,
			wantCount: 0,
		},
		{
			name:      "onmessage non-null identifier handler",
			text:      `window.onmessage = nullify;`,
			wantCount: 1,
			wantSink:  true,
		},
		{
			name:      "onmessage validated handler",
			text:      `window.onmessage = (e) => { if (e.origin !== "https://host.example") return; console.log(e.data); };`,
			wantCount: 0,
		},
		{
			name:      "both listener and onmessage",
			text:      `window.addEventListener("message", (e) => { console.log(e.data); }); window.onmessage = (e) => { console.log(e.data); };`,
			wantCount: 2,
			wantSink:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches := findMessageHandlers(tc.text)
			if len(matches) != tc.wantCount {
				t.Fatalf("findMessageHandlers(%q) = %+v, want count %d", tc.text, matches, tc.wantCount)
			}
			for _, match := range matches {
				if match.name != "message-handler" {
					t.Fatalf("unexpected match name: %+v", match)
				}
				if match.sink != tc.wantSink {
					t.Fatalf("match sink = %v, want %v", match.sink, tc.wantSink)
				}
				if match.detail != "unvalidated inbound message handler in inline script" {
					t.Fatalf("match detail = %q", match.detail)
				}
			}
		})
	}

	listener := `window.addEventListener("message", (e) => { console.log(e.data); });`
	matches := findMessageHandlers(listener)
	if len(matches) != 1 {
		t.Fatalf("listener matches = %+v", matches)
	}
	wantStart := strings.Index(listener, "addEventListener")
	wantEnd := strings.LastIndex(listener, ")") + 1
	if matches[0].start != wantStart || matches[0].end != wantEnd {
		t.Fatalf("listener match offsets = (%d,%d), want (%d,%d)", matches[0].start, matches[0].end, wantStart, wantEnd)
	}

	onmsg := `window.onmessage = (e) => { console.log(e.data); };`
	matches = findMessageHandlers(onmsg)
	if len(matches) != 1 {
		t.Fatalf("onmessage matches = %+v", matches)
	}
	if matches[0].start != strings.Index(onmsg, "onmessage") {
		t.Fatalf("onmessage match start = %d", matches[0].start)
	}
	if matches[0].end != strings.LastIndex(onmsg, ";") {
		t.Fatalf("onmessage match end = %d, want semicolon index %d", matches[0].end, strings.LastIndex(onmsg, ";"))
	}
}

func TestIsOnMessageDeclarationCases(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		start int
		want  bool
	}{
		{name: "const declaration", text: "const onmessage = 1", start: 6, want: true},
		{name: "const declaration at start of line", text: "const onmessage = 1", start: strings.Index("const onmessage = 1", "onmessage"), want: true},
		{name: "let declaration", text: "let onmessage = 1", start: 4, want: true},
		{name: "var declaration", text: "var onmessage = 1", start: 4, want: true},
		{name: "function declaration", text: "function onmessage(e) {}", start: 9, want: true},
		{name: "class declaration", text: "class onmessage {}", start: 6, want: true},
		{name: "multiple spaces", text: "const   onmessage = 1", start: 8, want: true},
		{name: "newline whitespace", text: "const\nonmessage = 1", start: 6, want: true},
		{name: "leading space keyword", text: " const onmessage = 1", start: 7, want: true},
		{name: "property access", text: "obj.onmessage = 1", start: 4, want: false},
		{name: "bare assignment", text: "onmessage = 1", start: 0, want: false},
		{name: "non-keyword word", text: "foo onmessage = 1", start: 4, want: false},
		{name: "keyword prefix word", text: "constX onmessage = 1", start: 7, want: false},
		{name: "empty text before", text: "onmessage", start: 0, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isOnMessageDeclaration(tc.text, tc.start); got != tc.want {
				t.Fatalf("isOnMessageDeclaration(%q, %d) = %v, want %v", tc.text, tc.start, got, tc.want)
			}
		})
	}
}

func TestExpressionEndBoundaries(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		start int
		want  int
	}{
		{name: "semicolon", text: "abc;def", start: 0, want: 3},
		{name: "newline", text: "abc\ndef", start: 0, want: 3},
		{name: "end of text", text: "abc", start: 0, want: 3},
		{name: "semicolon before end", text: "abc;def", start: 0, want: 3},
		{name: "unmatched paren", text: "abc)rest", start: 0, want: 3},
		{name: "paren protects semicolon", text: "(a;b);c", start: 0, want: 5},
		{name: "nested parens", text: "((a));b", start: 0, want: 5},
		{name: "unmatched bracket", text: "a]rest", start: 0, want: 1},
		{name: "bracket protects semicolon", text: "[a;b];c", start: 0, want: 5},
		{name: "nested brackets", text: "a[b[c]];d", start: 0, want: 7},
		{name: "unmatched brace", text: "a}rest", start: 0, want: 1},
		{name: "brace protects semicolon", text: "{a;b};c", start: 0, want: 5},
		{name: "nested braces", text: "a{b{c}};d", start: 0, want: 7},
		{name: "balanced containers no terminator", text: "{[(a)]}", start: 0, want: 7},
		{name: "single quoted string semicolon", text: "'a;b'\nc", start: 0, want: 5},
		{name: "double quoted string semicolon", text: "\"a;b\"\nc", start: 0, want: 5},
		{name: "template string semicolon", text: "`a;b`\nc", start: 0, want: 5},
		{name: "comment with newline and semicolon", text: "a/* ;\n */ b;c", start: 0, want: 11},
		{name: "regex literal semicolon", text: "return /;/\nnext", start: 0, want: 10},
		{name: "division slash", text: "a / b;c", start: 0, want: 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := expressionEnd(tc.text, tc.start); got != tc.want {
				t.Fatalf("expressionEnd(%q, %d) = %d, want %d", tc.text, tc.start, got, tc.want)
			}
		})
	}
}

func TestIsNullishHandlerCases(t *testing.T) {
	cases := []struct {
		expr string
		want bool
	}{
		{"null", true},
		{"undefined", true},
		{"  null  ", true},
		{"null;", true},
		{"undefined;", true},
		{"null;;", false},
		{"nullify", false},
		{"NULL", false},
		{"", false},
		{"void 0", false},
	}
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			if got := isNullishHandler(tc.expr); got != tc.want {
				t.Fatalf("isNullishHandler(%q) = %v, want %v", tc.expr, got, tc.want)
			}
		})
	}
}
