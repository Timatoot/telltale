package appaudit

import (
	"fmt"
	"strings"
	"testing"
)

func TestLintHTMLTokenBoundariesAndSafeContexts(t *testing.T) {
	safeCases := []struct {
		name string
		html string
	}{
		{name: "comment contains event handler", html: `<!-- <img src=x onerror=alert(1)> -->`},
		{name: "cdata contains script sink", html: `<svg><![CDATA[<script>eval(x)</script>]]></svg>`},
		{name: "style raw text not scanned", html: `<style>body { background: url(javascript:alert(1)); }</style>`},
		{name: "textarea raw text not scanned", html: `<textarea><img src=x onerror=alert(1)></textarea>`},
		{name: "title raw text not scanned", html: `<title><img src=x onerror=alert(1)></title>`},
		{name: "non-script element text not scanned", html: `<div>eval(x); innerHTML = y;</div>`},
		{name: "bare on attribute is not event handler", html: `<div on="value">text</div>`},
		{name: "safe srcdoc attribute", html: `<iframe srcdoc="&lt;p&gt;ok&lt;/p&gt;"></iframe>`},
		{name: "non-srcdoc attribute with dangerous string", html: `<div title="javascript:alert(1)">text</div>`},
		{name: "non-srcdoc attribute with script markup", html: `<div data-note="&lt;script&gt;evil&lt;/script&gt;">text</div>`},
		{name: "script end tag stops scanning", html: `<script>const x = 1;</script><p>eval(notCode)</p>`},
		{name: "script string containing markup is not attribute", html: `<script>const s = "<img onerror=x>";</script>`},
		{name: "clean explicit postMessage origin", html: `<script>iframe.postMessage(data, "https://app.example");</script>`},
		{name: "unclosed event handler tag ignored by tokenizer", html: `<img src=x onerror=alert(1)`},
	}
	for _, tc := range safeCases {
		t.Run(tc.name, func(t *testing.T) {
			result := lintHTML("ui://app/safe", []byte(tc.html))
			if len(result.findings) != 0 || result.sink {
				t.Fatalf("unexpected findings for %q: %+v sink=%v", tc.html, result.findings, result.sink)
			}
		})
	}

	flaggedCases := []struct {
		name string
		html string
	}{
		{name: "single quoted event handler", html: `<img src='x' onerror='alert(1)'>`},
		{name: "unquoted event handler", html: `<img src=x onerror=alert(1)>`},
		{name: "mixed case event handler", html: `<IMG SRC=x OnErRoR=alert(1)>`},
		{name: "whitespace around equals", html: `<img src=x onerror   =   "alert(1)">`},
		{name: "uppercase script tag", html: `<SCRIPT>eval(x)</SCRIPT>`},
		{name: "script tag with attributes", html: `<script type="module">el.innerHTML = x;</script>`},
		{name: "javascript url with control characters", html: `<a href="java&#x0a;script:alert(1)">x</a>`},
		{name: "uppercase javascript url", html: `<a href="JaVaScRiPt:alert(1)">x</a>`},
		{name: "srcdoc with inline handler", html: `<iframe srcdoc="<img src=x onerror=alert(1)>"></iframe>`},
		{name: "srcdoc with javascript url", html: `<iframe srcdoc="javascript:alert(1)"></iframe>`},
		{name: "srcdoc with innerHTML", html: `<iframe srcdoc="x.innerHTML=y"></iframe>`},
		{name: "srcdoc with eval call", html: `<iframe srcdoc="eval(x)"></iframe>`},
		{name: "formaction javascript url", html: `<button formaction="javascript:alert(1)">x</button>`},
	}
	for _, tc := range flaggedCases {
		t.Run(tc.name, func(t *testing.T) {
			result := lintHTML("ui://app/flag", []byte(tc.html))
			if !result.sink || len(result.findings) == 0 {
				t.Fatalf("expected finding/sink for %q: %+v sink=%v", tc.html, result.findings, result.sink)
			}
			for _, finding := range result.findings {
				if finding.RuleID != RuleDOMXSSOrPostMessage {
					t.Fatalf("unexpected rule: %+v", finding)
				}
				if strings.ContainsAny(finding.Excerpt, "\n\r") || len(finding.Excerpt) > maxExcerptBytes {
					t.Fatalf("unbounded excerpt %q", finding.Excerpt)
				}
			}
		})
	}
}

func TestLintHTMLLineNumbersAndScriptMultilineOffsets(t *testing.T) {
	htmlBody := []byte("<div>\n<p>ok</p>\n<img src=x onerror=alert(1)>\n</div>")
	result := lintHTML("ui://app/lines", htmlBody)
	if len(result.findings) != 1 {
		t.Fatalf("findings = %+v, want 1", result.findings)
	}
	if result.findings[0].Line != 3 {
		t.Fatalf("event handler line = %d, want 3", result.findings[0].Line)
	}

	scriptHTML := []byte("<script>\nconst a = 1;\n\n  eval(payload);\n</script>")
	result = lintHTML("ui://app/script-lines", scriptHTML)
	if len(result.findings) != 1 {
		t.Fatalf("script findings = %+v, want 1", result.findings)
	}
	if result.findings[0].Line != 4 {
		t.Fatalf("script sink line = %d, want 4", result.findings[0].Line)
	}
	if !strings.Contains(result.findings[0].FieldPath, "@L4") {
		t.Fatalf("script sink field path = %q, want @L4", result.findings[0].FieldPath)
	}
	if result.findings[0].Detail != "DOM XSS sink in inline script: eval" {
		t.Fatalf("script sink detail = %q", result.findings[0].Detail)
	}
}

func TestLintHTMLFindingsCapAndExcerptFirstSink(t *testing.T) {
	var attrs strings.Builder
	for i := 0; i < maxHTMLFindings+40; i++ {
		fmt.Fprintf(&attrs, ` onh%03d="v%d"`, i, i)
	}
	htmlBody := []byte("<div" + attrs.String() + "></div>")
	result := lintHTML("ui://app/cap", htmlBody)
	if len(result.findings) != maxHTMLFindings {
		t.Fatalf("findings len = %d, want %d", len(result.findings), maxHTMLFindings)
	}

	twoSinks := []byte(`<img src=x onerror="first"><img src=y onerror="second">`)
	result = lintHTML("ui://app/excerpt", twoSinks)
	if !result.sink || len(result.findings) != 2 {
		t.Fatalf("two-sink result = %+v", result)
	}
	if result.excerpt != "onerror=first" {
		t.Fatalf("result excerpt = %q, want first sink excerpt", result.excerpt)
	}

	nonSinkFirst := []byte(`<script>iframe.postMessage(data, '*');</script><img onerror=boom>`)
	result = lintHTML("ui://app/sink-order", nonSinkFirst)
	if !result.sink || result.excerpt != "onerror=boom" {
		t.Fatalf("sink excerpt = %q findings=%+v", result.excerpt, result.findings)
	}
}

func TestScanScriptTextOrderingDetailsAndLine(t *testing.T) {
	var got []struct {
		fieldPath string
		detail    string
		line      int
		sink      bool
		excerpt   string
	}
	text := "eval(a);\nel.innerHTML = b;\niframe.postMessage(data, '*');"
	scanScriptText(text, 10, func(fieldPath, detail, excerpt string, matchLine int, setsSink bool) {
		got = append(got, struct {
			fieldPath string
			detail    string
			line      int
			sink      bool
			excerpt   string
		}{fieldPath, detail, matchLine, setsSink, excerpt})
	})
	if len(got) != 3 {
		t.Fatalf("matches = %+v, want 3", got)
	}
	wantNames := []string{"eval", "innerHTML", "postMessage"}
	wantLines := []int{10, 11, 12}
	for i := range wantNames {
		if !strings.Contains(got[i].fieldPath, "script["+wantNames[i]+"]@L") {
			t.Fatalf("match[%d] field path = %q, want name %q", i, got[i].fieldPath, wantNames[i])
		}
		if got[i].line != wantLines[i] {
			t.Fatalf("match[%d] line = %d, want %d", i, got[i].line, wantLines[i])
		}
	}
	if got[0].detail != "DOM XSS sink in inline script: eval" {
		t.Fatalf("eval detail = %q", got[0].detail)
	}
	wantExcerpt := contextExcerpt(text, 0, len("eval("))
	if got[0].excerpt != wantExcerpt {
		t.Fatalf("eval excerpt = %q, want %q", got[0].excerpt, wantExcerpt)
	}
	if !strings.Contains(got[0].excerpt, "\nel.innerHTML") {
		t.Fatalf("eval excerpt missing following line context: %q", got[0].excerpt)
	}
	if got[1].detail != "DOM XSS sink in inline script: innerHTML" {
		t.Fatalf("innerHTML detail = %q", got[1].detail)
	}
	if got[2].detail != "wildcard postMessage target origin for non-parent receiver in inline script" {
		t.Fatalf("non-parent postMessage detail = %q", got[2].detail)
	}
	if got[2].sink {
		t.Fatalf("wildcard postMessage should not set sink")
	}
}

func TestScanScriptTextContextExcerptAndSinkOrdering(t *testing.T) {
	longPrefix := strings.Repeat("x", 40)
	longSuffix := strings.Repeat("y", 60)
	text := longPrefix + `iframe.postMessage(data, "*")` + longSuffix
	var gotExcerpt string
	scanScriptText(text, 1, func(fieldPath, detail, excerpt string, matchLine int, setsSink bool) {
		gotExcerpt = excerpt
	})
	matchStart := len(longPrefix) + len("iframe.")
	wantShort := contextExcerpt(text, matchStart, matchStart+len(`postMessage(data, "*")`))
	if gotExcerpt != wantShort {
		t.Fatalf("wildcard excerpt = %q, want %q", gotExcerpt, wantShort)
	}
	if !strings.Contains(gotExcerpt, `postMessage(data, "*")`) {
		t.Fatalf("wildcard excerpt missing call: %q", gotExcerpt)
	}

	var bareDetail string
	scanScriptText(`postMessage(data, "*");`, 1, func(fieldPath, detail, excerpt string, matchLine int, setsSink bool) {
		bareDetail = detail
	})
	if bareDetail != "wildcard postMessage target origin in inline script" {
		t.Fatalf("bare postMessage detail = %q", bareDetail)
	}

	var order []string
	scanScriptText(`el.insertAdjacentHTML("a", b); el.innerHTML = c; eval(d);`, 1, func(fieldPath, detail, excerpt string, matchLine int, setsSink bool) {
		order = append(order, fieldPath)
	})
	if len(order) != 3 {
		t.Fatalf("order = %v, want 3 matches", order)
	}
	if !strings.Contains(order[0], "insertAdjacentHTML") || !strings.Contains(order[1], "innerHTML") || !strings.Contains(order[2], "eval") {
		t.Fatalf("matches not sorted by source offset: %v", order)
	}
}

func TestContextExcerptBounds(t *testing.T) {
	short := "abc"
	if got := contextExcerpt(short, 0, 1); got != short {
		t.Fatalf("short excerpt = %q, want %q", got, short)
	}
	long := strings.Repeat("a", 30) + "MIDDLE" + strings.Repeat("b", 30)
	start := 30
	end := start + len("MIDDLE")
	got := contextExcerpt(long, start, end)
	want := long[start-24 : end+24]
	if got != want {
		t.Fatalf("long excerpt = %q, want %q", got, want)
	}
	if !strings.HasPrefix(got, "aaaaaaMIDDLE") && !strings.Contains(got, "MIDDLE") {
		t.Fatalf("excerpt missing marker: %q", got)
	}
	if got := contextExcerpt(long, 30, len(long)); got != long[6:] {
		t.Fatalf("tail excerpt = %q, want suffix from radius", got)
	}
}

func TestIsJavascriptURLNormalization(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"javascript:alert(1)", true},
		{"JaVaScRiPt:alert(1)", true},
		{" javascript:alert(1)", true},
		{"\tjava\nscript:alert(1)", true},
		{"java\rscript:\x7falert(1)", true},
		{"https://example.com", false},
		{"data:text/html,<script>", false},
		{"vbscript:msgbox(1)", false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			if got := isJavascriptURL(tc.raw); got != tc.want {
				t.Fatalf("isJavascriptURL(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestIsInvisibleFormatRuneRanges(t *testing.T) {
	cases := []struct {
		r    rune
		want bool
	}{
		{0x00AD, true},
		{0xFEFF, true},
		{0x00AE, false},
		{0x200A, false},
		{0x200B, true},
		{0x200D, true},
		{0x200F, true},
		{0x2010, false},
		{0x2029, false},
		{0x202A, true},
		{0x202E, true},
		{0x202F, false},
		{0x205F, false},
		{0x2060, true},
		{0x2065, true},
		{0x206F, true},
		{0x2070, false},
		{0xFFF8, false},
		{0xFFF9, true},
		{0xFFFB, true},
		{0xFFFC, false},
		{0xDFFFF, false},
		{0xE0000, true},
		{0xE003F, true},
		{0xE007F, true},
		{0xE0080, false},
		{'a', false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("U+%04X", tc.r), func(t *testing.T) {
			if got := isInvisibleFormatRune(tc.r); got != tc.want {
				t.Fatalf("isInvisibleFormatRune(%#x) = %v, want %v", tc.r, got, tc.want)
			}
		})
	}
}

func TestExcerptTextSanitizationAndBounds(t *testing.T) {
	cases := []struct {
		name  string
		value string
		limit int
		want  string
	}{
		{name: "zero limit", value: "abc", limit: 0, want: ""},
		{name: "negative limit", value: "abc", limit: -1, want: ""},
		{name: "empty value", value: "", limit: 10, want: ""},
		{name: "newline collapses to space", value: "a\nb", limit: 20, want: "a b"},
		{name: "carriage return collapses", value: "a\rb", limit: 20, want: "a b"},
		{name: "tab collapses", value: "a\tb", limit: 20, want: "a b"},
		{name: "consecutive whitespace collapses", value: "a\n\r\tb", limit: 20, want: "a b"},
		{name: "spaces preserved", value: "a b", limit: 20, want: "a b"},
		{name: "leading trailing whitespace trimmed", value: " \n a \t ", limit: 20, want: "a"},
		{name: "control escaped", value: "a\x01b", limit: 20, want: "a<U+0001>b"},
		{name: "delete escaped", value: "a\x7fb", limit: 20, want: "a<U+007F>b"},
		{name: "bidi escaped", value: "a\u202eb", limit: 30, want: "a<U+202E>b"},
		{name: "supplementary invisible escaped", value: "\U000E0001", limit: 20, want: "<U+E0001>"},
		{name: "exact limit included", value: "abc", limit: 3, want: "abc"},
		{name: "over limit truncated", value: "abc", limit: 2, want: "ab"},
		{name: "token cut before escaping", value: "ab\x01", limit: 4, want: "ab"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := excerptText(tc.value, tc.limit)
			if got != tc.want {
				t.Fatalf("excerptText(%q,%d) = %q, want %q", tc.value, tc.limit, got, tc.want)
			}
		})
	}
}
