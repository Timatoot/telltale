package appaudit

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

func TestCSPOriginIssueValidationEdges(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "missing host after scheme", raw: "https:", want: "origin must include a host"},
		{name: "single slash host", raw: "https:/example.com", want: "origin must include a host"},
		{name: "no slashes after scheme", raw: "https:example.com", want: "origin is malformed"},
		{name: "empty userinfo", raw: "https://@example.com", want: "origin must not include userinfo"},
		{name: "userinfo with ipv6 host", raw: "https://user@[::1]", want: "origin must not include userinfo"},
		{name: "ipv6 without port", raw: "https://[::1]", want: ""},
		{name: "ipv6 with junk suffix", raw: "https://[::1]x", want: "origin is malformed"},
		{name: "ipv6 double colon suffix", raw: "https://[::1]::80", want: "origin is malformed"},
		{name: "unbalanced opening bracket host", raw: "https://exa[mple.com", want: "origin is malformed"},
		{name: "unbalanced closing bracket host", raw: "https://example.com]", want: "origin is malformed"},
		{name: "multiple colons without brackets", raw: "https://example.com:80:90", want: "origin is malformed"},
		{name: "port zero allowed", raw: "https://example.com:0", want: ""},
		{name: "port nine allowed", raw: "https://example.com:9", want: ""},
		{name: "port trailing letter", raw: "https://example.com:80a", want: "origin is malformed"},
		{name: "empty port accepted as origin", raw: "https://example.com:", want: ""},
		{name: "uppercase https scheme", raw: "HTTPS://example.com", want: ""},
		{name: "leading whitespace trimmed", raw: "  https://example.com  ", want: ""},
		{name: "backslash rule rejected", raw: `https://example.com\path`, want: "origin must not include a path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cspOriginIssue(tc.raw); got != tc.want {
				t.Fatalf("cspOriginIssue(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestCSPOriginIssueReportsAllReasons(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", "origin is empty"},
		{"   ", "origin is empty"},
		{"*", "wildcard origin is not allowed"},
		{"https://example.com;script-src", "origin contains invalid CSP delimiter"},
		{"https://example.com,https://other.com", "origin contains invalid CSP delimiter"},
		{"http://example.com", "origin must use the https scheme"},
		{"https://*", "wildcard host is not allowed"},
		{"https://user:pass@example.com", "origin must not include userinfo"},
		{"https://example.com?x=1", "origin must not include a query"},
		{"https://example.com#frag", "origin must not include a fragment"},
		{"https://example.com/path", "origin must not include a path"},
		{"https://example.com/path/pre", "origin must not include a path"},
	}
	for _, tc := range cases {
		t.Run(tc.want+"/"+tc.raw, func(t *testing.T) {
			if got := cspOriginIssue(tc.raw); got != tc.want {
				t.Fatalf("cspOriginIssue(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestCSPDomainFieldsAndFrameDomains(t *testing.T) {
	if fields := cspDomainFields(nil); fields != nil {
		t.Fatalf("nil csp fields = %+v, want nil", fields)
	}
	csp := &CSPConfig{
		ConnectDomains:  []string{"https://connect.example"},
		ResourceDomains: []string{"https://resource.example"},
		FrameDomains:    []string{"https://frame.example"},
		BaseURIDomains:  []string{"https://base.example"},
	}
	fields := cspDomainFields(csp)
	wantNames := []string{"connectDomains", "resourceDomains", "frameDomains", "baseUriDomains"}
	if len(fields) != len(wantNames) {
		t.Fatalf("fields = %+v, want %d entries", fields, len(wantNames))
	}
	for i, want := range wantNames {
		if fields[i].name != want {
			t.Fatalf("fields[%d].name = %q, want %q", i, fields[i].name, want)
		}
	}

	meta := &UIMeta{CSP: &CSPConfig{
		ConnectDomains:  []string{"http://bad.example"},
		ResourceDomains: []string{"*"},
		FrameDomains:    []string{"https://frame.example", "https://frame2.example"},
		BaseURIDomains:  []string{"https://good.example"},
	}}
	findings := AuditResource("", meta, nil)
	if len(findings) != 3 {
		t.Fatalf("findings = %+v, want 3", findings)
	}
	for _, finding := range findings {
		if finding.Surface != "ui://resource" {
			t.Fatalf("empty URI surface = %q, want fallback", finding.Surface)
		}
		if finding.RuleID != RuleCSPOriginInvalid {
			t.Fatalf("unexpected rule: %+v", finding)
		}
	}
	var frameFindings int
	for _, finding := range findings {
		if finding.FieldPath == "_meta.ui.csp.frameDomains" {
			frameFindings++
			if finding.Excerpt != "https://frame.example, https://frame2.example" {
				t.Fatalf("frameDomains excerpt = %q", finding.Excerpt)
			}
		}
	}
	if frameFindings != 1 {
		t.Fatalf("frameDomains finding count = %d, want 1", frameFindings)
	}
}

func TestHasUnsafeInlineScriptSrcSemantics(t *testing.T) {
	cases := []struct {
		name string
		meta *UIMeta
		want bool
	}{
		{name: "nil meta", meta: nil, want: true},
		{name: "nil csp", meta: &UIMeta{}, want: true},
		{name: "empty script src", meta: &UIMeta{CSP: &CSPConfig{}}, want: true},
		{name: "self only", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'self'"}}}, want: true},
		{name: "nonce value", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'nonce-abc'"}}}, want: false},
		{name: "sha256 value", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'sha256-abc'"}}}, want: false},
		{name: "sha384 value", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"sha384-abc"}}}, want: false},
		{name: "sha512 value", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'sha512-abc'"}}}, want: false},
		{name: "bare nonce prefix", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'nonce-'"}}}, want: true},
		{name: "bare sha256 prefix", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"sha256-"}}}, want: true},
		{name: "bare sha384 prefix", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'sha384-'"}}}, want: true},
		{name: "bare sha512 prefix", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"sha512-"}}}, want: true},
		{name: "unsafe inline explicit", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'unsafe-inline'"}}}, want: true},
		{name: "wildcard script src", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"*"}}}, want: true},
		{name: "strict plus unsafe inline", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'nonce-abc'", "'unsafe-inline'"}}}, want: true},
		{name: "strict quoted with spaces", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"  'nonce-abc'  "}}}, want: false},
		{name: "uppercase nonce value", meta: &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"NONCE-abc"}}}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasUnsafeInline(tc.meta); got != tc.want {
				t.Fatalf("hasUnsafeInline(%+v) = %v, want %v", tc.meta, got, tc.want)
			}
		})
	}
}

func TestEffectiveVisibilityDefaultsAndCopy(t *testing.T) {
	if got := effectiveVisibility(nil); !slices.Equal(got, []string{"model", "app"}) {
		t.Fatalf("nil visibility = %v", got)
	}
	meta := &UIMeta{}
	if got := effectiveVisibility(meta); !slices.Equal(got, []string{"model", "app"}) {
		t.Fatalf("empty visibility = %v", got)
	}
	meta = &UIMeta{Visibility: []string{"model"}}
	got := effectiveVisibility(meta)
	if !slices.Equal(got, []string{"model"}) {
		t.Fatalf("explicit visibility = %v", got)
	}
	got[0] = "changed"
	if meta.Visibility[0] != "model" {
		t.Fatalf("effectiveVisibility mutated source: %v", meta.Visibility)
	}
}

func TestDestructiveToolClassificationAndVisibilityEdges(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name      string
		tool      ToolUISummary
		apps      bool
		readOnly  map[string]bool
		wantCount int
		rule      string
	}{
		{
			name:      "separator name classified",
			tool:      ToolUISummary{Name: "delete-record"},
			apps:      true,
			wantCount: 1,
			rule:      RuleDestructiveToolVisible,
		},
		{
			name:      "dot separator name classified",
			tool:      ToolUISummary{Name: "write.file"},
			apps:      true,
			wantCount: 1,
			rule:      RuleDestructiveToolVisible,
		},
		{
			name:      "empty name non-destructive",
			tool:      ToolUISummary{Name: "   "},
			apps:      true,
			wantCount: 0,
		},
		{
			name:      "destructive hint wins over read-only",
			tool:      ToolUISummary{Name: "safe_read", DestructiveHint: &yes, UIMeta: &UIMeta{Visibility: []string{"app"}}},
			apps:      true,
			readOnly:  map[string]bool{"safe_read": true},
			wantCount: 1,
			rule:      RuleDestructiveToolVisible,
		},
		{
			name:      "read-only suppresses name token",
			tool:      ToolUISummary{Name: "delete_item"},
			apps:      true,
			readOnly:  map[string]bool{"delete_item": true},
			wantCount: 0,
		},
		{
			name:      "non-destructive hint false ignored",
			tool:      ToolUISummary{Name: "cleanup", DestructiveHint: &no},
			apps:      true,
			wantCount: 0,
		},
		{
			name:      "empty visibility defaults to app visible",
			tool:      ToolUISummary{Name: "delete_item", UIMeta: &UIMeta{}},
			apps:      true,
			wantCount: 1,
			rule:      RuleDestructiveToolVisible,
		},
		{
			name:      "case-insensitive app visibility restriction",
			tool:      ToolUISummary{Name: "delete_item", UIMeta: &UIMeta{Visibility: []string{"MODEL"}}},
			apps:      true,
			wantCount: 0,
		},
		{
			name:      "whitespace app visibility still visible",
			tool:      ToolUISummary{Name: "delete_item", UIMeta: &UIMeta{Visibility: []string{" MODEL ", " app "}}},
			apps:      true,
			wantCount: 1,
			rule:      RuleDestructiveToolVisible,
		},
		{
			name:      "apps context inferred from tool meta",
			tool:      ToolUISummary{Name: "delete_item", UIMeta: &UIMeta{Visibility: []string{"app"}}},
			apps:      false,
			wantCount: 1,
			rule:      RuleDestructiveToolVisible,
		},
		{
			name:      "no apps context skips destructive finding",
			tool:      ToolUISummary{Name: "delete_item"},
			apps:      false,
			wantCount: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := AuditToolsWithReadOnlyHints([]ToolUISummary{tc.tool}, tc.apps, tc.readOnly)
			if len(findings) != tc.wantCount {
				t.Fatalf("findings = %+v, want %d", findings, tc.wantCount)
			}
			if tc.wantCount == 1 && findings[0].RuleID != tc.rule {
				t.Fatalf("finding rule = %q, want %q", findings[0].RuleID, tc.rule)
			}
		})
	}

	if findings := AuditToolsWithReadOnlyHints([]ToolUISummary{{Name: "delete_item", UIMeta: &UIMeta{Visibility: []string{"app"}}}}, false, nil); len(findings) != 1 {
		t.Fatalf("inferred apps context findings = %+v, want 1", findings)
	}
}

func TestMisplacedPermissionsSortingAndCap(t *testing.T) {
	permissions := make(map[string]any, 17)
	for i := 0; i < 17; i++ {
		permissions[fmt.Sprintf("k%02d", i)] = i
	}
	findings := AuditTools([]ToolUISummary{{Name: "read_doc", UIMeta: &UIMeta{Permissions: permissions}}})
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want 1", findings)
	}
	keys := make([]string, 0, 16)
	for i := 0; i < 16; i++ {
		keys = append(keys, fmt.Sprintf("k%02d", i))
	}
	wantExcerpt := strings.Join(keys, ",")
	if findings[0].Excerpt != wantExcerpt {
		t.Fatalf("excerpt = %q, want %q", findings[0].Excerpt, wantExcerpt)
	}
	if !strings.Contains(findings[0].Detail, "17 entries") {
		t.Fatalf("detail = %q, want 17 entries", findings[0].Detail)
	}

	exact := make(map[string]any, 16)
	for i := 0; i < 16; i++ {
		exact[fmt.Sprintf("k%02d", i)] = true
	}
	findings = AuditTools([]ToolUISummary{{Name: "", UIMeta: &UIMeta{Permissions: exact}}})
	if len(findings) != 1 {
		t.Fatalf("exact-16 findings = %+v, want 1", findings)
	}
	if findings[0].Surface != "tool" {
		t.Fatalf("empty tool surface = %q, want tool fallback", findings[0].Surface)
	}
	if findings[0].Excerpt != wantExcerpt {
		t.Fatalf("exact-16 excerpt = %q, want all 16 keys", findings[0].Excerpt)
	}
}

func TestDestructiveVisibleFindingToolFallback(t *testing.T) {
	yes := true
	findings := AuditToolsWithAppContext([]ToolUISummary{{Name: "", DestructiveHint: &yes}}, true)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want 1", findings)
	}
	if findings[0].Surface != "tool" {
		t.Fatalf("surface = %q, want tool", findings[0].Surface)
	}
	if got := destructiveVisibleFinding("", []string{"app"}); got.Surface != "tool" {
		t.Fatalf("direct fallback surface = %q", got.Surface)
	}
}

func TestSortFindingsDedupeRequiresExactEquality(t *testing.T) {
	base := linttypes.Finding{
		RuleID:    "R",
		CheckID:   "C",
		Surface:   "S",
		FieldPath: "F",
		Line:      1,
		Detail:    "D",
		Excerpt:   "E",
	}
	cases := []struct {
		name   string
		mutate func(*linttypes.Finding)
	}{
		{name: "rule id differs", mutate: func(f *linttypes.Finding) { f.RuleID = "R2" }},
		{name: "check id differs", mutate: func(f *linttypes.Finding) { f.CheckID = "C2" }},
		{name: "surface differs", mutate: func(f *linttypes.Finding) { f.Surface = "S2" }},
		{name: "field path differs", mutate: func(f *linttypes.Finding) { f.FieldPath = "F2" }},
		{name: "line differs", mutate: func(f *linttypes.Finding) { f.Line = 2 }},
		{name: "detail differs", mutate: func(f *linttypes.Finding) { f.Detail = "D2" }},
		{name: "excerpt differs", mutate: func(f *linttypes.Finding) { f.Excerpt = "E2" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			varied := base
			tc.mutate(&varied)
			got := sortFindings([]linttypes.Finding{base, varied})
			if len(got) != 2 {
				t.Fatalf("distinct findings collapsed: %+v", got)
			}
		})
	}

	duplicate := base
	if got := sortFindings([]linttypes.Finding{base, duplicate}); len(got) != 1 {
		t.Fatalf("duplicates not collapsed: %+v", got)
	}
	if got := sortFindings(nil); got != nil {
		t.Fatalf("empty sortFindings = %+v, want nil", got)
	}
}

func TestSortFindingsDeterministicTieBreakers(t *testing.T) {
	ordered := []linttypes.Finding{
		{RuleID: "A", CheckID: "B", Surface: "C", FieldPath: "D", Line: 2, Detail: "E", Excerpt: "F"},
		{RuleID: "A", CheckID: "B", Surface: "C", FieldPath: "D", Line: 1, Detail: "Z", Excerpt: "Y"},
		{RuleID: "A", CheckID: "B", Surface: "C", FieldPath: "D", Line: 1, Detail: "A", Excerpt: "Z"},
		{RuleID: "A", CheckID: "B", Surface: "C", FieldPath: "D", Line: 1, Detail: "A", Excerpt: "A"},
		{RuleID: "A", CheckID: "B", Surface: "C", FieldPath: "C", Line: 9, Detail: "Z", Excerpt: "Z"},
		{RuleID: "A", CheckID: "B", Surface: "B", FieldPath: "Z", Line: 9, Detail: "Z", Excerpt: "Z"},
		{RuleID: "A", CheckID: "A", Surface: "Z", FieldPath: "Z", Line: 9, Detail: "Z", Excerpt: "Z"},
		{RuleID: "A0", CheckID: "A", Surface: "Z", FieldPath: "Z", Line: 9, Detail: "Z", Excerpt: "Z"},
	}
	shuffled := slices.Clone(ordered)
	for i, j := 0, len(shuffled)-1; i < j; i, j = i+1, j-1 {
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	}
	got := sortFindings(shuffled)
	want := sortFindings(slices.Clone(ordered))
	if len(got) != len(want) {
		t.Fatalf("sorted len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.RuleID != w.RuleID || g.CheckID != w.CheckID || g.Surface != w.Surface ||
			g.FieldPath != w.FieldPath || g.Line != w.Line || g.Detail != w.Detail || g.Excerpt != w.Excerpt {
			t.Fatalf("finding[%d] = %+v, want %+v", i, g, w)
		}
	}
	for i := 1; i < len(got); i++ {
		prev, cur := got[i-1], got[i]
		if prev.RuleID > cur.RuleID ||
			(prev.RuleID == cur.RuleID && prev.CheckID > cur.CheckID) ||
			(prev.RuleID == cur.RuleID && prev.CheckID == cur.CheckID && prev.Surface > cur.Surface) ||
			(prev.RuleID == cur.RuleID && prev.CheckID == cur.CheckID && prev.Surface == cur.Surface && prev.FieldPath > cur.FieldPath) ||
			(prev.RuleID == cur.RuleID && prev.CheckID == cur.CheckID && prev.Surface == cur.Surface && prev.FieldPath == cur.FieldPath && prev.Line > cur.Line) ||
			(prev.RuleID == cur.RuleID && prev.CheckID == cur.CheckID && prev.Surface == cur.Surface && prev.FieldPath == cur.FieldPath && prev.Line == cur.Line && prev.Detail > cur.Detail) ||
			(prev.RuleID == cur.RuleID && prev.CheckID == cur.CheckID && prev.Surface == cur.Surface && prev.FieldPath == cur.FieldPath && prev.Line == cur.Line && prev.Detail == cur.Detail && prev.Excerpt > cur.Excerpt) {
			t.Fatalf("findings out of order at %d: %+v then %+v", i, prev, cur)
		}
	}
}
