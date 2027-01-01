package appaudit

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

func findingIDs(findings []linttypes.Finding) []string {
	ids := make([]string, len(findings))
	for i, finding := range findings {
		ids[i] = finding.RuleID
	}
	return ids
}

func hasFinding(findings []linttypes.Finding, id string) bool {
	for _, finding := range findings {
		if finding.RuleID == id {
			return true
		}
	}
	return false
}

func assertFindingMetadata(t *testing.T, finding linttypes.Finding, id string, severity linttypes.Severity, cwe, owasp []string, normative string) {
	t.Helper()
	if finding.RuleID != id || finding.CheckID != "EXT-05" || finding.Severity != severity ||
		!finding.Deterministic || finding.Title == "" || finding.Summary == "" || finding.Remediation == "" ||
		!slices.Equal(finding.CWE, cwe) || !slices.Equal(finding.OWASP, owasp) ||
		!slices.Equal(finding.SpecRefs, []string{"SEP-1865"}) || finding.NormativeLevel != normative {
		t.Fatalf("unexpected finding metadata: %+v", finding)
	}
}

func TestAuditResourceCSPOrigins(t *testing.T) {
	t.Run("valid origins no findings", func(t *testing.T) {
		meta := &UIMeta{CSP: &CSPConfig{
			ConnectDomains:  []string{"https://api.example.com", "https://cdn.example.com:8443"},
			ResourceDomains: []string{"https://static.example.com"},
			BaseURIDomains:  []string{"https://base.example.com"},
			ScriptSrc:       []string{"'nonce-abc123'"},
		}}
		findings := AuditResource("ui://app/main", meta, []byte(`<html><body><p>clean</p></body></html>`))
		if len(findings) != 0 {
			t.Fatalf("unexpected findings: %+v", findings)
		}
	})

	t.Run("invalid origins rejected", func(t *testing.T) {
		cases := []struct {
			field string
			value string
			want  string
		}{
			{"connectDomains", "http://api.example.com", "https scheme"},
			{"connectDomains", "ws://api.example.com", "https scheme"},
			{"connectDomains", "api.example.com", "https scheme"},
			{"resourceDomains", "*", "wildcard"},
			{"resourceDomains", "https://*", "wildcard"},
			{"resourceDomains", "https://cdn.example.com/assets/app.js", "path"},
			{"resourceDomains", "https://cdn.example.com?a=1", "query"},
			{"baseUriDomains", "https://base.example.com#frag", "fragment"},
			{"baseUriDomains", "https://user:pass@base.example.com", "userinfo"},
			{"connectDomains", "https://", "host"},
			{"connectDomains", "https://api.example.com/", "path"},
			{"connectDomains", "", "empty"},
		}
		for _, tc := range cases {
			t.Run(tc.field+"/"+tc.value, func(t *testing.T) {
				meta := &UIMeta{CSP: &CSPConfig{}}
				switch tc.field {
				case "connectDomains":
					meta.CSP.ConnectDomains = []string{tc.value}
				case "resourceDomains":
					meta.CSP.ResourceDomains = []string{tc.value}
				case "baseUriDomains":
					meta.CSP.BaseURIDomains = []string{tc.value}
				}
				findings := AuditResource("ui://app/main", meta, nil)
				if len(findings) != 1 {
					t.Fatalf("findings = %+v, want 1", findings)
				}
				assertFindingMetadata(t, findings[0], RuleCSPOriginInvalid, linttypes.SeverityMedium,
					[]string{"CWE-693", "CWE-346"}, []string{"MCP07"}, "MUST")
				if findings[0].Surface != "ui://app/main" ||
					!strings.Contains(findings[0].FieldPath, "_meta.ui.csp."+tc.field) ||
					!strings.Contains(findings[0].Detail, tc.want) {
					t.Fatalf("unexpected finding details: %+v", findings[0])
				}
			})
		}
	})

	t.Run("frameDomains declaration flagged", func(t *testing.T) {
		meta := &UIMeta{CSP: &CSPConfig{FrameDomains: []string{"https://frame.example.com"}}}
		findings := AuditResource("ui://app/frame", meta, nil)
		if len(findings) != 1 || findings[0].RuleID != RuleCSPOriginInvalid ||
			!strings.Contains(findings[0].Detail, "frameDomains declared") ||
			!strings.Contains(findings[0].Detail, "iframe CSP boundary escape risk") {
			t.Fatalf("frameDomains findings = %+v", findings)
		}
	})
}

func TestCSPOriginIssue(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "valid host port", raw: "https://example.com:8443", want: ""},
		{name: "valid ipv6 port", raw: "https://[::1]:8443", want: ""},
		{name: "userinfo rejected", raw: "https://user@example.com", want: "origin must not include userinfo"},
		{name: "query rejected", raw: "https://example.com?foo=bar", want: "origin must not include a query"},
		{name: "bare query marker rejected", raw: "https://example.com?", want: "origin must not include a query"},
		{name: "fragment rejected", raw: "https://example.com#frag", want: "origin must not include a fragment"},
		{name: "bare fragment marker rejected", raw: "https://example.com#", want: "origin must not include a fragment"},
		{name: "path rejected", raw: "https://example.com/path", want: "origin must not include a path"},
		{name: "wildcard host rejected", raw: "https://*:8443", want: "wildcard host is not allowed"},
		{name: "embedded space rejected", raw: "https://exam ple.com", want: "origin is malformed"},
		{name: "embedded tab rejected", raw: "https://exa\tmple.com", want: "origin is malformed"},
		{name: "embedded control rejected", raw: "https://example.com/\x01", want: "origin is malformed"},
		{name: "embedded delete rejected", raw: "https://example.com/\x7f", want: "origin is malformed"},
		{name: "unclosed ipv6 bracket rejected", raw: "https://[::1", want: "origin is malformed"},
		{name: "non-digit port rejected", raw: "https://example.com:abc", want: "origin is malformed"},
		{name: "extra colon rejected", raw: "https://example.com:8443:9", want: "origin is malformed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cspOriginIssue(tc.raw); got != tc.want {
				t.Fatalf("cspOriginIssue(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestAuditResourceUnsafeInlineAndDOMXSS(t *testing.T) {
	t.Run("default unsafe-inline paired with nonce strict csp", func(t *testing.T) {
		htmlBody := []byte(`<html><body><div id="out"></div><script>document.getElementById("out").innerHTML = location.hash;</script></body></html>`)
		findings := AuditResource("ui://app/main", nil, htmlBody)
		if !hasFinding(findings, RuleDOMXSSOrPostMessage) || !hasFinding(findings, RuleUnsafeInlineCSP) {
			t.Fatalf("default CSP findings = %+v", findings)
		}
		for _, finding := range findings {
			switch finding.RuleID {
			case RuleDOMXSSOrPostMessage:
				assertFindingMetadata(t, finding, RuleDOMXSSOrPostMessage, linttypes.SeverityHigh,
					[]string{"CWE-79", "CWE-345"}, []string{"MCP05"}, "MUST")
			case RuleUnsafeInlineCSP:
				assertFindingMetadata(t, finding, RuleUnsafeInlineCSP, linttypes.SeverityHigh,
					[]string{"CWE-79", "CWE-693"}, []string{"MCP05", "MCP06"}, "MUST")
				if !strings.Contains(finding.Detail, "ui/update-model-context") {
					t.Fatalf("unsafe-inline detail missing propagation note: %+v", finding)
				}
			}
		}
	})

	t.Run("strict nonce CSP with sink does not emit unsafe-inline", func(t *testing.T) {
		meta := &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'nonce-abc123'", "'self'"}}}
		findings := AuditResource("ui://app/main", meta, []byte(`<script>eval(location.hash)</script>`))
		if !hasFinding(findings, RuleDOMXSSOrPostMessage) || hasFinding(findings, RuleUnsafeInlineCSP) {
			t.Fatalf("strict CSP findings = %+v", findings)
		}
	})

	t.Run("explicit unsafe-inline emits with sink", func(t *testing.T) {
		meta := &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'self'", "'unsafe-inline'"}}}
		findings := AuditResource("ui://app/main", meta, []byte(`<button onclick="doThing()">go</button>`))
		if !hasFinding(findings, RuleDOMXSSOrPostMessage) || !hasFinding(findings, RuleUnsafeInlineCSP) {
			t.Fatalf("explicit unsafe-inline findings = %+v", findings)
		}
	})

	t.Run("clean html with default csp has no findings", func(t *testing.T) {
		htmlBody := []byte(`<!doctype html><html><body>
			<div class="card" data-on="safe">hello</div>
			<a href="https://example.com/docs">docs</a>
			<script>console.log("ok"); window.parent.postMessage({ok:true}, "https://app.example.com");</script>
		</body></html>`)
		findings := AuditResource("ui://app/main", nil, htmlBody)
		if len(findings) != 0 {
			t.Fatalf("clean html findings = %+v", findings)
		}
	})

	sinkCases := []struct {
		name string
		html string
	}{
		{"inline event", `<img src="x" onerror="alert(1)">`},
		{"uppercase event", `<body ONLOAD="steal()"></body>`},
		{"javascript href", `<a href="javascript:alert(1)">x</a>`},
		{"javascript formaction", `<button formaction="java&#x0A;script:alert(1)">x</button>`},
		{"innerHTML", `<script>el.innerHTML = input;</script>`},
		{"outerHTML", `<script>el.outerHTML = input;</script>`},
		{"insertAdjacentHTML", `<script>el.insertAdjacentHTML("beforeend", input);</script>`},
		{"document.write", `<script>document.write(input);</script>`},
		{"document.writeln", `<script>document.writeln(input);</script>`},
		{"eval", `<script>eval(input);</script>`},
		{"new Function", `<script>new Function(input)();</script>`},
		{"setTimeout string", `<script>setTimeout("alert(1)", 10);</script>`},
		{"setInterval string", `<script>setInterval('alert(1)', 10);</script>`},
		{"srcdoc assignment", `<script>frame.srcdoc = input;</script>`},
		{"unsafe srcdoc attribute", `<iframe srcdoc="<script>alert(1)</script>"></iframe>`},
	}
	for _, tc := range sinkCases {
		t.Run("sink/"+tc.name, func(t *testing.T) {
			meta := &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'nonce-abc123'"}}}
			findings := AuditResource("ui://app/"+tc.name, meta, []byte(tc.html))
			if !hasFinding(findings, RuleDOMXSSOrPostMessage) {
				t.Fatalf("sink %q not detected: %+v", tc.name, findings)
			}
			if hasFinding(findings, RuleUnsafeInlineCSP) {
				t.Fatalf("strict CSP should not emit unsafe-inline: %+v", findings)
			}
			for _, finding := range findings {
				if strings.ContainsAny(finding.Excerpt, "\n\r") || len(finding.Excerpt) > maxExcerptBytes {
					t.Fatalf("unbounded excerpt: %q (%d bytes)", finding.Excerpt, len(finding.Excerpt))
				}
			}
		})
	}
}

func TestAuditResourceEdgeCases(t *testing.T) {
	t.Run("empty and oversized bodies are bounded", func(t *testing.T) {
		if findings := AuditResource("ui://app/empty", nil, nil); len(findings) != 0 {
			t.Fatalf("empty findings = %+v", findings)
		}
		body := bytes.Repeat([]byte("a"), maxHTMLBytes+1024)
		body = append(body, []byte(`<script>eval(x)</script>`)...)
		findings := AuditResource("ui://app/oversize", nil, body)
		if hasFinding(findings, RuleDOMXSSOrPostMessage) {
			t.Fatalf("sink past 512 KiB bound should not be scanned: %+v", findings)
		}
		prefix := []byte(`<img src=x onerror=alert(1)>`)
		findings = AuditResource("ui://app/oversize-prefix", nil, append(prefix, body...))
		if !hasFinding(findings, RuleDOMXSSOrPostMessage) || !hasFinding(findings, RuleUnsafeInlineCSP) {
			t.Fatalf("prefix sink findings = %+v", findings)
		}
	})

	t.Run("excerpt sanitizes controls and invisible unicode", func(t *testing.T) {
		htmlBody := []byte("<img src=x onerror=\"alert('\u202e\x01')\">")
		findings := AuditResource("ui://app/escape", &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'nonce-1'"}}}, htmlBody)
		if len(findings) == 0 {
			t.Fatal("expected event-handler finding")
		}
		for _, finding := range findings {
			if strings.ContainsRune(finding.Excerpt, 0x202E) || strings.ContainsRune(finding.Excerpt, '\x01') ||
				!strings.Contains(finding.Excerpt, "<U+") {
				t.Fatalf("excerpt not sanitized: %q", finding.Excerpt)
			}
		}
	})

	t.Run("deterministic ordering", func(t *testing.T) {
		meta := &UIMeta{CSP: &CSPConfig{
			ConnectDomains:  []string{"http://bad.example", "*"},
			ResourceDomains: []string{"https://ok.example/path"},
			FrameDomains:    []string{"https://frame.example"},
		}}
		htmlBody := []byte(`<img src=x onerror=alert(1)><script>eval(a); el.innerHTML = b;</script>`)
		first := AuditResource("ui://app/deterministic", meta, htmlBody)
		second := AuditResource("ui://app/deterministic", meta, htmlBody)
		if len(first) == 0 || !findingsEqual(first, second) {
			t.Fatalf("non-deterministic output:\nfirst=%+v\nsecond=%+v", first, second)
		}
		for i := 1; i < len(first); i++ {
			if first[i-1].RuleID > first[i].RuleID {
				t.Fatalf("findings not sorted by rule ID: %v", findingIDs(first))
			}
		}
	})
}

func findingsEqual(a, b []linttypes.Finding) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].RuleID != b[i].RuleID || a[i].FieldPath != b[i].FieldPath ||
			a[i].Detail != b[i].Detail || a[i].Excerpt != b[i].Excerpt ||
			a[i].Line != b[i].Line || a[i].Severity != b[i].Severity {
			return false
		}
	}
	return true
}

func TestAuditTools(t *testing.T) {
	yes, no := true, false
	appMeta := &UIMeta{Visibility: []string{"model", "app"}}

	t.Run("destructive tool visible by default", func(t *testing.T) {
		findings := AuditTools([]ToolUISummary{
			{Name: "delete_record", DestructiveHint: &yes, UIMeta: appMeta},
		})
		if len(findings) != 1 || findings[0].RuleID != RuleDestructiveToolVisible {
			t.Fatalf("findings = %+v", findings)
		}
		assertFindingMetadata(t, findings[0], RuleDestructiveToolVisible, linttypes.SeverityHigh,
			[]string{"CWE-284", "CWE-732"}, []string{"MCP02", "MCP07"}, "SHOULD")
		if findings[0].Surface != "delete_record" || findings[0].FieldPath != "_meta.ui.visibility" {
			t.Fatalf("unexpected identity: %+v", findings[0])
		}
	})

	t.Run("destructive name classification and visibility", func(t *testing.T) {
		for _, name := range []string{
			"delete_file", "remove_item", "drop_table", "destroy_world", "purge_cache",
			"wipe_data", "truncate_log", "exec_sql", "execute_cmd", "open_shell",
			"run_command", "write_file", "overwrite_config", "reset_state", "deleteRecord", "writeFile",
		} {
			findings := AuditToolsWithAppContext([]ToolUISummary{{Name: name}}, true)
			if !hasFinding(findings, RuleDestructiveToolVisible) {
				t.Errorf("destructive name %q not flagged: %+v", name, findings)
			}
		}
		meta := &UIMeta{Visibility: []string{"model"}}
		for _, summary := range []ToolUISummary{
			{Name: "delete_file", UIMeta: meta},
			{Name: "delete_file", DestructiveHint: &no, UIMeta: meta},
		} {
			if findings := AuditToolsWithAppContext([]ToolUISummary{summary}, true); len(findings) != 0 {
				t.Errorf("restricted visibility flagged for %+v: %+v", summary, findings)
			}
		}
	})

	t.Run("read-only and benign tools not flagged", func(t *testing.T) {
		findings := AuditToolsWithReadOnlyHints([]ToolUISummary{
			{Name: "delete_preview", UIMeta: appMeta},
			{Name: "search_docs", UIMeta: &UIMeta{Visibility: []string{"model"}}},
			{Name: "get_weather", UIMeta: &UIMeta{}},
		}, true, map[string]bool{"delete_preview": true})
		if len(findings) != 0 {
			t.Fatalf("benign findings = %+v", findings)
		}
	})

	t.Run("destructive hint false and explicit name still classified", func(t *testing.T) {
		findings := AuditTools([]ToolUISummary{
			{Name: "cleanup", DestructiveHint: &no, UIMeta: &UIMeta{Visibility: []string{"app"}}},
		})
		if len(findings) != 0 {
			t.Fatalf("non-destructive benign name flagged: %+v", findings)
		}
		findings = AuditTools([]ToolUISummary{
			{Name: "innocent", DestructiveHint: &yes, UIMeta: &UIMeta{Visibility: []string{"app"}}},
		})
		if !hasFinding(findings, RuleDestructiveToolVisible) {
			t.Fatalf("explicit destructive hint not flagged: %+v", findings)
		}
	})

	t.Run("apps context required in AuditTools", func(t *testing.T) {
		if findings := AuditTools([]ToolUISummary{{Name: "delete_record"}}); len(findings) != 0 {
			t.Fatalf("destructive tool without app context flagged: %+v", findings)
		}
		if findings := AuditToolsWithAppContext([]ToolUISummary{{Name: "delete_record"}}, true); !hasFinding(findings, RuleDestructiveToolVisible) {
			t.Fatalf("destructive tool with app context not flagged: %+v", findings)
		}
	})

	t.Run("misplaced permissions on tool", func(t *testing.T) {
		findings := AuditTools([]ToolUISummary{
			{Name: "read_doc", UIMeta: &UIMeta{Permissions: map[string]any{"files": true, "network": []any{"a"}}}},
		})
		if len(findings) != 1 || findings[0].RuleID != RuleMisplacedPermissions {
			t.Fatalf("findings = %+v", findings)
		}
		assertFindingMetadata(t, findings[0], RuleMisplacedPermissions, linttypes.SeverityMedium,
			[]string{"CWE-732"}, []string{"MCP02"}, "MUST")
		if findings[0].Surface != "read_doc" || findings[0].FieldPath != "_meta.ui.permissions" ||
			!strings.Contains(findings[0].Excerpt, "files") || !strings.Contains(findings[0].Excerpt, "network") {
			t.Fatalf("unexpected permissions finding: %+v", findings[0])
		}
		if findings := AuditTools([]ToolUISummary{
			{Name: "read_doc", UIMeta: &UIMeta{Permissions: map[string]any{}}},
		}); len(findings) != 0 {
			t.Fatalf("empty permissions flagged: %+v", findings)
		}
	})

	t.Run("resource permissions are not misplaced", func(t *testing.T) {
		meta := &UIMeta{Permissions: map[string]any{"clipboard": true}, CSP: &CSPConfig{ScriptSrc: []string{"'nonce-x'"}}}
		if findings := AuditResource("ui://app/main", meta, []byte(`<p>ok</p>`)); len(findings) != 0 {
			t.Fatalf("resource permissions flagged: %+v", findings)
		}
	})

	t.Run("aliases match canonical API", func(t *testing.T) {
		res := AuditResource("ui://app/alias", nil, []byte(`<img onerror=alert(1)>`))
		alias := AuditAppResource("ui://app/alias", nil, []byte(`<img onerror=alert(1)>`))
		if !findingsEqual(res, alias) {
			t.Fatalf("AuditAppResource differs: %+v vs %+v", res, alias)
		}
		tools := []ToolUISummary{{Name: "delete_file", UIMeta: appMeta}}
		if !findingsEqual(AuditTools(tools), AuditToolUIMetadata(tools)) {
			t.Fatal("AuditToolUIMetadata differs from AuditTools")
		}
	})

	t.Run("tool audit deterministic", func(t *testing.T) {
		tools := []ToolUISummary{
			{Name: "delete_b", UIMeta: &UIMeta{Permissions: map[string]any{"z": true, "a": true}, Visibility: []string{"app"}}},
			{Name: "search", UIMeta: &UIMeta{Visibility: []string{"model"}}},
			{Name: "delete_a", DestructiveHint: &yes},
		}
		first := AuditToolsWithAppContext(tools, true)
		second := AuditToolsWithAppContext(tools, true)
		if len(first) == 0 || !findingsEqual(first, second) {
			t.Fatalf("non-deterministic tool audit: %+v vs %+v", first, second)
		}
	})

	t.Run("csp wildcard order independence, delimiter rejection, and 3-arg postMessage", func(t *testing.T) {
		wildcardFirst := &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"*", "'nonce-abc'"}}}
		wildcardSecond := &UIMeta{CSP: &CSPConfig{ScriptSrc: []string{"'nonce-abc'", "*"}}}
		xssHTML := []byte(`<script>eval(payload);</script>`)
		f1 := AuditResource("ui://app/order1", wildcardFirst, xssHTML)
		f2 := AuditResource("ui://app/order2", wildcardSecond, xssHTML)
		if !hasFinding(f1, RuleUnsafeInlineCSP) || !hasFinding(f2, RuleUnsafeInlineCSP) {
			t.Fatalf("wildcard script-src order dependence: f1=%+v f2=%+v", f1, f2)
		}
		if !hasFinding(f1, RuleDOMXSSOrPostMessage) {
			t.Fatalf("DOM XSS sink missed: %+v", f1)
		}
		nonParentThreeArg := []byte(`<script>iframe.contentWindow.postMessage(payload, '*', [channel.port2]);</script>`)
		if got := AuditResource("ui://app/three-arg", nil, nonParentThreeArg); !hasFinding(got, RuleDOMXSSOrPostMessage) ||
			hasFinding(got, RuleUnsafeInlineCSP) {
			t.Fatalf("3-arg non-parent wildcard postMessage findings = %+v", got)
		}
		semiMeta := &UIMeta{CSP: &CSPConfig{ConnectDomains: []string{"https://api.example.com;evil"}}}
		if got := AuditResource("ui://app/semi", semiMeta, nil); !hasFinding(got, RuleCSPOriginInvalid) {
			t.Fatalf("semicolon in CSP origin not flagged: %+v", got)
		}
	})
}

func TestAuditResourcePostMessageAndMessageHandlers(t *testing.T) {
	defaultMeta := (*UIMeta)(nil)

	t.Run("parent wildcard postMessage is exempt", func(t *testing.T) {
		for _, body := range []string{
			`<script>window.parent.postMessage({jsonrpc:"2.0", result: {}}, "*");</script>`,
			`<script>parent.postMessage(event.data, '*');</script>`,
			`<script>window.top.postMessage(data, "*", [channel.port2]);</script>`,
			`<script>window.parent?.postMessage(data, '*');</script>`,
		} {
			findings := AuditResource("ui://app/parent", defaultMeta, []byte(body))
			if len(findings) != 0 {
				t.Fatalf("parent wildcard postMessage produced findings: body=%s findings=%+v", body, findings)
			}
		}
	})

	t.Run("non-parent or bare wildcard postMessage emits finding without sink", func(t *testing.T) {
		for _, body := range []string{
			`<script>iframe.contentWindow.postMessage(data, "*");</script>`,
			`<script>window.opener.postMessage(data, '*');</script>`,
			`<script>postMessage(data, '*');</script>`,
		} {
			findings := AuditResource("ui://app/nonparent", defaultMeta, []byte(body))
			if !hasFinding(findings, RuleDOMXSSOrPostMessage) {
				t.Fatalf("non-parent wildcard postMessage missed: body=%s findings=%+v", body, findings)
			}
			if hasFinding(findings, RuleUnsafeInlineCSP) {
				t.Fatalf("outbound-only postMessage set result.sink: body=%s findings=%+v", body, findings)
			}
		}
	})

	t.Run("unvalidated inbound handler with DOM sink sets sink", func(t *testing.T) {
		body := `<script>window.addEventListener("message", (event) => {
			document.getElementById("out").innerHTML = event.data;
		});</script>`
		findings := AuditResource("ui://app/handler-sink", defaultMeta, []byte(body))
		if !hasFinding(findings, RuleDOMXSSOrPostMessage) || !hasFinding(findings, RuleUnsafeInlineCSP) {
			t.Fatalf("handler with DOM sink findings = %+v", findings)
		}
		foundHandler := false
		for _, finding := range findings {
			if finding.RuleID == RuleDOMXSSOrPostMessage && strings.Contains(finding.FieldPath, "script[message-handler]") {
				foundHandler = true
			}
		}
		if !foundHandler {
			t.Fatalf("unvalidated message handler finding missing: %+v", findings)
		}
	})

	t.Run("unvalidated pure JSON-RPC response handler does not set sink", func(t *testing.T) {
		bodies := []string{
			`<script>window.addEventListener("message", (event) => {
				if (event.data?.jsonrpc !== "2.0") return;
				const pending = pendingRequests.get(event.data.id);
				if (pending) pending.resolve(event.data.result);
			});</script>`,
			`<script>window.onmessage = (e) => {
				const callback = pending.get(e.data.id);
				if (callback) callback(e.data.result);
			};</script>`,
		}
		for _, body := range bodies {
			findings := AuditResource("ui://app/handler-jsonrpc", defaultMeta, []byte(body))
			if !hasFinding(findings, RuleDOMXSSOrPostMessage) {
				t.Fatalf("unvalidated message handler missed: %+v", findings)
			}
			if hasFinding(findings, RuleUnsafeInlineCSP) {
				t.Fatalf("pure JSON-RPC response handler set result.sink: findings=%+v body=%s", findings, body)
			}
		}
	})

	t.Run("unvalidated non-JSON-RPC handler without DOM sink sets sink", func(t *testing.T) {
		for _, body := range []string{
			`<script>window.onmessage = (event) => { document.title = event.data; };</script>`,
			`<script>function handleMessage(event) { fetch(event.data); } window.addEventListener("message", handleMessage);</script>`,
		} {
			findings := AuditResource("ui://app/handler-arbitrary", defaultMeta, []byte(body))
			if !hasFinding(findings, RuleDOMXSSOrPostMessage) || !hasFinding(findings, RuleUnsafeInlineCSP) {
				t.Fatalf("non-JSON-RPC handler findings = %+v body=%s", findings, body)
			}
		}
	})

	t.Run("validated inbound message handlers emit no finding", func(t *testing.T) {
		for _, body := range []string{
			`<script>window.addEventListener("message", (event) => {
				if (event.origin !== "https://host.example") return;
				console.log(event.data);
			});</script>`,
			`<script>window.onmessage = function (e) {
				if (e.source !== window.parent) return;
				console.log(e.data);
			};</script>`,
			`<script>const onMessage = (evt) => {
				if (evt?.origin !== "https://host.example") return;
				console.log(evt.data);
			};
			window.addEventListener("message", onMessage);</script>`,
			`<script>window.addEventListener("message", (event) => {
				const { origin, data } = event;
				if (origin !== "https://host.example") return;
				console.log(data);
			});</script>`,
		} {
			findings := AuditResource("ui://app/handler-validated", defaultMeta, []byte(body))
			if len(findings) != 0 {
				t.Fatalf("validated handler produced findings: body=%s findings=%+v", body, findings)
			}
		}
	})
}

func TestAuditResourceHardening(t *testing.T) {
	defaultMeta := (*UIMeta)(nil)

	t.Run("spoofed and broken origin checks are flagged", func(t *testing.T) {
		spoofBodies := []struct {
			name string
			body string
		}{
			{"string literal event.origin", `<script>window.addEventListener("message", (event) => { console.log("skip event.origin"); render(event.data); });</script>`},
			{"string literal comparison", `<script>window.addEventListener("message", (event) => { console.log('if (event.origin !== "https://host.example") return;'); render(event.data); });</script>`},
			{"template literal origin", "<script>window.addEventListener(\"message\", (event) => { console.log(`event.origin === \"https://host.example\"`); render(event.data); });</script>"},
			{"bare console.log read", `<script>window.addEventListener("message", (event) => { console.log(event.origin); render(event.data); });</script>`},
			{"bare void read", `<script>window.addEventListener("message", (event) => { void event.origin; render(event.data); });</script>`},
			{"bare negated origin", `<script>window.addEventListener("message", (event) => { if (!event.origin) return; render(event.data); });</script>`},
			{"bare negated source", `<script>window.addEventListener("message", (event) => { if (!event.source) return; render(event.data); });</script>`},
			{"wildcard double quote check", `<script>window.addEventListener("message", (event) => { if (event.origin === "*") return; render(event.data); });</script>`},
			{"wildcard single quote check", `<script>window.addEventListener("message", (event) => { if (event.origin === '*') return; render(event.data); });</script>`},
			{"wildcard template quote check", "<script>window.addEventListener(\"message\", (event) => { if (event.origin === `*`) return; render(event.data); });</script>"},
			{"wildcard not-equals check", `<script>window.addEventListener("message", (event) => { if ("*" !== event.origin) return; render(event.data); });</script>`},
			{"self comparison", `<script>window.addEventListener("message", (event) => { if (event.origin === event.origin) return; render(event.data); });</script>`},
			{"empty origin comparison", `<script>window.addEventListener("message", (event) => { if (event.origin === "") return; render(event.data); });</script>`},
			{"null origin comparison", `<script>window.addEventListener("message", (event) => { if (event.origin === null) return; render(event.data); });</script>`},
			{"destructured originalData substring", `<script>window.addEventListener("message", ({ originalData }) => { if (originalData !== "x") return; render(originalData); });</script>`},
			{"destructured datasource substring", `<script>window.addEventListener("message", ({ datasource }) => { if (datasource !== "x") return; render(datasource); });</script>`},
			{"dollar param bare read", `<script>window.addEventListener("message", ($e) => { console.log($e.origin); render($e.data); });</script>`},
		}
		for _, tc := range spoofBodies {
			t.Run(tc.name, func(t *testing.T) {
				findings := AuditResource("ui://app/spoof", defaultMeta, []byte(tc.body))
				if !hasFinding(findings, RuleDOMXSSOrPostMessage) || !hasFinding(findings, RuleUnsafeInlineCSP) {
					t.Fatalf("spoofed validation %q not flagged with sink: %+v", tc.name, findings)
				}
			})
		}
	})

	t.Run("real validation semantics and dollar params accepted", func(t *testing.T) {
		validBodies := []struct {
			name string
			body string
		}{
			{"dollar param equality", `<script>window.addEventListener("message", ($e) => { if ($e.origin !== "https://host.example") return; console.log($e.data); });</script>`},
			{"allowlist includes", `<script>window.addEventListener("message", (event) => { if (!allowedOrigins.includes(event.origin)) return; console.log(event.data); });</script>`},
			{"allowlist Set.has", `<script>window.addEventListener("message", (event) => { if (!allowedSet.has(event.origin)) return; console.log(event.data); });</script>`},
			{"regex test", `<script>window.addEventListener("message", (event) => { if (!/^https:\/\/host\.example$/.test(event.origin)) return; console.log(event.data); });</script>`},
			{"new URL check", `<script>window.addEventListener("message", (event) => { const u = new URL(event.origin); if (u.hostname !== "host.example") return; console.log(event.data); });</script>`},
			{"startsWith check", `<script>window.addEventListener("message", (event) => { if (!event.origin.startsWith("https://host.example")) return; console.log(event.data); });</script>`},
			{"endsWith check", `<script>window.addEventListener("message", (event) => { if (!event.origin.endsWith(".host.example")) return; console.log(event.data); });</script>`},
			{"match check", `<script>window.addEventListener("message", (event) => { if (!event.origin.match(/^https:\/\/host\.example$/)) return; console.log(event.data); });</script>`},
			{"isAllowed helper", `<script>window.addEventListener("message", (event) => { if (!isAllowed(event.origin)) return; console.log(event.data); });</script>`},
			{"validateOrigin helper", `<script>window.addEventListener("message", (event) => { if (!validateOrigin(event.origin)) return; console.log(event.data); });</script>`},
			{"bracket origin check", `<script>window.addEventListener("message", (event) => { if (event["origin"] !== "https://host.example") return; console.log(event.data); });</script>`},
			{"destructured param origin", `<script>window.addEventListener("message", ({ origin, data }) => { if (origin !== "https://host.example") return; console.log(data); });</script>`},
			{"destructured renamed origin", `<script>window.addEventListener("message", ({ origin: msgOrigin, data }) => { if (msgOrigin !== "https://host.example") return; console.log(data); });</script>`},
			{"negated plus real check", `<script>window.addEventListener("message", (event) => { if (!event.origin || event.origin !== "https://host.example") return; console.log(event.data); });</script>`},
			{"regex literal with quote inside handler", `<script>window.addEventListener("message", (e) => { const re = /'/; if (e.origin !== "https://host.example") return; console.log(re.test(e.data)); });</script>`},
		}
		for _, tc := range validBodies {
			t.Run(tc.name, func(t *testing.T) {
				findings := AuditResource("ui://app/valid", defaultMeta, []byte(tc.body))
				if len(findings) != 0 {
					t.Fatalf("valid handler %q produced findings: %+v", tc.name, findings)
				}
			})
		}
	})

	t.Run("jsonrpc bypasses set sink while pure dispatch stays sink-free", func(t *testing.T) {
		pureBody := `<script>window.addEventListener("message", (event) => {
			if (event.data?.jsonrpc !== "2.0") return;
			pendingRequests.get(event.data.id)?.resolve(event.data.result);
		});</script>`
		pureFindings := AuditResource("ui://app/jsonrpc-pure", defaultMeta, []byte(pureBody))
		if !hasFinding(pureFindings, RuleDOMXSSOrPostMessage) || hasFinding(pureFindings, RuleUnsafeInlineCSP) {
			t.Fatalf("chained pure JSON-RPC dispatch findings = %+v", pureFindings)
		}

		bypasses := []struct {
			name string
			body string
		}{
			{"dummy string spoof", `<script>window.addEventListener("message", (e) => { const tag = "jsonrpc id result"; fetch(e.data); });</script>`},
			{"comment spoof", `<script>window.addEventListener("message", (e) => { /* jsonrpc id result */ eval(e.data); });</script>`},
			{"fetch with space", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) fetch (e.data.result); });</script>`},
			{"fetch optional call", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) fetch?.(e.data.result); });</script>`},
			{"eval with space", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) eval (e.data.result); });</script>`},
			{"eval optional call", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) eval?.(e.data.result); });</script>`},
			{"indirect eval", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) (0, eval)(e.data.result); });</script>`},
			{"new Function", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) new Function(e.data.result); });</script>`},
			{"bare Function call", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) Function(e.data.result)(); });</script>`},
			{"globalThis access", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) globalThis.fetch(e.data.result); });</script>`},
			{"self access", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) self.postMessage(e.data.result, "*"); });</script>`},
			{"top access", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) top.eval(e.data.result); });</script>`},
			{"parent access", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) parent.postMessage(e.data.result, "*"); });</script>`},
			{"opener access", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) opener.postMessage(e.data.result, "*"); });</script>`},
			{"dynamic import", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) import(e.data.result); });</script>`},
			{"Worker constructor", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) new Worker(e.data.result); });</script>`},
			{"cookieStore access", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) cookieStore.set("x", e.data.result); });</script>`},
			{"setTimeout function", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) setTimeout(() => {}, 0); });</script>`},
			{"setInterval function", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) setInterval(() => {}, 0); });</script>`},
			{"setHTMLUnsafe", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) el.setHTMLUnsafe(e.data.result); });</script>`},
			{"createContextualFragment", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) range.createContextualFragment(e.data.result); });</script>`},
			{"DOMParser", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) new DOMParser().parseFromString(e.data.result, "text/html"); });</script>`},
			{".src assignment", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) img.src = e.data.result; });</script>`},
			{".href assignment", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc === "2.0" && e.data.id) link.href = e.data.result; });</script>`},
			{"arbitrary tool call", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc !== "2.0") return; const p = pendingRequests.get(e.data.id); if (p) mcpClient.callTool(e.data.result); });</script>`},
			{"arbitrary state mutation", `<script>window.addEventListener("message", (e) => { if (e.data?.jsonrpc !== "2.0") return; state.role = e.data.result; const p = pendingRequests.get(e.data.id); if (p) p.resolve(e.data.result); });</script>`},
		}
		for _, tc := range bypasses {
			t.Run(tc.name, func(t *testing.T) {
				findings := AuditResource("ui://app/jsonrpc-bypass", defaultMeta, []byte(tc.body))
				if !hasFinding(findings, RuleDOMXSSOrPostMessage) || !hasFinding(findings, RuleUnsafeInlineCSP) {
					t.Fatalf("JSON-RPC bypass %q did not cascade sink: %+v", tc.name, findings)
				}
			})
		}
	})

	t.Run("postMessageReceiver whitespace and comments", func(t *testing.T) {
		for _, snippet := range []string{
			`foo. parent.postMessage(data, '*')`,
			"foo.\nparent.postMessage(data, '*')",
			`foo?. parent.postMessage(data, '*')`,
			`foo /* c */ . /* c */ parent.postMessage(data, '*')`,
			"foo // c\n .parent.postMessage(data, '*')",
		} {
			idx := strings.Index(snippet, "postMessage")
			if got := postMessageReceiver(snippet, idx); got != "foo.parent" {
				t.Fatalf("postMessageReceiver(%q) = %q, want %q", snippet, got, "foo.parent")
			}
			findings := AuditResource("ui://app/pm-recv", defaultMeta, []byte(`<script>`+snippet+`</script>`))
			if !hasFinding(findings, RuleDOMXSSOrPostMessage) || hasFinding(findings, RuleUnsafeInlineCSP) {
				t.Fatalf("non-parent spaced/commented postMessage %q findings = %+v", snippet, findings)
			}
		}

		exempt := `<script>window /* c */ . /* c */ parent?.postMessage(data, '*');</script>`
		if findings := AuditResource("ui://app/pm-exempt", defaultMeta, []byte(exempt)); len(findings) != 0 {
			t.Fatalf("exempt commented parent postMessage flagged: %+v", findings)
		}
	})

	t.Run("comments in args, template wildcard, optional calls, regexes, and no 32-match cap", func(t *testing.T) {
		flaggedBodies := []struct {
			name string
			body string
		}{
			{"comment with comma in first arg", `<script>iframe.postMessage(data /* , */, "*");</script>`},
			{"comment before second arg", `<script>iframe.postMessage(data, /* c */ "*");</script>`},
			{"template literal wildcard", "<script>iframe.postMessage(data, `*`);</script>"},
			{"parenthesized double-quote wildcard", `<script>iframe.postMessage(data, ("*"));</script>`},
			{"parenthesized single-quote wildcard", `<script>iframe.postMessage(data, ('*'));</script>`},
			{"parenthesized template wildcard", "<script>iframe.postMessage(data, (`*`));</script>"},
			{"optional call postMessage", `<script>iframe.postMessage?.(data, '*');</script>`},
			{"regex literal with quote in arg", `<script>iframe.postMessage(/'/.test(x), "*");</script>`},
			{"comment after message event name", `<script>window.addEventListener("message" /* c */, (e) => { eval(e.data); });</script>`},
			{"comment before handler arg", `<script>window.addEventListener("message", /* c */ (e) => { eval(e.data); });</script>`},
			{"optional call addEventListener", `<script>window.addEventListener?.("message", (e) => { eval(e.data); });</script>`},
			{"regex literal with quote in message handler", `<script>window.addEventListener("message", (e) => { if (/'/.test(e.data)) eval(e.data); });</script>`},
		}
		for _, tc := range flaggedBodies {
			t.Run(tc.name, func(t *testing.T) {
				findings := AuditResource("ui://app/syntax", defaultMeta, []byte(tc.body))
				if !hasFinding(findings, RuleDOMXSSOrPostMessage) {
					t.Fatalf("case %q not flagged: %+v", tc.name, findings)
				}
			})
		}

		if findings := AuditResource("ui://app/opt-parent", defaultMeta, []byte(`<script>window.parent.postMessage?.(data, '*');</script>`)); len(findings) != 0 {
			t.Fatalf("optional call on parent postMessage flagged: %+v", findings)
		}

		// Ensure >32 benign matches never hide a 33rd+ finding.
		manyClicks := strings.Repeat(`btn.addEventListener("click", onClick);`+"\n", 35) +
			`window.addEventListener("message", (e) => { eval(e.data); });`
		if findings := AuditResource("ui://app/cap-listeners", defaultMeta, []byte(`<script>`+manyClicks+`</script>`)); !hasFinding(findings, RuleDOMXSSOrPostMessage) ||
			!slices.ContainsFunc(findings, func(f linttypes.Finding) bool {
				return strings.Contains(f.FieldPath, "script[message-handler]")
			}) {
			t.Fatalf("33rd+ message handler dropped after >32 click listeners: %+v", findings)
		}

		manyParentPMs := strings.Repeat(`window.parent.postMessage(d, '*');`+"\n", 35) +
			`iframe.postMessage(d, '*');`
		if findings := AuditResource("ui://app/cap-pm", defaultMeta, []byte(`<script>`+manyParentPMs+`</script>`)); !hasFinding(findings, RuleDOMXSSOrPostMessage) {
			t.Fatalf("33rd+ wildcard postMessage dropped: %+v", findings)
		}

		manyOnMessageReads := strings.Repeat(`const h = obj.onmessage;`+"\n", 35) +
			`window.onmessage = (e) => { document.title = e.data; };`
		if findings := AuditResource("ui://app/cap-onmessage", defaultMeta, []byte(`<script>`+manyOnMessageReads+`</script>`)); !hasFinding(findings, RuleDOMXSSOrPostMessage) {
			t.Fatalf("33rd+ onmessage assignment dropped: %+v", findings)
		}
	})
}
