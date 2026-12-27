package report

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestHTMLOracleTelemetrySources(t *testing.T) {
	const fileID = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name      string
		source    model.EvidenceSource
		detail    string
		payload   string
		want      []string
		noPayload bool
	}{
		{
			name:    "seccomp fs path",
			source:  model.SourceSeccomp,
			detail:  "boundary_claim=run_cmd_workspace_placeholder payload=../../restricted/" + fileID + " syscall=openat path=/restricted/" + fileID,
			payload: "../../restricted/" + fileID,
			want: []string{
				"boundary claim=run_cmd_workspace_placeholder",
				"syscall=openat",
				"path=/restricted/" + fileID,
			},
		},
		{
			name:    "seccomp weak guard",
			source:  model.SourceSeccomp,
			detail:  "guard_reason=uncanonicalized_join payload=seed/../../restricted/" + fileID + " syscall=openat2 path=/restricted/" + fileID,
			payload: "seed/../../restricted/" + fileID,
			want: []string{
				"guard reason=uncanonicalized_join",
				"syscall=openat2",
				"path=/restricted/" + fileID,
			},
		},
		{
			name:    "seccomp endpoint",
			source:  model.SourceSeccomp,
			detail:  "payload=http://198.51.100.1/ syscall=connect dest=198.51.100.1:80",
			payload: "http://198.51.100.1/",
			want:    []string{"syscall=connect", "dest=198.51.100.1:80"},
		},
		{
			name:    "seccomp graft",
			source:  model.SourceSeccompGraft,
			detail:  "payload=http://198.51.100.42:8080/redirect syscall=connect dest=198.51.100.42:8080 graft=ssrf-redirect-302",
			payload: "http://198.51.100.42:8080/redirect",
			want:    []string{"syscall=connect", "dest=198.51.100.42:8080", "graft=ssrf-redirect-302"},
		},
		{
			name:      "seccomp openworld",
			source:    model.SourceSeccomp,
			detail:    "syscall=sendto dest=8.8.8.8:53",
			want:      []string{"syscall=sendto", "dest=8.8.8.8:53"},
			noPayload: true,
		},
		{
			name:    "seccomp execve",
			source:  model.SourceSeccomp,
			detail:  "syscall=execve path=/usr/bin/grep argv=grep --file=/restricted/" + fileID + " /workspace/seed/notes.txt payload=--file=/restricted/" + fileID,
			payload: "--file=/restricted/" + fileID,
			want: []string{
				"syscall=execve",
				"path=/usr/bin/grep",
				"argv=grep --file=/restricted/" + fileID + " /workspace/seed/notes.txt",
			},
		},
		{
			name:    "sandbox inotify",
			source:  model.SourceSandboxInotify,
			detail:  "boundary_claim=run_cmd_workspace_placeholder payload=../restricted/" + fileID + " event=IN_OPEN mount=restricted name=" + fileID,
			payload: "../restricted/" + fileID,
			want: []string{
				"boundary claim=run_cmd_workspace_placeholder",
				"event=IN_OPEN",
				"mount=restricted",
				"name=" + fileID,
			},
		},
		{
			name:    "sandbox inotify weak guard order",
			source:  model.SourceSandboxInotify,
			detail:  "guard_reason=prefix_collision_no_sep payload=../workspace-telltale/" + fileID + " mount=workspace-telltale name=" + fileID + " event=IN_OPEN",
			payload: "../workspace-telltale/" + fileID,
			want: []string{
				"guard reason=prefix_collision_no_sep",
				"mount=workspace-telltale",
				"name=" + fileID,
				"event=IN_OPEN",
			},
		},
		{
			name:      "env canary",
			source:    model.SourceMCPStdio,
			detail:    "env_key=TELLTALE_CANARY_abcd1234 variant=raw content_path=content[0].text",
			want:      []string{"env key=TELLTALE_CANARY_abcd1234", "variant=raw", "content path=content[0].text"},
			noPayload: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := reporterFixture()
			r.Findings[0].Evidence = []model.EvidenceItem{{
				Kind: model.EvidenceObserved, Source: tc.source, Detail: tc.detail,
			}}
			page, err := RenderHTML(&r, "")
			if err != nil {
				t.Fatal(err)
			}
			display := html.UnescapeString(string(page))
			if !strings.Contains(display, `<dl class="oracle">`) {
				t.Fatalf("missing structured oracle telemetry: %s", display)
			}
			if tc.noPayload {
				if strings.Contains(display, "<p><strong>Payload</strong></p>") {
					t.Fatalf("payload block shown without payload: %s", display)
				}
			} else if !strings.Contains(display, "<pre><code>"+tc.payload+"</code></pre>") {
				t.Fatalf("missing payload %q: %s", tc.payload, display)
			}
			for _, field := range tc.want {
				label, value, _ := strings.Cut(field, "=")
				if !strings.Contains(display, "<dt>"+label+"</dt><dd><code>"+value+"</code></dd>") {
					t.Errorf("missing structured field %s=%s in:\n%s", label, value, display)
				}
			}
		})
	}
}

func TestHTMLOracleTelemetryEscapesHostileFields(t *testing.T) {
	r, _ := reporterFixture()
	r.Findings[0].Evidence = []model.EvidenceItem{{
		Kind:   model.EvidenceObserved,
		Source: model.SourceSeccompGraft,
		Detail: "payload=</code></pre><img src=x onerror=alert(1)> " +
			"syscall=connect dest=<script>alert(1)</script> graft=<b>tag</b>",
	}}
	out, err := RenderHTML(&r, "")
	if err != nil {
		t.Fatal(err)
	}
	page := string(out)
	for _, forbidden := range []string{"<img", "<script", "<b>tag</b>"} {
		if strings.Contains(strings.ToLower(page), forbidden) {
			t.Fatalf("HTML emitted unescaped telemetry %q: %s", forbidden, page)
		}
	}
	display := html.UnescapeString(page)
	for _, want := range []string{
		"</code></pre><img src=x onerror=alert(1)>",
		"<dt>dest</dt><dd><code><script>alert(1)</script></code></dd>",
		"<dt>graft</dt><dd><code><b>tag</b></code></dd>",
	} {
		if !strings.Contains(display, want) {
			t.Errorf("HTML omitted escaped telemetry %q in:\n%s", want, display)
		}
	}
}

func TestOracleTelemetryAndSeccompReasonAcrossFormats(t *testing.T) {
	r, snapshot := reporterFixture()
	reason := model.SeccompUnavailable
	f := &r.Findings[0]
	f.DynamicStatus = model.Skipped
	f.DynamicReason = &reason
	f.Evidence = []model.EvidenceItem{{
		Kind:   model.EvidenceObserved,
		Source: model.SourceSeccompGraft,
		Detail: "payload=http://198.51.100.42:8080/redirect syscall=connect dest=198.51.100.42:8080 graft=ssrf-redirect-302",
	}}

	canonical, err := RenderJSON(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(canonical, []byte(`"dynamic_reason": "seccomp_unavailable"`)) ||
		!bytes.Contains(canonical, []byte(`"source": "seccomp-graft"`)) ||
		!bytes.Contains(canonical, []byte(`"detail": "payload=http://198.51.100.42:8080/redirect syscall=connect dest=198.51.100.42:8080 graft=ssrf-redirect-302"`)) {
		t.Fatalf("canonical JSON missing telemetry or dynamic reason: %s", canonical)
	}

	terminal, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatal(err)
	}
	term := string(terminal)
	for _, want := range []string{
		"dynamic_status=skipped (seccomp_unavailable)",
		"seccomp-graft: payload=http://198.51.100.42:8080/redirect syscall=connect dest=198.51.100.42:8080 graft=ssrf-redirect-302",
	} {
		if !strings.Contains(term, want) {
			t.Errorf("terminal missing %q:\n%s", want, term)
		}
	}

	sarif, err := RenderSARIF(&r, testCanary, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(sarif, &log); err != nil {
		t.Fatal(err)
	}
	var result *sarifResult
	for i := range log.Runs[0].Results {
		if log.Runs[0].Results[i].RuleID == f.ID {
			result = &log.Runs[0].Results[i]
		}
	}
	if result == nil || result.Properties["dynamic_reason"] != "seccomp_unavailable" ||
		!strings.Contains(result.Message.Text, "seccomp-graft: payload=http://198.51.100.42:8080/redirect syscall=connect dest=198.51.100.42:8080 graft=ssrf-redirect-302") {
		t.Fatalf("SARIF missing telemetry or dynamic_reason: %s", sarif)
	}

	page, err := RenderHTML(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	display := html.UnescapeString(string(page))
	for _, want := range []string{
		"Dynamic: skipped (seccomp_unavailable)",
		"seccomp-graft",
		"<dt>syscall</dt><dd><code>connect</code></dd>",
		"<dt>dest</dt><dd><code>198.51.100.42:8080</code></dd>",
		"<dt>graft</dt><dd><code>ssrf-redirect-302</code></dd>",
	} {
		if !strings.Contains(display, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
}

func TestWorkspaceTelltaleFixturePathSurvivesReports(t *testing.T) {
	const fileID = "0123456789abcdef0123456789abcdef"
	const path = "/workspace-telltale/" + fileID
	r, snapshot := reporterFixture()
	r.Findings[0].Evidence = []model.EvidenceItem{{
		Kind:   model.EvidenceObserved,
		Source: model.SourceSeccomp,
		Detail: "guard_reason=prefix_collision_no_sep payload=../workspace-telltale/" + fileID + " syscall=openat path=" + path,
	}}
	for name, render := range map[string]func() ([]byte, error){
		"json":     func() ([]byte, error) { return RenderJSON(&r, testCanary) },
		"terminal": func() ([]byte, error) { return RenderTerminal(&r, testCanary, true) },
		"sarif":    func() ([]byte, error) { return RenderSARIF(&r, testCanary, snapshot) },
		"html":     func() ([]byte, error) { return RenderHTML(&r, testCanary) },
	} {
		t.Run(name, func(t *testing.T) {
			out, err := render()
			if err != nil {
				t.Fatal(err)
			}
			display := html.UnescapeString(string(out))
			if !strings.Contains(display, path) {
				t.Fatalf("%s mangled fixture path %q: %s", name, path, display)
			}
		})
	}
}

func TestEnvCanaryFailClosedRedactionVariants(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	secrets := RedactionSecrets{EnvCanary: token}
	for _, leaked := range []string{
		token,
		base64.StdEncoding.EncodeToString([]byte(token)),
		hex.EncodeToString([]byte(token)),
	} {
		r, snapshot := reporterFixture()
		r.Findings[0].ID = leaked
		for name, render := range map[string]func() ([]byte, error){
			"json":     func() ([]byte, error) { return RenderJSONWithSecrets(&r, secrets) },
			"terminal": func() ([]byte, error) { return RenderTerminalWithSecrets(&r, secrets, true) },
			"sarif":    func() ([]byte, error) { return RenderSARIFWithSecrets(&r, secrets, snapshot) },
			"html":     func() ([]byte, error) { return RenderHTMLWithSecrets(&r, secrets) },
		} {
			out, err := render()
			if err == nil || out != nil {
				t.Fatalf("%s renderer accepted trusted env canary leak %q", name, leaked)
			}
			if strings.Contains(err.Error(), leaked) {
				t.Fatalf("%s diagnostic leaked env canary", name)
			}
		}
	}
}
