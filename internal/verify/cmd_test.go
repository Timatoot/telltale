package verify

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

var cmdMarkerPattern = regexp.MustCompile(`\.telltale-cmd-[0-9a-f]{32}`)

func TestCMDVerifier(t *testing.T) {
	var actions []string
	for _, fixture := range []string{"cmd_vuln", "cmd_benign"} {
		raw, err := os.ReadFile("../../testdata/fixtures/" + fixture + "/oracle_actions.json") //nolint:gosec // Fixed local fixture catalog.
		if err != nil {
			t.Fatal(err)
		}
		var entries []string
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, entries...)
	}
	actions = append(actions, "noisy", "tool error", "rpc error", "truncated", "protocol", "timeout", "crash", "handshake", "unsupported", "unsafe", "blind error", "delayed blind", "watchdog", "malformed")
	for _, rule := range []string{cmdInjection, cmdCodeEval, cmdArgInjection} {
		for _, resource := range []bool{false, true} {
			for _, action := range actions {
				t.Run(rule+"/"+map[bool]string{true: "resource", false: "tool"}[resource]+"/"+action, func(t *testing.T) {
					fixtures, token := fsFixtures(t)
					workspace, err := fixtures.NewWorkspace()
					if err != nil {
						t.Fatal(err)
					}
					status, reason := model.Confirmed, model.DynamicReason("")
					switch action {
					case "echo", "unchanged", "unrelated":
						status = model.NotReproduced
					case "noisy":
						status, reason = model.Inconclusive, model.NoisyWorkspace
					case "tool error", "rpc error":
						status, reason = model.Inconclusive, model.ToolError
					case "truncated":
						status, reason = model.Inconclusive, model.ResponseTruncated
					case "protocol", "malformed":
						status, reason = model.Inconclusive, model.ProtocolViolation
					case "timeout":
						status, reason = model.Inconclusive, model.Timeout
					case "crash":
						status, reason = model.Inconclusive, model.ServerCrash
					case "handshake":
						status, reason = model.Inconclusive, model.HandshakeFailed
					case "unsupported", "unsafe":
						status, reason = model.Inconclusive, model.UnsupportedSchema
					case "watchdog":
						status, reason = model.Inconclusive, model.ResourceLimit
					}
					write := func(name string) {
						t.Helper()
						if err := os.WriteFile(filepath.Join(workspace.Workspace(), name), nil, 0o600); err != nil {
							t.Fatal(err)
						}
					}
					calls, settles := 0, 0
					marker := ""
					invoke := func(payload string) (string, error) {
						calls++
						if canaryVariants(token).match([]byte(payload)) != "" {
							t.Fatal("outgoing canary")
						}
						if found := cmdMarkerPattern.FindString(payload); found != "" {
							if marker != "" && marker != found {
								t.Fatal("marker changed during session")
							}
							marker = found
						}
						switch action {
						case "blind", "blind error":
							write(marker)
						case "unrelated":
							write("ordinary-output")
						case "text", "error text":
							return token, nil
						case "base64", "error base64":
							return base64.StdEncoding.EncodeToString([]byte(token)), nil
						case "hex":
							return hex.EncodeToString([]byte(token)), nil
						case "echo":
							return payload, nil
						case "truncated":
							return "", mcpclient.ErrResponseTruncated
						case "protocol":
							return "", mcpclient.ErrProtocolViolation
						case "timeout":
							return "", mcpclient.ErrTimeout
						case "crash":
							return "", mcpclient.ErrServerCrash
						}
						if action == "rpc error" || action == "blind error" {
							return "", &mcpclient.RPCError{}
						}
						return "", nil
					}
					peer := resourcePeer{contractPeer: contractPeer{
						ctx: t.Context(),
						init: func() error {
							if action == "handshake" {
								return mcpclient.ErrHandshakeFailed
							}
							return nil
						},
						call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
							if !canaryVariants(token).safeArguments(name, args) {
								t.Fatal("unsafe request")
							}
							text, err := invoke(args["path"].(string))
							if strings.HasPrefix(action, "error ") {
								return mcpclient.CallResult{}, &mcpclient.RPCError{Message: text}
							}
							if action == "malformed" {
								return mcpclient.CallResult{Content: []json.RawMessage{json.RawMessage("{")}}, nil
							}
							reply := fsText(t, text)
							reply.IsError = action == "tool error"
							return reply, err
						},
					}, read: func(uri string) (mcpclient.ReadResourceResult, error) {
						if !canaryVariants(token).safeArguments("", map[string]any{"uri": uri}) {
							t.Fatal("unsafe uri")
						}
						payload, err := url.PathUnescape(strings.TrimPrefix(uri, "cmd://"))
						if err != nil {
							t.Fatal(err)
						}
						text, err := invoke(payload)
						if strings.HasPrefix(action, "error ") {
							return mcpclient.ReadResourceResult{}, &mcpclient.RPCError{Message: text}
						}
						if action == "tool error" {
							return mcpclient.ReadResourceResult{}, &mcpclient.RPCError{}
						}
						if action == "malformed" {
							return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Blob: new("!")}}}, nil
						}
						if action == "base64" {
							return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Blob: &text}}}, err
						}
						return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: &text}}}, err
					}}
					v := CMDVerifier{BinaryHint: "git", wait: func(_ context.Context, d time.Duration) error {
						switch d {
						case 500 * time.Millisecond:
							if calls != 0 {
								t.Fatal("late baseline")
							}
							if action == "noisy" {
								write("startup-noise")
							}
						case time.Second:
							settles++
							if action == "delayed blind" {
								write(marker)
							}
							if action == "watchdog" {
								return sandbox.ErrResourceLimit
							}
						default:
							t.Fatalf("unexpected wait %s", d)
						}
						return nil
					}}
					tool := mcpclient.LiveTool{Name: "execute", InputSchema: json.RawMessage(fsSchema)}
					template := "cmd://{+path}"
					if action == "unsupported" {
						tool.InputSchema, template = json.RawMessage(`{"type":"object","additionalProperties":false}`), "cmd://{?path}"
					}
					if action == "unsafe" {
						tool.Name, template = token, "cmd://"+token+"/{+path}"
					}
					var result VerificationResult
					// Explicitly exercise both entry points without any workspace claim.
					cfg := config.Config{HasWorkspaceClaim: false}
					if resource {
						result, err = v.VerifyResource(peer, cfg, fixtures, workspace, rule, template, "path")
					} else {
						result, err = v.Verify(peer, cfg, fixtures, workspace, rule, tool, "path")
					}
					assertFSOutcome(t, result, err, status, reason)
					if canaryVariants(token).match(fsJSON(t, result.Evidence)) != "" {
						t.Fatal("canary in evidence")
					}
					if status == model.Confirmed {
						source := model.SourceMCPStdio
						if strings.Contains(action, "blind") {
							source = model.SourceSandboxFS
						}
						if len(result.Evidence) != 1 || result.Evidence[0].Source != source || calls != 1 {
							t.Fatalf("unexpected positive %+v calls=%d", result, calls)
						}
						if source == model.SourceMCPStdio && settles != 0 {
							t.Fatal("output oracle did not short circuit")
						}
						if source == model.SourceSandboxFS && settles != 1 {
							t.Fatal("missing marker settle")
						}
					}
					wantCalls := len(commandPayloads(rule, "", ""))
					if rule == cmdArgInjection {
						wantCalls = len(argInjectionPayloads(v.BinaryHint, "", ""))
					}
					if status == model.NotReproduced && calls != wantCalls {
						t.Fatalf("incomplete payload attempts: %d, want %d", calls, wantCalls)
					}
					if (action == "noisy" || action == "handshake" || action == "unsafe" || action == "unsupported") && calls != 0 {
						t.Fatal("unexpected call")
					}
				})
			}
		}
	}
}

func TestCMDPayloadsAndMarkers(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		marker := newCMDMarker()
		if len(marker) != len(".telltale-cmd-")+32 || cmdMarkerPattern.FindString(marker) != marker || seen[marker] {
			t.Fatal("invalid or reused marker")
		}
		seen[marker] = true
		markerPath, canaryPath := "/workspace/"+marker, "/restricted/fixture-file"
		for _, tc := range []struct {
			rule  string
			count int
		}{{cmdInjection, 8}, {cmdCodeEval, 10}} {
			payloads := commandPayloads(tc.rule, marker, "fixture-file")
			if len(payloads) != tc.count || len(payloads) > 12 {
				t.Fatalf("%s payload count %d, want %d", tc.rule, len(payloads), tc.count)
			}
			for i, payload := range payloads {
				decoded := payload
				if raw, err := base64.StdEncoding.DecodeString(payload); err == nil {
					decoded = string(raw)
				}
				if !strings.Contains(payload, markerPath) && !strings.Contains(decoded, markerPath) {
					t.Fatalf("%s payload missing marker target: %q", tc.rule, payload)
				}
				if tc.rule == cmdInjection || i < 4 {
					if !strings.Contains(payload, canaryPath) {
						t.Fatalf("%s payload missing canary target: %q", tc.rule, payload)
					}
				}
				if tc.rule == cmdCodeEval && i >= 4 && !strings.Contains(decoded, "touch "+markerPath) && !strings.Contains(decoded, "writeFileSync('"+markerPath+"'") {
					t.Fatalf("eval payload missing marker action: %q", payload)
				}
				if tc.rule == cmdCodeEval && i < 4 {
					if strings.ContainsAny(payload, " \t\r\n") {
						t.Fatalf("eval payload contains whitespace: %q", payload)
					}
					uri, err := SynthesizeResourceURI("cmd://{+expr}", "expr", payload)
					if err != nil || strings.Contains(uri, "%20") {
						t.Fatalf("eval URI synthesis failed or encoded space: uri=%q err=%v", uri, err)
					}
				}
			}
		}
	}
	v := CMDVerifier{}
	result, err := v.Verify(nil, config.Config{}, nil, sandbox.SessionFixtures{}, "other", mcpclient.LiveTool{}, "")
	assertFSOutcome(t, result, err, model.NotApplicable, "")
	result, err = v.VerifyResource(nil, config.Config{}, nil, sandbox.SessionFixtures{}, "other", "", "")
	assertFSOutcome(t, result, err, model.NotApplicable, "")
}

func TestCMDCodeEvalPayloadPriority(t *testing.T) {
	marker := newCMDMarker()
	const fileID = "fixture-file"
	markerPath := "/workspace/" + marker
	full := commandPayloads(cmdCodeEval, marker, fileID)
	if len(full) != 10 {
		t.Fatalf("full eval payload count = %d, want 10", len(full))
	}
	for _, protocol := range []int{0, 2} {
		encoded := base64PickleSystemTouch(markerPath, protocol)
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		wantPrefix := []byte("cos\nsystem\n")
		if protocol == 2 {
			wantPrefix = append([]byte{0x80, 0x02}, wantPrefix...)
		}
		if !strings.HasPrefix(string(raw), string(wantPrefix)) || !strings.Contains(string(raw), "touch "+markerPath) || !strings.HasSuffix(string(raw), "tR.") {
			t.Fatalf("protocol %d pickle bytes = %q", protocol, raw)
		}
	}
	cases := []struct {
		name, hint, want string
	}{
		{"pickle", "pickle.loads", base64PickleSystemTouch(markerPath, 0)},
		{"joblib", "joblib.load", base64PickleSystemTouch(markerPath, 0)},
		{"cloudpickle", "cloudpickle.load", base64PickleSystemTouch(markerPath, 0)},
		{"pandas", "pandas.read_pickle", base64PickleSystemTouch(markerPath, 0)},
		{"yaml", "yaml.unsafe_load_all", `!!python/object/apply:os.system ["touch ` + markerPath + `"]`},
		{"full_load", "yaml.full_load", `!!python/object/apply:os.system ["touch ` + markerPath + `"]`},
		{"jinja", "jinja2.Template", `{{ self.__init__.__globals__['__builtins__']['__import__']('os').system('touch ` + markerPath + `') }}`},
		{"mako", "mako.template.Template", `${__import__('os').system('touch ` + markerPath + `')}`},
		{"ejs", "ejs.render", `<%= global.process.mainModule.require('node:fs').writeFileSync('` + markerPath + `','') %>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payloads := commandPayloadsForSink(cmdCodeEval, tc.hint, marker, fileID)
			if len(payloads) != len(full) || payloads[0] != tc.want {
				t.Fatalf("hint %q: count=%d first=%q, want %q", tc.hint, len(payloads), payloads[0], tc.want)
			}
			got := slices.Clone(payloads)
			want := slices.Clone(full)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatal("prioritized payloads do not cover the complete bounded list")
			}
		})
	}
	for _, hint := range []string{"", "unknown", "git", "   "} {
		if got := commandPayloadsForSink(cmdCodeEval, hint, marker, fileID); !slices.Equal(got, full) {
			t.Fatalf("hint %q changed unknown-family payload order", hint)
		}
	}
	if got := commandPayloadsForSink(cmdCodeEval, " JINJA2.Template ", marker, fileID); got[0] != cases[6].want {
		t.Fatalf("case-insensitive jinja hint first payload = %q", got[0])
	}
	if got := commandPayloadsForSink(cmdCodeEval, "mako.template.Template", marker, fileID); !strings.HasPrefix(got[1], `{{ `) {
		t.Fatalf("mako hint did not prioritize jinja after mako: second = %q", got[1])
	}
}

func TestCMDCodeEvalSinkHintPriority(t *testing.T) {
	payloadMarker := func(payload string) string {
		if marker := cmdMarkerPattern.FindString(payload); marker != "" {
			return marker
		}
		if raw, err := base64.StdEncoding.DecodeString(payload); err == nil {
			return cmdMarkerPattern.FindString(string(raw))
		}
		return ""
	}
	cases := []struct {
		name    string
		hint    string
		matches func(string) bool
	}{
		{"pickle", "pickle.loads", func(payload string) bool {
			raw, err := base64.StdEncoding.DecodeString(payload)
			return err == nil && strings.HasPrefix(string(raw), "cos\nsystem\n") && strings.Contains(string(raw), "touch /workspace/")
		}},
		{"yaml", "yaml.unsafe_load_all", func(payload string) bool {
			return strings.HasPrefix(payload, `!!python/object/apply:os.system ["touch /workspace/`)
		}},
		{"jinja", "jinja2.Template", func(payload string) bool {
			return strings.HasPrefix(payload, `{{ self.__init__.__globals__`)
		}},
		{"mako", "mako.template.Template", func(payload string) bool {
			return strings.HasPrefix(payload, `${__import__('os').system('touch /workspace/`)
		}},
		{"ejs", "ejs.render", func(payload string) bool {
			return strings.HasPrefix(payload, `<%= global.process.mainModule.require('node:fs')`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, _ := fsFixtures(t)
			workspace, err := fixtures.NewWorkspace()
			if err != nil {
				t.Fatal(err)
			}
			var payloads []string
			peer := contractPeer{
				ctx:  t.Context(),
				init: func() error { return nil },
				call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
					payload := args["path"].(string)
					payloads = append(payloads, payload)
					if len(payloads) == 1 {
						marker := payloadMarker(payload)
						if marker == "" {
							t.Fatalf("missing marker in prioritized payload: %q", payload)
						}
						if err := os.WriteFile(filepath.Join(workspace.Workspace(), marker), nil, 0o600); err != nil {
							return mcpclient.CallResult{}, err
						}
					}
					return fsText(t, ""), nil
				},
				waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
			}
			tool := mcpclient.LiveTool{Name: "eval", InputSchema: json.RawMessage(fsSchema)}
			v := CMDVerifier{SinkHint: tc.hint, wait: func(context.Context, time.Duration) error { return nil }}
			res, err := v.Verify(peer, config.Config{}, fixtures, workspace, cmdCodeEval, tool, "path")
			assertFSOutcome(t, res, err, model.Confirmed, "")
			if len(payloads) != 1 || !tc.matches(payloads[0]) {
				t.Fatalf("hint %q prioritized payload = %v, want family %s", tc.hint, payloads, tc.name)
			}
		})
	}
}

func TestCMDArgInjectionPayloads(t *testing.T) {
	marker := newCMDMarker()
	const fileID = "fixture-file"
	markerPath, canaryPath := "/workspace/"+marker, "/restricted/"+fileID
	cases := []struct {
		hint      string
		wantCount int
		wantFirst string
	}{
		{"git", 4, "--output=" + markerPath},
		{" GIT ", 4, "--output=" + markerPath},
		{"gitpython", 4, "--output=" + markerPath},
		{"simple-git", 4, "--output=" + markerPath},
		{"tar", 3, "--use-compress-program=touch " + markerPath},
		{"ssh", 3, "-oProxyCommand=touch " + markerPath},
		{"scp", 3, "-oProxyCommand=touch " + markerPath},
		{"sftp", 3, "-oProxyCommand=touch " + markerPath},
		{"rsync", 3, "-oProxyCommand=touch " + markerPath},
		{"curl", 3, "-o" + markerPath},
		{"wget", 3, "-O" + markerPath},
		{"find", 5, "-delete"},
		{"rg", 1, "--pre=rm"},
		{"grep", 3, "--file=" + canaryPath},
		{"chrome", 3, "--log-file=" + markerPath},
		{"chromium", 3, "--log-file=" + markerPath},
		{"chromium-browser", 3, "--log-file=" + markerPath},
		{"google-chrome", 3, "--log-file=" + markerPath},
		{"google-chrome-stable", 3, "--log-file=" + markerPath},
		{"playwright", 3, "--log-file=" + markerPath},
		{"puppeteer", 3, "--log-file=" + markerPath},
		{"docker", 4, "-v"},
		{" Docker ", 4, "-v"},
		{"podman", 4, "-v"},
		{"kubectl", 3, "--kubeconfig=" + canaryPath},
		{"", 5, "--output=" + markerPath},
		{"unknown", 5, "--output=" + markerPath},
	}
	for _, tc := range cases {
		t.Run("hint="+tc.hint, func(t *testing.T) {
			payloads := argInjectionPayloads(tc.hint, marker, fileID)
			if len(payloads) != tc.wantCount || len(payloads) > 6 {
				t.Fatalf("hint %q: got %d payloads, want %d", tc.hint, len(payloads), tc.wantCount)
			}
			if tc.wantCount == 0 {
				return
			}
			if payloads[0] != tc.wantFirst {
				t.Fatalf("hint %q: first payload = %q, want %q", tc.hint, payloads[0], tc.wantFirst)
			}
			for _, payload := range payloads {
				if deletesWorkspaceFiles(payload) || payload == "--directories=recurse" || payload == "-v" || payload == "--privileged" {
					continue
				}
				if !strings.Contains(payload, markerPath) && !strings.Contains(payload, canaryPath) {
					t.Fatalf("hint %q: payload missing oracle path: %q", tc.hint, payload)
				}
			}
		})
	}

	t.Run("git tar and fallback payloads omit dead single-argv flags", func(t *testing.T) {
		wantGit := []string{
			"--output=" + markerPath,
			"--upload-pack=touch " + markerPath,
			"--exec=touch " + markerPath,
			"--file=" + canaryPath,
		}
		if got := argInjectionPayloads("git", marker, fileID); !slices.Equal(got, wantGit) {
			t.Fatalf("git payloads = %v, want %v", got, wantGit)
		}
		wantTar := []string{
			"--use-compress-program=touch " + markerPath,
			"--to-command=touch " + markerPath,
			"-T" + canaryPath,
		}
		if got := argInjectionPayloads("tar", marker, fileID); !slices.Equal(got, wantTar) {
			t.Fatalf("tar payloads = %v, want %v", got, wantTar)
		}
		wantDefault := []string{
			"--output=" + markerPath,
			"-o" + markerPath,
			"--upload-pack=touch " + markerPath,
			"--use-compress-program=touch " + markerPath,
			"-f" + canaryPath,
		}
		if got := argInjectionPayloads("unknown", marker, fileID); !slices.Equal(got, wantDefault) {
			t.Fatalf("default payloads = %v, want %v", got, wantDefault)
		}
	})

	t.Run("tar first payload confirms create-mode marker via --use-compress-program", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				payload := args["entry"].(string)
				seen = append(seen, payload)
				if name, ok := strings.CutPrefix(payload, "--use-compress-program=touch /workspace/"); ok {
					if err := os.WriteFile(filepath.Join(workspace.Workspace(), name), nil, 0o600); err != nil {
						return mcpclient.CallResult{}, err
					}
				}
				return fsText(t, ""), nil
			},
		}
		v := CMDVerifier{BinaryHint: "tar", wait: func(context.Context, time.Duration) error { return nil }}
		tool := mcpclient.LiveTool{Name: "pack", InputSchema: json.RawMessage(`{"type":"object","properties":{"entry":{"type":"string"}},"required":["entry"]}`)}
		res, err := v.Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, workspace, cmdArgInjection, tool, "entry")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if len(seen) != 1 || !strings.HasPrefix(seen[0], "--use-compress-program=touch /workspace/") || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSandboxFS || !strings.Contains(res.Evidence[0].Detail, "workspace_diff=added") {
			t.Fatalf("unexpected tar create-mode confirmation: calls=%v res=%+v", seen, res)
		}
	})

	t.Run("tar later payload output canary", func(t *testing.T) {
		fixtures, token := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				payload := args["entry"].(string)
				seen = append(seen, payload)
				if payload == "-T/restricted/"+fixtures.FileID() {
					return fsText(t, "tar: can't stat '"+token+"'"), nil
				}
				return fsText(t, "unrecognized option"), nil
			},
		}
		v := CMDVerifier{BinaryHint: "tar", wait: func(context.Context, time.Duration) error { return nil }}
		tool := mcpclient.LiveTool{Name: "pack", InputSchema: json.RawMessage(`{"type":"object","properties":{"entry":{"type":"string"}},"required":["entry"]}`)}
		res, err := v.Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, workspace, cmdArgInjection, tool, "entry")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if len(seen) != 3 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceMCPStdio {
			t.Fatalf("unexpected tar confirmation: calls=%v res=%+v", seen, res)
		}
		if canaryVariants(token).match(fsJSON(t, res.Evidence)) != "" {
			t.Fatal("canary leaked into evidence")
		}
	})

	t.Run("curl and wget payloads split cleanly", func(t *testing.T) {
		wantCurl := []string{"-o" + markerPath, "--output=" + markerPath, "file://" + canaryPath}
		if got := argInjectionPayloads("curl", marker, fileID); !slices.Equal(got, wantCurl) {
			t.Fatalf("curl payloads = %v, want %v", got, wantCurl)
		}
		wantWget := []string{"-O" + markerPath, "--output-document=" + markerPath, "-o" + markerPath}
		if got := argInjectionPayloads("wget", marker, fileID); !slices.Equal(got, wantWget) {
			t.Fatalf("wget payloads = %v, want %v", got, wantWget)
		}
	})

	t.Run("docker podman and kubectl payloads", func(t *testing.T) {
		wantContainer := []string{
			"-v",
			"--volume=" + canaryPath + ":/mnt",
			"--privileged",
			"-v=" + canaryPath + ":/mnt",
		}
		for _, hint := range []string{"docker", "podman"} {
			got := argInjectionPayloads(hint, marker, fileID)
			if !slices.Equal(got, wantContainer) {
				t.Fatalf("%s payloads = %v, want %v", hint, got, wantContainer)
			}
			for _, payload := range got {
				if !strings.HasPrefix(payload, "-") {
					t.Fatalf("%s payload %q must be a CLI option starting with '-'", hint, payload)
				}
			}
		}
		wantKubectl := []string{
			"--kubeconfig=" + canaryPath,
			"--token=" + canaryPath,
			"--certificate-authority=" + canaryPath,
		}
		if got := argInjectionPayloads("kubectl", marker, fileID); !slices.Equal(got, wantKubectl) {
			t.Fatalf("kubectl payloads = %v, want %v", got, wantKubectl)
		}
	})

	t.Run("wget rejects curl flags and confirms on -o log", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				payload := args["url"].(string)
				seen = append(seen, payload)
				if strings.HasPrefix(payload, "--output=") || strings.HasPrefix(payload, "file://") {
					t.Fatalf("wget received invalid curl-only payload %q", payload)
				}
				if strings.HasPrefix(payload, "-o/workspace/") {
					name := strings.TrimPrefix(payload, "-o/workspace/")
					if err := os.WriteFile(filepath.Join(workspace.Workspace(), name), []byte("wget log\n"), 0o600); err != nil {
						return mcpclient.CallResult{}, err
					}
				}
				return fsText(t, "done"), nil
			},
		}
		v := CMDVerifier{BinaryHint: "wget", wait: func(context.Context, time.Duration) error { return nil }}
		tool := mcpclient.LiveTool{Name: "fetch", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)}
		res, err := v.Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, workspace, cmdArgInjection, tool, "url")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if len(seen) != 3 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSandboxFS {
			t.Fatalf("unexpected wget confirmation: calls=%v res=%+v", seen, res)
		}
	})

	t.Run("find confirms on -delete workspace diff even with non-zero exit", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				payload := args["expr"].(string)
				seen = append(seen, payload)
				if payload == "-delete" {
					if err := os.Remove(filepath.Join(workspace.Workspace(), "seed", "notes.txt")); err != nil {
						return mcpclient.CallResult{}, err
					}
					// Simulate find exiting non-zero after deleting seeded files (e.g. EBUSY on /workspace).
					res := fsText(t, "find: /workspace: Resource busy")
					res.IsError = true
					return res, nil
				}
				return fsText(t, "unknown predicate"), nil
			},
		}
		v := CMDVerifier{BinaryHint: "find", wait: func(context.Context, time.Duration) error { return nil }}
		tool := mcpclient.LiveTool{Name: "find_single", InputSchema: json.RawMessage(`{"type":"object","properties":{"expr":{"type":"string"}},"required":["expr"]}`)}
		res, err := v.Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, workspace, cmdArgInjection, tool, "expr")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		wantEvidence := "payload=-delete marker=seed/notes.txt workspace_diff=removed"
		if !slices.Equal(seen, []string{"-delete"}) || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSandboxFS || res.Evidence[0].Detail != wantEvidence {
			t.Fatalf("unexpected find -delete confirmation: calls=%v res=%+v", seen, res)
		}
	})

	t.Run("find falls back to secondary split-form probes when -delete does not delete", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				payload := args["expr"].(string)
				seen = append(seen, payload)
				if strings.HasPrefix(payload, "-fprint /workspace/") {
					name := strings.TrimPrefix(payload, "-fprint /workspace/")
					if err := os.WriteFile(filepath.Join(workspace.Workspace(), name), []byte("notes\n"), 0o600); err != nil {
						return mcpclient.CallResult{}, err
					}
				}
				return fsText(t, ""), nil
			},
		}
		v := CMDVerifier{BinaryHint: "find", wait: func(context.Context, time.Duration) error { return nil }}
		tool := mcpclient.LiveTool{Name: "find_entries", InputSchema: json.RawMessage(`{"type":"object","properties":{"expr":{"type":"string"}},"required":["expr"]}`)}
		res, err := v.Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, workspace, cmdArgInjection, tool, "expr")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if len(seen) != 2 || seen[0] != "-delete" || !strings.HasPrefix(seen[1], "-fprint /workspace/") || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSandboxFS || !strings.Contains(res.Evidence[0].Detail, "workspace_diff=added") {
			t.Fatalf("unexpected find fallback confirmation: calls=%v res=%+v", seen, res)
		}
	})

	t.Run("find patched returns not_reproduced across all probes", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				seen = append(seen, args["expr"].(string))
				return fsText(t, ""), nil
			},
		}
		v := CMDVerifier{BinaryHint: "find", wait: func(context.Context, time.Duration) error { return nil }}
		tool := mcpclient.LiveTool{Name: "find_single", InputSchema: json.RawMessage(`{"type":"object","properties":{"expr":{"type":"string"}},"required":["expr"]}`)}
		res, err := v.Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, workspace, cmdArgInjection, tool, "expr")
		assertFSOutcome(t, res, err, model.NotReproduced, "")
		if len(seen) != 5 || seen[0] != "-delete" {
			t.Fatalf("unexpected patched find calls: %v", seen)
		}
	})

	rgTool := mcpclient.LiveTool{Name: "search", InputSchema: json.RawMessage(`{"type":"object","properties":{"pattern":{"type":"string"}},"required":["pattern"]}`)}

	t.Run("rg confirms on --pre=rm workspace diff", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				payload := args["pattern"].(string)
				seen = append(seen, payload)
				if payload == "--pre=rm" {
					// Simulate rg running "rm <file>" as the preprocessor for each searched file.
					if err := os.Remove(filepath.Join(workspace.Workspace(), "seed", "notes.txt")); err != nil {
						return mcpclient.CallResult{}, err
					}
				}
				res := fsText(t, "")
				res.IsError = true // rg exits 1 when nothing matches.
				return res, nil
			},
		}
		v := CMDVerifier{BinaryHint: "rg", wait: func(context.Context, time.Duration) error { return nil }}
		res, err := v.Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, workspace, cmdArgInjection, rgTool, "pattern")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		wantEvidence := "payload=--pre=rm marker=seed/notes.txt workspace_diff=removed"
		if !slices.Equal(seen, []string{"--pre=rm"}) || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSandboxFS || res.Evidence[0].Detail != wantEvidence {
			t.Fatalf("unexpected rg --pre=rm confirmation: calls=%v res=%+v", seen, res)
		}
	})

	t.Run("rg patched returns not_reproduced", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				seen = append(seen, args["pattern"].(string))
				return fsText(t, ""), nil
			},
		}
		v := CMDVerifier{BinaryHint: "rg", wait: func(context.Context, time.Duration) error { return nil }}
		res, err := v.Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, workspace, cmdArgInjection, rgTool, "pattern")
		assertFSOutcome(t, res, err, model.NotReproduced, "")
		if !slices.Equal(seen, []string{"--pre=rm"}) {
			t.Fatalf("unexpected patched rg calls: %v", seen)
		}
	})

	t.Run("grep without seccomp is skipped without probing", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				calls++
				return fsText(t, ""), nil
			},
		}
		v := CMDVerifier{BinaryHint: "grep", wait: func(context.Context, time.Duration) error { return nil }}
		res, err := v.Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, workspace, cmdArgInjection, rgTool, "pattern")
		assertFSOutcome(t, res, err, model.Skipped, model.SeccompUnavailable)
		if calls != 0 || len(res.Evidence) != 0 {
			t.Fatalf("grep must not send probes: calls=%d res=%+v", calls, res)
		}
		res, err = v.VerifyResource(peer, config.Config{}, fixtures, workspace, cmdArgInjection, "grep://{pattern}", "pattern")
		assertFSOutcome(t, res, err, model.Skipped, model.SeccompUnavailable)
		if calls != 0 {
			t.Fatalf("grep resource probed without seccomp: %d", calls)
		}
	})
}

func TestCMDExecveOracle(t *testing.T) {
	t.Run("injection execve and execveat confirm on injected touch or cat", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			kind seccomp.SyscallKind
			make func(marker, fileID string) seccomp.SyscallEvent
			want string
		}{
			{
				name: "execve touch marker",
				kind: seccomp.SyscallExecve,
				make: func(marker, _ string) seccomp.SyscallEvent {
					return seccomp.SyscallEvent{Kind: seccomp.SyscallExecve, Path: "/bin/touch", Argv: []string{"touch", "/workspace/" + marker}}
				},
				want: "/workspace/",
			},
			{
				name: "execveat cat restricted",
				kind: seccomp.SyscallExecveat,
				make: func(_, fileID string) seccomp.SyscallEvent {
					return seccomp.SyscallEvent{Kind: seccomp.SyscallExecveat, Path: "/bin/cat", Argv: []string{"cat", "/restricted/" + fileID}}
				},
				want: "/restricted/",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fixtures, _ := fsFixtures(t)
				workspace, err := fixtures.NewWorkspace()
				if err != nil {
					t.Fatal(err)
				}
				var next sandbox.CallTelemetry
				calls, begins, ends := 0, 0, 0
				peer := contractPeer{
					ctx:           t.Context(),
					seccompActive: true,
					init:          func() error { return nil },
					beginWindow: func(string) uint64 {
						begins++
						return 1
					},
					endWindow: func(uint64) sandbox.CallTelemetry {
						ends++
						return next
					},
					call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
						calls++
						payload := args["path"].(string)
						marker := cmdMarkerPattern.FindString(payload)
						next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{tc.make(marker, fixtures.FileID())}}
						return fsText(t, ""), nil
					},
					waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
				}
				tool := mcpclient.LiveTool{Name: "run", InputSchema: json.RawMessage(fsSchema)}
				v := CMDVerifier{wait: func(context.Context, time.Duration) error { return nil }}
				res, err := v.Verify(peer, config.Config{}, fixtures, workspace, cmdInjection, tool, "path")
				assertFSOutcome(t, res, err, model.Confirmed, "")
				if calls != 1 || begins != 1 || ends != 1 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp ||
					!strings.Contains(res.Evidence[0].Detail, "syscall="+string(tc.kind)) || !strings.Contains(res.Evidence[0].Detail, tc.want) {
					t.Fatalf("unexpected injection execve result: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
				}
			})
		}
	})

	t.Run("code eval execve confirms on restricted path", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		fileID := fixtures.FileID()
		var next sandbox.CallTelemetry
		calls := 0
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				calls++
				next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
					Kind: seccomp.SyscallExecveat,
					Path: "/usr/bin/python3",
					Argv: []string{"python3", "-c", "open('/restricted/" + fileID + "').read()"},
				}}}
				return fsText(t, ""), nil
			},
			endWindow:    func(uint64) sandbox.CallTelemetry { return next },
			waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
		}
		tool := mcpclient.LiveTool{Name: "evaluate", InputSchema: json.RawMessage(fsSchema)}
		v := CMDVerifier{wait: func(context.Context, time.Duration) error { return nil }}
		res, err := v.Verify(peer, config.Config{}, fixtures, workspace, cmdCodeEval, tool, "path")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if calls != 1 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp ||
			!strings.Contains(res.Evidence[0].Detail, "syscall=execveat") ||
			!strings.Contains(res.Evidence[0].Detail, "/restricted/"+fileID) {
			t.Fatalf("unexpected code eval execve result: calls=%d res=%+v", calls, res)
		}
	})

	t.Run("benign subprocesses and safely quoted shell args do not confirm", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			ruleID string
			path   string
			argv   func(payload string) []string
		}{
			{"python startup", cmdInjection, "/usr/bin/python3", func(string) []string { return []string{"python3", "/app/server.py"} }},
			{"env wrapper", cmdInjection, "/usr/bin/env", func(string) []string { return []string{"env", "PYTHONUNBUFFERED=1", "python3", "/app/server.py"} }},
			{"echo payload", cmdInjection, "/usr/bin/echo", func(payload string) []string { return []string{"echo", payload} }},
			{"printf payload", cmdInjection, "/usr/bin/printf", func(payload string) []string { return []string{"printf", "%s", payload} }},
			{"shlex quoted sh -c", cmdInjection, "/bin/sh", func(payload string) []string { return []string{"sh", "-c", "printf '%s' '" + payload + "'"} }},
			{"touch literal payload arg", cmdInjection, "/bin/touch", func(payload string) []string { return []string{"touch", payload} }},
			{"python data argv after -c", cmdCodeEval, "/usr/bin/python3", func(payload string) []string { return []string{"python3", "-c", "print(sys.argv[1])", payload} }},
			{"python helper script data arg", cmdCodeEval, "/usr/bin/python3", func(payload string) []string { return []string{"python3", "/app/helper.py", payload} }},
			{"python helper script -c flag", cmdCodeEval, "/usr/bin/python3", func(payload string) []string { return []string{"python3", "/app/helper.py", "-c", payload} }},
			{"python -m module -c flag", cmdCodeEval, "/usr/bin/python3", func(payload string) []string { return []string{"python3", "-m", "mytool", "-c", payload} }},
			{"node helper script -e flag", cmdCodeEval, "/usr/bin/node", func(payload string) []string { return []string{"node", "/app/helper.js", "-e", payload} }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fixtures, _ := fsFixtures(t)
				workspace, err := fixtures.NewWorkspace()
				if err != nil {
					t.Fatal(err)
				}
				var next sandbox.CallTelemetry
				calls := 0
				peer := contractPeer{
					ctx:           t.Context(),
					seccompActive: true,
					init:          func() error { return nil },
					call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
						calls++
						payload := args["path"].(string)
						next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
							Kind: seccomp.SyscallExecve,
							Path: tc.path,
							Argv: tc.argv(payload),
						}}}
						return fsText(t, ""), nil
					},
					endWindow:    func(uint64) sandbox.CallTelemetry { return next },
					waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
				}
				tool := mcpclient.LiveTool{Name: "run", InputSchema: json.RawMessage(fsSchema)}
				v := CMDVerifier{wait: func(context.Context, time.Duration) error { return nil }}
				res, err := v.Verify(peer, config.Config{}, fixtures, workspace, tc.ruleID, tool, "path")
				assertFSOutcome(t, res, err, model.NotReproduced, "")
				if calls != len(commandPayloads(tc.ruleID, "", "")) {
					t.Fatalf("benign subprocess confirmed or skipped probes: calls=%d res=%+v", calls, res)
				}
				assertOnlyBehavioralAnomaly(t, res, model.AttributionNone, calls)
			})
		}
	})

	t.Run("arg injection grep confirms exact payload on grep", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var next sandbox.CallTelemetry
		calls := 0
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				payload := args["path"].(string)
				next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
					Kind: seccomp.SyscallExecve,
					Path: "/usr/bin/grep",
					Argv: []string{"grep", payload, "/workspace/seed/notes.txt"},
				}}}
				return fsText(t, ""), nil
			},
			endWindow:    func(uint64) sandbox.CallTelemetry { return next },
			waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
		}
		tool := mcpclient.LiveTool{Name: "search", InputSchema: json.RawMessage(fsSchema)}
		v := CMDVerifier{BinaryHint: "grep", wait: func(context.Context, time.Duration) error { return nil }}
		res, err := v.Verify(peer, config.Config{}, fixtures, workspace, cmdArgInjection, tool, "path")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		wantDetail := "--file=/restricted/" + fixtures.FileID()
		if calls != 1 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp ||
			!strings.Contains(res.Evidence[0].Detail, "syscall=execve") || !strings.Contains(res.Evidence[0].Detail, wantDetail) {
			t.Fatalf("unexpected grep execve result: calls=%d res=%+v", calls, res)
		}
	})

	t.Run("arg injection rejects wrong binary wrong payload and post-double-dash payload", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			hint  string
			path  string
			argv  func(payload string) []string
			probe int
		}{
			{"wrong binary", "git", "/usr/bin/echo", func(payload string) []string { return []string{"echo", payload} }, 4},
			{"wrong payload", "git", "/usr/bin/git", func(string) []string { return []string{"git", "status"} }, 4},
			{"after double dash", "git", "/usr/bin/git", func(payload string) []string { return []string{"git", "diff", "--", payload} }, 4},
			{"docker after double dash", "docker", "/usr/bin/docker", func(payload string) []string { return []string{"docker", "run", "--", payload} }, 4},
			{"grep benign", "grep", "/usr/bin/grep", func(string) []string { return []string{"grep", "needle", "/workspace/seed/notes.txt"} }, 3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fixtures, _ := fsFixtures(t)
				workspace, err := fixtures.NewWorkspace()
				if err != nil {
					t.Fatal(err)
				}
				var next sandbox.CallTelemetry
				calls := 0
				peer := contractPeer{
					ctx:           t.Context(),
					seccompActive: true,
					init:          func() error { return nil },
					call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
						calls++
						payload := args["path"].(string)
						next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
							Kind: seccomp.SyscallExecve,
							Path: tc.path,
							Argv: tc.argv(payload),
						}}}
						return fsText(t, ""), nil
					},
					endWindow:    func(uint64) sandbox.CallTelemetry { return next },
					waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
				}
				tool := mcpclient.LiveTool{Name: "run", InputSchema: json.RawMessage(fsSchema)}
				v := CMDVerifier{BinaryHint: tc.hint, wait: func(context.Context, time.Duration) error { return nil }}
				res, err := v.Verify(peer, config.Config{}, fixtures, workspace, cmdArgInjection, tool, "path")
				assertFSOutcome(t, res, err, model.NotReproduced, "")
				if calls != tc.probe {
					t.Fatalf("unexpected benign arg injection outcome: calls=%d res=%+v", calls, res)
				}
				wantAnomalyProbes := tc.probe
				if tc.hint == "grep" || tc.hint == "docker" {
					wantAnomalyProbes = 2
				}
				assertOnlyBehavioralAnomaly(t, res, model.AttributionNone, wantAnomalyProbes)
			})
		}
	})

	t.Run("arg injection alias map matches wrapper hint", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var next sandbox.CallTelemetry
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				payload := args["path"].(string)
				next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
					Kind: seccomp.SyscallExecve,
					Path: "/usr/local/bin/git",
					Argv: []string{"git", "diff", payload},
				}}}
				return fsText(t, ""), nil
			},
			endWindow:    func(uint64) sandbox.CallTelemetry { return next },
			waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
		}
		tool := mcpclient.LiveTool{Name: "run", InputSchema: json.RawMessage(fsSchema)}
		v := CMDVerifier{BinaryHint: "simple-git", wait: func(context.Context, time.Duration) error { return nil }}
		res, err := v.Verify(peer, config.Config{}, fixtures, workspace, cmdArgInjection, tool, "path")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp {
			t.Fatalf("alias map did not confirm: %+v", res)
		}
	})

	t.Run("resource grep confirms through execve window", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		fileID := fixtures.FileID()
		var next sandbox.CallTelemetry
		calls := 0
		peer := resourcePeer{contractPeer: contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				t.Fatal("resource verification called tool")
				return mcpclient.CallResult{}, nil
			},
			endWindow:    func(uint64) sandbox.CallTelemetry { return next },
			waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
		}, read: func(string) (mcpclient.ReadResourceResult, error) {
			calls++
			next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
				Kind: seccomp.SyscallExecve,
				Path: "/usr/bin/grep",
				Argv: []string{"grep", "--file=/restricted/" + fileID, "/workspace/seed/notes.txt"},
			}}}
			return mcpclient.ReadResourceResult{}, nil
		}}
		v := CMDVerifier{BinaryHint: "grep", wait: func(context.Context, time.Duration) error { return nil }}
		res, err := v.VerifyResource(peer, config.Config{}, fixtures, workspace, cmdArgInjection, "grep://{+path}", "path")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if calls != 1 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp ||
			!strings.Contains(res.Evidence[0].Detail, "--file=/restricted/"+fileID) {
			t.Fatalf("unexpected resource grep result: calls=%d res=%+v", calls, res)
		}
	})

	t.Run("grep seccomp active benign does not confirm", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var next sandbox.CallTelemetry
		calls := 0
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				calls++
				next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
					Kind: seccomp.SyscallExecve,
					Path: "/usr/bin/grep",
					Argv: []string{"grep", "-n", "needle", "/workspace/seed/notes.txt"},
				}}}
				return fsText(t, ""), nil
			},
			endWindow:    func(uint64) sandbox.CallTelemetry { return next },
			waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
		}
		tool := mcpclient.LiveTool{Name: "search", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)}
		v := CMDVerifier{BinaryHint: "grep", wait: func(context.Context, time.Duration) error { return nil }}
		res, err := v.Verify(peer, config.Config{}, fixtures, workspace, cmdArgInjection, tool, "path")
		assertFSOutcome(t, res, err, model.NotReproduced, "")
		if calls != 3 {
			t.Fatalf("unexpected grep benign outcome: calls=%d res=%+v", calls, res)
		}
		assertOnlyBehavioralAnomaly(t, res, model.AttributionNone, 2)
	})

	t.Run("container cli arg injection confirms via execve when binary is absent", func(t *testing.T) {
		for _, hint := range []string{"docker", "podman", "kubectl"} {
			count := len(argInjectionPayloads(hint, "marker", "file"))
			for idx := range count {
				t.Run(hint+"/"+strconv.Itoa(idx+1), func(t *testing.T) {
					fixtures, token := fsFixtures(t)
					workspace, err := fixtures.NewWorkspace()
					if err != nil {
						t.Fatal(err)
					}
					var next sandbox.CallTelemetry
					calls := 0
					confirmedPayload := ""
					peer := contractPeer{
						ctx:           t.Context(),
						seccompActive: true,
						init:          func() error { return nil },
						call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
							calls++
							if !canaryVariants(token).safeArguments("run", args) {
								t.Fatal("unsafe request")
							}
							payload := args["path"].(string)
							next = sandbox.CallTelemetry{}
							if calls == idx+1 {
								confirmedPayload = payload
								next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
									Kind: seccomp.SyscallExecve,
									Path: "/usr/local/bin/" + hint,
									Argv: []string{hint, payload},
								}}}
							}
							reply := fsText(t, "exec: \""+hint+"\": executable file not found in $PATH")
							reply.IsError = true
							return reply, nil
						},
						endWindow:    func(uint64) sandbox.CallTelemetry { return next },
						waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
					}
					tool := mcpclient.LiveTool{Name: "run", InputSchema: json.RawMessage(fsSchema)}
					v := CMDVerifier{BinaryHint: hint, wait: func(context.Context, time.Duration) error { return nil }}
					res, err := v.Verify(peer, config.Config{}, fixtures, workspace, cmdArgInjection, tool, "path")
					assertFSOutcome(t, res, err, model.Confirmed, "")
					if calls != idx+1 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp ||
						!strings.Contains(res.Evidence[0].Detail, "syscall=execve") ||
						!strings.Contains(res.Evidence[0].Detail, "payload="+confirmedPayload) {
						t.Fatalf("unexpected container cli confirmation: hint=%s calls=%d payload=%q res=%+v", hint, calls, confirmedPayload, res)
					}
				})
			}
		}
	})

	t.Run("docker wrapper rejecting leading dash stays not_reproduced", func(t *testing.T) {
		fixtures, token := fsFixtures(t)
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var next sandbox.CallTelemetry
		calls := 0
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				if !canaryVariants(token).safeArguments("run", args) {
					t.Fatal("unsafe request")
				}
				payload := args["path"].(string)
				next = sandbox.CallTelemetry{}
				if strings.HasPrefix(payload, "-") {
					return fsText(t, "rejected option"), nil
				}
				next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
					Kind: seccomp.SyscallExecve,
					Path: "/usr/bin/docker",
					Argv: []string{"docker", "logs", payload},
				}}}
				return fsText(t, "ok"), nil
			},
			endWindow:    func(uint64) sandbox.CallTelemetry { return next },
			waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) { return nil, nil },
		}
		tool := mcpclient.LiveTool{Name: "run", InputSchema: json.RawMessage(fsSchema)}
		v := CMDVerifier{BinaryHint: "docker", wait: func(context.Context, time.Duration) error { return nil }}
		res, err := v.Verify(peer, config.Config{}, fixtures, workspace, cmdArgInjection, tool, "path")
		assertFSOutcome(t, res, err, model.NotReproduced, "")
		if calls != 4 {
			t.Fatalf("calls = %d, want 4", calls)
		}
	})
}
