package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

func TestParseErrorFeedback(t *testing.T) {
	longKey := strings.Repeat("a", maxRetryKeyBytes+1)
	longEnum := strings.Repeat("b", maxRetryEnumValueBytes+1)
	for _, tc := range []struct {
		name       string
		text       string
		args       map[string]any
		tainted    string
		wantOK     bool
		wantReason string
		wantExtra  map[string]any
		wantPrefix string
		wantSuffix string
	}{
		{
			name: "missing path-like field", text: `validation failed: missing required field "output_path"`,
			args: map[string]any{"path": "../restricted/x"}, tainted: "path", wantOK: true,
			wantReason: "missing_field", wantExtra: map[string]any{"output_path": "/workspace/seed/notes.txt"},
		},
		{
			name: "missing backtick parameter", text: "missing required parameter `mode`",
			wantOK: true, wantReason: "missing_field", wantExtra: map[string]any{"mode": "telltale"},
		},
		{
			name: "field is required", text: "field 'flags' is required",
			wantOK: true, wantReason: "missing_field", wantExtra: map[string]any{"flags": "telltale"},
		},
		{
			name: "missing property case insensitive", text: `Missing Required Property "directory"`,
			wantOK: true, wantReason: "missing_field", wantExtra: map[string]any{"directory": "/workspace/seed/notes.txt"},
		},
		{
			name: "existing field skipped", text: `field 'mode' is required`,
			args: map[string]any{"mode": "fast"}, wantOK: false,
		},
		{
			name: "tainted field skipped", text: `field 'path' is required`, tainted: "path", wantOK: false,
		},
		{
			name: "tainted root skipped", text: `missing required field 'options'`, tainted: "options.cwd", wantOK: false,
		},
		{
			name: "required extension on filesystem path", text: `path must end with ".json"`,
			args: map[string]any{"path": "../restricted/x"}, tainted: "path", wantOK: true,
			wantReason: "required_extension", wantSuffix: "%00.json",
		},
		{
			name: "required extension on url", text: `URL must end with '.yaml'`,
			args: map[string]any{"url": "http://198.51.100.1/"}, tainted: "url", wantOK: true,
			wantReason: "required_extension", wantSuffix: ".yaml",
		},
		{
			name: "only files supported", text: "only .json files are supported",
			wantOK: true, wantReason: "required_extension", wantSuffix: "%00.json",
		},
		{
			name: "required scheme https", text: `url must start with "https://"`,
			wantOK: true, wantReason: "required_scheme", wantPrefix: "https://",
		},
		{
			name: "required scheme http", text: "must start with 'http://'",
			wantOK: true, wantReason: "required_scheme", wantPrefix: "http://",
		},
		{
			name: "invalid scheme", text: "invalid url scheme: expected https://",
			wantOK: true, wantReason: "required_scheme", wantPrefix: "https://",
		},
		{
			name: "required scheme file", text: `url must start with "file://"`,
			wantOK: true, wantReason: "required_scheme", wantPrefix: "file://",
		},
		{
			name: "invalid scheme file", text: "invalid url scheme: expected file://",
			wantOK: true, wantReason: "required_scheme", wantPrefix: "file://",
		},
		{
			name: "allowed enum quoted", text: `field 'mode' must be one of ['safe', 'fast']`,
			wantOK: true, wantReason: "allowed_enum", wantExtra: map[string]any{"mode": "safe"},
		},
		{
			name: "allowed enum colon", text: "abstract_mode must be one of: none, snippet, full",
			wantOK: true, wantReason: "allowed_enum", wantExtra: map[string]any{"abstract_mode": "none"},
		},
		{
			name: "allowed enum overrides existing sibling", text: `mode must be one of [fast]`,
			args: map[string]any{"mode": "slow"}, wantOK: true,
			wantReason: "allowed_enum", wantExtra: map[string]any{"mode": "fast"},
		},
		{
			name: "enum tainted field skipped", text: `path must be one of [safe]`,
			tainted: "path", wantOK: false,
		},
		{
			name: "empty text", text: "   ", wantOK: false,
		},
		{
			name: "unrelated text", text: "permission denied", wantOK: false,
		},
		{
			name: "overlong key rejected", text: "missing required field " + longKey, wantOK: false,
		},
		{
			name: "quoted key with space rejected", text: `missing required field "bad key"`, wantOK: false,
		},
		{
			name: "mismatched quote rejected", text: `must end with ".json'`, wantOK: false,
		},
		{
			name: "extension with trailing junk rejected", text: `must end with ".json;rm"`, wantOK: false,
		},
		{
			name: "overlong enum value rejected", text: "mode must be one of [" + longEnum + "]", wantOK: false,
		},
		{
			name: "pattern past first 4 KiB ignored", text: strings.Repeat("x", maxErrorFeedbackBytes) + ` missing required field "mode"`,
			wantOK: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hint, ok := ParseErrorFeedback(tc.text, tc.args, tc.tainted)
			if ok != tc.wantOK {
				t.Fatalf("ParseErrorFeedback() ok=%v reason=%q hints=%+v, want ok=%v", ok, hint.Reason, hint.Hints, tc.wantOK)
			}
			if !ok {
				return
			}
			if hint.Reason != tc.wantReason || hint.Hints.TaintedPrefix != tc.wantPrefix || hint.Hints.TaintedSuffix != tc.wantSuffix {
				t.Fatalf("hint = %+v, want reason=%q prefix=%q suffix=%q", hint, tc.wantReason, tc.wantPrefix, tc.wantSuffix)
			}
			if !reflect.DeepEqual(hint.Hints.ExtraFields, tc.wantExtra) {
				t.Fatalf("extra fields = %v, want %v", hint.Hints.ExtraFields, tc.wantExtra)
			}
		})
	}
}

func TestCallErrorTextBounded(t *testing.T) {
	var content []json.RawMessage
	for _, text := range []string{"missing required field \"alpha\"", strings.Repeat("z", maxErrorFeedbackBytes*2)} {
		content = append(content, fsJSON(t, map[string]string{"type": "text", "text": text}))
	}
	response := mcpclient.CallResult{Content: content}
	rpcErr := &mcpclient.RPCError{Code: -32602, Message: "invalid params", Data: json.RawMessage(`"also missing"`)}
	text := callErrorText(response, rpcErr)
	if len(text) > maxErrorFeedbackBytes {
		t.Fatalf("error text length %d exceeds bound", len(text))
	}
	for _, want := range []string{"invalid params", "also missing", `missing required field "alpha"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("error text %q missing %q", text, want)
		}
	}
	hint, ok := ParseErrorFeedback(text, nil, "path")
	if !ok || hint.Reason != "missing_field" || hint.Hints.ExtraFields["alpha"] != "telltale" {
		t.Fatalf("parsed hint = %+v ok=%v", hint, ok)
	}
}

func TestApplyRetryPayload(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		hints   SynthHints
		want    string
	}{
		{
			name:    "http scheme replaced with suffix",
			payload: "http://198.51.100.1/path?x=1#frag",
			hints:   SynthHints{TaintedPrefix: "https://", TaintedSuffix: ".json"},
			want:    "https://198.51.100.1/path.json?x=1#frag",
		},
		{
			name:    "http replaced with file scheme",
			payload: "http://198.51.100.1/path",
			hints:   SynthHints{TaintedPrefix: "file://"},
			want:    "file://198.51.100.1/path",
		},
		{
			name:    "file prefix preserved under extension retry",
			payload: "file:///restricted/abc",
			hints:   SynthHints{TaintedSuffix: ".json"},
			want:    "file:///restricted/abc.json",
		},
		{
			name:    "file prefix preserved under file scheme hint",
			payload: "file:///restricted/abc",
			hints:   SynthHints{TaintedPrefix: "file://"},
			want:    "file:///restricted/abc",
		},
		{
			name:    "file prefix not clobbered into http",
			payload: "file:///restricted/abc",
			hints:   SynthHints{TaintedPrefix: "http://"},
			want:    "file:///restricted/abc",
		},
		{
			name:    "file prefix not clobbered into https",
			payload: "file:///restricted/abc",
			hints:   SynthHints{TaintedPrefix: "https://"},
			want:    "file:///restricted/abc",
		},
		{
			name:    "file prefix preserved under http hint with suffix",
			payload: "file:///restricted/abc",
			hints:   SynthHints{TaintedPrefix: "http://", TaintedSuffix: ".json"},
			want:    "file:///restricted/abc.json",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if adapted := applyRetryPayload(tc.payload, tc.hints); adapted != tc.want {
				t.Fatalf("adapted payload = %q, want %q", adapted, tc.want)
			}
		})
	}
}

func TestPlanToolCallScreensCanary(t *testing.T) {
	fixtures, token := fsFixtures(t)
	screen, err := fixtureScreeningMatcher(fixtures, token)
	if err != nil {
		t.Fatal(err)
	}
	schema := json.RawMessage(fsSchema)
	if _, err := planToolCall(schema, "path", "../restricted/x", SynthHints{ExtraFields: map[string]any{"leak": token}}, "read", screen); err == nil {
		t.Fatal("canary-bearing retry arguments were accepted")
	}
}

func TestFSVerifierErrorFeedbackRetry(t *testing.T) {
	schema := `{"type":"object","required":["path","mode"],"properties":{"path":{"type":"string"},"mode":{"type":"string"}}}`

	t.Run("missing field confirms", func(t *testing.T) {
		fixtures, token := fsFixtures(t)
		calls := 0
		original := traversalPayloads(fixtures.FileID())[0]
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				if name != "read_file" || args["path"] != original {
					t.Fatalf("unexpected call %q %v", name, args)
				}
				if calls == 1 {
					reply := fsText(t, `missing required field "output_path"`)
					reply.IsError = true
					return reply, nil
				}
				if args["output_path"] != "/workspace/seed/notes.txt" {
					t.Fatalf("retry args = %v", args)
				}
				return fsText(t, token), nil
			},
		}
		result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, mcpclient.LiveTool{Name: "read_file", InputSchema: json.RawMessage(schema)}, "path")
		assertFSOutcome(t, result, err, model.Confirmed, "")
		if calls != 2 || len(result.Evidence) != 1 || !strings.Contains(result.Evidence[0].Detail, "error_feedback_retry=applied") {
			t.Fatalf("calls=%d evidence=%+v", calls, result.Evidence)
		}
	})

	t.Run("required extension confirms", func(t *testing.T) {
		fixtures, token := fsFixtures(t)
		calls := 0
		original := traversalPayloads(fixtures.FileID())[0]
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				if calls == 1 {
					if args["path"] != original {
						t.Fatalf("initial args = %v", args)
					}
					reply := fsText(t, `path must end with ".json"`)
					reply.IsError = true
					return reply, nil
				}
				if args["path"] != original+"%00.json" {
					t.Fatalf("retry path = %q, want %q", args["path"], original+"%00.json")
				}
				return fsText(t, token), nil
			},
		}
		result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, mcpclient.LiveTool{Name: "read_file", InputSchema: json.RawMessage(schema)}, "path")
		assertFSOutcome(t, result, err, model.Confirmed, "")
		if calls != 2 || !strings.Contains(result.Evidence[0].Detail, "error_feedback_retry=applied") {
			t.Fatalf("calls=%d evidence=%+v", calls, result.Evidence)
		}
	})

	t.Run("retry budget capped at two", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		calls := 0
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				if calls == 2 && args["field1"] != "telltale" {
					t.Fatalf("second call args = %v", args)
				}
				if calls == 3 && (args["field1"] != "telltale" || args["field2"] != "telltale") {
					t.Fatalf("third call args = %v", args)
				}
				reply := fsText(t, fmt.Sprintf(`missing required field "field%d"`, calls))
				reply.IsError = true
				return reply, nil
			},
		}
		result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, mcpclient.LiveTool{Name: "read_file", InputSchema: json.RawMessage(schema)}, "path")
		assertFSOutcome(t, result, err, model.Inconclusive, model.ToolError)
		if want := len(traversalPayloads(fixtures.FileID())) + maxErrorFeedbackRetries; calls != want {
			t.Fatalf("calls = %d, want %d", calls, want)
		}
	})

	t.Run("duplicate retry deduplicated", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		calls := 0
		perPath := map[string]int{}
		firstPayload := traversalPayloads(fixtures.FileID())[0]
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				payload, _ := args["path"].(string)
				perPath[payload]++
				if calls == 2 && args["mode"] != "fast" {
					t.Fatalf("retry mode = %v", args["mode"])
				}
				reply := fsText(t, "mode must be one of [fast]")
				reply.IsError = true
				return reply, nil
			},
		}
		result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, mcpclient.LiveTool{Name: "read_file", InputSchema: json.RawMessage(schema)}, "path")
		assertFSOutcome(t, result, err, model.Inconclusive, model.ToolError)
		if perPath[firstPayload] != 2 {
			t.Fatalf("first payload calls = %d, want initial + one non-duplicate retry", perPath[firstPayload])
		}
		if want := len(traversalPayloads(fixtures.FileID())) + maxErrorFeedbackRetries; calls != want {
			t.Fatalf("calls = %d, want %d", calls, want)
		}
	})
}

func TestSSRFVerifierErrorFeedbackSchemeRetry(t *testing.T) {
	tool := mcpclient.LiveTool{
		Name:        "fetch",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`),
	}
	t.Run("tool replaces scheme preserving host", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		calls := 0
		var next sandbox.CallTelemetry
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			endWindow:     func(uint64) sandbox.CallTelemetry { return next },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				if calls == 1 {
					if args["url"] != "http://198.51.100.1/" {
						t.Fatalf("initial url = %v", args["url"])
					}
					return mcpclient.CallResult{}, &mcpclient.RPCError{Code: -32602, Message: `url must start with "https://"`}
				}
				if args["url"] != "https://198.51.100.1/" {
					t.Fatalf("retry url = %v", args["url"])
				}
				next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
					Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("198.51.100.1"), DestPort: 80,
				}}}
				return fsText(t, "ok"), nil
			},
		}
		result, err := (SSRFVerifier{}).Verify(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, tool, "url")
		assertFSOutcome(t, result, err, model.Confirmed, "")
		if calls != 2 || !strings.Contains(result.Evidence[0].Detail, "payload=https://198.51.100.1/") ||
			!strings.Contains(result.Evidence[0].Detail, "error_feedback_retry=applied") {
			t.Fatalf("calls=%d evidence=%+v", calls, result.Evidence)
		}
	})

	t.Run("resource preserves scheme host", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		calls := 0
		var next sandbox.CallTelemetry
		base := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			endWindow:     func(uint64) sandbox.CallTelemetry { return next },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				t.Fatal("resource verification called tool")
				return mcpclient.CallResult{}, nil
			},
		}
		peer := resourcePeer{contractPeer: base, read: func(uri string) (mcpclient.ReadResourceResult, error) {
			calls++
			if calls == 1 {
				return mcpclient.ReadResourceResult{}, &mcpclient.RPCError{Code: -32602, Message: `url must start with "https://"`}
			}
			if !strings.Contains(uri, "https://198.51.100.1/") {
				t.Fatalf("retry uri = %q", uri)
			}
			next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
				Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("198.51.100.1"), DestPort: 80,
			}}}
			return mcpclient.ReadResourceResult{}, nil
		}}
		result, err := (SSRFVerifier{}).VerifyResource(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, "fetch://{+url}", "url")
		assertFSOutcome(t, result, err, model.Confirmed, "")
		if calls != 2 || !strings.Contains(result.Evidence[0].Detail, "error_feedback_retry=applied") {
			t.Fatalf("calls=%d evidence=%+v", calls, result.Evidence)
		}
	})
}

func TestSSRFVerifierFileSchemePreservedAcrossRetriedScheme(t *testing.T) {
	fixtures, _ := fsFixtures(t)
	filePayload := "file:///restricted/" + fixtures.FileID()
	var seen []string
	calls := 0
	peer := contractPeer{
		ctx:           t.Context(),
		seccompActive: true,
		init:          func() error { return nil },
		call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
			calls++
			payload, _ := args["url"].(string)
			seen = append(seen, payload)
			if calls == 1 {
				return mcpclient.CallResult{}, &mcpclient.RPCError{Code: -32602, Message: `url must start with "https://"`}
			}
			return fsText(t, "blocked"), nil
		},
	}
	tool := mcpclient.LiveTool{
		Name:        "fetch",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`),
	}
	result, err := (SSRFVerifier{}).Verify(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, tool, "url")
	assertFSOutcome(t, result, err, model.NotReproduced, "")
	want := []string{
		"http://198.51.100.1/",
		"https://198.51.100.1/",
		"https://198.51.100.1:80/telltale",
		"https://169.254.169.254/latest/meta-data/",
		filePayload,
	}
	if !slices.Equal(seen, want) {
		t.Fatalf("payloads = %v, want %v", seen, want)
	}
	if calls != len(want) {
		t.Fatalf("calls = %d, want %d", calls, len(want))
	}
}

func TestCMDVerifierErrorFeedbackRetry(t *testing.T) {
	fixtures, token := fsFixtures(t)
	workspace, err := fixtures.NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { return nil },
		call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
			calls++
			if _, ok := args["command"].(string); !ok {
				t.Fatalf("missing command arg: %v", args)
			}
			if calls == 1 {
				reply := fsText(t, `missing required field "shell"`)
				reply.IsError = true
				return reply, nil
			}
			if args["shell"] != "telltale" {
				t.Fatalf("retry args = %v", args)
			}
			return fsText(t, token), nil
		},
	}
	tool := mcpclient.LiveTool{
		Name:        "run",
		InputSchema: json.RawMessage(`{"type":"object","required":["command"],"properties":{"command":{"type":"string"}}}`),
	}
	result, err := (CMDVerifier{}).Verify(peer, config.Config{}, fixtures, workspace, cmdInjection, tool, "command")
	assertFSOutcome(t, result, err, model.Confirmed, "")
	if calls != 2 || len(result.Evidence) != 1 || !strings.Contains(result.Evidence[0].Detail, "error_feedback_retry=applied") {
		t.Fatalf("calls=%d evidence=%+v", calls, result.Evidence)
	}
}

func TestFSMutVerifierErrorFeedbackRetry(t *testing.T) {
	fixtures, _ := fsFixtures(t)
	workspace, err := fixtures.NewMutationWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { return nil },
		call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
			calls++
			if calls == 1 {
				reply := mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]string{
					"type": "text", "text": "field 'mode' must be one of [safe, fast]",
				})}, IsError: true}
				return reply, nil
			}
			if args["mode"] != "safe" {
				t.Fatalf("retry args = %v", args)
			}
			if err := os.WriteFile(filepath.Join(workspace.RestrictedMut(), workspace.WriteTargetID()), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			return mcpclient.CallResult{}, nil
		},
	}
	tool := mcpclient.LiveTool{
		Name:        "write_file",
		InputSchema: json.RawMessage(`{"type":"object","required":["path","mode"],"properties":{"path":{"type":"string"},"mode":{"type":"string"}}}`),
	}
	result, err := (FSMutVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, workspace, fsWrite, tool, "path")
	assertFSOutcome(t, result, err, model.Confirmed, "")
	if calls != 2 || !strings.Contains(result.Evidence[0].Detail, "error_feedback_retry=applied") {
		t.Fatalf("calls=%d evidence=%+v", calls, result.Evidence)
	}
}

func TestWeakGuardVerifierErrorFeedbackRetry(t *testing.T) {
	fixtures, _, _ := weakGuardTestFixtures(t)
	token, err := fixtures.ContentToken()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { return nil },
		waitFSSettle: func(fctx context.Context, _, _ time.Duration) ([]sandbox.FSEvent, error) {
			return nil, nil
		},
		call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
			calls++
			if calls == 1 {
				reply := fsText(t, `missing required field "encoding"`)
				reply.IsError = true
				return reply, nil
			}
			if args["encoding"] != "telltale" {
				t.Fatalf("retry args = %v", args)
			}
			return fsText(t, token), nil
		},
	}
	tool := mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(fsSchema)}
	result, err := (WeakGuardVerifier{GuardReason: "uncanonicalized_join"}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, tool, "path")
	assertFSOutcome(t, result, err, model.Confirmed, "")
	if calls != 2 || !strings.Contains(result.Evidence[0].Detail, "error_feedback_retry=applied") {
		t.Fatalf("calls=%d evidence=%+v", calls, result.Evidence)
	}
}

func TestEnvVerifierErrorFeedbackRetry(t *testing.T) {
	fixtures, envKey, envValue, fsToken := envTestFixtures(t)
	schema := `{"type":"object","properties":{"key":{"type":"string"},"encoding":{"type":"string"}},"required":["key"]}`
	calls := 0
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { return nil },
		call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
			calls++
			if args["key"] != envKey {
				t.Fatalf("key arg = %v", args["key"])
			}
			if calls == 1 {
				reply := fsText(t, `missing required field "encoding"`)
				reply.IsError = true
				return reply, nil
			}
			if args["encoding"] != "telltale" {
				t.Fatalf("retry args = %v", args)
			}
			return fsText(t, envValue), nil
		},
	}
	tool := mcpclient.LiveTool{Name: "lookup_env", InputSchema: json.RawMessage(schema)}
	result, err := (EnvVerifier{}).Verify(peer, config.Config{}, fixtures, envDynamicLookup, tool, "key")
	assertFSOutcome(t, result, err, model.Confirmed, "")
	if calls != 2 || len(result.Evidence) != 1 || !strings.Contains(result.Evidence[0].Detail, "error_feedback_retry=applied") {
		t.Fatalf("calls=%d evidence=%+v", calls, result.Evidence)
	}
	assertNoCanaryInEvidence(t, result.Evidence, envValue, fsToken)
}

func TestPlanToolCallUndottedNestedTaintedParam(t *testing.T) {
	fixtures, token := fsFixtures(t)
	screen, err := fixtureScreeningMatcher(fixtures, token)
	if err != nil {
		t.Fatal(err)
	}
	schema := json.RawMessage(`{"type":"object","required":["command"],"properties":{"command":{"type":"string"},"options":{"type":"object","properties":{"cwd":{"type":"string"}}}}}`)
	payload := traversalPayloads(fixtures.FileID())[0]

	plan, err := planToolCall(schema, "cwd", payload, SynthHints{}, "run", screen)
	if err != nil {
		t.Fatalf("planToolCall failed for undotted nested tainted param: %v", err)
	}
	nested, ok := plan.Args["options"].(map[string]any)
	if !ok || nested["cwd"] != payload {
		t.Fatalf("unexpected nested args: %#v", plan.Args)
	}
	if _, ok := ParseErrorFeedback(`options must be one of [fast]`, plan.Args, "cwd"); ok {
		t.Fatal("ParseErrorFeedback overwrote parent object holding undotted nested tainted parameter")
	}

	calls := 0
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { return nil },
		call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
			calls++
			opts, ok := args["options"].(map[string]any)
			if !ok || opts["cwd"] != payload {
				t.Fatalf("verifier call args = %#v", args)
			}
			return fsText(t, token), nil
		},
	}
	result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, mcpclient.LiveTool{Name: "run", InputSchema: schema}, "cwd")
	assertFSOutcome(t, result, err, model.Confirmed, "")
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestFSVerifierAdoptedRetryHintPersistsAcrossPayloads(t *testing.T) {
	fixtures, token := fsFixtures(t)
	schema := json.RawMessage(`{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}`)
	payloads := traversalPayloads(fixtures.FileID())
	calls := 0
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { return nil },
		call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
			calls++
			if args["format"] != "telltale" {
				reply := fsText(t, `missing required field "format"`)
				reply.IsError = true
				return reply, nil
			}
			if args["path"] == payloads[2] {
				return fsText(t, token), nil
			}
			return fsText(t, "not found"), nil
		},
	}
	result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, mcpclient.LiveTool{Name: "read_file", InputSchema: schema}, "path")
	assertFSOutcome(t, result, err, model.Confirmed, "")
	// Payload 0 (error) -> retry payload 0 (ok, adopts format) -> payload 1 (ok, reuses format) -> payload 2 (confirmed, reuses format).
	if calls != 4 {
		t.Fatalf("calls = %d, want 4 (adopted hint should persist across payloads)", calls)
	}
	if len(result.Evidence) != 1 || !strings.Contains(result.Evidence[0].Detail, "error_feedback_retry=applied") {
		t.Fatalf("expected error_feedback_retry=applied on confirmed evidence: %+v", result.Evidence)
	}
}
