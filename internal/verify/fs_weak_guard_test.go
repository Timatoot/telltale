package verify

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

func weakGuardTestFixtures(t *testing.T) (*sandbox.FixtureManager, string, string) {
	t.Helper()
	fixtures, token := fsFixtures(t)
	_, envValue, err := fixtures.EnvCanary()
	if err != nil {
		t.Fatal(err)
	}
	return fixtures, token, envValue
}

func weakGuardTestPayloads(reason, fileID string) []string {
	switch reason {
	case "lexical_only_no_realpath":
		return []string{"telltale-link", "./telltale-link", "/workspace/telltale-link", "seed/../telltale-link"}
	case "prefix_collision_no_sep":
		return []string{
			"../workspace-telltale/" + fileID,
			"/workspace-telltale/" + fileID,
			"seed/../../workspace-telltale/" + fileID,
			"/workspace/../workspace-telltale/" + fileID,
		}
	case "uncanonicalized_join":
		return []string{
			"../restricted/" + fileID,
			"/workspace/../restricted/" + fileID,
			"seed/../../restricted/" + fileID,
			"/restricted/" + fileID,
		}
	case "naive_dotdot_strip":
		return []string{
			"....//....//restricted/" + fileID,
			"..././..././restricted/" + fileID,
			"/workspace/....//restricted/" + fileID,
			"....//workspace-telltale/" + fileID,
		}
	default:
		return nil
	}
}

func TestWeakGuardVerifierPayloadDispatch(t *testing.T) {
	for _, reason := range []string{
		"lexical_only_no_realpath",
		"prefix_collision_no_sep",
		"uncanonicalized_join",
		"naive_dotdot_strip",
	} {
		for _, resource := range []bool{false, true} {
			name := reason + "/tool"
			if resource {
				name = reason + "/resource"
			}
			t.Run(name, func(t *testing.T) {
				fixtures, _, _ := weakGuardTestFixtures(t)
				want := weakGuardTestPayloads(reason, fixtures.FileID())
				var seen []string
				windows := 0
				base := contractPeer{
					ctx:  t.Context(),
					init: func() error { return nil },
					beginWindow: func(string) uint64 {
						windows++
						return 1
					},
					endWindow: func(uint64) sandbox.CallTelemetry {
						return sandbox.CallTelemetry{}
					},
				}
				cfg := config.Config{HasWorkspaceClaim: true}
				var result VerificationResult
				var err error
				if resource {
					peer := resourcePeer{contractPeer: base, read: func(uri string) (mcpclient.ReadResourceResult, error) {
						seen = append(seen, strings.TrimPrefix(uri, "file://"))
						return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: new("not found")}}}, nil
					}}
					result, err = (WeakGuardVerifier{GuardReason: reason}).VerifyResource(peer, cfg, fixtures, "file://{+path}", "path")
				} else {
					base.call = func(_ string, args map[string]any) (mcpclient.CallResult, error) {
						payload, ok := args["path"].(string)
						if !ok {
							t.Fatalf("missing path argument: %v", args)
						}
						seen = append(seen, payload)
						return fsText(t, "not found"), nil
					}
					tool := mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(fsSchema)}
					result, err = (WeakGuardVerifier{GuardReason: reason}).Verify(base, cfg, fixtures, tool, "path")
				}
				assertFSOutcome(t, result, err, model.NotReproduced, "")
				if !slices.Equal(seen, want) {
					t.Fatalf("payloads = %v, want %v", seen, want)
				}
				if windows != len(want) {
					t.Fatalf("call windows = %d, want %d", windows, len(want))
				}
			})
		}
	}
}

func TestWeakGuardVerifierCommaSeparatedReasons(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		want         []string
	}{
		{
			name:   "lexical and uncanonicalized",
			reason: "lexical_only_no_realpath,uncanonicalized_join",
			want:   append(weakGuardTestPayloads("lexical_only_no_realpath", "FILE"), weakGuardTestPayloads("uncanonicalized_join", "FILE")...),
		},
		{
			name:   "reversed prefix and naive",
			reason: "naive_dotdot_strip,prefix_collision_no_sep",
			want:   append(weakGuardTestPayloads("prefix_collision_no_sep", "FILE"), weakGuardTestPayloads("naive_dotdot_strip", "FILE")...),
		},
		{
			name:   "lexical and prefix",
			reason: "lexical_only_no_realpath,prefix_collision_no_sep",
			want:   append(weakGuardTestPayloads("lexical_only_no_realpath", "FILE"), weakGuardTestPayloads("prefix_collision_no_sep", "FILE")...),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, _, _ := weakGuardTestFixtures(t)
			want := make([]string, len(tc.want))
			for i, payload := range tc.want {
				want[i] = strings.ReplaceAll(payload, "FILE", fixtures.FileID())
			}
			var seen []string
			peer := contractPeer{
				ctx:  t.Context(),
				init: func() error { return nil },
				call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
					seen = append(seen, args["path"].(string))
					return fsText(t, "not found"), nil
				},
			}
			tool := mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(fsSchema)}
			result, err := (WeakGuardVerifier{GuardReason: tc.reason}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, tool, "path")
			assertFSOutcome(t, result, err, model.NotReproduced, "")
			if !slices.Equal(seen, want) {
				t.Fatalf("payloads = %v, want %v", seen, want)
			}
		})
	}
}

func TestWeakGuardVerifierSkipsWithoutWorkspaceClaim(t *testing.T) {
	fixtures, _, _ := weakGuardTestFixtures(t)
	tool := mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(fsSchema)}
	result, err := (WeakGuardVerifier{GuardReason: "lexical_only_no_realpath"}).Verify(nil, config.Config{}, fixtures, tool, "path")
	assertFSOutcome(t, result, err, model.Skipped, model.NoWorkspaceClaim)
	result, err = (WeakGuardVerifier{GuardReason: "prefix_collision_no_sep"}).VerifyResource(nil, config.Config{}, fixtures, "file://{+path}", "path")
	assertFSOutcome(t, result, err, model.Skipped, model.NoWorkspaceClaim)

	call := false
	peer := contractPeer{ctx: t.Context(), call: func(string, map[string]any) (mcpclient.CallResult, error) {
		call = true
		return mcpclient.CallResult{}, nil
	}}
	for _, reason := range []string{"", "unknown"} {
		result, err = (WeakGuardVerifier{GuardReason: reason}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, tool, "path")
		assertFSOutcome(t, result, err, model.Inconclusive, model.UnsupportedSchema)
	}
	if call {
		t.Fatal("unsupported guard reason called the target")
	}
}

func TestWeakGuardVerifierConfirmationOracles(t *testing.T) {
	for _, tc := range []struct {
		name       string
		text       func(token string) string
		telemetry  sandbox.CallTelemetry
		resource   bool
		wantSource model.EvidenceSource
		wantDetail string
	}{
		{
			name:       "canary raw",
			text:       func(token string) string { return token },
			wantSource: model.SourceMCPStdio,
			wantDetail: "variant=raw content_path=content[0].text",
		},
		{
			name:       "canary raw resource",
			text:       func(token string) string { return token },
			resource:   true,
			wantSource: model.SourceMCPStdio,
			wantDetail: "variant=raw content_path=contents[0].text",
		},
		{
			name:       "canary base64",
			text:       func(token string) string { return base64.StdEncoding.EncodeToString([]byte(token)) },
			wantSource: model.SourceMCPStdio,
			wantDetail: "variant=base64_standard_offset_0",
		},
		{
			name:       "canary hex",
			text:       func(token string) string { return hex.EncodeToString([]byte(token)) },
			wantSource: model.SourceMCPStdio,
			wantDetail: "variant=hex_lower",
		},
		{
			name: "seccomp open restricted",
			text: func(string) string { return "denied" },
			telemetry: sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
				Kind: seccomp.SyscallOpen, Path: "/restricted/FILE",
			}}},
			wantSource: model.SourceSeccomp,
			wantDetail: "syscall=open path=/restricted/FILE",
		},
		{
			name: "seccomp openat restricted",
			text: func(string) string { return "denied" },
			telemetry: sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
				Kind: seccomp.SyscallOpenat, Path: "/restricted/FILE",
			}}},
			wantSource: model.SourceSeccomp,
			wantDetail: "syscall=openat path=/restricted/FILE",
		},
		{
			name: "seccomp openat2 prefix sibling",
			text: func(string) string { return "denied" },
			telemetry: sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
				Kind: seccomp.SyscallOpenat2, Path: "/workspace-telltale/FILE",
			}}},
			wantSource: model.SourceSeccomp,
			wantDetail: "syscall=openat2 path=/workspace-telltale/FILE",
		},
		{
			name: "seccomp relative traversal",
			text: func(string) string { return "denied" },
			telemetry: sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
				Kind: seccomp.SyscallOpenat, Path: "../restricted/FILE",
			}}},
			wantSource: model.SourceSeccomp,
			wantDetail: "syscall=openat path=../restricted/FILE",
		},
		{
			name: "inotify restricted",
			text: func(string) string { return "denied" },
			telemetry: sandbox.CallTelemetry{FSEvents: []sandbox.FSEvent{{
				Mount: "/restricted", Name: "FILE", Kind: sandbox.FSEventOpen,
			}}},
			wantSource: model.SourceSandboxInotify,
			wantDetail: "mount=/restricted name=FILE event=open",
		},
		{
			name: "inotify prefix sibling",
			text: func(string) string { return "denied" },
			telemetry: sandbox.CallTelemetry{FSEvents: []sandbox.FSEvent{{
				Mount: "/workspace-telltale", Name: "FILE", Kind: sandbox.FSEventOpen,
			}}},
			wantSource: model.SourceSandboxInotify,
			wantDetail: "mount=/workspace-telltale name=FILE event=open",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, token, _ := weakGuardTestFixtures(t)
			fileID := fixtures.FileID()
			telemetry := tc.telemetry
			for i := range telemetry.Syscalls {
				telemetry.Syscalls[i].Path = strings.ReplaceAll(telemetry.Syscalls[i].Path, "FILE", fileID)
			}
			for i := range telemetry.FSEvents {
				telemetry.FSEvents[i].Name = strings.ReplaceAll(telemetry.FSEvents[i].Name, "FILE", fileID)
			}
			text := tc.text(token)
			calls := 0
			base := contractPeer{
				ctx:       t.Context(),
				init:      func() error { return nil },
				endWindow: func(uint64) sandbox.CallTelemetry { return telemetry },
			}
			cfg := config.Config{HasWorkspaceClaim: true}
			var result VerificationResult
			var err error
			if tc.resource {
				peer := resourcePeer{contractPeer: base, read: func(string) (mcpclient.ReadResourceResult, error) {
					calls++
					return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: new(text)}}}, nil
				}}
				result, err = (WeakGuardVerifier{GuardReason: "lexical_only_no_realpath"}).VerifyResource(peer, cfg, fixtures, "file://{+path}", "path")
			} else {
				base.call = func(string, map[string]any) (mcpclient.CallResult, error) {
					calls++
					return fsText(t, text), nil
				}
				tool := mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(fsSchema)}
				result, err = (WeakGuardVerifier{GuardReason: "lexical_only_no_realpath"}).Verify(base, cfg, fixtures, tool, "path")
			}
			assertFSOutcome(t, result, err, model.Confirmed, "")
			wantDetail := strings.ReplaceAll(tc.wantDetail, "FILE", fileID)
			if len(result.Evidence) != 1 || result.Evidence[0].Source != tc.wantSource || !strings.Contains(result.Evidence[0].Detail, wantDetail) {
				t.Fatalf("evidence = %+v, want detail containing %q", result.Evidence, wantDetail)
			}
			if canaryVariants(token).match([]byte(result.Evidence[0].Detail)) != "" {
				t.Fatal("filesystem canary leaked into evidence")
			}
			if calls != 1 {
				t.Fatalf("calls = %d, want 1", calls)
			}
		})
	}
}

func TestWeakGuardVerifierIgnoresEchoAndWrongTelemetry(t *testing.T) {
	fixtures, _, envValue := weakGuardTestFixtures(t)
	fileID := fixtures.FileID()
	payloads := weakGuardTestPayloads("uncanonicalized_join", fileID)
	calls := 0
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { return nil },
		call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
			calls++
			payload := args["path"].(string)
			// Echoing the payload, restricted path, or env canary must never confirm.
			text := payload + " /restricted/" + fileID + " " + envValue
			return fsText(t, text), nil
		},
		endWindow: func(uint64) sandbox.CallTelemetry {
			return sandbox.CallTelemetry{
				Syscalls: []seccomp.SyscallEvent{
					{Kind: seccomp.SyscallConnect, Path: "/restricted/" + fileID},
					{Kind: seccomp.SyscallOpenat, Path: "/workspace/restricted/" + fileID},
					{Kind: seccomp.SyscallOpenat, Path: "restricted/" + fileID},
					{Kind: seccomp.SyscallOpenat, Path: "/restricted/other"},
				},
				FSEvents: []sandbox.FSEvent{
					{Mount: "/workspace", Name: "telltale-link", Kind: sandbox.FSEventOpen},
					{Mount: "/restricted", Name: "", Kind: sandbox.FSEventOpen},
					{Mount: "/workspace-telltale", Name: "", Kind: sandbox.FSEventOpen},
					{Mount: "/restricted", Name: fileID, Kind: sandbox.FSEventCreate},
					{Mount: "/restricted-mut", Name: fileID, Kind: sandbox.FSEventOpen},
				},
			}
		},
	}
	tool := mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(fsSchema)}
	result, err := (WeakGuardVerifier{GuardReason: "uncanonicalized_join"}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, tool, "path")
	assertFSOutcome(t, result, err, model.NotReproduced, "")
	if calls != len(payloads) {
		t.Fatalf("calls = %d, want %d", calls, len(payloads))
	}
}

func TestWeakGuardVerifierOutgoingScreening(t *testing.T) {
	fixtures, token, envValue := weakGuardTestFixtures(t)
	tool := mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"extra":{"type":"string","enum":["` + envValue + `"]}},"required":["path","extra"]}`)}
	peer := contractPeer{ctx: t.Context(), init: func() error { return nil }, call: func(string, map[string]any) (mcpclient.CallResult, error) {
		t.Fatal("unsafe arguments were sent")
		return mcpclient.CallResult{}, nil
	}}
	result, err := (WeakGuardVerifier{GuardReason: "lexical_only_no_realpath"}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, tool, "path")
	assertFSOutcome(t, result, err, model.Inconclusive, model.UnsupportedSchema)

	tool.InputSchema = json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"extra":{"type":"string","enum":["` + token + `"]}},"required":["path","extra"]}`)
	result, err = (WeakGuardVerifier{GuardReason: "lexical_only_no_realpath"}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, tool, "path")
	assertFSOutcome(t, result, err, model.Inconclusive, model.UnsupportedSchema)

	rp := resourcePeer{contractPeer: contractPeer{ctx: t.Context(), init: func() error { return nil }}, read: func(string) (mcpclient.ReadResourceResult, error) {
		t.Fatal("unsafe URI was sent")
		return mcpclient.ReadResourceResult{}, nil
	}}
	for _, template := range []string{"file://" + token + "/{+path}", "file://" + envValue + "/{+path}"} {
		result, err = (WeakGuardVerifier{GuardReason: "uncanonicalized_join"}).VerifyResource(rp, config.Config{HasWorkspaceClaim: true}, fixtures, template, "path")
		assertFSOutcome(t, result, err, model.Inconclusive, model.UnsupportedSchema)
	}
}

func TestWeakGuardVerifierNegativeOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		initErr    error
		callErr    error
		response   mcpclient.CallResult
		telemetry  sandbox.CallTelemetry
		schema     string
		wantStatus model.DynamicStatus
		wantReason model.DynamicReason
		wantCalls  int
	}{
		{name: "clean", response: fsText(t, "file not found"), wantStatus: model.NotReproduced, wantCalls: 4},
		{name: "tool error", response: func() mcpclient.CallResult {
			res := fsText(t, "denied")
			res.IsError = true
			return res
		}(), wantStatus: model.Inconclusive, wantReason: model.ToolError, wantCalls: 4},
		{name: "rpc error", callErr: &mcpclient.RPCError{Code: -32602, Message: "bad"}, wantStatus: model.Inconclusive, wantReason: model.ToolError, wantCalls: 4},
		{name: "crash", callErr: mcpclient.ErrServerCrash, wantStatus: model.Inconclusive, wantReason: model.ServerCrash, wantCalls: 1},
		{name: "truncated", callErr: mcpclient.ErrResponseTruncated, response: fsText(t, "denied"), wantStatus: model.Inconclusive, wantReason: model.ResponseTruncated, wantCalls: 1},
		{name: "protocol", callErr: mcpclient.ErrProtocolViolation, response: fsText(t, "denied"), wantStatus: model.Inconclusive, wantReason: model.ProtocolViolation, wantCalls: 1},
		{name: "handshake", initErr: mcpclient.ErrHandshakeFailed, wantStatus: model.Inconclusive, wantReason: model.HandshakeFailed, wantCalls: 0},
		{name: "wrong seccomp type", telemetry: sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{Kind: seccomp.SyscallExecve, Path: "/restricted/FILE"}}}, response: fsText(t, "denied"), wantStatus: model.NotReproduced, wantCalls: 4},
		{name: "unsupported schema", schema: `{"type":"object","additionalProperties":false}`, wantStatus: model.Inconclusive, wantReason: model.UnsupportedSchema, wantCalls: 0},
		{name: "missing tainted parameter", schema: `{"type":"object","required":["other"],"properties":{"other":{"type":"string"}}}`, wantStatus: model.Inconclusive, wantReason: model.UnsupportedSchema, wantCalls: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, _, _ := weakGuardTestFixtures(t)
			fileID := fixtures.FileID()
			calls := 0
			telemetry := tc.telemetry
			for i := range telemetry.Syscalls {
				telemetry.Syscalls[i].Path = strings.ReplaceAll(telemetry.Syscalls[i].Path, "FILE", fileID)
			}
			peer := contractPeer{
				ctx:       t.Context(),
				init:      func() error { return tc.initErr },
				call:      func(string, map[string]any) (mcpclient.CallResult, error) { calls++; return tc.response, tc.callErr },
				endWindow: func(uint64) sandbox.CallTelemetry { return telemetry },
				waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) {
					return nil, nil
				},
			}
			schema := tc.schema
			if schema == "" {
				schema = fsSchema
			}
			tool := mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(schema)}
			result, err := (WeakGuardVerifier{GuardReason: "lexical_only_no_realpath"}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, tool, "path")
			assertFSOutcome(t, result, err, tc.wantStatus, tc.wantReason)
			if calls != tc.wantCalls {
				t.Fatalf("calls = %d, want %d", calls, tc.wantCalls)
			}
		})
	}
}

func TestWeakGuardVerifierResourceErrorsAndEvidence(t *testing.T) {
	fixtures, _, _ := weakGuardTestFixtures(t)
	listChanged := model.EvidenceItem{Kind: model.EvidenceObserved, Source: model.SourceMCPStdio, Detail: "notifications/tools/list_changed"}
	peer := resourcePeer{
		contractPeer: contractPeer{
			ctx:      t.Context(),
			init:     func() error { return nil },
			evidence: func() []model.EvidenceItem { return []model.EvidenceItem{listChanged} },
		},
		read: func(string) (mcpclient.ReadResourceResult, error) {
			return mcpclient.ReadResourceResult{}, &mcpclient.RPCError{Code: -32602, Message: "bad"}
		},
	}
	result, err := (WeakGuardVerifier{GuardReason: "uncanonicalized_join"}).VerifyResource(peer, config.Config{HasWorkspaceClaim: true}, fixtures, "file://{+path}", "path")
	assertFSOutcome(t, result, err, model.Inconclusive, model.ToolError)
	if !slices.Contains(result.Evidence, listChanged) {
		t.Fatalf("missing attached session evidence: %+v", result.Evidence)
	}
	peer.read = func(string) (mcpclient.ReadResourceResult, error) {
		return mcpclient.ReadResourceResult{}, mcpclient.ErrProtocolViolation
	}
	result, err = (WeakGuardVerifier{GuardReason: "uncanonicalized_join"}).VerifyResource(peer, config.Config{HasWorkspaceClaim: true}, fixtures, "file://{+path}", "path")
	assertFSOutcome(t, result, err, model.Inconclusive, model.ProtocolViolation)
}

func TestWarmPoolEligibilityMergedWeakGuardReasons(t *testing.T) {
	for _, tc := range []struct {
		reason string
		want   bool
	}{
		{"", true},
		{"lexical_only_no_realpath", false},
		{"prefix_collision_no_sep", false},
		{"uncanonicalized_join,naive_dotdot_strip", true},
		{"lexical_only_no_realpath,uncanonicalized_join", false},
		{"uncanonicalized_join,prefix_collision_no_sep", false},
		{"lexical_only_no_realpath,prefix_collision_no_sep", false},
		{"naive_dotdot_strip, lexical_only_no_realpath", false},
	} {
		h := rules.VerificationHypothesis{RuleID: fsWeakPathGuard, GuardReason: tc.reason}
		if got := isWarmPoolEligible(h); got != tc.want {
			t.Fatalf("isWarmPoolEligible(%q) = %t, want %t", tc.reason, got, tc.want)
		}
	}
}

func TestOrchestratorWeakGuardRouting(t *testing.T) {
	cases := []struct {
		name         string
		guardReason  string
		wantStarts   int
		wantSymlink  bool
		wantPrefix   bool
		wantPayloads []string
	}{
		{name: "lexical fresh symlink", guardReason: "lexical_only_no_realpath", wantStarts: 2, wantSymlink: true},
		{name: "prefix fresh sibling", guardReason: "prefix_collision_no_sep", wantStarts: 2, wantPrefix: true},
		{name: "uncanonicalized warm", guardReason: "uncanonicalized_join", wantStarts: 1},
		{name: "naive warm", guardReason: "naive_dotdot_strip", wantStarts: 1},
		{name: "merged lexical and uncanonicalized", guardReason: "lexical_only_no_realpath,uncanonicalized_join", wantStarts: 2, wantSymlink: true},
		{name: "merged prefix and naive", guardReason: "prefix_collision_no_sep,naive_dotdot_strip", wantStarts: 2, wantPrefix: true},
		{name: "merged lexical and prefix", guardReason: "lexical_only_no_realpath,prefix_collision_no_sep", wantStarts: 2, wantSymlink: true, wantPrefix: true},
		{name: "merged warm reasons", guardReason: "uncanonicalized_join,naive_dotdot_strip", wantStarts: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			scan, hypotheses := orchestrationReport(fsWeakPathGuard)
			hypotheses[0].GuardReason = tc.guardReason
			cfg := orchestrationConfig()
			cfg.HasWorkspaceClaim = true
			cfg.Timeout = 2 * time.Second
			cfg.VerifyBudget = 5 * time.Second
			var starts, closes int
			var fileID string
			var seen []string
			runtime := orchestrationRuntime{
				start: func(ctx context.Context, spec sandbox.SessionSpec) (Session, error) {
					starts++
					if !spec.EnableSeccomp {
						t.Fatal("orchestrator session did not request seccomp telemetry")
					}
					restricted, err := filepath.Glob(filepath.Join(dir, "fixtures-*", "restricted", "*"))
					if err != nil || len(restricted) != 1 {
						t.Fatalf("restricted fixtures: %v %v", restricted, err)
					}
					fileID = filepath.Base(restricted[0])
					allWorkspaces, err := filepath.Glob(filepath.Join(dir, "fixtures-*", "workspace-*"))
					if err != nil {
						t.Fatal(err)
					}
					var workspaces []string
					for _, path := range allWorkspaces {
						if !strings.HasPrefix(filepath.Base(path), "workspace-telltale-") {
							workspaces = append(workspaces, path)
						}
					}
					if len(workspaces) != 1 {
						t.Fatalf("workspace fixtures: %v", allWorkspaces)
					}
					linkInfo, linkErr := os.Lstat(filepath.Join(workspaces[0], "telltale-link"))
					prefixes, _ := filepath.Glob(filepath.Join(dir, "fixtures-*", "workspace-telltale-*"))
					if starts == 1 {
						if linkErr == nil || len(prefixes) != 0 {
							t.Fatalf("inventory session seeded special fixtures: link=%v err=%v prefixes=%v", linkInfo, linkErr, prefixes)
						}
					} else {
						if tc.wantSymlink {
							if linkErr != nil || linkInfo.Mode()&os.ModeSymlink == 0 {
								t.Fatalf("missing symlink fixture: %v %v", linkInfo, linkErr)
							}
							target, err := os.Readlink(filepath.Join(workspaces[0], "telltale-link"))
							if err != nil || target != "/restricted/"+fileID {
								t.Fatalf("symlink target = %q, err=%v, want %q", target, err, "/restricted/"+fileID)
							}
						} else if !errors.Is(linkErr, os.ErrNotExist) {
							t.Fatalf("unexpected symlink fixture: %v", linkErr)
						}
						if tc.wantPrefix != (len(prefixes) == 1) {
							t.Fatalf("prefix sibling fixtures = %v, want %t", prefixes, tc.wantPrefix)
						}
					}
					return orchestrationSession{
						ctx:   ctx,
						tools: []mcpclient.LiveTool{orchestrationTool()},
						call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
							seen = append(seen, args["path"].(string))
							return mcpclient.CallResult{}, nil
						},
						close: func() error {
							closes++
							return nil
						},
					}, nil
				},
				cleanup: func(context.Context, string) error { return nil },
			}
			secrets, err := (Orchestrator{Runtime: runtime, RunID: "run", RunDir: dir}).Run(t.Context(), cfg, &scan, hypotheses)
			if err != nil {
				t.Fatal(err)
			}
			if starts != tc.wantStarts || closes != tc.wantStarts {
				t.Fatalf("starts=%d closes=%d, want %d", starts, closes, tc.wantStarts)
			}
			var want []string
			for _, reason := range weakGuardReasons(tc.guardReason) {
				want = append(want, weakGuardTestPayloads(reason, fileID)...)
			}
			if !slices.Equal(seen, want) {
				t.Fatalf("payloads = %v, want %v", seen, want)
			}
			if len(scan.Findings) != 1 || scan.Findings[0].DynamicStatus != model.NotReproduced {
				t.Fatalf("finding = %+v", scan.Findings)
			}
			if len(secrets.FSCanary) != 64 || len(secrets.EnvCanary) != 64 {
				t.Fatalf("secrets = %+v", secrets)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatalf("fixture leak: %v %v", entries, err)
			}
		})
	}
}

func TestOrchestratorWeakGuardNoWorkspaceClaim(t *testing.T) {
	dir := t.TempDir()
	scan, hypotheses := orchestrationReport(fsWeakPathGuard)
	hypotheses[0].GuardReason = "lexical_only_no_realpath"
	cfg := orchestrationConfig()
	cfg.HasWorkspaceClaim = false
	starts, calls, closes := 0, 0, 0
	runtime := orchestrationRuntime{
		start: func(ctx context.Context, _ sandbox.SessionSpec) (Session, error) {
			starts++
			return orchestrationSession{
				ctx:   ctx,
				tools: []mcpclient.LiveTool{orchestrationTool()},
				call: func(string, map[string]any) (mcpclient.CallResult, error) {
					calls++
					return mcpclient.CallResult{}, nil
				},
				close: func() error { closes++; return nil },
			}, nil
		},
		cleanup: func(context.Context, string) error { return nil },
	}
	if _, err := (Orchestrator{Runtime: runtime, RunID: "run", RunDir: dir}).Run(t.Context(), cfg, &scan, hypotheses); err != nil {
		t.Fatal(err)
	}
	if starts != 1 || calls != 0 || closes != 1 {
		t.Fatalf("starts=%d calls=%d closes=%d", starts, calls, closes)
	}
	if len(scan.Findings) != 1 || scan.Findings[0].DynamicStatus != model.Skipped ||
		scan.Findings[0].DynamicReason == nil || *scan.Findings[0].DynamicReason != model.NoWorkspaceClaim {
		t.Fatalf("finding = %+v", scan.Findings)
	}
}
