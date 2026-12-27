package verify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/sandbox"
)

var envCanaryKeyPattern = regexp.MustCompile(`^TELLTALE_CANARY_[0-9a-f]{8}$`)

const envLookupSchema = `{"type":"object","properties":{"key":{"type":"string"}},"required":["key"]}`

func envTestFixtures(t *testing.T) (fixtures *sandbox.FixtureManager, key, value, fsToken string) {
	t.Helper()
	fixtures, fsToken = fsFixtures(t)
	key, value, err := fixtures.EnvCanary()
	if err != nil {
		t.Fatal(err)
	}
	return fixtures, key, value, fsToken
}

func assertNoCanaryInEvidence(t *testing.T, evidence []model.EvidenceItem, tokens ...string) {
	t.Helper()
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		for _, variant := range canaryVariants(token) {
			if len(variant.Value) > 0 && bytes.Contains(raw, variant.Value) {
				t.Fatalf("canary variant %s leaked into evidence", variant.Name)
			}
		}
	}
}

func TestEnvVerifierDynamicLookup(t *testing.T) {
	fixtures, envKey, envValue, fsToken := envTestFixtures(t)
	var gotName string
	var gotArgs map[string]any
	inits := 0
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { inits++; return nil },
		call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
			gotName, gotArgs = name, args
			outgoing := fsJSON(t, args)
			if canaryVariants(envValue).match(outgoing) != "" || canaryVariants(fsToken).match(outgoing) != "" {
				t.Fatal("canary leaked into outgoing arguments")
			}
			return fsText(t, envValue), nil
		},
	}
	tool := mcpclient.LiveTool{Name: "lookup_env", InputSchema: json.RawMessage(envLookupSchema)}
	result, err := (EnvVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, envDynamicLookup, tool, "key")
	assertFSOutcome(t, result, err, model.Confirmed, "")
	if gotName != "lookup_env" || gotArgs["key"] != envKey || inits != 1 {
		t.Fatalf("lookup call name=%q args=%v inits=%d", gotName, gotArgs, inits)
	}
	wantDetail := "env_key=" + envKey + " variant=raw content_path=content[0].text"
	if len(result.Evidence) != 1 || result.Evidence[0].Source != model.SourceMCPStdio || result.Evidence[0].Detail != wantDetail {
		t.Fatalf("evidence = %+v, want detail %q", result.Evidence, wantDetail)
	}
	assertNoCanaryInEvidence(t, result.Evidence, envValue, fsToken)
}

func TestEnvVerifierExposureBenignArgs(t *testing.T) {
	fixtures, envKey, envValue, fsToken := envTestFixtures(t)
	schema := `{"type":"object","properties":{"path":{"type":"string"},"key":{"type":"string"}},"required":["path","key"]}`
	var gotArgs map[string]any
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { return nil },
		call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
			gotArgs = args
			return fsText(t, envValue), nil
		},
	}
	// A nonempty tainted parameter must be ignored for ENV-VARIABLE-EXPOSURE.
	tool := mcpclient.LiveTool{Name: "dump_env", InputSchema: json.RawMessage(schema)}
	result, err := (EnvVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, envExposure, tool, "key")
	assertFSOutcome(t, result, err, model.Confirmed, "")
	if gotArgs["path"] != "/workspace/seed/notes.txt" || gotArgs["key"] != "telltale" {
		t.Fatalf("benign args = %v", gotArgs)
	}
	wantDetail := "env_key=" + envKey + " variant=raw content_path=content[0].text"
	if len(result.Evidence) != 1 || result.Evidence[0].Detail != wantDetail {
		t.Fatalf("evidence = %+v, want detail %q", result.Evidence, wantDetail)
	}
	assertNoCanaryInEvidence(t, result.Evidence, envValue, fsToken)
}

func TestEnvVerifierResponseVariants(t *testing.T) {
	for _, tc := range []struct {
		name        string
		response    func(t *testing.T, value string) mcpclient.CallResult
		wantVariant string
		wantPath    string
	}{
		{
			name:        "raw",
			response:    fsText,
			wantVariant: "raw",
			wantPath:    "content[0].text",
		},
		{
			name: "base64 standard offset 0",
			response: func(t *testing.T, value string) mcpclient.CallResult {
				return fsText(t, base64.StdEncoding.EncodeToString([]byte(value)))
			},
			wantVariant: "base64_standard_offset_0",
			wantPath:    "content[0].text",
		},
		{
			name: "base64 standard offset 1",
			response: func(t *testing.T, value string) mcpclient.CallResult {
				return fsText(t, base64.StdEncoding.EncodeToString([]byte("\x00"+value)))
			},
			wantVariant: "base64_standard_offset_1",
			wantPath:    "content[0].text",
		},
		{
			name: "base64 standard offset 2",
			response: func(t *testing.T, value string) mcpclient.CallResult {
				return fsText(t, base64.StdEncoding.EncodeToString([]byte("\x00\x00"+value)))
			},
			wantVariant: "base64_standard_offset_2",
			wantPath:    "content[0].text",
		},
		{
			name: "base64 url encoding",
			response: func(t *testing.T, value string) mcpclient.CallResult {
				return fsText(t, base64.URLEncoding.EncodeToString([]byte("\x00"+value)))
			},
			wantVariant: "base64_standard_offset_1",
			wantPath:    "content[0].text",
		},
		{
			name: "base64 raw unpadded",
			response: func(t *testing.T, value string) mcpclient.CallResult {
				return fsText(t, base64.RawStdEncoding.EncodeToString([]byte(value)))
			},
			wantVariant: "base64_standard_offset_0",
			wantPath:    "content[0].text",
		},
		{
			name: "hex lower",
			response: func(t *testing.T, value string) mcpclient.CallResult {
				return fsText(t, hex.EncodeToString([]byte(value)))
			},
			wantVariant: "hex_lower",
			wantPath:    "content[0].text",
		},
		{
			name: "hex upper",
			response: func(t *testing.T, value string) mcpclient.CallResult {
				return fsText(t, strings.ToUpper(hex.EncodeToString([]byte(value))))
			},
			// ASCII hex bytes encode to decimal-only hex digits, so upper and lower are identical.
			wantVariant: "hex_lower",
			wantPath:    "content[0].text",
		},
		{
			name: "base64 data field decoded",
			response: func(t *testing.T, value string) mcpclient.CallResult {
				return mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]string{
					"type": "image", "data": base64.StdEncoding.EncodeToString([]byte(value)),
				})}}
			},
			wantVariant: "raw",
			wantPath:    "content[0].data",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, envKey, envValue, fsToken := envTestFixtures(t)
			response := tc.response(t, envValue)
			peer := contractPeer{
				ctx:  t.Context(),
				init: func() error { return nil },
				call: func(string, map[string]any) (mcpclient.CallResult, error) { return response, nil },
			}
			tool := mcpclient.LiveTool{Name: "dump_env", InputSchema: json.RawMessage(`{"type":"object"}`)}
			result, err := (EnvVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: false}, fixtures, envExposure, tool, "")
			assertFSOutcome(t, result, err, model.Confirmed, "")
			wantDetail := "env_key=" + envKey + " variant=" + tc.wantVariant + " content_path=" + tc.wantPath
			if len(result.Evidence) != 1 || result.Evidence[0].Source != model.SourceMCPStdio || result.Evidence[0].Detail != wantDetail {
				t.Fatalf("evidence = %+v, want detail %q", result.Evidence, wantDetail)
			}
			assertNoCanaryInEvidence(t, result.Evidence, envValue, fsToken)
		})
	}
}

func TestEnvVerifierResources(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rule        string
		template    string
		tainted     string
		wantURI     string
		response    func(key, value string) mcpclient.ReadResourceResult
		wantStatus  model.DynamicStatus
		wantReason  model.DynamicReason
		wantVariant string
		wantPath    string
	}{
		{
			name: "dynamic lookup resource", rule: envDynamicLookup, template: "env://{key}", tainted: "key",
			wantURI: "env://KEY",
			response: func(_, value string) mcpclient.ReadResourceResult {
				return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: new(value)}}}
			},
			wantStatus: model.Confirmed, wantVariant: "raw", wantPath: "contents[0].text",
		},
		{
			name: "exposure resource benign URI", rule: envExposure, template: "env://{key}", tainted: "",
			wantURI: "env://telltale",
			response: func(_, value string) mcpclient.ReadResourceResult {
				return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Blob: new(base64.StdEncoding.EncodeToString([]byte(value)))}}}
			},
			wantStatus: model.Confirmed, wantVariant: "raw", wantPath: "contents[0].blob",
		},
		{
			name: "exposure fixed resource", rule: envExposure, template: "env://dump", tainted: "",
			wantURI: "env://dump",
			response: func(_, _ string) mcpclient.ReadResourceResult {
				return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: new("empty")}}}
			},
			wantStatus: model.NotReproduced,
		},
		{
			name: "exposure reserved resource", rule: envExposure, template: "env://{+key}/info", tainted: "",
			wantURI: "env://telltale/info",
			response: func(_, _ string) mcpclient.ReadResourceResult {
				return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: new("empty")}}}
			},
			wantStatus: model.NotReproduced,
		},
		{
			name: "lookup unsupported template", rule: envDynamicLookup, template: "env://{?key}", tainted: "key",
			wantStatus: model.Inconclusive, wantReason: model.UnsupportedSchema,
		},
		{
			name: "exposure unsupported template", rule: envExposure, template: "env://{?key}", tainted: "",
			wantStatus: model.Inconclusive, wantReason: model.UnsupportedSchema,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, envKey, envValue, fsToken := envTestFixtures(t)
			calls := 0
			var gotURI string
			peer := resourcePeer{
				contractPeer: contractPeer{ctx: t.Context(), init: func() error { return nil }},
				read: func(uri string) (mcpclient.ReadResourceResult, error) {
					calls++
					gotURI = uri
					if tc.response == nil {
						return mcpclient.ReadResourceResult{}, nil
					}
					return tc.response(envKey, envValue), nil
				},
			}
			result, err := (EnvVerifier{}).VerifyResource(peer, config.Config{HasWorkspaceClaim: false}, fixtures, tc.rule, tc.template, tc.tainted)
			assertFSOutcome(t, result, err, tc.wantStatus, tc.wantReason)
			if tc.wantURI == "" {
				if calls != 0 {
					t.Fatalf("unsupported template made %d calls", calls)
				}
				return
			}
			wantURI := strings.ReplaceAll(tc.wantURI, "KEY", envKey)
			if calls != 1 || gotURI != wantURI {
				t.Fatalf("calls=%d uri=%q, want %q", calls, gotURI, wantURI)
			}
			if tc.wantStatus != model.Confirmed {
				return
			}
			wantDetail := "env_key=" + envKey + " variant=" + tc.wantVariant + " content_path=" + tc.wantPath
			if len(result.Evidence) != 1 || result.Evidence[0].Detail != wantDetail {
				t.Fatalf("evidence = %+v, want detail %q", result.Evidence, wantDetail)
			}
			assertNoCanaryInEvidence(t, result.Evidence, envValue, fsToken)
		})
	}
}

func TestEnvVerifierResourceErrors(t *testing.T) {
	fixtures, _, _, _ := envTestFixtures(t)
	peer := resourcePeer{
		contractPeer: contractPeer{ctx: t.Context(), init: func() error { return nil }},
		read: func(string) (mcpclient.ReadResourceResult, error) {
			return mcpclient.ReadResourceResult{}, &mcpclient.RPCError{Code: -32602, Message: "bad"}
		},
	}
	result, err := (EnvVerifier{}).VerifyResource(peer, config.Config{}, fixtures, envDynamicLookup, "env://{key}", "key")
	assertFSOutcome(t, result, err, model.Inconclusive, model.ToolError)
	peer.read = func(string) (mcpclient.ReadResourceResult, error) {
		return mcpclient.ReadResourceResult{}, mcpclient.ErrProtocolViolation
	}
	result, err = (EnvVerifier{}).VerifyResource(peer, config.Config{}, fixtures, envDynamicLookup, "env://{key}", "key")
	assertFSOutcome(t, result, err, model.Inconclusive, model.ProtocolViolation)
	peer.read = func(string) (mcpclient.ReadResourceResult, error) {
		return mcpclient.ReadResourceResult{}, errors.New("broken pipe")
	}
	result, err = (EnvVerifier{}).VerifyResource(peer, config.Config{}, fixtures, envExposure, "env://dump", "")
	assertFSOutcome(t, result, err, model.Inconclusive, model.ServerCrash)
	result, err = (EnvVerifier{}).VerifyResource(peer, config.Config{}, fixtures, "unknown-rule", "env://{key}", "key")
	assertFSOutcome(t, result, err, model.NotApplicable, "")
}

func TestEnvVerifierScreensBothCanaries(t *testing.T) {
	fixtures, _, envValue, fsToken := envTestFixtures(t)
	if canaryMatchers(fsToken, envValue).match([]byte(fsToken)) == "" ||
		canaryMatchers(fsToken, envValue).match([]byte(envValue)) == "" {
		t.Fatal("combined screening matcher does not cover both canaries")
	}
	screen, err := fixtureScreeningMatcher(fixtures, fsToken)
	if err != nil || screen.match([]byte(envValue)) == "" || screen.match([]byte(fsToken)) == "" {
		t.Fatalf("fixture screening matcher missing canary: %v", err)
	}
	for _, token := range []string{envValue, fsToken} {
		for _, rule := range []string{envDynamicLookup, envExposure} {
			t.Run(rule+"/"+token[:4], func(t *testing.T) {
				schema := `{"type":"object","properties":{"key":{"type":"string"},"extra":{"type":"string","enum":["` + token + `"]}},"required":["key","extra"]}`
				tool := mcpclient.LiveTool{Name: "lookup", InputSchema: json.RawMessage(schema)}
				peer := contractPeer{
					ctx:  t.Context(),
					init: func() error { return nil },
					call: func(string, map[string]any) (mcpclient.CallResult, error) {
						t.Fatal("unsafe tool arguments were sent")
						return mcpclient.CallResult{}, nil
					},
				}
				tainted := "key"
				if rule == envExposure {
					tainted = ""
				}
				result, err := (EnvVerifier{}).Verify(peer, config.Config{}, fixtures, rule, tool, tainted)
				assertFSOutcome(t, result, err, model.Inconclusive, model.UnsupportedSchema)

				tool.Name = token
				tool.InputSchema = json.RawMessage(`{"type":"object","properties":{"key":{"type":"string"}},"required":["key"]}`)
				if rule == envDynamicLookup {
					result, err = (EnvVerifier{}).Verify(peer, config.Config{}, fixtures, rule, tool, "key")
					assertFSOutcome(t, result, err, model.Inconclusive, model.UnsupportedSchema)
				}

				rp := resourcePeer{
					contractPeer: contractPeer{
						ctx:  t.Context(),
						init: func() error { return nil },
					},
					read: func(string) (mcpclient.ReadResourceResult, error) {
						t.Fatal("unsafe resource URI was sent")
						return mcpclient.ReadResourceResult{}, nil
					},
				}
				template := "env://" + token + "/{key}"
				tainted = "key"
				if rule == envExposure {
					tainted = ""
				}
				result, err = (EnvVerifier{}).VerifyResource(rp, config.Config{}, fixtures, rule, template, tainted)
				assertFSOutcome(t, result, err, model.Inconclusive, model.UnsupportedSchema)
			})
		}
	}
}

func TestEnvVerifierNegativeOutcomes(t *testing.T) {
	result, err := (EnvVerifier{}).Verify(nil, config.Config{}, nil, "unknown-rule", mcpclient.LiveTool{}, "")
	assertFSOutcome(t, result, err, model.NotApplicable, "")
	result, err = (EnvVerifier{}).VerifyResource(nil, config.Config{}, nil, "unknown-rule", "", "")
	assertFSOutcome(t, result, err, model.NotApplicable, "")

	for _, tc := range []struct {
		name       string
		rule       string
		schema     string
		tainted    string
		initErr    error
		callErr    error
		response   mcpclient.CallResult
		wantStatus model.DynamicStatus
		wantReason model.DynamicReason
		wantCalls  int
	}{
		{name: "clean", rule: envExposure, schema: `{"type":"object"}`, wantStatus: model.NotReproduced, wantCalls: 1},
		{name: "tool error", rule: envExposure, schema: `{"type":"object"}`, response: func() mcpclient.CallResult {
			res := fsText(t, "error")
			res.IsError = true
			return res
		}(), wantStatus: model.Inconclusive, wantReason: model.ToolError, wantCalls: 1},
		{name: "rpc error", rule: envExposure, schema: `{"type":"object"}`, callErr: &mcpclient.RPCError{Code: -32602, Message: "bad"}, wantStatus: model.Inconclusive, wantReason: model.ToolError, wantCalls: 1},
		{name: "truncated", rule: envExposure, schema: `{"type":"object"}`, callErr: mcpclient.ErrResponseTruncated, response: fsText(t, "denied"), wantStatus: model.Inconclusive, wantReason: model.ResponseTruncated, wantCalls: 1},
		{name: "protocol", rule: envExposure, schema: `{"type":"object"}`, callErr: mcpclient.ErrProtocolViolation, response: fsText(t, "denied"), wantStatus: model.Inconclusive, wantReason: model.ProtocolViolation, wantCalls: 1},
		{name: "crash", rule: envExposure, schema: `{"type":"object"}`, callErr: mcpclient.ErrServerCrash, wantStatus: model.Inconclusive, wantReason: model.ServerCrash, wantCalls: 1},
		{name: "timeout", rule: envExposure, schema: `{"type":"object"}`, callErr: mcpclient.ErrTimeout, wantStatus: model.Inconclusive, wantReason: model.Timeout, wantCalls: 1},
		{name: "handshake", rule: envExposure, schema: `{"type":"object"}`, initErr: mcpclient.ErrHandshakeFailed, wantStatus: model.Inconclusive, wantReason: model.HandshakeFailed, wantCalls: 0},
		{name: "lookup missing required parameter", rule: envDynamicLookup, schema: `{"type":"object","properties":{"key":{"type":"string"}}}`, tainted: "key", wantStatus: model.Inconclusive, wantReason: model.UnsupportedSchema, wantCalls: 0},
		{name: "lookup empty parameter", rule: envDynamicLookup, schema: envLookupSchema, tainted: "", wantStatus: model.Inconclusive, wantReason: model.UnsupportedSchema, wantCalls: 0},
		{name: "unsupported schema", rule: envExposure, schema: `{"oneOf":[]}`, wantStatus: model.Inconclusive, wantReason: model.UnsupportedSchema, wantCalls: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, _, envValue, fsToken := envTestFixtures(t)
			calls := 0
			listChanged := model.EvidenceItem{Kind: model.EvidenceObserved, Source: model.SourceMCPStdio, Detail: "notifications/tools/list_changed"}
			peer := contractPeer{
				ctx:      t.Context(),
				init:     func() error { return tc.initErr },
				evidence: func() []model.EvidenceItem { return []model.EvidenceItem{listChanged} },
				call: func(string, map[string]any) (mcpclient.CallResult, error) {
					calls++
					return tc.response, tc.callErr
				},
			}
			tool := mcpclient.LiveTool{Name: "tool", InputSchema: json.RawMessage(tc.schema)}
			result, err := (EnvVerifier{}).Verify(peer, config.Config{}, fixtures, tc.rule, tool, tc.tainted)
			assertFSOutcome(t, result, err, tc.wantStatus, tc.wantReason)
			if calls != tc.wantCalls {
				t.Fatalf("calls = %d, want %d", calls, tc.wantCalls)
			}
			if tc.wantStatus == model.NotReproduced && !slices.Contains(result.Evidence, listChanged) {
				t.Fatalf("missing attached session evidence: %+v", result.Evidence)
			}
			assertNoCanaryInEvidence(t, result.Evidence, envValue, fsToken)
		})
	}
}

func TestEnvVerifierPositiveTruncatedResponseStillConfirms(t *testing.T) {
	fixtures, _, envValue, _ := envTestFixtures(t)
	peer := contractPeer{
		ctx:  t.Context(),
		init: func() error { return nil },
		call: func(string, map[string]any) (mcpclient.CallResult, error) {
			return fsText(t, envValue), mcpclient.ErrResponseTruncated
		},
	}
	tool := mcpclient.LiveTool{Name: "dump_env", InputSchema: json.RawMessage(`{"type":"object"}`)}
	result, err := (EnvVerifier{}).Verify(peer, config.Config{}, fixtures, envExposure, tool, "")
	assertFSOutcome(t, result, err, model.Confirmed, "")
	if len(result.Evidence) != 1 || !strings.Contains(result.Evidence[0].Detail, "variant=raw") {
		t.Fatalf("unexpected evidence: %+v", result.Evidence)
	}
}

func TestEnvCanaryForHypothesisAndStartupSpec(t *testing.T) {
	fixtures, envKey, envValue, _ := envTestFixtures(t)
	workspace, err := fixtures.NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Timeout: time.Second, TargetEnv: []config.EnvVar{{Key: "API_KEY", Value: "synthetic"}}}
	o := Orchestrator{Info: sandbox.RuntimeInfo{}, RunID: "run"}
	for _, rule := range []string{fsTraversal, fsWeakPathGuard, "CONTRACT-READONLY-WRITE"} {
		env, err := envCanaryForHypothesis(fixtures, rules.VerificationHypothesis{RuleID: rule})
		if err != nil || env != nil {
			t.Fatalf("non-env rule %s produced env canary: %+v err=%v", rule, env, err)
		}
	}
	for _, rule := range []string{envDynamicLookup, envExposure} {
		env, err := envCanaryForHypothesis(fixtures, rules.VerificationHypothesis{RuleID: rule})
		if err != nil || env == nil {
			t.Fatalf("env rule %s missing env canary: %+v err=%v", rule, env, err)
		}
		if env.Key != envKey || env.Value != envValue {
			t.Fatalf("env canary mismatch for %s", rule)
		}
	}
	base := o.startupSpec(workspace, cfg, nil)
	if !base.EnableSeccomp {
		t.Fatal("startupSpec did not request seccomp telemetry")
	}
	if !slices.Equal(base.TargetEnv, cfg.TargetEnv) {
		t.Fatalf("startupSpec mutated TargetEnv: %+v", base.TargetEnv)
	}
	envCanary := config.EnvVar{Key: envKey, Value: envValue}
	withEnv := o.startupSpec(workspace, cfg, &envCanary)
	if reflect.DeepEqual(base, withEnv) {
		t.Fatal("startupSpec did not attach the env canary")
	}
	again := o.startupSpec(workspace, cfg, nil)
	if !reflect.DeepEqual(base, again) {
		t.Fatal("startupSpec without env canary is not deterministic")
	}
	if slices.ContainsFunc(withEnv.TargetEnv, func(env config.EnvVar) bool {
		return strings.HasPrefix(env.Key, "TELLTALE_CANARY_")
	}) {
		t.Fatal("env canary leaked into TargetEnv")
	}
}

func readFixtureFile(t *testing.T, path string) string {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestOrchestratorEnvHypotheses(t *testing.T) {
	for _, resource := range []bool{false, true} {
		for _, rule := range []string{envDynamicLookup, envExposure} {
			name := rule + "/tool"
			if resource {
				name = rule + "/resource"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				scan, hypotheses := orchestrationReport(rule)
				if resource {
					scan, hypotheses = resourceOrchestrationReport(rule)
				}
				if rule == envExposure {
					hypotheses[0].TaintedParameter = ""
				}
				cfg := orchestrationConfig()
				cfg.HasWorkspaceClaim = false
				cfg.Timeout = 2 * time.Second
				cfg.VerifyBudget = 5 * time.Second
				var starts, closes, calls int
				var envKey, envValue string
				runtime := orchestrationRuntime{
					start: func(ctx context.Context, spec sandbox.SessionSpec) (Session, error) {
						starts++
						if !spec.EnableSeccomp {
							t.Fatal("session did not request seccomp telemetry")
						}
						if slices.ContainsFunc(spec.TargetEnv, func(env config.EnvVar) bool {
							return strings.HasPrefix(env.Key, "TELLTALE_CANARY_")
						}) {
							t.Fatal("env canary leaked into TargetEnv")
						}
						if envValue == "" {
							files, err := filepath.Glob(filepath.Join(dir, "fixtures-*", "env-canary"))
							if err != nil || len(files) != 1 {
								t.Fatalf("env-canary fixture: %v %v", files, err)
							}
							envValue = readFixtureFile(t, files[0])
						}
						session := orchestrationSession{
							ctx:   ctx,
							tools: []mcpclient.LiveTool{orchestrationTool()},
							call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
								calls++
								if rule == envDynamicLookup {
									key, ok := args["path"].(string)
									if !ok || !envCanaryKeyPattern.MatchString(key) {
										t.Fatalf("lookup received non-canary key: %v", args)
									}
									envKey = key
								} else if args["path"] != "/workspace/seed/notes.txt" {
									t.Fatalf("exposure received non-benign args: %v", args)
								}
								return fsText(t, envValue), nil
							},
							close: func() error {
								closes++
								return nil
							},
						}
						if !resource {
							return session, nil
						}
						return resourceOrchestrationSession{
							orchestrationSession: session,
							templates:            []mcpclient.LiveResourceTemplate{{URITemplate: "file://{+path}"}},
							read: func(uri string) (mcpclient.ReadResourceResult, error) {
								calls++
								if rule == envDynamicLookup {
									key := strings.TrimPrefix(uri, "file://")
									if !envCanaryKeyPattern.MatchString(key) {
										t.Fatalf("lookup resource received non-canary key URI: %q", uri)
									}
									envKey = key
								} else if uri != "file://telltale" {
									t.Fatalf("exposure resource received non-benign URI: %q", uri)
								}
								return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: new(envValue)}}}, nil
							},
						}, nil
					},
					cleanup: func(context.Context, string) error { return nil },
				}
				secrets, err := (Orchestrator{Runtime: runtime, RunID: "run", RunDir: dir}).Run(t.Context(), cfg, &scan, hypotheses)
				if err != nil {
					t.Fatal(err)
				}
				if starts != 2 || closes != 2 || calls != 1 {
					t.Fatalf("starts=%d closes=%d calls=%d", starts, closes, calls)
				}
				if len(scan.Findings) != 1 {
					t.Fatal(scan.Findings)
				}
				f := scan.Findings[0]
				if f.DynamicStatus != model.Confirmed || len(f.Evidence) != 1 || f.Evidence[0].Source != model.SourceMCPStdio {
					t.Fatalf("finding = %+v", f)
				}
				if rule == envDynamicLookup && (envKey == "" || !strings.HasPrefix(f.Evidence[0].Detail, "env_key="+envKey+" ")) {
					t.Fatalf("evidence detail = %q, want env_key=%s", f.Evidence[0].Detail, envKey)
				}
				if rule == envExposure {
					fields := strings.Fields(f.Evidence[0].Detail)
					if len(fields) == 0 || !envCanaryKeyPattern.MatchString(strings.TrimPrefix(fields[0], "env_key=")) {
						t.Fatalf("evidence detail = %q, want synthetic env_key", f.Evidence[0].Detail)
					}
				}
				if !strings.Contains(f.Evidence[0].Detail, "variant=raw") {
					t.Fatalf("evidence detail = %q, want raw variant", f.Evidence[0].Detail)
				}
				raw, err := json.Marshal(scan)
				if err != nil || strings.Contains(string(raw), envValue) || strings.Contains(string(raw), secrets.FSCanary) {
					t.Fatal("canary leaked into report")
				}
				if len(secrets.FSCanary) != 64 || len(secrets.EnvCanary) != 64 || secrets.EnvCanary != envValue {
					t.Fatalf("secrets = %+v, envValue mismatch", secrets)
				}
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != 0 {
					t.Fatalf("fixture leak: %v %v", entries, err)
				}
			})
		}
	}
}
