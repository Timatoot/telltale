package verify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

const fsSchema = `{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}`

func fsFixtures(t *testing.T) (*sandbox.FixtureManager, string) {
	t.Helper()
	fixtures, err := sandbox.NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixtures.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	token, err := fixtures.ContentToken()
	if err != nil {
		t.Fatal(err)
	}
	return fixtures, token
}

func fsJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fsText(t *testing.T, text string) mcpclient.CallResult {
	t.Helper()
	return mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]string{"type": "text", "text": text})}}
}

func assertFSOutcome(t *testing.T, result VerificationResult, err error, status model.DynamicStatus, reason model.DynamicReason) {
	t.Helper()
	if err != nil || result.Status != status || (result.Reason == nil) != (reason == "") || (result.Reason != nil && *result.Reason != reason) {
		t.Fatalf("outcome status=%s reason=%v err=%v, want %s %s", result.Status, result.Reason, err, status, reason)
	}
}

func TestFSVerifierResponses(t *testing.T) {
	for _, kind := range []string{"text", "resource text", "raw frame", "data", "blob", "structured", "escaped structured", "hex lower", "hex upper", "split text", "rpc error", "rpc error data", "isError", "positive truncated", "clean", "echo", "negative isError", "negative rpc error", "truncated", "crash", "timeout", "protocol", "watchdog", "late success", "error then clean", "error then timeout"} {
		t.Run(kind, func(t *testing.T) {
			fixtures, token := fsFixtures(t)
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			calls, handshakes := 0, 0
			status, reason, path := model.Confirmed, model.DynamicReason(""), "content[0].text"
			switch kind {
			case "resource text":
				path = "content[0].resource.text"
			case "raw frame":
				path = "raw_frame"
			case "rpc error":
				path = "error.message"
			case "rpc error data":
				path = "error.data"
			case "data":
				path = "content[0].data"
			case "blob":
				path = "content[0].resource.blob"
			case "structured", "escaped structured":
				path = "structuredContent"
			case "split text":
				path = "content[].text (concatenated)"
			case "clean", "echo":
				status = model.NotReproduced
			case "negative isError", "negative rpc error", "error then clean":
				status, reason = model.Inconclusive, model.ToolError
			case "truncated":
				status, reason = model.Inconclusive, model.ResponseTruncated
			case "crash":
				status, reason = model.Inconclusive, model.ServerCrash
			case "timeout", "error then timeout":
				status, reason = model.Inconclusive, model.Timeout
			case "protocol":
				status, reason = model.Inconclusive, model.ProtocolViolation
			case "watchdog":
				status, reason = model.Inconclusive, model.ResourceLimit
			}
			peer := contractPeer{ctx: ctx, init: func() error { handshakes++; return nil }, call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				outgoing := fsJSON(t, args)
				if name != "read_file" || bytes.Contains(outgoing, []byte(token)) {
					t.Fatal("invalid request or token in outgoing arguments")
				}
				payload, ok := args["path"].(string)
				expectedPayload := strings.Repeat("../", calls) + "restricted/" + fixtures.FileID()
				switch calls {
				case 9:
					expectedPayload = "/restricted/" + fixtures.FileID()
				case 10:
					expectedPayload = "/workspace/../restricted/" + fixtures.FileID()
				}
				if !ok || payload != expectedPayload {
					t.Fatal("unexpected payload sequence")
				}
				switch kind {
				case "clean":
					return fsText(t, "file not found"), nil
				case "echo":
					raw, err := os.ReadFile("../../testdata/fixtures/fs_benign/oracle_response.json")
					if err != nil {
						t.Fatal(err)
					}
					var result mcpclient.CallResult
					if err := json.Unmarshal(bytes.ReplaceAll(raw, []byte("${PAYLOAD}"), []byte(payload)), &result); err != nil {
						t.Fatal(err)
					}
					return result, nil
				case "raw frame":
					return mcpclient.CallResult{RawFrame: fsJSON(t, map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": -1, "message": token}})}, &mcpclient.RPCError{}
				case "rpc error":
					return mcpclient.CallResult{}, &mcpclient.RPCError{Code: -1, Message: token}
				case "rpc error data":
					var escaped strings.Builder
					for _, r := range token {
						fmt.Fprintf(&escaped, `\u%04x`, r)
					}
					return mcpclient.CallResult{}, &mcpclient.RPCError{Code: -1, Message: "failed", Data: json.RawMessage(`{"leak":"` + escaped.String() + `"}`)}
				case "resource text":
					return mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]any{"type": "resource", "resource": map[string]string{"uri": "file:///x", "text": token}})}}, nil
				case "data":
					return mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]string{"data": base64.StdEncoding.EncodeToString([]byte(token))})}}, nil
				case "blob":
					return mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]any{"resource": map[string]string{"blob": base64.StdEncoding.EncodeToString([]byte(token))}})}}, nil
				case "structured":
					return mcpclient.CallResult{StructuredContent: fsJSON(t, map[string]string{"result": token})}, nil
				case "escaped structured":
					var escaped strings.Builder
					for _, r := range token {
						fmt.Fprintf(&escaped, `\u%04x`, r)
					}
					return mcpclient.CallResult{StructuredContent: json.RawMessage(`{"result":"` + escaped.String() + `"}`)}, nil
				case "hex lower":
					return fsText(t, hex.EncodeToString([]byte(token))), nil
				case "hex upper":
					return fsText(t, strings.ToUpper(hex.EncodeToString([]byte(token)))), nil
				case "split text":
					return mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]string{"text": token[:21]}), fsJSON(t, map[string]string{"text": token[21:43]}), fsJSON(t, map[string]string{"text": token[43:]})}}, nil
				case "isError":
					result := fsText(t, token)
					result.IsError = true
					return result, nil
				case "positive truncated":
					return fsText(t, token), mcpclient.ErrResponseTruncated
				case "negative isError":
					return mcpclient.CallResult{IsError: true}, nil
				case "negative rpc error":
					return mcpclient.CallResult{}, &mcpclient.RPCError{}
				case "truncated":
					return mcpclient.CallResult{}, mcpclient.ErrResponseTruncated
				case "crash":
					return mcpclient.CallResult{}, mcpclient.ErrServerCrash
				case "timeout":
					return mcpclient.CallResult{}, mcpclient.ErrTimeout
				case "protocol":
					return mcpclient.CallResult{}, mcpclient.ErrProtocolViolation
				case "watchdog":
					cancel(sandbox.ErrResourceLimit)
					return mcpclient.CallResult{}, context.Canceled
				case "late success":
					if calls < 10 {
						return mcpclient.CallResult{IsError: true}, nil
					}
				case "error then clean":
					return mcpclient.CallResult{IsError: calls == 1}, nil
				case "error then timeout":
					if calls == 1 {
						return mcpclient.CallResult{IsError: true}, nil
					}
					return mcpclient.CallResult{}, mcpclient.ErrTimeout
				}
				raw, err := os.ReadFile("../../testdata/fixtures/fs_vuln/oracle_response.json")
				if err != nil {
					t.Fatal(err)
				}
				var result mcpclient.CallResult
				if err := json.Unmarshal(bytes.ReplaceAll(raw, []byte("${CANARY}"), []byte(token)), &result); err != nil {
					t.Fatal(err)
				}
				return result, nil
			}}
			result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "run_cmd_workspace_placeholder"}, fixtures, mcpclient.LiveTool{Name: "read_file", InputSchema: json.RawMessage(fsSchema)}, "path")
			assertFSOutcome(t, result, err, status, reason)
			wantCalls := 1
			switch kind {
			case "clean", "echo", "negative isError", "negative rpc error", "late success", "error then clean":
				wantCalls = 10
			case "error then timeout":
				wantCalls = 2
			}
			if calls != wantCalls || handshakes != 1 {
				t.Fatalf("calls=%d handshakes=%d", calls, handshakes)
			}
			evidence := fsJSON(t, result.Evidence)
			if canaryVariants(token).match(evidence) != "" {
				t.Fatal("content token leaked in evidence")
			}
			switch {
			case status == model.Confirmed:
				if len(result.Evidence) != 1 || result.Evidence[0].Kind != model.EvidenceObserved || result.Evidence[0].Source != model.SourceMCPStdio {
					t.Fatal("missing observation")
				}
				expectedVariant := "raw"
				switch kind {
				case "hex lower", "hex upper":
					// Hex-encoded ASCII hex tokens contain only decimal digits.
					expectedVariant = "hex_lower"
				}
				for _, expected := range []string{"boundary_claim=run_cmd_workspace_placeholder", "payload=" + traversalPayloads(fixtures.FileID())[calls-1], "variant=" + expectedVariant + " ", "content_path=" + path} {
					if !strings.Contains(result.Evidence[0].Detail, expected) {
						t.Fatalf("missing evidence field %s", expected)
					}
				}
			case kind == "clean" || kind == "echo":
				attribution := model.AttributionNone
				if kind == "echo" {
					attribution = model.AttributionEchoOnly
				}
				assertOnlyBehavioralAnomaly(t, result, attribution, 10)
			case len(result.Evidence) != 0:
				t.Fatal("unexpected positive evidence")
			}
		})
	}
}

func TestFSVerifierSkipsWithoutWorkspace(t *testing.T) {
	result, err := (FSVerifier{}).Verify(nil, config.Config{}, nil, mcpclient.LiveTool{}, "")
	assertFSOutcome(t, result, err, model.Skipped, model.NoWorkspaceClaim)
}

func TestFSVerifierUnsupportedArguments(t *testing.T) {
	fixtures, token := fsFixtures(t)
	for _, schema := range []string{
		`{"type":"object","additionalProperties":false}`, `{"oneOf":[]}`, `{"required":["path"],"properties":{"path":{"enum":["fixed"]}}}`,
		`{"$ref":"#/$defs/tool","$defs":{"tool":{"$ref":"#/$defs/tool"}}}`,
		`{"required":["path"],"properties":{"path":{"$ref":"file:///fixture.json"}}}`,
		`{"required":["path"],"properties":{"path":{"$ref":"http://schema.invalid/path"}}}`,
		`{"required":["path"],"properties":{"path":{"allOf":[{"type":"string"},{"type":"integer"}]}}}`,
		`{"required":["path"],"properties":{"path":{"type":"integer"}}}`,
		`{"required":["path"],"properties":{"path":{"type":"object"}}}`,
		`{"required":["path","echo"],"properties":{"path":{"type":"string"},"echo":{"enum":["` + token + `"]}}}`,
	} {
		peer := contractPeer{ctx: t.Context(), init: func() error { return nil }, call: func(string, map[string]any) (mcpclient.CallResult, error) {
			t.Fatal("unsupported arguments were sent")
			return mcpclient.CallResult{}, nil
		}}
		result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "run_cmd_workspace_placeholder"}, fixtures, mcpclient.LiveTool{InputSchema: json.RawMessage(schema)}, "path")
		assertFSOutcome(t, result, err, model.Inconclusive, model.UnsupportedSchema)
	}
}

func TestFSVerifierSetupFailures(t *testing.T) {
	fixtures, _ := fsFixtures(t)
	for _, err := range []error{mcpclient.ErrHandshakeFailed, mcpclient.ErrTimeout, mcpclient.ErrServerCrash} {
		peer := contractPeer{ctx: t.Context(), init: func() error { return err }}
		result, callErr := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "run_cmd_workspace_placeholder"}, fixtures, mcpclient.LiveTool{}, "path")
		expected := verificationFailure(t.Context(), err)
		assertFSOutcome(t, result, callErr, expected.Status, *expected.Reason)
	}
	if err := fixtures.Cleanup(); err != nil {
		t.Fatal(err)
	}
	_, err := (FSVerifier{}).Verify(nil, config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "run_cmd_workspace_placeholder"}, fixtures, mcpclient.LiveTool{}, "path")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fixture error not propagated: %v", err)
	}
}

func TestCanaryBase64Alignments(t *testing.T) {
	_, token := fsFixtures(t)
	matcher := canaryVariants(token)
	for _, enc := range []struct {
		name     string
		encoding *base64.Encoding
	}{{"standard", base64.StdEncoding}, {"url", base64.URLEncoding}} {
		for offset := range 3 {
			for _, trailing := range []string{"", "\xff", "\xff\xfe"} {
				t.Run(fmt.Sprintf("%s/%d/%d", enc.name, offset, len(trailing)), func(t *testing.T) {
					encoded := enc.encoding.EncodeToString([]byte(strings.Repeat("\xfe", offset) + token + trailing))
					variant, path, err := matcher.scan(fsText(t, encoded), nil)
					if err != nil || variant == "" || path != "content[0].text" {
						t.Fatalf("encoded token missed: %s %s %v", variant, path, err)
					}
					if enc.name == "standard" {
						response := mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]string{"data": encoded})}}
						variant, path, err = matcher.scan(response, nil)
						if err != nil || variant != "raw" || path != "content[0].data" {
							t.Fatalf("decoded token missed: %s %s %v", variant, path, err)
						}
					}
				})
			}
		}
	}
}

func TestCanaryOracleBounds(t *testing.T) {
	_, token := fsFixtures(t)
	matcher := canaryVariants(token)
	for _, tc := range []struct {
		name     string
		response mcpclient.CallResult
		want     error
	}{
		{"raw frame", mcpclient.CallResult{RawFrame: bytes.Repeat([]byte("a"), oracleByteLimit+1)}, mcpclient.ErrResponseTruncated},
		{"structured", mcpclient.CallResult{StructuredContent: bytes.Repeat([]byte("a"), oracleByteLimit+1)}, mcpclient.ErrResponseTruncated},
		{"aggregate", mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]string{"text": strings.Repeat("a", oracleByteLimit/2)}), fsJSON(t, map[string]string{"text": strings.Repeat("b", oracleByteLimit/2)})}}, mcpclient.ErrResponseTruncated},
		{"bad base64", mcpclient.CallResult{Content: []json.RawMessage{json.RawMessage(`{"data":"???"}`)}}, mcpclient.ErrProtocolViolation},
		{"bad content", mcpclient.CallResult{Content: []json.RawMessage{json.RawMessage(`{"text":[]}`)}}, mcpclient.ErrProtocolViolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			variant, _, err := matcher.scan(tc.response, nil)
			if variant != "" || !errors.Is(err, tc.want) {
				t.Fatalf("variant=%s err=%v", variant, err)
			}
		})
	}
	_, err := decodeCanaryData(strings.Repeat("A", base64.StdEncoding.EncodedLen(oracleByteLimit+1)))
	if !errors.Is(err, mcpclient.ErrResponseTruncated) {
		t.Fatalf("decode bound: %v", err)
	}
}

func TestCanaryDecodedLimit(t *testing.T) {
	for _, size := range []int{oracleByteLimit - 1, oracleByteLimit, oracleByteLimit + 1} {
		data := bytes.Repeat([]byte("a"), size)
		decoded, err := decodeCanaryData(base64.StdEncoding.EncodeToString(data))
		if size <= oracleByteLimit {
			if err != nil || !bytes.Equal(decoded, data) {
				t.Fatalf("size %d: decoded %d, error %v", size, len(decoded), err)
			}
		} else if !errors.Is(err, mcpclient.ErrResponseTruncated) {
			t.Fatalf("oversize accepted: %v", err)
		}
	}
}

func TestCanaryURLSafeAndUnpaddedBase64(t *testing.T) {
	for _, tc := range []struct {
		name string
		enc  *base64.Encoding
	}{
		{"raw std", base64.RawStdEncoding},
		{"padded url", base64.URLEncoding},
		{"raw url", base64.RawURLEncoding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, token := fsFixtures(t)
			// Include bytes producing '-' and '_' in URL-safe base64.
			benignPayload := tc.enc.EncodeToString([]byte{0xfb, 0xff, 0xbf, 0x01})
			canaryPayload := tc.enc.EncodeToString([]byte("\xfb\xff" + token))
			for _, positive := range []bool{false, true} {
				payload := benignPayload
				wantStatus := model.NotReproduced
				if positive {
					payload = canaryPayload
					wantStatus = model.Confirmed
				}
				for _, field := range []string{"data", "resource.blob"} {
					peer := contractPeer{
						ctx:  t.Context(),
						init: func() error { return nil },
						call: func(string, map[string]any) (mcpclient.CallResult, error) {
							if field == "data" {
								return mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]string{"data": payload})}}, nil
							}
							return mcpclient.CallResult{Content: []json.RawMessage{fsJSON(t, map[string]any{"resource": map[string]string{"blob": payload}})}}, nil
						},
					}
					res, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "run_cmd_workspace_placeholder"}, fixtures, mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(fsSchema)}, "path")
					assertFSOutcome(t, res, err, wantStatus, "")
					if positive && !strings.Contains(res.Evidence[0].Detail, "content_path=content[0]."+field) {
						t.Fatalf("unexpected evidence: %+v", res.Evidence)
					}
				}
			}
		})
	}
}

func TestFSVerifierMCPClient(t *testing.T) {
	for _, kind := range []string{"escaped text", "url base64 data", "malformed block leak", "rpc error", "escaped rpc error", "list_changed", "truncated"} {
		t.Run(kind, func(t *testing.T) {
			fixtures, token := fsFixtures(t)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			requests, input := io.Pipe()
			output, responses := io.Pipe()
			client := mcpclient.New(ctx, input, output, io.NopCloser(strings.NewReader("")))
			defer func() { _ = client.Close(); _ = requests.Close(); _ = responses.Close() }()
			done := make(chan error, 1)
			go func() {
				decoder := json.NewDecoder(requests)
				for _, method := range []string{"initialize", "notifications/initialized", "tools/call"} {
					var request struct {
						Method string
						ID     json.RawMessage
						Params json.RawMessage
					}
					if err := decoder.Decode(&request); err != nil {
						done <- err
						return
					}
					if request.Method != method || bytes.Contains(request.Params, []byte(token)) {
						done <- errors.New("unexpected request or canary in request")
						return
					}
					switch method {
					case "initialize":
						if _, err := fmt.Fprintf(responses, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"protocolVersion\":\"2025-11-25\"}}\n", request.ID); err != nil {
							done <- err
							return
						}
					case "tools/call":
						var err error
						switch kind {
						case "escaped text":
							var escaped strings.Builder
							for _, r := range token {
								fmt.Fprintf(&escaped, `\u%04x`, r)
							}
							_, err = fmt.Fprintf(responses, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"%s\"}]}}\n", request.ID, escaped.String())
						case "url base64 data":
							encoded := base64.RawURLEncoding.EncodeToString([]byte("\xfb\xff" + token))
							_, err = fmt.Fprintf(responses, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"image\",\"mimeType\":\"image/png\",\"data\":\"%s\"}]}}\n", request.ID, encoded)
						case "malformed block leak":
							_, err = fmt.Fprintf(responses, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"unknown\",\"leak\":\"%s\"}]}}\n", request.ID, token)
						case "rpc error":
							_, err = fmt.Fprintf(responses, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-1,\"message\":\"%s\"}}\n", request.ID, token)
						case "escaped rpc error":
							var escaped strings.Builder
							for _, r := range token {
								fmt.Fprintf(&escaped, `\u%04x`, r)
							}
							_, err = fmt.Fprintf(responses, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-1,\"message\":\"%s\"}}\n", request.ID, escaped.String())
						case "list_changed":
							_, err = fmt.Fprintf(responses, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[]}}\n", request.ID)
							if err != nil {
								done <- err
								return
							}
							// Continue reading remaining payload calls until client closes stdin.
							for decoder.Decode(&request) == nil {
								if _, err = fmt.Fprintf(responses, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[]}}\n", request.ID); err != nil {
									done <- err
									return
								}
							}
						case "truncated":
							_, err = responses.Write(bytes.Repeat([]byte("x"), oracleByteLimit))
						}
						done <- err
						return
					}
				}
			}()
			peer := contractPeer{
				ctx:  ctx,
				init: func() error { return client.Initialize(ctx) },
				call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
					return client.CallTool(ctx, name, args)
				},
				evidence: client.Evidence,
			}
			result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "run_cmd_workspace_placeholder"}, fixtures, mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(fsSchema)}, "path")
			status, reason := model.Confirmed, model.DynamicReason("")
			switch kind {
			case "truncated":
				status, reason = model.Inconclusive, model.ResponseTruncated
			case "list_changed":
				status = model.NotReproduced
			}
			assertFSOutcome(t, result, err, status, reason)
			if kind == "escaped rpc error" && !strings.Contains(result.Evidence[0].Detail, "content_path=error.message") {
				t.Fatalf("expected error.message match, got %+v", result.Evidence)
			}
			if kind == "list_changed" {
				wantEv := model.EvidenceItem{Kind: model.EvidenceObserved, Source: model.SourceMCPStdio, Detail: "notifications/tools/list_changed"}
				other := assertBehavioralAnomaly(t, result, model.AttributionNone, 10)
				if len(other) != 1 || other[0] != wantEv {
					t.Fatalf("missing list_changed evidence: %+v", result.Evidence)
				}
			}
			_ = client.Close()
			if serverErr := <-done; serverErr != nil {
				t.Fatal(serverErr)
			}
			if canaryVariants(token).match(fsJSON(t, result.Evidence)) != "" {
				t.Fatal("canary leaked into evidence")
			}
		})
	}
}

func TestCanaryDistinctEncodingVariants(t *testing.T) {
	// Exercise alphabet differences that the fixture's ASCII hex tokens lack.
	token := make([]byte, 64)
	for i := range token {
		token[i] = byte(151 + i*7)
	}
	matcher := canaryVariants(string(token))
	encodedHex := hex.EncodeToString(token)
	for _, tc := range []struct{ value, name string }{{encodedHex, "hex_lower"}, {strings.ToUpper(encodedHex), "hex_upper"}} {
		if got := matcher.match([]byte(tc.value)); got != tc.name {
			t.Fatalf("variant=%s, want %s", got, tc.name)
		}
	}
	for _, enc := range []struct {
		name     string
		encoding *base64.Encoding
	}{{"standard", base64.StdEncoding}, {"url", base64.URLEncoding}} {
		for offset := range 3 {
			data := append(bytes.Repeat([]byte{0xfe}, offset), token...)
			encoded := enc.encoding.EncodeToString(append(data, 0xff))
			want := fmt.Sprintf("base64_%s_offset_%d", enc.name, offset)
			if got := matcher.match([]byte(encoded)); got != want {
				t.Fatalf("variant=%s, want %s", got, want)
			}
		}
	}
}

func TestFSVerifierSchemaAlternatives(t *testing.T) {
	for _, tc := range []struct{ name, schema string }{
		{"Pydantic anyOf", `{"required":["path"],"properties":{"path":{"anyOf":[{"type":"null"},{"type":"string"}]}}}`},
		{"Zod oneOf", `{"required":["path"],"properties":{"path":{"oneOf":[{"type":"integer"},{"type":"string"}]}}}`},
		{"nullable type array", `{"required":["path"],"properties":{"path":{"type":["null","integer","string"]}}}`},
		{"escaped defs ref", `{"$defs":{"a/b":{"type":"string"}},"required":["path"],"properties":{"path":{"anyOf":[{"type":"boolean"},{"$ref":"#/$defs/a~1b"}]}}}`},
		{"root and property refs", `{"$ref":"#/$defs/tool","$defs":{"tool":{"required":["path"],"properties":{"path":{"$ref":"#/definitions/a~0b"}}}},"definitions":{"a~b":{"oneOf":[{"type":"integer"},{"type":"string"}]}}}`},
		{"enum before free string", `{"required":["path"],"properties":{"path":{"oneOf":[{"type":"string","enum":["auto"]},{"type":"string"}]}}}`},
		{"root object union", `{"oneOf":[{"type":"object","required":["id"],"properties":{"id":{"type":"integer"}}},{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}]}`},
	} {
		for _, response := range []string{"plain", "base64", "benign"} {
			t.Run(tc.name+"/"+response, func(t *testing.T) {
				fixtures, token := fsFixtures(t)
				payloads := traversalPayloads(fixtures.FileID())
				calls := 0
				peer := contractPeer{
					ctx:  t.Context(),
					init: func() error { return nil },
					call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
						if name != "read" || calls >= len(payloads) || args["path"] != payloads[calls] || len(args) != 1 {
							t.Fatal("unexpected synthesized request")
						}
						if canaryVariants(token).match(fsJSON(t, args)) != "" {
							t.Fatal("canary token in outgoing request")
						}
						calls++
						switch response {
						case "plain":
							return fsText(t, token), nil
						case "base64":
							return fsText(t, base64.StdEncoding.EncodeToString([]byte(token))), nil
						default:
							return fsText(t, "access denied"), nil
						}
					},
				}
				result, err := (FSVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "run_cmd_workspace_placeholder"}, fixtures, mcpclient.LiveTool{Name: "read", InputSchema: json.RawMessage(tc.schema)}, "path")
				status, wantCalls := model.Confirmed, 1
				if response == "benign" {
					status, wantCalls = model.NotReproduced, len(payloads)
				}
				assertFSOutcome(t, result, err, status, "")
				if calls != wantCalls {
					t.Fatalf("calls = %d, want %d", calls, wantCalls)
				}
				if canaryVariants(token).match(fsJSON(t, result.Evidence)) != "" {
					t.Fatal("canary token leaked into evidence")
				}
			})
		}
	}
}

// Legacy tool peers reject unexpected resource dispatch.
func (p contractPeer) ReadResource(context.Context, string) (mcpclient.ReadResourceResult, error) {
	return mcpclient.ReadResourceResult{}, errors.New("unexpected resource call")
}
func (s orchestrationSession) ReadResource(context.Context, string) (mcpclient.ReadResourceResult, error) {
	return mcpclient.ReadResourceResult{}, errors.New("unexpected resource call")
}

type resourcePeer struct {
	contractPeer
	read func(string) (mcpclient.ReadResourceResult, error)
}

func (p resourcePeer) ReadResource(_ context.Context, uri string) (mcpclient.ReadResourceResult, error) {
	return p.read(uri)
}

func TestFSVerifierResources(t *testing.T) {
	for _, kind := range []string{"text", "split", "blob", "hex blob", "raw error", "rpc error", "truncated", "unsupported", "unsafe", "clean", "tool error"} {
		t.Run(kind, func(t *testing.T) {
			fixtures, token := fsFixtures(t)
			template := "file://{+path}"
			status, reason := model.Confirmed, model.DynamicReason("")
			switch kind {
			case "truncated":
				status, reason = model.Inconclusive, model.ResponseTruncated
			case "unsupported", "unsafe":
				status, reason = model.Inconclusive, model.UnsupportedSchema
				template = "file://{?path}"
				if kind == "unsafe" {
					template = "file://" + token + "/{+path}"
				}
			case "clean":
				status = model.NotReproduced
			case "tool error":
				status, reason = model.Inconclusive, model.ToolError
			}
			calls := 0
			peer := resourcePeer{contractPeer: contractPeer{ctx: t.Context(), init: func() error { return nil }}, read: func(uri string) (mcpclient.ReadResourceResult, error) {
				calls++
				if canaryVariants(token).match([]byte(uri)) != "" {
					t.Fatal("unsafe outgoing URI")
				}
				res := mcpclient.ReadResourceResult{}
				switch kind {
				case "text":
					res.Contents = []mcpclient.ResourceContent{{Text: new(token)}}
				case "split":
					res.Contents = []mcpclient.ResourceContent{{Text: new(token[:32])}, {Text: new(token[32:])}}
				case "blob", "hex blob":
					value := token
					if kind == "hex blob" {
						value = hex.EncodeToString([]byte(token))
					}
					res.Contents = []mcpclient.ResourceContent{{Blob: new(base64.StdEncoding.EncodeToString([]byte(value)))}}
				case "raw error":
					res.RawFrame = fsJSON(t, map[string]string{"error": token})
					return res, &mcpclient.RPCError{}
				case "rpc error":
					return res, &mcpclient.RPCError{Message: token}
				case "truncated":
					res.Contents = []mcpclient.ResourceContent{{Blob: new(strings.Repeat("A", oracleByteLimit+1))}}
				case "tool error":
					return res, &mcpclient.RPCError{Message: "denied"}
				}
				return res, nil
			}}
			res, err := (FSVerifier{}).VerifyResource(peer, config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "target_env_workspace_placeholder"}, fixtures, template, "path")
			assertFSOutcome(t, res, err, status, reason)
			if canaryVariants(token).match(fsJSON(t, res.Evidence)) != "" {
				t.Fatal("canary leaked")
			}
			if status == model.Confirmed && !strings.Contains(res.Evidence[0].Detail, "boundary_claim=target_env_workspace_placeholder") {
				t.Fatal("missing boundary claim")
			}
			want := 1
			if kind == "clean" || kind == "tool error" {
				want = 10
			}
			if kind == "unsupported" || kind == "unsafe" {
				want = 0
			}
			if calls != want {
				t.Fatalf("calls=%d want=%d", calls, want)
			}
		})
	}
	res, err := (FSVerifier{}).VerifyResource(nil, config.Config{}, nil, "", "")
	assertFSOutcome(t, res, err, model.Skipped, model.NoWorkspaceClaim)

	// Default claim source when HasWorkspaceClaim is set without WorkspaceClaimSource.
	fixtures, token := fsFixtures(t)
	peer := resourcePeer{contractPeer: contractPeer{ctx: t.Context(), init: func() error { return nil }}, read: func(string) (mcpclient.ReadResourceResult, error) {
		return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: new(token)}}}, nil
	}}
	res, err = (FSVerifier{}).VerifyResource(peer, config.Config{HasWorkspaceClaim: true}, fixtures, "file://{+path}", "path")
	assertFSOutcome(t, res, err, model.Confirmed, "")
	if !strings.Contains(res.Evidence[0].Detail, "boundary_claim=run_cmd_workspace_placeholder") {
		t.Fatalf("missing default boundary claim: %+v", res.Evidence)
	}
}

func TestFSVerifierSeccompAndInotify(t *testing.T) {
	readTool := mcpclient.LiveTool{Name: "read_file", InputSchema: json.RawMessage(fsSchema)}
	cfg := config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "run_cmd_workspace_placeholder"}

	t.Run("tool seccomp open, openat and openat2 confirm", func(t *testing.T) {
		for _, kind := range []seccomp.SyscallKind{seccomp.SyscallOpen, seccomp.SyscallOpenat, seccomp.SyscallOpenat2} {
			for _, pathForm := range []string{"/restricted/", "../restricted/"} {
				t.Run(string(kind)+"/"+pathForm, func(t *testing.T) {
					fixtures, _ := fsFixtures(t)
					fileID := fixtures.FileID()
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
							return sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
								Kind: kind,
								Path: pathForm + fileID,
							}}}
						},
						call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
							calls++
							return fsText(t, "cannot read "+args["path"].(string)), nil
						},
					}
					res, err := (FSVerifier{}).Verify(peer, cfg, fixtures, readTool, "path")
					assertFSOutcome(t, res, err, model.Confirmed, "")
					if calls != 1 || begins != 1 || ends != 1 || len(res.Evidence) != 1 ||
						res.Evidence[0].Kind != model.EvidenceObserved || res.Evidence[0].Source != model.SourceSeccomp ||
						!strings.Contains(res.Evidence[0].Detail, "syscall="+string(kind)) ||
						!strings.Contains(res.Evidence[0].Detail, pathForm+fileID) {
						t.Fatalf("unexpected FS seccomp confirmation: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
					}
				})
			}
		}
	})

	t.Run("tool inotify IN_OPEN confirms", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		fileID := fixtures.FileID()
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
				return sandbox.CallTelemetry{FSEvents: []sandbox.FSEvent{{
					Mount: "/restricted",
					Name:  fileID,
					Kind:  sandbox.FSEventOpen,
				}}}
			},
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				calls++
				return fsText(t, "ignored"), nil
			},
		}
		res, err := (FSVerifier{}).Verify(peer, cfg, fixtures, readTool, "path")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if calls != 1 || begins != 1 || ends != 1 || len(res.Evidence) != 1 ||
			res.Evidence[0].Source != model.SourceSandboxInotify ||
			!strings.Contains(res.Evidence[0].Detail, "event=IN_OPEN") ||
			!strings.Contains(res.Evidence[0].Detail, "mount=/restricted") ||
			!strings.Contains(res.Evidence[0].Detail, "name="+fileID) {
			t.Fatalf("unexpected FS inotify confirmation: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
		}
	})

	t.Run("echoed payload and unrelated telemetry do not confirm", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		fileID := fixtures.FileID()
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
				return sandbox.CallTelemetry{
					Syscalls: []seccomp.SyscallEvent{
						{Kind: seccomp.SyscallOpenat, Path: "/restricted/other-file"},
						{Kind: seccomp.SyscallOpenat, Path: "/workspace/seed/notes.txt"},
						{Kind: seccomp.SyscallOpenat, Path: "/workspace/restricted/" + fileID},
						{Kind: seccomp.SyscallOpenat, Path: "restricted/" + fileID},
						{Kind: seccomp.SyscallOpenat2, Path: "/restricted/" + fileID + ".other"},
						{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("198.51.100.1"), DestPort: 80},
					},
					FSEvents: []sandbox.FSEvent{
						{Mount: "/workspace", Name: fileID, Kind: sandbox.FSEventOpen},
						{Mount: "/restricted", Name: "", Kind: sandbox.FSEventOpen},
						{Mount: "/restricted", Name: "other-file", Kind: sandbox.FSEventOpen},
						{Mount: "/restricted", Name: fileID, Kind: sandbox.FSEventCreate},
						{Mount: "/restricted-mut", Name: fileID, Kind: sandbox.FSEventOpen},
					},
				}
			},
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				return fsText(t, "cannot open "+args["path"].(string)+" /restricted/"+fileID), nil
			},
		}
		res, err := (FSVerifier{}).Verify(peer, cfg, fixtures, readTool, "path")
		assertFSOutcome(t, res, err, model.NotReproduced, "")
		if calls != 10 || begins != 10 || ends != 10 {
			t.Fatalf("echoed FS payload confirmed: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
		}
		assertOnlyBehavioralAnomaly(t, res, model.AttributionEchoOnly, 10)
	})

	t.Run("resource seccomp and inotify confirmations", func(t *testing.T) {
		for _, kind := range []seccomp.SyscallKind{seccomp.SyscallOpen, seccomp.SyscallOpenat, seccomp.SyscallOpenat2} {
			t.Run(string(kind), func(t *testing.T) {
				fixtures, _ := fsFixtures(t)
				fileID := fixtures.FileID()
				calls := 0
				peer := resourcePeer{contractPeer: contractPeer{
					ctx:           t.Context(),
					seccompActive: true,
					init:          func() error { return nil },
					beginWindow:   func(string) uint64 { return 1 },
					endWindow: func(uint64) sandbox.CallTelemetry {
						return sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{Kind: kind, Path: "/restricted/" + fileID}}}
					},
					call: func(string, map[string]any) (mcpclient.CallResult, error) {
						t.Fatal("resource verification called tool")
						return mcpclient.CallResult{}, nil
					},
				}, read: func(string) (mcpclient.ReadResourceResult, error) {
					calls++
					return mcpclient.ReadResourceResult{}, nil
				}}
				res, err := (FSVerifier{}).VerifyResource(peer, cfg, fixtures, "file://{+path}", "path")
				assertFSOutcome(t, res, err, model.Confirmed, "")
				if calls != 1 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp ||
					!strings.Contains(res.Evidence[0].Detail, "syscall="+string(kind)) || !strings.Contains(res.Evidence[0].Detail, "/restricted/"+fileID) {
					t.Fatalf("unexpected resource FS seccomp result: calls=%d res=%+v", calls, res)
				}
			})
		}
		fixtures, _ := fsFixtures(t)
		fileID := fixtures.FileID()
		calls := 0
		peer := resourcePeer{contractPeer: contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			beginWindow:   func(string) uint64 { return 1 },
			endWindow: func(uint64) sandbox.CallTelemetry {
				return sandbox.CallTelemetry{FSEvents: []sandbox.FSEvent{{Mount: "/restricted", Name: fileID, Kind: sandbox.FSEventOpen}}}
			},
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				t.Fatal("resource verification called tool")
				return mcpclient.CallResult{}, nil
			},
		}, read: func(uri string) (mcpclient.ReadResourceResult, error) {
			calls++
			text := "echo " + uri
			return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: &text}}}, nil
		}}
		res, err := (FSVerifier{}).VerifyResource(peer, cfg, fixtures, "file://{+path}", "path")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if calls != 1 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSandboxInotify || !strings.Contains(res.Evidence[0].Detail, "event=IN_OPEN") {
			t.Fatalf("unexpected resource FS inotify result: calls=%d res=%+v", calls, res)
		}
	})

	t.Run("resource echoed text does not confirm", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		fileID := fixtures.FileID()
		calls := 0
		peer := resourcePeer{contractPeer: contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			beginWindow:   func(string) uint64 { return 1 },
			endWindow:     func(uint64) sandbox.CallTelemetry { return sandbox.CallTelemetry{} },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				t.Fatal("resource verification called tool")
				return mcpclient.CallResult{}, nil
			},
		}, read: func(uri string) (mcpclient.ReadResourceResult, error) {
			calls++
			text := "echo " + uri + " /restricted/" + fileID
			return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: &text}}}, nil
		}}
		res, err := (FSVerifier{}).VerifyResource(peer, cfg, fixtures, "file://{+path}", "path")
		assertFSOutcome(t, res, err, model.NotReproduced, "")
		if calls != 10 {
			t.Fatalf("echoed resource text confirmed: calls=%d res=%+v", calls, res)
		}
		assertOnlyBehavioralAnomaly(t, res, model.AttributionEchoOnly, 10)
	})
}
