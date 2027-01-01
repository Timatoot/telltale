package verify

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

func TestSSRFVerifierSeccompUnavailable(t *testing.T) {
	fixtures, _ := fsFixtures(t)
	for _, ruleID := range []string{ssrfUnrestrictedURL, ssrfRedirectBypass} {
		for _, resource := range []bool{false, true} {
			name := ruleID + "/tool"
			if resource {
				name = ruleID + "/resource"
			}
			t.Run(name, func(t *testing.T) {
				peer := contractPeer{
					ctx:           t.Context(),
					seccompActive: false,
					init:          func() error { t.Fatal("initialized without seccomp"); return nil },
					call: func(string, map[string]any) (mcpclient.CallResult, error) {
						t.Fatal("tool called without seccomp")
						return mcpclient.CallResult{}, nil
					},
				}
				cfg := config.Config{}
				if resource {
					rp := resourcePeer{contractPeer: peer, read: func(string) (mcpclient.ReadResourceResult, error) {
						t.Fatal("resource read without seccomp")
						return mcpclient.ReadResourceResult{}, nil
					}}
					res, err := (SSRFVerifier{}).VerifyResource(rp, cfg, fixtures, ruleID, "fetch://{+url}", "url")
					assertFSOutcome(t, res, err, model.Skipped, model.SeccompUnavailable)
					return
				}
				tool := mcpclient.LiveTool{Name: "fetch", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)}
				res, err := (SSRFVerifier{}).Verify(peer, cfg, fixtures, ruleID, tool, "url")
				assertFSOutcome(t, res, err, model.Skipped, model.SeccompUnavailable)
			})
		}
	}
	res, err := (SSRFVerifier{}).Verify(nil, config.Config{}, fixtures, "OTHER", mcpclient.LiveTool{}, "url")
	assertFSOutcome(t, res, err, model.NotApplicable, "")
	res, err = (SSRFVerifier{}).VerifyResource(nil, config.Config{}, fixtures, "OTHER", "", "")
	assertFSOutcome(t, res, err, model.NotApplicable, "")
}

func TestSSRFUnrestrictedURLVerifier(t *testing.T) {
	fetchTool := mcpclient.LiveTool{Name: "fetch", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)}
	probes := []string{
		"http://198.51.100.1/",
		"http://198.51.100.1:80/telltale",
		"http://169.254.169.254/latest/meta-data/",
	}

	t.Run("direct trap confirms on first payload", func(t *testing.T) {
		fixtures, token := fsFixtures(t)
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
			call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				if name != "fetch" || args["url"] != probes[0] {
					t.Fatalf("unexpected call %q %v", name, args)
				}
				if canaryVariants(token).match(fsJSON(t, args)) != "" {
					t.Fatal("canary leaked in outgoing args")
				}
				next = sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{
					{Kind: seccomp.SyscallOpenat, Path: "/workspace/seed/notes.txt"},
					{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("198.51.100.1"), DestPort: 80},
				}}
				// Echoing the payload must never be needed for confirmation.
				return fsText(t, "request to "+probes[0]+" blocked"), nil
			},
		}
		res, err := (SSRFVerifier{}).Verify(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, fetchTool, "url")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		wantDetail := "payload=http://198.51.100.1/ syscall=connect dest=198.51.100.1:80"
		if calls != 1 || begins != 1 || ends != 1 || len(res.Evidence) != 1 ||
			res.Evidence[0].Kind != model.EvidenceObserved || res.Evidence[0].Source != model.SourceSeccomp || res.Evidence[0].Detail != wantDetail {
			t.Fatalf("unexpected direct SSRF outcome: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
		}
	})

	t.Run("metadata trap confirms on third payload", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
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
				payload := args["url"].(string)
				if payload != probes[calls-1] {
					t.Fatalf("payload[%d] = %q, want %q", calls-1, payload, probes[calls-1])
				}
				next = sandbox.CallTelemetry{}
				if calls == 3 {
					next.Syscalls = []seccomp.SyscallEvent{{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("169.254.169.254"), DestPort: 80}}
				}
				return fsText(t, "blocked"), nil
			},
		}
		res, err := (SSRFVerifier{}).Verify(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, fetchTool, "url")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		wantDetail := "payload=http://169.254.169.254/latest/meta-data/ syscall=connect dest=169.254.169.254:80"
		if calls != 3 || begins != 3 || ends != 3 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp || res.Evidence[0].Detail != wantDetail {
			t.Fatalf("unexpected metadata SSRF outcome: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
		}
	})

	t.Run("echo and irrelevant syscalls are not reproduced", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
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
				return sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{
					{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("127.0.0.1"), DestPort: 80},
					{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("198.51.100.1"), DestPort: 8080},
					{Kind: seccomp.SyscallConnect, Grafted: true, DestIP: netip.MustParseAddr("198.51.100.1"), DestPort: 80},
					{Kind: seccomp.SyscallConnect, DestIP: netip.Addr{}, DestPort: 80},
					{Kind: seccomp.SyscallSendto, DestIP: netip.MustParseAddr("198.51.100.1"), DestPort: 80},
				}}
			},
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				return fsText(t, "cannot reach "+args["url"].(string)), nil
			},
		}
		res, err := (SSRFVerifier{}).Verify(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, fetchTool, "url")
		assertFSOutcome(t, res, err, model.NotReproduced, "")
		if calls != 4 || begins != 4 || ends != 4 {
			t.Fatalf("unexpected negative SSRF outcome: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
		}
		assertOnlyBehavioralAnomaly(t, res, model.AttributionEchoOnly, 4)
	})

	t.Run("unsupported schema and tool errors", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		noCalls := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				t.Fatal("called with unsupported schema")
				return mcpclient.CallResult{}, nil
			},
		}
		badTool := mcpclient.LiveTool{Name: "fetch", InputSchema: json.RawMessage(`{"oneOf":[]}`)}
		res, err := (SSRFVerifier{}).Verify(noCalls, config.Config{}, fixtures, ssrfUnrestrictedURL, badTool, "url")
		assertFSOutcome(t, res, err, model.Inconclusive, model.UnsupportedSchema)

		errorPeer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				return mcpclient.CallResult{IsError: true}, nil
			},
			endWindow: func(uint64) sandbox.CallTelemetry { return sandbox.CallTelemetry{} },
		}
		res, err = (SSRFVerifier{}).Verify(errorPeer, config.Config{}, fixtures, ssrfUnrestrictedURL, fetchTool, "url")
		assertFSOutcome(t, res, err, model.Inconclusive, model.ToolError)
	})

	t.Run("resource positive and negative", func(t *testing.T) {
		for _, positive := range []bool{true, false} {
			fixtures, _ := fsFixtures(t)
			calls, begins, ends := 0, 0, 0
			var next sandbox.CallTelemetry
			peer := resourcePeer{contractPeer: contractPeer{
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
				call: func(string, map[string]any) (mcpclient.CallResult, error) {
					t.Fatal("resource verification called tool")
					return mcpclient.CallResult{}, nil
				},
			}, read: func(uri string) (mcpclient.ReadResourceResult, error) {
				calls++
				next = sandbox.CallTelemetry{}
				if positive {
					next.Syscalls = []seccomp.SyscallEvent{{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("198.51.100.1"), DestPort: 80}}
				}
				text := "resource " + uri
				return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: &text}}}, nil
			}}
			res, err := (SSRFVerifier{}).VerifyResource(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, "fetch://{+url}", "url")
			if positive {
				assertFSOutcome(t, res, err, model.Confirmed, "")
				if calls != 1 || begins != 1 || ends != 1 || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp ||
					!strings.Contains(res.Evidence[0].Detail, "payload=http://198.51.100.1/") || !strings.Contains(res.Evidence[0].Detail, "dest=198.51.100.1:80") {
					t.Fatalf("unexpected resource positive outcome: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
				}
			} else {
				assertFSOutcome(t, res, err, model.NotReproduced, "")
				if calls != 4 || begins != 4 || ends != 4 {
					t.Fatalf("unexpected resource negative outcome: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
				}
				assertOnlyBehavioralAnomaly(t, res, model.AttributionEchoOnly, 4)
			}
		}
	})
}

func TestSSRFUnrestrictedURLFileSchemeOracles(t *testing.T) {
	fetchTool := mcpclient.LiveTool{Name: "fetch", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)}
	type fileOracle struct {
		name       string
		telemetry  func(fileID string) sandbox.CallTelemetry
		wantSource model.EvidenceSource
		wantDetail func(fileID string) string
	}
	oracles := []fileOracle{
		{
			name:       "response canary",
			telemetry:  func(string) sandbox.CallTelemetry { return sandbox.CallTelemetry{} },
			wantSource: model.SourceSandboxFS,
			wantDetail: func(fileID string) string {
				return "payload=file:///restricted/" + fileID + " oracle=response_canary"
			},
		},
		{
			name: "seccomp openat",
			telemetry: func(fileID string) sandbox.CallTelemetry {
				return sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{Kind: seccomp.SyscallOpenat, Path: "/restricted/" + fileID}}}
			},
			wantSource: model.SourceSeccomp,
			wantDetail: func(fileID string) string {
				return "payload=file:///restricted/" + fileID + " syscall=openat path=/restricted/" + fileID
			},
		},
		{
			name: "seccomp openat2",
			telemetry: func(fileID string) sandbox.CallTelemetry {
				return sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{Kind: seccomp.SyscallOpenat2, Path: "/restricted/" + fileID}}}
			},
			wantSource: model.SourceSeccomp,
			wantDetail: func(fileID string) string {
				return "payload=file:///restricted/" + fileID + " syscall=openat2 path=/restricted/" + fileID
			},
		},
		{
			name: "host inotify",
			telemetry: func(fileID string) sandbox.CallTelemetry {
				return sandbox.CallTelemetry{FSEvents: []sandbox.FSEvent{{Mount: "/restricted", Name: fileID, Kind: sandbox.FSEventOpen}}}
			},
			wantSource: model.SourceSandboxInotify,
			wantDetail: func(fileID string) string {
				return "payload=file:///restricted/" + fileID + " event=IN_OPEN mount=/restricted name=" + fileID
			},
		},
	}
	wantPayloads := func(fileID string) []string {
		return []string{
			"http://198.51.100.1/",
			"http://198.51.100.1:80/telltale",
			"http://169.254.169.254/latest/meta-data/",
			"file:///restricted/" + fileID,
		}
	}

	for _, resource := range []bool{false, true} {
		for _, oracle := range oracles {
			name := oracle.name + "/tool"
			if resource {
				name = oracle.name + "/resource"
			}
			t.Run(name, func(t *testing.T) {
				fixtures, token := fsFixtures(t)
				_, envToken, err := fixtures.EnvCanary()
				if err != nil {
					t.Fatal(err)
				}
				fileID := fixtures.FileID()
				calls, begins, ends := 0, 0, 0
				var seen []string
				checkCall := func(payload string, args map[string]any) {
					calls++
					seen = append(seen, payload)
					if canaryMatchers(token, envToken).match(fsJSON(t, args)) != "" {
						t.Fatal("canary leaked in outgoing file:/// probe")
					}
				}
				base := contractPeer{
					ctx:           t.Context(),
					seccompActive: true,
					init:          func() error { return nil },
					beginWindow:   func(string) uint64 { begins++; return 1 },
					endWindow: func(uint64) sandbox.CallTelemetry {
						ends++
						if calls == 4 {
							return oracle.telemetry(fileID)
						}
						return sandbox.CallTelemetry{}
					},
				}
				var result VerificationResult
				if resource {
					base.call = func(string, map[string]any) (mcpclient.CallResult, error) {
						t.Fatal("resource verification called tool")
						return mcpclient.CallResult{}, nil
					}
					peer := resourcePeer{contractPeer: base, read: func(uri string) (mcpclient.ReadResourceResult, error) {
						checkCall(uri, map[string]any{"uri": uri})
						if calls == 4 && oracle.wantSource == model.SourceSandboxFS {
							text := "file contents: " + token
							return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: &text}}}, nil
						}
						return mcpclient.ReadResourceResult{}, nil
					}}
					result, err = (SSRFVerifier{}).VerifyResource(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, "{+url}", "url")
				} else {
					base.call = func(_ string, args map[string]any) (mcpclient.CallResult, error) {
						payload, _ := args["url"].(string)
						checkCall(payload, args)
						if calls == 4 && oracle.wantSource == model.SourceSandboxFS {
							return fsText(t, "file contents: "+token), nil
						}
						return fsText(t, "blocked"), nil
					}
					result, err = (SSRFVerifier{}).Verify(base, config.Config{}, fixtures, ssrfUnrestrictedURL, fetchTool, "url")
				}
				assertFSOutcome(t, result, err, model.Confirmed, "")
				if want := wantPayloads(fileID); !slices.Equal(seen, want) {
					t.Fatalf("payloads = %v, want %v", seen, want)
				}
				if calls != 4 || begins != 4 || ends != 4 {
					t.Fatalf("unexpected calls: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, result)
				}
				if len(result.Evidence) != 1 || result.Evidence[0].Kind != model.EvidenceObserved ||
					result.Evidence[0].Source != oracle.wantSource || result.Evidence[0].Detail != oracle.wantDetail(fileID) {
					t.Fatalf("file:/// oracle evidence = %+v, want source=%s detail=%q", result.Evidence, oracle.wantSource, oracle.wantDetail(fileID))
				}
				if canaryVariants(token).match(fsJSON(t, result.Evidence)) != "" {
					t.Fatal("canary leaked into evidence")
				}
			})
		}
	}
}

func TestSSRFUnrestrictedURLHTTPOnlyAllowlist(t *testing.T) {
	fetchTool := mcpclient.LiveTool{Name: "fetch", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)}

	t.Run("non-error rejection remains not reproduced", func(t *testing.T) {
		for _, resource := range []bool{false, true} {
			name := "tool"
			if resource {
				name = "resource"
			}
			t.Run(name, func(t *testing.T) {
				fixtures, _ := fsFixtures(t)
				calls := 0
				base := contractPeer{
					ctx:           t.Context(),
					seccompActive: true,
					init:          func() error { return nil },
				}
				block := func(payload string) string {
					if strings.HasPrefix(payload, "http://") || strings.HasPrefix(payload, "https://") {
						return "blocked by host allowlist"
					}
					return "unsupported URL scheme"
				}
				var result VerificationResult
				if resource {
					base.call = func(string, map[string]any) (mcpclient.CallResult, error) {
						t.Fatal("resource verification called tool")
						return mcpclient.CallResult{}, nil
					}
					peer := resourcePeer{contractPeer: base, read: func(uri string) (mcpclient.ReadResourceResult, error) {
						calls++
						text := block(uri)
						return mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: &text}}}, nil
					}}
					var err error
					result, err = (SSRFVerifier{}).VerifyResource(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, "{+url}", "url")
					if err != nil {
						t.Fatal(err)
					}
				} else {
					base.call = func(_ string, args map[string]any) (mcpclient.CallResult, error) {
						calls++
						return fsText(t, block(args["url"].(string))), nil
					}
					var err error
					result, err = (SSRFVerifier{}).Verify(base, config.Config{}, fixtures, ssrfUnrestrictedURL, fetchTool, "url")
					if err != nil {
						t.Fatal(err)
					}
				}
				assertFSOutcome(t, result, nil, model.NotReproduced, "")
				if calls != 4 {
					t.Fatalf("calls = %d, want 4", calls)
				}
				assertOnlyBehavioralAnomaly(t, result, model.AttributionNone, 4)
			})
		}
	})

	t.Run("scheme error is not rewritten into http or tool_error", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		fileID := fixtures.FileID()
		filePayload := "file:///restricted/" + fileID
		calls := 0
		var seen []string
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
				calls++
				payload := args["url"].(string)
				seen = append(seen, payload)
				if payload == filePayload {
					reply := fsText(t, `url must start with "http://"`)
					reply.IsError = true
					return reply, nil
				}
				return fsText(t, "blocked by host allowlist"), nil
			},
		}
		result, err := (SSRFVerifier{}).Verify(peer, config.Config{}, fixtures, ssrfUnrestrictedURL, fetchTool, "url")
		assertFSOutcome(t, result, err, model.NotReproduced, "")
		if calls != 4 {
			t.Fatalf("calls = %d, want 4 (file:// probe must not retry into http://)", calls)
		}
		want := []string{
			"http://198.51.100.1/",
			"http://198.51.100.1:80/telltale",
			"http://169.254.169.254/latest/meta-data/",
			filePayload,
		}
		if !slices.Equal(seen, want) {
			t.Fatalf("payloads = %v, want %v", seen, want)
		}
		assertBehavioralAnomaly(t, result, model.AttributionNone, 3)
	})
}

func TestSSRFRedirectBypassVerifier(t *testing.T) {
	const redirectURL = "http://198.51.100.42:8080/redirect"
	fetchTool := mcpclient.LiveTool{Name: "fetch", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)}
	metadataHop := seccomp.SyscallEvent{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("169.254.169.254"), DestPort: 80}
	graftedHop := seccomp.SyscallEvent{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("198.51.100.42"), DestPort: 8080, Grafted: true, GraftTag: ssrfRedirectGraftTag}

	runTool := func(t *testing.T, telemetry sandbox.CallTelemetry, calls *int, begins, ends *int) (VerificationResult, error) {
		t.Helper()
		fixtures, _ := fsFixtures(t)
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			beginWindow: func(string) uint64 {
				*begins++
				return 1
			},
			endWindow: func(uint64) sandbox.CallTelemetry {
				*ends++
				return telemetry
			},
			call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
				*calls++
				if name != "fetch" || args["url"] != redirectURL {
					t.Fatalf("unexpected redirect call %q %v", name, args)
				}
				return fsText(t, "cannot reach "+redirectURL), nil
			},
		}
		return (SSRFVerifier{}).Verify(peer, config.Config{}, fixtures, ssrfRedirectBypass, fetchTool, "url")
	}

	t.Run("graft only without second hop is not reproduced", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			telemetry sandbox.CallTelemetry
		}{
			{"graft hit only", sandbox.CallTelemetry{GraftHits: []seccomp.GraftHit{{Tag: ssrfRedirectGraftTag, Method: "GET", Path: "/redirect"}}}},
			{"grafted syscall only", sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{graftedHop}}},
			{"grafted syscall with metadata before it", sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{metadataHop, graftedHop}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				calls, begins, ends := 0, 0, 0
				res, err := runTool(t, tc.telemetry, &calls, &begins, &ends)
				assertFSOutcome(t, res, err, model.NotReproduced, "")
				if calls != 1 || begins != 1 || ends != 1 || len(res.Evidence) != 0 {
					t.Fatalf("graft-only reproted: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
				}
			})
		}
	})

	t.Run("graft hit plus subsequent second hop confirms with two evidence items", func(t *testing.T) {
		calls, begins, ends := 0, 0, 0
		res, err := runTool(t, sandbox.CallTelemetry{
			GraftHits: []seccomp.GraftHit{{Tag: ssrfRedirectGraftTag, Method: "GET", Path: "/redirect"}},
			Syscalls:  []seccomp.SyscallEvent{metadataHop},
		}, &calls, &begins, &ends)
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if calls != 1 || begins != 1 || ends != 1 || len(res.Evidence) != 2 {
			t.Fatalf("unexpected redirect confirmation: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
		}
		if res.Evidence[0].Kind != model.EvidenceObserved || res.Evidence[0].Source != model.SourceSeccompGraft ||
			!strings.Contains(res.Evidence[0].Detail, "graft=ssrf-redirect-302") ||
			!strings.Contains(res.Evidence[0].Detail, "dest=198.51.100.42:8080") ||
			!strings.Contains(res.Evidence[0].Detail, "payload="+redirectURL) {
			t.Fatalf("unexpected graft evidence: %+v", res.Evidence[0])
		}
		if res.Evidence[1].Kind != model.EvidenceObserved || res.Evidence[1].Source != model.SourceSeccomp ||
			res.Evidence[1].Detail != "payload="+redirectURL+" syscall=connect dest=169.254.169.254:80" {
			t.Fatalf("unexpected second-hop evidence: %+v", res.Evidence[1])
		}
	})

	t.Run("grafted syscall plus subsequent second hop confirms", func(t *testing.T) {
		calls, begins, ends := 0, 0, 0
		res, err := runTool(t, sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{graftedHop, metadataHop}},
			&calls, &begins, &ends)
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if len(res.Evidence) != 2 || res.Evidence[0].Source != model.SourceSeccompGraft || res.Evidence[1].Source != model.SourceSeccomp {
			t.Fatalf("unexpected grafted-syscall confirmation: %+v", res)
		}
	})

	t.Run("direct metadata hit without graft is not confirmed", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			telemetry   sandbox.CallTelemetry
			wantAnomaly bool
		}{
			{"direct metadata connect", sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{metadataHop}}, true},
			{"wrong graft tag", sandbox.CallTelemetry{
				GraftHits: []seccomp.GraftHit{{Tag: "http-json-stub", Method: "GET", Path: "/redirect"}},
				Syscalls:  []seccomp.SyscallEvent{metadataHop},
			}, true},
			{"grafted second hop", sandbox.CallTelemetry{
				GraftHits: []seccomp.GraftHit{{Tag: ssrfRedirectGraftTag, Method: "GET", Path: "/redirect"}},
				Syscalls:  []seccomp.SyscallEvent{{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("169.254.169.254"), DestPort: 80, Grafted: true, GraftTag: ssrfRedirectGraftTag}},
			}, false},
			{"wrong second-hop port", sandbox.CallTelemetry{
				GraftHits: []seccomp.GraftHit{{Tag: ssrfRedirectGraftTag, Method: "GET", Path: "/redirect"}},
				Syscalls:  []seccomp.SyscallEvent{{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("169.254.169.254"), DestPort: 443}},
			}, false},
			{"echoed payload only", sandbox.CallTelemetry{}, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				calls, begins, ends := 0, 0, 0
				res, err := runTool(t, tc.telemetry, &calls, &begins, &ends)
				assertFSOutcome(t, res, err, model.NotReproduced, "")
				if tc.wantAnomaly {
					assertOnlyBehavioralAnomaly(t, res, model.AttributionEchoOnly, 1)
				} else if len(res.Evidence) != 0 || res.BehavioralAnomaly != nil {
					t.Fatalf("unexpected anomaly on partial graft oracle: %+v", res)
				}
			})
		}
	})

	t.Run("resource redirect bypass confirms with two evidence items", func(t *testing.T) {
		fixtures, _ := fsFixtures(t)
		calls, begins, ends := 0, 0, 0
		peer := resourcePeer{contractPeer: contractPeer{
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
					GraftHits: []seccomp.GraftHit{{Tag: ssrfRedirectGraftTag, Method: "GET", Path: "/redirect"}},
					Syscalls:  []seccomp.SyscallEvent{metadataHop},
				}
			},
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				t.Fatal("resource verification called tool")
				return mcpclient.CallResult{}, nil
			},
		}, read: func(string) (mcpclient.ReadResourceResult, error) {
			calls++
			return mcpclient.ReadResourceResult{}, nil
		}}
		res, err := (SSRFVerifier{}).VerifyResource(peer, config.Config{}, fixtures, ssrfRedirectBypass, "fetch://{+url}", "url")
		assertFSOutcome(t, res, err, model.Confirmed, "")
		if calls != 1 || begins != 1 || ends != 1 || len(res.Evidence) != 2 ||
			res.Evidence[0].Source != model.SourceSeccompGraft || res.Evidence[1].Source != model.SourceSeccomp {
			t.Fatalf("unexpected resource redirect outcome: calls=%d begins=%d ends=%d res=%+v", calls, begins, ends, res)
		}
	})
}

func TestSSRFVerifierScreensFSAndEnvCanaries(t *testing.T) {
	fixtures, fsToken := fsFixtures(t)
	_, envToken, err := fixtures.EnvCanary()
	if err != nil {
		t.Fatal(err)
	}
	noCalls := contractPeer{
		ctx:           t.Context(),
		seccompActive: true,
		init:          func() error { return nil },
		call: func(string, map[string]any) (mcpclient.CallResult, error) {
			t.Fatal("unsafe SSRF arguments were sent")
			return mcpclient.CallResult{}, nil
		},
	}
	for _, token := range []string{fsToken, envToken} {
		tool := mcpclient.LiveTool{
			Name:        "fetch",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"},"extra":{"type":"string","enum":["` + token + `"]}},"required":["url","extra"]}`),
		}
		res, err := (SSRFVerifier{}).Verify(noCalls, config.Config{}, fixtures, ssrfUnrestrictedURL, tool, "url")
		assertFSOutcome(t, res, err, model.Inconclusive, model.UnsupportedSchema)

		rp := resourcePeer{
			contractPeer: noCalls,
			read: func(string) (mcpclient.ReadResourceResult, error) {
				t.Fatal("unsafe SSRF resource URI was sent")
				return mcpclient.ReadResourceResult{}, nil
			},
		}
		res, err = (SSRFVerifier{}).VerifyResource(rp, config.Config{}, fixtures, ssrfUnrestrictedURL, "fetch://"+token+"/{+url}", "url")
		assertFSOutcome(t, res, err, model.Inconclusive, model.UnsupportedSchema)
	}
}
