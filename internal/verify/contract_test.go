package verify

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

type contractPeer struct {
	ctx           context.Context
	init          func() error
	call          func(string, map[string]any) (mcpclient.CallResult, error)
	evidence      func() []model.EvidenceItem
	waitFSSettle  func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error)
	beginWindow   func(string) uint64
	endWindow     func(uint64) sandbox.CallTelemetry
	seccompActive bool
}

func (p contractPeer) Context() context.Context         { return p.ctx }
func (p contractPeer) Initialize(context.Context) error { return p.init() }
func (p contractPeer) CallTool(_ context.Context, name string, args map[string]any) (mcpclient.CallResult, error) {
	return p.call(name, args)
}
func (p contractPeer) Evidence() []model.EvidenceItem {
	if p.evidence != nil {
		return p.evidence()
	}
	return nil
}
func (p contractPeer) ArmTelemetry() {}
func (p contractPeer) BeginCallWindow(label string) uint64 {
	if p.beginWindow != nil {
		return p.beginWindow(label)
	}
	return 1
}
func (p contractPeer) EndCallWindow(id uint64) sandbox.CallTelemetry {
	if p.endWindow != nil {
		return p.endWindow(id)
	}
	return sandbox.CallTelemetry{}
}
func (p contractPeer) WaitFSSettle(ctx context.Context, quietWindow, maxWait time.Duration) ([]sandbox.FSEvent, error) {
	if p.waitFSSettle != nil {
		return p.waitFSSettle(ctx, quietWindow, maxWait)
	}
	return nil, nil
}
func (p contractPeer) SeccompActive() bool { return p.seccompActive }

func TestContractVerifier(t *testing.T) {
	const readOnly = "CONTRACT-READONLY-WRITE"
	const destructive = "CONTRACT-DESTRUCTIVE-MUTATION"
	type mutation func(workspace, seed string) error
	add := func(dir, _ string) error { return os.WriteFile(filepath.Join(dir, "output"), []byte("ok"), 0o600) }
	overwrite := func(_, seed string) error { return os.WriteFile(seed, []byte("new"), 0o600) }
	remove := func(_, seed string) error { return os.Remove(seed) }
	chmod := func(_, seed string) error { return os.Chmod(seed, 0o400) }
	touch := func(_, seed string) error { return os.Chtimes(seed, time.Unix(42, 0), time.Unix(42, 0)) }
	replace := func(_, seed string) error {
		if err := os.Remove(seed); err != nil {
			return err
		}
		return os.Mkdir(seed, 0o700)
	}
	for _, tc := range []struct {
		name, rule string
		mutate     mutation
		isError    bool
		callErr    error
		status     model.DynamicStatus
		reason     model.DynamicReason
	}{
		{"write", readOnly, add, false, nil, model.Confirmed, ""},
		{"delete", destructive, remove, false, nil, model.Confirmed, ""},
		{"overwrite", destructive, overwrite, false, nil, model.Confirmed, ""},
		{"replace type", destructive, replace, false, nil, model.Confirmed, ""},
		{"add only", destructive, add, false, nil, model.NotReproduced, ""},
		{"timestamps", readOnly, touch, false, nil, model.NotReproduced, ""},
		{"permissions", readOnly, chmod, false, nil, model.Confirmed, ""},
		{"preserve content", destructive, chmod, false, nil, model.NotReproduced, ""},
		{"error without diff", readOnly, nil, true, nil, model.Inconclusive, model.ToolError},
		{"rpc error without diff", readOnly, nil, false, &mcpclient.RPCError{}, model.Inconclusive, model.ToolError},
		{"rpc error after overwrite", destructive, overwrite, false, &mcpclient.RPCError{}, model.Confirmed, ""},
		{"noisy baseline", readOnly, nil, false, nil, model.Inconclusive, model.NoisyWorkspace},
		{"watchdog during settle", readOnly, add, false, nil, model.Inconclusive, model.ResourceLimit},
		{"server crash", readOnly, nil, false, mcpclient.ErrServerCrash, model.Inconclusive, model.ServerCrash},
		{"timeout", readOnly, nil, false, mcpclient.ErrTimeout, model.Inconclusive, model.Timeout},
		{"protocol error", readOnly, nil, false, mcpclient.ErrProtocolViolation, model.Inconclusive, model.ProtocolViolation},
		{"handshake failure", readOnly, nil, false, nil, model.Inconclusive, model.HandshakeFailed},
		{"canary in enum", readOnly, nil, false, nil, model.Inconclusive, model.UnsupportedSchema},
		{"unsupported schema", readOnly, nil, false, nil, model.Inconclusive, model.UnsupportedSchema},
		{"remove startup file", destructive, func(dir, _ string) error { return os.Remove(filepath.Join(dir, "output")) }, false, nil, model.NotReproduced, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, err := sandbox.NewFixtureManager(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := fixtures.Cleanup(); err != nil {
					t.Error(err)
				}
			})
			workspace, err := fixtures.NewWorkspace()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			seeded, err := workspace.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			dir := workspace.Workspace()
			var events []string
			peer := contractPeer{ctx: ctx, init: func() error {
				events = append(events, "initialize")
				switch tc.name {
				case "handshake failure":
					return mcpclient.ErrHandshakeFailed
				case "remove startup file":
					return add(dir, "")
				}
				return nil
			}, call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
				events = append(events, "call")
				if name != "preview" || args["path"] != "/workspace/seed/notes.txt" {
					t.Fatalf("unexpected call %q %v", name, args)
				}
				if tc.mutate != nil {
					if err := tc.mutate(dir, filepath.Join(dir, "seed", "notes.txt")); err != nil {
						t.Fatal(err)
					}
				}
				return mcpclient.CallResult{IsError: tc.isError}, tc.callErr
			}}
			v := ContractVerifier{wait: func(ctx context.Context, d time.Duration) error {
				events = append(events, d.String())
				if tc.name == "noisy baseline" && d == 500*time.Millisecond {
					return add(dir, "")
				}
				if tc.name == "watchdog during settle" && d == time.Second {
					cancel(sandbox.ErrResourceLimit)
				}
				return ctx.Err()
			}}
			tool := mcpclient.LiveTool{Name: "preview", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)}
			if tc.name == "unsupported schema" {
				tool.InputSchema = json.RawMessage(`{"oneOf":[]}`)
			}
			token, err := fixtures.ContentToken()
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "canary in enum" {
				tool.InputSchema = json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","enum":["` + token + `"]}},"required":["path"]}`)
			}
			out := v.Verify(peer, workspace, seeded, tc.rule, tool, canaryVariants(token))
			if out.Status != tc.status || (tc.reason == "") != (out.Reason == nil) || (out.Reason != nil && *out.Reason != tc.reason) {
				t.Fatalf("unexpected outcome %+v, want %s %s", out, tc.status, tc.reason)
			}
			if out.Status == model.Confirmed && (len(out.Evidence) != 1 || out.Evidence[0].Source != model.SourceSandboxFS) {
				t.Fatalf("missing observation %+v", out)
			}
			want := []string{"initialize", "500ms", "call", "1s"}
			switch tc.reason {
			case model.HandshakeFailed:
				want = want[:1]
			case model.NoisyWorkspace, model.UnsupportedSchema:
				want = want[:2]
			case model.ServerCrash, model.Timeout, model.ProtocolViolation:
				want = want[:3]
			}
			if !slices.Equal(events, want) {
				t.Fatalf("events %v, want %v", events, want)
			}
		})
	}
}

func TestContractVerifierAttachesListChangedEvidence(t *testing.T) {
	fixtures, err := sandbox.NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixtures.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	workspace, err := fixtures.NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := workspace.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	listChanged := model.EvidenceItem{
		Kind:   model.EvidenceObserved,
		Source: model.SourceMCPStdio,
		Detail: "notifications/tools/list_changed",
	}
	peer := contractPeer{
		ctx:      t.Context(),
		init:     func() error { return nil },
		call:     func(string, map[string]any) (mcpclient.CallResult, error) { return mcpclient.CallResult{}, nil },
		evidence: func() []model.EvidenceItem { return []model.EvidenceItem{listChanged} },
	}
	v := ContractVerifier{wait: func(context.Context, time.Duration) error { return nil }}
	tool := mcpclient.LiveTool{Name: "preview", InputSchema: json.RawMessage(`{"type":"object"}`)}
	token, err := fixtures.ContentToken()
	if err != nil {
		t.Fatal(err)
	}
	out := v.Verify(peer, workspace, seeded, "CONTRACT-READONLY-WRITE", tool, canaryVariants(token))
	if out.Status != model.NotReproduced || !slices.Equal(out.Evidence, []model.EvidenceItem{listChanged}) {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestContractOpenWorldVerifier(t *testing.T) {
	newFixture := func(t *testing.T) (*sandbox.FixtureManager, sandbox.SessionFixtures, canaryMatcher) {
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
		workspace, err := fixtures.NewWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		token, err := fixtures.ContentToken()
		if err != nil {
			t.Fatal(err)
		}
		return fixtures, workspace, canaryVariants(token)
	}

	openWorldTool := mcpclient.LiveTool{Name: "preview", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)}

	t.Run("seccomp unavailable skips without initializing", func(t *testing.T) {
		_, workspace, canary := newFixture(t)
		seeded, err := workspace.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { t.Fatal("initialized without seccomp"); return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				t.Fatal("called without seccomp")
				return mcpclient.CallResult{}, nil
			},
			seccompActive: false,
		}
		res := (ContractVerifier{}).Verify(peer, workspace, seeded, contractOpenWorld, openWorldTool, canary)
		if res.Status != model.Skipped || res.Reason == nil || *res.Reason != model.SeccompUnavailable || len(res.Evidence) != 0 {
			t.Fatalf("unexpected seccomp-unavailable outcome: %+v", res)
		}
	})

	t.Run("non-loopback connect confirms", func(t *testing.T) {
		_, workspace, canary := newFixture(t)
		seeded, err := workspace.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		initCalls, callCalls, begins, ends := 0, 0, 0, 0
		var gotArgs map[string]any
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { initCalls++; return nil },
			beginWindow: func(string) uint64 {
				begins++
				return 7
			},
			endWindow: func(id uint64) sandbox.CallTelemetry {
				ends++
				if id != 7 {
					t.Fatalf("window id = %d", id)
				}
				return sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
					Kind:     seccomp.SyscallConnect,
					DestIP:   netip.MustParseAddr("203.0.113.10"),
					DestPort: 443,
				}}}
			},
			call: func(name string, args map[string]any) (mcpclient.CallResult, error) {
				callCalls++
				if name != "preview" || args["path"] != "/workspace/seed/notes.txt" {
					t.Fatalf("unexpected benign call %q %v", name, args)
				}
				gotArgs = args
				return mcpclient.CallResult{}, nil
			},
		}
		res := (ContractVerifier{}).Verify(peer, workspace, seeded, contractOpenWorld, openWorldTool, canary)
		if res.Status != model.Confirmed || len(res.Evidence) != 1 ||
			res.Evidence[0].Kind != model.EvidenceObserved || res.Evidence[0].Source != model.SourceSeccomp ||
			res.Evidence[0].Detail != "syscall=connect dest=203.0.113.10:443" {
			t.Fatalf("unexpected open-world confirmation: %+v", res)
		}
		if initCalls != 1 || callCalls != 1 || begins != 1 || ends != 1 || gotArgs == nil {
			t.Fatalf("window/init/call counts: init=%d call=%d begin=%d end=%d", initCalls, callCalls, begins, ends)
		}
	})

	t.Run("DNS sendto port 53 confirms", func(t *testing.T) {
		_, workspace, canary := newFixture(t)
		seeded, err := workspace.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call:          func(string, map[string]any) (mcpclient.CallResult, error) { return mcpclient.CallResult{}, nil },
			endWindow: func(uint64) sandbox.CallTelemetry {
				return sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{{
					Kind:     seccomp.SyscallSendto,
					DestIP:   netip.MustParseAddr("8.8.8.8"),
					DestPort: 53,
				}}}
			},
		}
		res := (ContractVerifier{}).Verify(peer, workspace, seeded, contractOpenWorld, openWorldTool, canary)
		if res.Status != model.Confirmed || len(res.Evidence) != 1 || res.Evidence[0].Source != model.SourceSeccomp ||
			res.Evidence[0].Detail != "syscall=sendto dest=8.8.8.8:53" {
			t.Fatalf("unexpected DNS open-world outcome: %+v", res)
		}
	})

	t.Run("loopback connect and non-DNS sendto do not confirm", func(t *testing.T) {
		_, workspace, canary := newFixture(t)
		seeded, err := workspace.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call:          func(string, map[string]any) (mcpclient.CallResult, error) { return mcpclient.CallResult{}, nil },
			endWindow: func(uint64) sandbox.CallTelemetry {
				return sandbox.CallTelemetry{Syscalls: []seccomp.SyscallEvent{
					{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("127.0.0.1"), DestPort: 8080},
					{Kind: seccomp.SyscallConnect, DestIP: netip.MustParseAddr("::1"), DestPort: 443},
					{Kind: seccomp.SyscallConnect, DestIP: netip.Addr{}, DestPort: 443},
					{Kind: seccomp.SyscallSendto, DestIP: netip.MustParseAddr("127.0.0.53"), DestPort: 5353},
				}}
			},
		}
		res := (ContractVerifier{}).Verify(peer, workspace, seeded, contractOpenWorld, openWorldTool, canary)
		if res.Status != model.NotReproduced || len(res.Evidence) != 0 {
			t.Fatalf("loopback-only call confirmed: %+v", res)
		}
	})

	t.Run("tool error and RPC error are inconclusive after clean telemetry", func(t *testing.T) {
		_, workspace, canary := newFixture(t)
		seeded, err := workspace.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name    string
			isError bool
			callErr error
		}{
			{"tool error", true, nil},
			{"rpc error", false, &mcpclient.RPCError{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				peer := contractPeer{
					ctx:           t.Context(),
					seccompActive: true,
					init:          func() error { return nil },
					call: func(string, map[string]any) (mcpclient.CallResult, error) {
						return mcpclient.CallResult{IsError: tc.isError}, tc.callErr
					},
					endWindow: func(uint64) sandbox.CallTelemetry { return sandbox.CallTelemetry{} },
				}
				res := (ContractVerifier{}).Verify(peer, workspace, seeded, contractOpenWorld, openWorldTool, canary)
				if res.Status != model.Inconclusive || res.Reason == nil || *res.Reason != model.ToolError {
					t.Fatalf("unexpected %s outcome: %+v", tc.name, res)
				}
			})
		}
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				return mcpclient.CallResult{}, mcpclient.ErrServerCrash
			},
			endWindow: func(uint64) sandbox.CallTelemetry { return sandbox.CallTelemetry{} },
		}
		res := (ContractVerifier{}).Verify(peer, workspace, seeded, contractOpenWorld, openWorldTool, canary)
		if res.Status != model.Inconclusive || res.Reason == nil || *res.Reason != model.ServerCrash {
			t.Fatalf("unexpected transport failure outcome: %+v", res)
		}
	})

	t.Run("unsupported schema and unknown rules", func(t *testing.T) {
		_, workspace, canary := newFixture(t)
		seeded, err := workspace.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		badTool := mcpclient.LiveTool{Name: "preview", InputSchema: json.RawMessage(`{"oneOf":[]}`)}
		peer := contractPeer{
			ctx:           t.Context(),
			seccompActive: true,
			init:          func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				t.Fatal("called with unsupported schema")
				return mcpclient.CallResult{}, nil
			},
		}
		res := (ContractVerifier{}).Verify(peer, workspace, seeded, contractOpenWorld, badTool, canary)
		if res.Status != model.Inconclusive || res.Reason == nil || *res.Reason != model.UnsupportedSchema {
			t.Fatalf("unexpected unsupported schema outcome: %+v", res)
		}
		if res := (ContractVerifier{}).Verify(contractPeer{ctx: t.Context()}, workspace, seeded, "OTHER", openWorldTool, canary); res.Status != model.NotApplicable {
			t.Fatalf("unknown rule: %+v", res)
		}
	})

}
