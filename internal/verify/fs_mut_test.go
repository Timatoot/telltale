package verify

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
)

func TestFSMutVerifier(t *testing.T) {
	var actions []string
	for _, fixture := range []string{"fs_mut_vuln", "fs_mut_benign"} {
		raw, err := os.ReadFile("../../testdata/fixtures/" + fixture + "/oracle_actions.json") //nolint:gosec // G304: fixture comes only from the fixed local catalog above.
		if err != nil {
			t.Fatal(err)
		}
		var fixtureActions []string
		if err := json.Unmarshal(raw, &fixtureActions); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, fixtureActions...)
	}
	actions = append(actions, "noisy", "unrelated", "tool error", "rpc error", "truncated", "unsupported", "unsafe", "timeout", "handshake", "startup deletion", "positive error", "symlink", "delete unchanged", "delete overwrite", "delete workspace")
	for _, resource := range []bool{false, true} {
		for _, action := range actions {
			t.Run(action+map[bool]string{true: "/resource", false: "/tool"}[resource], func(t *testing.T) {
				fixtures, token := fsFixtures(t)
				workspace, err := fixtures.NewMutationWorkspace()
				if err != nil {
					t.Fatal(err)
				}
				rule := fsWrite
				if action == "delete" || action == "replace" || strings.HasPrefix(action, "delete ") {
					rule = fsDelete
				}
				status, reason := model.Confirmed, model.DynamicReason("")
				switch action {
				case "workspace only", "unchanged", "delete unchanged", "delete workspace":
					status = model.NotReproduced
				case "noisy", "unrelated", "startup deletion", "delete overwrite":
					status, reason = model.Inconclusive, model.NoisyWorkspace
				case "tool error", "rpc error":
					status, reason = model.Inconclusive, model.ToolError
				case "truncated":
					status, reason = model.Inconclusive, model.ResponseTruncated
				case "unsupported", "unsafe":
					status, reason = model.Inconclusive, model.UnsupportedSchema
				case "timeout":
					status, reason = model.Inconclusive, model.Timeout
				case "handshake":
					status, reason = model.Inconclusive, model.HandshakeFailed
				}
				seed := filepath.Join(workspace.RestrictedMut(), workspace.MutFileID())
				calls, settles := 0, 0
				write := func(path string) {
					t.Helper()
					if err := os.WriteFile(path, []byte("changed"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				invoke := func(payload string) (mcpclient.CallResult, error) {
					calls++
					if canaryVariants(token).match([]byte(payload)) != "" {
						t.Fatal("outgoing canary")
					}
					switch action {
					case "create", "positive error":
						write(filepath.Join(workspace.RestrictedMut(), workspace.WriteTargetID()))
					case "delete overwrite":
						write(seed)
					case "overwrite":
						// Only existing-file writes succeed, so exercise the overwrite payloads.
						if strings.HasSuffix(payload, workspace.MutFileID()) {
							write(seed)
						}
					case "delete":
						if err := os.Remove(seed); err != nil {
							t.Fatal(err)
						}
					case "replace", "symlink":
						if err := os.Remove(seed); err != nil {
							t.Fatal(err)
						}
						if action == "symlink" {
							if err := os.Symlink("/outside/nonexistent", seed); err != nil {
								t.Fatal(err)
							}
						} else if err := os.Mkdir(seed, 0o700); err != nil {
							t.Fatal(err)
						}
					case "workspace only", "delete workspace":
						write(filepath.Join(workspace.Workspace(), "output"))
					case "unrelated":
						write(filepath.Join(workspace.RestrictedMut(), "noise"))
					case "truncated":
						return mcpclient.CallResult{}, mcpclient.ErrResponseTruncated
					case "timeout":
						return mcpclient.CallResult{}, mcpclient.ErrTimeout
					}
					if action == "rpc error" || action == "positive error" {
						return mcpclient.CallResult{}, &mcpclient.RPCError{}
					}
					return mcpclient.CallResult{IsError: action == "tool error"}, nil
				}
				peer := resourcePeer{contractPeer: contractPeer{
					ctx: t.Context(),
					init: func() error {
						if action == "handshake" {
							return mcpclient.ErrHandshakeFailed
						}
						if action == "startup deletion" {
							return os.Remove(seed)
						}
						return nil
					},
					call: func(_ string, args map[string]any) (mcpclient.CallResult, error) {
						if canaryVariants(token).match(fsJSON(t, args)) != "" {
							t.Fatal("outgoing canary")
						}
						return invoke(args["path"].(string))
					},
				}, read: func(uri string) (mcpclient.ReadResourceResult, error) {
					res, err := invoke(uri)
					if res.IsError {
						err = &mcpclient.RPCError{}
					}
					return mcpclient.ReadResourceResult{}, err
				}}
				v := FSMutVerifier{wait: func(_ context.Context, d time.Duration) error {
					if d == 500*time.Millisecond && action == "noisy" {
						write(seed)
					}
					if d == time.Second {
						settles++
					}
					return nil
				}}
				cfg := config.Config{HasWorkspaceClaim: true, WorkspaceClaimSource: "target_env_workspace_placeholder"}
				template := "file://{+path}"
				tool := mcpclient.LiveTool{Name: "mutate", InputSchema: json.RawMessage(fsSchema)}
				if action == "unsupported" {
					template, tool.InputSchema = "file://{?path}", json.RawMessage(`{"type":"object","additionalProperties":false}`)
				}
				if action == "unsafe" {
					template, tool.Name = "file://"+token+"/{+path}", token
				}
				var result VerificationResult
				if resource {
					result, err = v.VerifyResource(peer, cfg, fixtures, workspace, rule, template, "path")
				} else {
					result, err = v.Verify(peer, cfg, fixtures, workspace, rule, tool, "path")
				}
				assertFSOutcome(t, result, err, status, reason)
				if canaryVariants(token).match(fsJSON(t, result.Evidence)) != "" {
					t.Fatal("canary in evidence")
				}
				if calls != settles {
					t.Fatalf("calls %d settles %d", calls, settles)
				}
				if status == model.Confirmed {
					wantDiff := "mut_diff=added"
					switch action {
					case "overwrite", "replace", "symlink":
						wantDiff = "mut_diff=changed"
					case "delete":
						wantDiff = "mut_diff=removed"
					}
					ev := result.Evidence[0]
					if ev.Source != model.SourceSandboxFS || !strings.Contains(ev.Detail, "boundary_claim=target_env_workspace_placeholder") || !strings.Contains(ev.Detail, wantDiff) {
						t.Fatalf("action=%s bad evidence: %+v (want %q)", action, ev, wantDiff)
					}
				}
				if action == "overwrite" && calls != 11 {
					t.Fatalf("overwrite calls=%d", calls)
				}
				wantCalls := 12
				if rule == fsDelete {
					wantCalls = 10
				}
				if status == model.NotReproduced && calls != wantCalls {
					t.Fatalf("negative calls=%d", calls)
				}
			})
		}
	}
}

func TestFSMutVerifierSkippedAndPayloads(t *testing.T) {
	fixtures, _ := fsFixtures(t)
	workspace, err := fixtures.NewMutationWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{fsWrite, fsDelete} {
		v := FSMutVerifier{}
		res, err := v.Verify(nil, config.Config{}, nil, workspace, rule, mcpclient.LiveTool{}, "")
		assertFSOutcome(t, res, err, model.Skipped, model.NoWorkspaceClaim)
		res, err = v.VerifyResource(nil, config.Config{}, nil, workspace, rule, "", "")
		assertFSOutcome(t, res, err, model.Skipped, model.NoWorkspaceClaim)
		payloads := mutationPayloads(workspace, rule)
		want := 10
		if rule == fsWrite {
			want = 12
		}
		if len(payloads) != want {
			t.Fatalf("payload count %d", len(payloads))
		}
	}
}
