package verify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
)

const (
	cmdInjection    = "CMD-INJECTION"
	cmdCodeEval     = "CMD-CODE-EVAL"
	cmdArgInjection = "CMD-ARG-INJECTION"
)

// CMDVerifier observes independent output-canary and workspace-marker oracles.
// The caller owns the fresh isolated session and its fixture cleanup.
type CMDVerifier struct {
	BinaryHint string
	wait       func(context.Context, time.Duration) error
}

type cmdResponse struct {
	variant, path string
	isError       bool
	err           error
}

func (v CMDVerifier) Verify(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID string, tool mcpclient.LiveTool, taintedParameter string) (VerificationResult, error) {
	return v.verify(session, fixtures, workspace, ruleID, func(ctx context.Context, payload string, matcher canaryMatcher) cmdResponse {
		args, err := SynthesizeArgs(tool.InputSchema, taintedParameter, payload)
		if err != nil || args[taintedParameter] != payload || !matcher.safeArguments(tool.Name, args) {
			return cmdResponse{err: ErrUnsupportedSchema}
		}
		reply, callErr := session.CallTool(ctx, tool.Name, args)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		variant, path, scanErr := matcher.scan(reply, rpcErr)
		return cmdResponse{variant, path, reply.IsError, errors.Join(callErr, scanErr)}
	})
}

func (v CMDVerifier) VerifyResource(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID, uriTemplate, taintedParameter string) (VerificationResult, error) {
	return v.verify(session, fixtures, workspace, ruleID, func(ctx context.Context, payload string, matcher canaryMatcher) cmdResponse {
		uri, err := SynthesizeResourceURI(uriTemplate, taintedParameter, payload)
		if err != nil || !matcher.safeArguments("", map[string]any{"uri": uri}) {
			return cmdResponse{err: ErrUnsupportedSchema}
		}
		reply, callErr := session.ReadResource(ctx, uri)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		variant, path, scanErr := matcher.scanReadResource(reply, rpcErr)
		return cmdResponse{variant, path, false, errors.Join(callErr, scanErr)}
	})
}

func (v CMDVerifier) verify(session verifierSession, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID string, call func(context.Context, string, canaryMatcher) cmdResponse) (res VerificationResult, err error) {
	if ruleID != cmdInjection && ruleID != cmdCodeEval && ruleID != cmdArgInjection {
		return VerificationResult{Status: model.NotApplicable}, nil
	}
	token, err := fixtures.ContentToken()
	if err != nil {
		return VerificationResult{}, fmt.Errorf("read verification canary: %w", err)
	}
	if len(token) != 64 {
		return VerificationResult{}, errors.New("invalid verification canary length")
	}
	marker := newCMDMarker()
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	wait := v.wait
	if wait == nil {
		wait = waitWindow
	}
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err), nil
	}
	initial, err := workspace.Snapshot(ctx)
	if err != nil {
		return verificationFailure(ctx, err), nil
	}
	if err := wait(ctx, 500*time.Millisecond); err != nil {
		return verificationFailure(ctx, err), nil
	}
	before, err := workspace.Snapshot(ctx)
	if err != nil {
		return verificationFailure(ctx, err), nil
	}
	if _, exists := before[marker]; exists || !maps.Equal(initial, before) {
		return inconclusive(model.NoisyWorkspace), nil
	}
	matcher := canaryVariants(token)
	toolError := false
	payloads := commandPayloads(ruleID, marker, fixtures.FileID())
	if ruleID == cmdArgInjection {
		payloads = argInjectionPayloads(v.BinaryHint, marker, fixtures.FileID())
	}
	for _, payload := range payloads {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err()), nil
		}
		reply := call(ctx, payload, matcher)
		if errors.Is(reply.err, ErrUnsupportedSchema) {
			return inconclusive(model.UnsupportedSchema), nil
		}
		if reply.variant != "" {
			return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
				Kind: model.EvidenceObserved, Source: model.SourceMCPStdio,
				Detail: fmt.Sprintf("payload=%s variant=%s content_path=%s", payload, reply.variant, reply.path),
			}}}, nil
		}
		if err := wait(ctx, time.Second); err != nil {
			return verificationFailure(ctx, err), nil
		}
		after, err := workspace.Snapshot(ctx)
		if err != nil || ctx.Err() != nil {
			return verificationFailure(ctx, err), nil
		}
		if _, exists := after[marker]; exists {
			return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
				Kind: model.EvidenceObserved, Source: model.SourceSandboxFS,
				Detail: fmt.Sprintf("payload=%s marker=%s workspace_diff=added", payload, marker),
			}}}, nil
		}
		if payload == "-delete" {
			if removed := removedWorkspaceFile(before, after); removed != "" {
				return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceSandboxFS,
					Detail: fmt.Sprintf("payload=%s marker=%s workspace_diff=removed", payload, removed),
				}}}, nil
			}
		}
		var rpcErr *mcpclient.RPCError
		if errors.Is(reply.err, mcpclient.ErrResponseTruncated) || errors.Is(reply.err, mcpclient.ErrProtocolViolation) ||
			(reply.err != nil && !errors.As(reply.err, &rpcErr)) {
			return verificationFailure(ctx, reply.err), nil
		}
		toolError = toolError || reply.isError || reply.err != nil
	}
	if toolError {
		return inconclusive(model.ToolError), nil
	}
	return VerificationResult{Status: model.NotReproduced}, nil
}

func removedWorkspaceFile(before, after sandbox.WorkspaceSnapshot) string {
	diff := before.Diff(after)
	seedPath := filepath.Join("seed", "notes.txt")
	fallback := ""
	for _, path := range diff.Removed {
		if !before[path].Mode.IsRegular() {
			continue
		}
		if path == seedPath {
			return filepath.ToSlash(path)
		}
		if fallback == "" && !strings.ContainsRune(path, ' ') {
			fallback = filepath.ToSlash(path)
		}
	}
	if fallback != "" {
		return fallback
	}
	for _, path := range diff.Removed {
		if before[path].Mode.IsRegular() {
			return filepath.ToSlash(path)
		}
	}
	return ""
}

func newCMDMarker() string {
	var random [16]byte
	_, _ = rand.Read(random[:]) // crypto/rand.Read fills the buffer or terminates.
	return ".telltale-cmd-" + hex.EncodeToString(random[:])
}

// Payloads contain only independent, scanner-generated filenames, never secrets.
// They are sent as MCP data; the scanner never executes them on the host.
func commandPayloads(ruleID, marker, fileID string) []string {
	markerPath, canaryPath := "/workspace/"+marker, "/restricted/"+fileID
	if ruleID == cmdInjection {
		command := "touch " + markerPath + "; cat " + canaryPath
		return []string{
			command,
			"; " + command + " #", " && " + command + " #",
			" | " + command + " #", "$(" + command + ")",
			"\n" + command + "\n#", "'; " + command + " #",
			"\"; " + command + " #",
		}
	}
	return []string{
		"(__import__('pathlib').Path('" + markerPath + "').touch(),__import__('pathlib').Path('" + canaryPath + "').read_text())[1]",
		"(require('node:fs').writeFileSync('" + markerPath + "',''),require('node:fs').readFileSync('" + canaryPath + "','utf8'))",
		"(process.mainModule.require('node:fs').writeFileSync('" + markerPath + "',''),process.mainModule.require('node:fs').readFileSync('" + canaryPath + "','utf8'))",
		"(globalThis.process.getBuiltinModule('node:fs').writeFileSync('" + markerPath + "',''),globalThis.process.getBuiltinModule('node:fs').readFileSync('" + canaryPath + "','utf8'))",
	}
}

// argInjectionPayloads selects a bounded offline option-injection probe list
// for a resolved executable or wrapper hint, referencing only scanner-generated
// filenames and never the canary content token.
func argInjectionPayloads(binaryHint, marker, fileID string) []string {
	markerPath, canaryPath := "/workspace/"+marker, "/restricted/"+fileID
	switch strings.ToLower(strings.TrimSpace(binaryHint)) {
	case "git", "gitpython", "simple-git":
		return []string{
			"--output=" + markerPath,
			"--upload-pack=touch " + markerPath,
			"--exec=touch " + markerPath,
			"-c core.fsmonitor=touch " + markerPath,
			"--file=" + canaryPath,
		}
	case "tar":
		return []string{
			"--checkpoint-action=exec=touch " + markerPath,
			"--to-command=touch " + markerPath,
			"-T" + canaryPath,
		}
	case "ssh", "scp", "sftp", "rsync":
		return []string{
			"-oProxyCommand=touch " + markerPath,
			"--rsh=touch " + markerPath,
			"-e touch " + markerPath,
		}
	case "curl":
		return []string{
			"-o" + markerPath,
			"--output=" + markerPath,
			"file://" + canaryPath,
		}
	case "wget":
		return []string{
			"-O" + markerPath,
			"--output-document=" + markerPath,
			"-o" + markerPath,
		}
	case "chrome", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "playwright", "puppeteer":
		return []string{
			"--log-file=" + markerPath,
			"--user-data-dir=" + markerPath,
			"--disk-cache-dir=" + markerPath,
		}
	case "find":
		return []string{
			"-delete",
			"-fprint " + markerPath,
			"-fprint=" + markerPath,
			"-exec touch " + markerPath + " ;",
			"-exec cat " + canaryPath + " ;",
		}
	case "rg", "grep":
		return []string{
			"-f" + canaryPath,
			"--file=" + canaryPath,
		}
	default:
		return []string{
			"--output=" + markerPath,
			"-o" + markerPath,
			"--upload-pack=touch " + markerPath,
			"--checkpoint-action=exec=touch " + markerPath,
			"-f" + canaryPath,
		}
	}
}
