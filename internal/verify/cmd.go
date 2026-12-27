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
	return v.verify(session, fixtures, workspace, ruleID, func(ctx context.Context, payload string, matcher, screen canaryMatcher) cmdResponse {
		args, err := SynthesizeArgs(tool.InputSchema, taintedParameter, payload)
		if err != nil || args[taintedParameter] != payload || !screen.safeArguments(tool.Name, args) {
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
	return v.verify(session, fixtures, workspace, ruleID, func(ctx context.Context, payload string, matcher, screen canaryMatcher) cmdResponse {
		uri, err := SynthesizeResourceURI(uriTemplate, taintedParameter, payload)
		if err != nil || !screen.safeArguments("", map[string]any{"uri": uri}) {
			return cmdResponse{err: ErrUnsupportedSchema}
		}
		reply, callErr := session.ReadResource(ctx, uri)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		variant, path, scanErr := matcher.scanReadResource(reply, rpcErr)
		return cmdResponse{variant, path, false, errors.Join(callErr, scanErr)}
	})
}

func (v CMDVerifier) verify(session verifierSession, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID string, call func(context.Context, string, canaryMatcher, canaryMatcher) cmdResponse) (res VerificationResult, err error) {
	if ruleID != cmdInjection && ruleID != cmdCodeEval && ruleID != cmdArgInjection {
		return VerificationResult{Status: model.NotApplicable}, nil
	}
	if ruleID == cmdArgInjection && len(argInjectionPayloads(v.BinaryHint, "", "")) == 0 {
		// No single-token probe can reach either oracle for this binary (e.g. grep):
		// the static finding stays gating with an honest inconclusive outcome.
		return VerificationResult{Status: model.Inconclusive}, nil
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
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err), nil
	}
	initial, err := workspace.Snapshot(ctx)
	if err != nil {
		return verificationFailure(ctx, err), nil
	}
	if err := waitQuiescence(ctx, session, v.wait); err != nil {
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
	screen, err := fixtureScreeningMatcher(fixtures, token)
	if err != nil {
		return VerificationResult{}, err
	}
	toolError := false
	payloads := commandPayloads(ruleID, marker, fixtures.FileID())
	if ruleID == cmdArgInjection {
		payloads = argInjectionPayloads(v.BinaryHint, marker, fixtures.FileID())
	}
	for _, payload := range payloads {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err()), nil
		}
		reply := call(ctx, payload, matcher, screen)
		if errors.Is(reply.err, ErrUnsupportedSchema) {
			return inconclusive(model.UnsupportedSchema), nil
		}
		if reply.variant != "" {
			return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
				Kind: model.EvidenceObserved, Source: model.SourceMCPStdio,
				Detail: fmt.Sprintf("payload=%s variant=%s content_path=%s", payload, reply.variant, reply.path),
			}}}, nil
		}
		if err := waitSettled(ctx, session, v.wait); err != nil {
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
		if deletesWorkspaceFiles(payload) {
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

// deletesWorkspaceFiles reports single-token probes whose only observable
// effect is removing seeded workspace files: find's -delete action and rg's
// --pre=rm preprocessor (rg runs "rm <searched-file>" per searched file).
func deletesWorkspaceFiles(payload string) bool {
	return payload == "-delete" || payload == "--pre=rm"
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
			"--file=" + canaryPath,
		}
	case "tar":
		return []string{
			"--use-compress-program=touch " + markerPath,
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
	case "rg":
		// rg treats the whole --pre value as the program path, so a marker
		// argument cannot be attached; -f/--file only read the canary as patterns.
		return []string{"--pre=rm"}
	case "grep":
		// grep has no execution or file-write option, and -f/--file never echo
		// the canary: no single-token probe reaches either oracle.
		return nil
	default:
		return []string{
			"--output=" + markerPath,
			"-o" + markerPath,
			"--upload-pack=touch " + markerPath,
			"--use-compress-program=touch " + markerPath,
			"-f" + canaryPath,
		}
	}
}
