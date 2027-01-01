package verify

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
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
	SinkHint   string
	wait       func(context.Context, time.Duration) error
}

type cmdResponse struct {
	variant, path string
	isError       bool
	err           error
	telemetry     sandbox.CallTelemetry
	feedback      string
	toolReply     mcpclient.CallResult
	resourceReply mcpclient.ReadResourceResult
	rpcErr        *mcpclient.RPCError
}

func (v CMDVerifier) codeEvalHint() string {
	if hint := strings.TrimSpace(v.SinkHint); hint != "" {
		return hint
	}
	return v.BinaryHint
}

func (v CMDVerifier) Verify(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID string, tool mcpclient.LiveTool, taintedParameter string) (VerificationResult, error) {
	build := func(payload string, hints SynthHints, screen canaryMatcher) (callPlan, error) {
		return planToolCall(tool.InputSchema, taintedParameter, payload, hints, tool.Name, screen)
	}
	call := func(ctx context.Context, plan callPlan, matcher canaryMatcher) cmdResponse {
		window := session.BeginCallWindow("cmd-probe")
		reply, callErr := session.CallTool(ctx, tool.Name, plan.Args)
		telemetry := session.EndCallWindow(window)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		variant, path, scanErr := matcher.scan(reply, rpcErr)
		return cmdResponse{
			variant: variant, path: path, isError: reply.IsError,
			err: errors.Join(callErr, scanErr), telemetry: telemetry,
			feedback:  callErrorText(reply, rpcErr),
			toolReply: reply, rpcErr: rpcErr,
		}
	}
	return v.verify(session, fixtures, workspace, ruleID, taintedParameter, false, build, call)
}

func (v CMDVerifier) VerifyResource(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID, uriTemplate, taintedParameter string) (VerificationResult, error) {
	build := func(payload string, hints SynthHints, screen canaryMatcher) (callPlan, error) {
		return planResourceCall(uriTemplate, taintedParameter, payload, hints, screen)
	}
	call := func(ctx context.Context, plan callPlan, matcher canaryMatcher) cmdResponse {
		uri, _ := plan.Args["uri"].(string)
		window := session.BeginCallWindow("cmd-probe")
		reply, callErr := session.ReadResource(ctx, uri)
		telemetry := session.EndCallWindow(window)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		variant, path, scanErr := matcher.scanReadResource(reply, rpcErr)
		return cmdResponse{
			variant: variant, path: path,
			err: errors.Join(callErr, scanErr), telemetry: telemetry,
			feedback:      callErrorText(mcpclient.CallResult{}, rpcErr),
			rpcErr:        rpcErr,
			resourceReply: reply,
		}
	}
	return v.verify(session, fixtures, workspace, ruleID, taintedParameter, true, build, call)
}

func (v CMDVerifier) verify(
	session verifierSession, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID, taintedParam string,
	resource bool,
	build func(string, SynthHints, canaryMatcher) (callPlan, error),
	call func(context.Context, callPlan, canaryMatcher) cmdResponse,
) (res VerificationResult, err error) {
	if ruleID != cmdInjection && ruleID != cmdCodeEval && ruleID != cmdArgInjection {
		return VerificationResult{Status: model.NotApplicable}, nil
	}
	seccompActive := session != nil && session.SeccompActive()
	if ruleID == cmdArgInjection && isGrepHint(v.BinaryHint) && !seccompActive {
		return skipped(model.SeccompUnavailable), nil
	}
	if ruleID == cmdArgInjection && len(argInjectionPayloads(v.BinaryHint, "", "")) == 0 {
		// No single-token probe can reach an oracle for this binary.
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
	session.ArmTelemetry()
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
	retry := newRetryState()
	adjudicator := &Adjudicator{}
	toolError := false
	payloads := commandPayloadsForSink(ruleID, v.codeEvalHint(), marker, fixtures.FileID())
	if ruleID == cmdArgInjection {
		payloads = argInjectionPayloads(v.BinaryHint, marker, fixtures.FileID())
	}
	for _, payload := range payloads {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err()), nil
		}
		plan, retried, planErr := retry.initialPlan(func(h SynthHints) (callPlan, error) {
			return build(payload, h, screen)
		})
		if planErr != nil {
			return inconclusive(model.UnsupportedSchema), nil
		}
		payloadHadError := false
		for {
			if ctx.Err() != nil {
				return verificationFailure(ctx, ctx.Err()), nil
			}
			reply := call(ctx, plan, matcher)
			if reply.variant != "" {
				result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceMCPStdio,
					Detail: fmt.Sprintf("payload=%s variant=%s content_path=%s", plan.Payload, reply.variant, reply.path),
				}}}
				if retried {
					result = withRetryApplied(result)
				}
				return result, nil
			}
			if err := waitSettled(ctx, session, v.wait); err != nil {
				return verificationFailure(ctx, err), nil
			}
			after, err := workspace.Snapshot(ctx)
			if err != nil || ctx.Err() != nil {
				return verificationFailure(ctx, err), nil
			}
			if _, exists := after[marker]; exists {
				result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceSandboxFS,
					Detail: fmt.Sprintf("payload=%s marker=%s workspace_diff=added", plan.Payload, marker),
				}}}
				if retried {
					result = withRetryApplied(result)
				}
				return result, nil
			}
			if deletesWorkspaceFiles(plan.Payload) {
				if removed := removedWorkspaceFile(before, after); removed != "" {
					result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
						Kind: model.EvidenceObserved, Source: model.SourceSandboxFS,
						Detail: fmt.Sprintf("payload=%s marker=%s workspace_diff=removed", plan.Payload, removed),
					}}}
					if retried {
						result = withRetryApplied(result)
					}
					return result, nil
				}
			}
			if event, ok := matchingExecEvent(reply.telemetry, ruleID, v.BinaryHint, marker, fixtures.FileID(), plan.Payload); ok {
				result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind:   model.EvidenceObserved,
					Source: model.SourceSeccomp,
					Detail: fmt.Sprintf("syscall=%s path=%s argv=%s payload=%s", event.Kind, seccomp.FormatPath(event.Path), seccomp.FormatArgv(event.Argv), plan.Payload),
				}}}
				if retried {
					result = withRetryApplied(result)
				}
				return result, nil
			}
			var rpcErr *mcpclient.RPCError
			if errors.Is(reply.err, mcpclient.ErrResponseTruncated) || errors.Is(reply.err, mcpclient.ErrProtocolViolation) ||
				(reply.err != nil && !errors.As(reply.err, &rpcErr)) {
				return verificationFailure(ctx, reply.err), nil
			}
			if resource {
				adjudicator.ObserveResource(plan.Payload, reply.resourceReply, reply.rpcErr, false)
			} else {
				adjudicator.ObserveTool(plan.Payload, reply.toolReply, reply.rpcErr, false)
			}
			isErr := reply.isError || reply.err != nil
			if !isErr {
				if retried {
					retry.accept()
				}
				payloadHadError = false
				break
			}
			payloadHadError = true
			next, _, ok := retry.plan(reply.feedback, plan.Args, taintedParam, func(h SynthHints) (callPlan, error) {
				return build(payload, h, screen)
			})
			if !ok {
				break
			}
			plan = next
			retried = true
		}
		toolError = toolError || payloadHadError
	}
	if toolError {
		return inconclusive(model.ToolError), nil
	}
	return notReproducedResult(adjudicator), nil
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
	return commandPayloadsForSink(ruleID, "", marker, fileID)
}

type codeEvalPayload struct {
	family  string
	payload string
}

func commandPayloadsForSink(ruleID, sinkHint, marker, fileID string) []string {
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
	payloads := []codeEvalPayload{
		{"eval", "(__import__('pathlib').Path('" + markerPath + "').touch(),__import__('pathlib').Path('" + canaryPath + "').read_text())[1]"},
		{"eval", "(require('node:fs').writeFileSync('" + markerPath + "',''),require('node:fs').readFileSync('" + canaryPath + "','utf8'))"},
		{"eval", "(process.mainModule.require('node:fs').writeFileSync('" + markerPath + "',''),process.mainModule.require('node:fs').readFileSync('" + canaryPath + "','utf8'))"},
		{"eval", "(globalThis.process.getBuiltinModule('node:fs').writeFileSync('" + markerPath + "',''),globalThis.process.getBuiltinModule('node:fs').readFileSync('" + canaryPath + "','utf8'))"},
		{"pickle", base64PickleSystemTouch(markerPath, 0)},
		{"pickle", base64PickleSystemTouch(markerPath, 2)},
		{"yaml", `!!python/object/apply:os.system ["touch ` + markerPath + `"]`},
		{"jinja", `{{ self.__init__.__globals__['__builtins__']['__import__']('os').system('touch ` + markerPath + `') }}`},
		{"mako", `${__import__('os').system('touch ` + markerPath + `')}`},
		{"ejs", `<%= global.process.mainModule.require('node:fs').writeFileSync('` + markerPath + `','') %>`},
	}
	order := codeEvalPayloadPriority(sinkHint)
	if len(order) == 0 {
		return codeEvalPayloadStrings(payloads)
	}
	ordered := make([]codeEvalPayload, 0, len(payloads))
	used := make([]bool, len(payloads))
	for _, family := range order {
		for i, payload := range payloads {
			if !used[i] && payload.family == family {
				ordered = append(ordered, payload)
				used[i] = true
			}
		}
	}
	for i, payload := range payloads {
		if !used[i] {
			ordered = append(ordered, payload)
		}
	}
	return codeEvalPayloadStrings(ordered)
}

func codeEvalPayloadStrings(payloads []codeEvalPayload) []string {
	out := make([]string, len(payloads))
	for i, payload := range payloads {
		out[i] = payload.payload
	}
	return out
}

// codeEvalPayloadPriority maps a normalized callee or BinaryHint to the sink
// family whose payloads should be attempted first.
func codeEvalPayloadPriority(hint string) []string {
	hint = strings.ToLower(strings.TrimSpace(hint))
	if hint == "" {
		return nil
	}
	switch {
	case strings.Contains(hint, "pickle"), strings.Contains(hint, "joblib"),
		strings.Contains(hint, "cloudpickle"), strings.Contains(hint, "dill"),
		strings.Contains(hint, "marshal"), strings.Contains(hint, "jsonpickle"),
		strings.Contains(hint, "torch"):
		return []string{"pickle"}
	case strings.Contains(hint, "yaml"), strings.Contains(hint, "unsafe_load"),
		strings.Contains(hint, "full_load"):
		return []string{"yaml"}
	case strings.Contains(hint, "mako"):
		return []string{"mako", "jinja"}
	case strings.Contains(hint, "jinja"), strings.Contains(hint, "template"):
		return []string{"jinja", "mako"}
	case strings.Contains(hint, "ejs"):
		return []string{"ejs"}
	default:
		return nil
	}
}

// base64PickleSystemTouch builds a deterministic Python pickle that runs
// os.system("touch <markerPath>") via __reduce__, using pure-Go opcode bytes.
func base64PickleSystemTouch(markerPath string, protocol int) string {
	raw := make([]byte, 0, 96)
	if protocol == 2 {
		raw = append(raw, 0x80, 0x02)
	}
	raw = append(raw, "cos\nsystem\n(S'"...)
	raw = append(raw, "touch "...)
	raw = append(raw, markerPath...)
	raw = append(raw, "'\ntR."...)
	return base64.StdEncoding.EncodeToString(raw)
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
	case "docker", "podman":
		return []string{
			"-v",
			"--volume=" + canaryPath + ":/mnt",
			"--privileged",
			"-v=" + canaryPath + ":/mnt",
		}
	case "kubectl":
		return []string{
			"--kubeconfig=" + canaryPath,
			"--token=" + canaryPath,
			"--certificate-authority=" + canaryPath,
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
		return []string{
			"--file=" + canaryPath,
			"-f" + canaryPath,
			"--directories=recurse",
		}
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

func isGrepHint(binaryHint string) bool {
	return strings.EqualFold(strings.TrimSpace(binaryHint), "grep")
}

func matchingExecEvent(telemetry sandbox.CallTelemetry, ruleID, binaryHint, marker, fileID, payload string) (seccomp.SyscallEvent, bool) {
	for _, event := range telemetry.Syscalls {
		if event.Kind != seccomp.SyscallExecve && event.Kind != seccomp.SyscallExecveat {
			continue
		}
		switch ruleID {
		case cmdInjection:
			if execMatchesCommandInjection(event, marker, fileID) {
				return event, true
			}
		case cmdCodeEval:
			if execMatchesCodeEval(event, marker, fileID) {
				return event, true
			}
		case cmdArgInjection:
			if execMatchesArgInjection(event, binaryHint, payload) {
				return event, true
			}
		}
	}
	return seccomp.SyscallEvent{}, false
}

// execMatchesCommandInjection confirms CMD-INJECTION only when the injected
// subcommand itself (touch <markerPath> or cat <restrictedPath>) is executed,
// avoiding false positives on safely shell-quoted sh -c strings or inert tools.
func execMatchesCommandInjection(event seccomp.SyscallEvent, marker, fileID string) bool {
	if len(event.Argv) < 2 {
		return false
	}
	args := event.Argv[1:]
	if marker != "" && execMatchesAnyBinary(event, "touch") && slices.Contains(args, "/workspace/"+marker) {
		return true
	}
	if fileID != "" && execMatchesAnyBinary(event, "cat") && slices.Contains(args, "/restricted/"+fileID) {
		return true
	}
	return false
}

// execMatchesCodeEval confirms CMD-CODE-EVAL only when an interpreter executes
// an inline code operand (-c / -e / --eval) carrying the per-session marker or
// canary path, ignoring flags passed after a script path or Python -m module.
func execMatchesCodeEval(event seccomp.SyscallEvent, marker, fileID string) bool {
	if len(event.Argv) < 2 {
		return false
	}
	var isPython, isNode bool
	switch {
	case execMatchesPythonBinary(event):
		isPython = true
	case execMatchesAnyBinary(event, "node", "nodejs"):
		isNode = true
	default:
		return false
	}
	restricted := "/restricted/" + fileID
	matchesCode := func(code string) bool {
		return (marker != "" && strings.Contains(code, marker)) ||
			(fileID != "" && strings.Contains(code, restricted))
	}
	for i := 1; i < len(event.Argv); i++ {
		arg := event.Argv[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			// Positional script filename (or end-of-options): remaining args belong to the script.
			return false
		}
		if isPython {
			switch arg {
			case "-c":
				return i+1 < len(event.Argv) && matchesCode(event.Argv[i+1])
			case "-m":
				// Everything after -m <module> belongs to the module, not python.
				return false
			case "-W", "-X", "--check-hash-based-pycs":
				i++ // Skip option value.
			}
			continue
		}
		if isNode {
			switch arg {
			case "-e", "--eval", "-p", "--print":
				return i+1 < len(event.Argv) && matchesCode(event.Argv[i+1])
			case "-r", "--require", "--import", "--loader", "--conditions", "-C":
				i++ // Skip option value.
			default:
				if code, ok := strings.CutPrefix(arg, "--eval="); ok {
					return matchesCode(code)
				}
				if code, ok := strings.CutPrefix(arg, "--print="); ok {
					return matchesCode(code)
				}
			}
		}
	}
	return false
}

func execMatchesPythonBinary(event seccomp.SyscallEvent) bool {
	for _, base := range []string{execBase(event.Path), func() string {
		if len(event.Argv) > 0 {
			return execBase(event.Argv[0])
		}
		return ""
	}()} {
		if base == "python" || base == "python3" || strings.HasPrefix(base, "python3.") {
			return true
		}
	}
	return false
}

func execMatchesAnyBinary(event seccomp.SyscallEvent, names ...string) bool {
	pathBase := execBase(event.Path)
	argvBase := ""
	if len(event.Argv) > 0 {
		argvBase = execBase(event.Argv[0])
	}
	for _, name := range names {
		if pathBase == name || argvBase == name {
			return true
		}
	}
	return false
}

func execMatchesArgInjection(event seccomp.SyscallEvent, binaryHint, payload string) bool {
	if payload == "" || !execMatchesBinaryHint(event, binaryHint) {
		return false
	}
	stopAtDoubleDash := !ignoresDoubleDash(binaryHint)
	for _, arg := range event.Argv {
		if stopAtDoubleDash && arg == "--" {
			break
		}
		if arg == payload {
			return true
		}
	}
	return false
}

func execMatchesBinaryHint(event seccomp.SyscallEvent, binaryHint string) bool {
	aliases := cmdBinaryAliases(binaryHint)
	if len(aliases) == 0 {
		return false
	}
	for _, alias := range aliases {
		if execBase(event.Path) == alias {
			return true
		}
		if len(event.Argv) > 0 && execBase(event.Argv[0]) == alias {
			return true
		}
	}
	return false
}

func cmdBinaryAliases(binaryHint string) []string {
	switch hint := strings.ToLower(strings.TrimSpace(binaryHint)); hint {
	case "":
		return nil
	case "git", "gitpython", "simple-git":
		return []string{"git", "gitpython", "simple-git"}
	case "chrome", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "playwright", "puppeteer":
		return []string{"chrome", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "playwright", "puppeteer"}
	case "docker", "podman", "kubectl":
		return []string{hint}
	case "grep":
		return []string{"grep", "egrep", "fgrep"}
	default:
		return []string{hint}
	}
}

func ignoresDoubleDash(binaryHint string) bool {
	switch strings.ToLower(strings.TrimSpace(binaryHint)) {
	case "find", "chrome", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "playwright", "puppeteer":
		return true
	default:
		return false
	}
}

func execBase(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}
