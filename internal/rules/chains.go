package rules

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

const (
	chainSharedStateSink = "CHAIN-SHARED-STATE-SINK"
	chainWriteExec       = "CHAIN-WRITE-EXEC"

	maxChainTools = 256
	maxChainEdges = 512
)

// chainCatalog holds additive Schema 1.3 intra-server tool-chain findings
// separately from the frozen Schema 1.2 rule catalog.
var chainCatalog = map[string]rule{
	chainSharedStateSink: {
		model.FamilyToolChain,
		model.High,
		"Shared tool state flows into a high-risk sink in another tool",
		"One MCP tool writes non-scalar state from an input parameter and a distinct tool reads that shared state into a filesystem, command, SSRF, or SQL sink.",
		"Do not pass untrusted tool parameters through shared module-level or instance state without validation; validate or canonicalize values before sink use and keep per-request state isolated.",
		[]string{"CWE-20", "CWE-284"},
	},
	chainWriteExec: {
		model.FamilyToolChain,
		model.High,
		"Workspace file write reaches script execution in another tool",
		"One MCP tool writes a file in the workspace while a distinct tool executes workspace scripts, runs git over the workspace, or dynamically imports workspace paths.",
		"Restrict written paths to a fixed workspace boundary, execute only trusted immutable scripts, and avoid loading or running workspace artifacts modified by other tools.",
		[]string{"CWE-94", "CWE-434"},
	},
}

type chainStateKey struct {
	symbolID   string
	literalKey string
}

type chainWriteBucket struct {
	byTool map[string][]facts.StateWrite
	tools  []string
}

type chainEdge struct {
	finding   model.Finding
	candidate model.ChainCandidate
}

var canonicalChainSinkRuleIDs = map[string]bool{
	traversal:          true,
	traversalWrite:     true,
	traversalDelete:    true,
	weakPathGuard:      true,
	cmdInjection:       true,
	cmdEval:            true,
	cmdArgInjection:    true,
	ssrf:               true,
	ssrfRedirectBypass: true,
	sqlInjection:       true,
	envDynamicLookup:   true,
	envExposure:        true,
	secretReturnLeak:   true,
}

// CanonicalChainSinkRuleID maps raw Opengrep taint rule IDs and canonical
// Schema 1.3 finding IDs to the canonical finding ID used at the static chain
// and Stage 2 escalation boundary. Unknown IDs return "" rather than a
// fabricated oracle finding ID.
func CanonicalChainSinkRuleID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	if mapped, ok := taintFindingIDs[id]; ok {
		return mapped
	}
	if canonicalChainSinkRuleIDs[id] {
		return id
	}
	return ""
}

func chainWriteExecSinkRule(kind string) string {
	switch kind {
	case "script", "git":
		return cmdInjection
	case "dynamic_import":
		return cmdEval
	default:
		return ""
	}
}

func chainServerKey(tool model.ToolFact) string {
	if tool.ServerID != "" {
		return "server:" + tool.ServerID
	}
	if loc := tool.MetadataLocation(); loc != nil && loc.Path != "" {
		return "source:" + loc.Path
	}
	return ""
}

// EvaluateToolChains joins bounded per-tool state and capability summaries
// across distinct tools in the same server. It returns gating CHAIN-* findings
// plus strictly non-gating chain candidates, including the intra-server 3-bit
// Lethal Trifecta heuristic.
func EvaluateToolChains(
	tools []model.ToolFact,
	writes []facts.StateWrite,
	reads []facts.StateReadToSink,
	caps []facts.ToolCapabilitySummary,
	verify bool,
) ([]model.Finding, []model.ChainCandidate) {
	analyzedTools, toolByID := analyzeChainTools(tools)
	if len(analyzedTools) == 0 {
		return nil, nil
	}
	serverByTool := make(map[string]string, len(toolByID))
	for toolID, tool := range toolByID {
		serverByTool[toolID] = chainServerKey(tool)
	}
	capabilities := mergeChainCapabilities(caps, toolByID)

	writeBuckets := indexChainWrites(writes, toolByID)
	readBuckets := indexChainReads(reads, toolByID, writeBuckets)
	trifectas := buildTrifectaCandidates(capabilities, serverByTool)
	if len(trifectas) > maxChainEdges {
		trifectas = trifectas[:maxChainEdges]
	}
	edgeLimit := maxChainEdges - len(trifectas)

	edges := make([]chainEdge, 0, edgeLimit)
	edges = appendSharedStateEdges(edges, writeBuckets, readBuckets, serverByTool, verify, edgeLimit)
	edges = appendWriteExecEdges(edges, capabilities, toolByID, serverByTool, verify, edgeLimit)

	findings := make([]model.Finding, 0, len(edges))
	candidates := make([]model.ChainCandidate, 0, len(edges)+len(trifectas))
	for _, edge := range edges {
		findings = append(findings, edge.finding)
		candidates = append(candidates, edge.candidate)
	}
	candidates = append(candidates, trifectas...)
	if len(findings) > 0 {
		findings = sortChainFindings(findings)
	} else {
		findings = nil
	}
	if len(candidates) > 0 {
		candidates = sortChainCandidates(candidates)
	} else {
		candidates = nil
	}
	return findings, candidates
}

func analyzeChainTools(tools []model.ToolFact) ([]string, map[string]model.ToolFact) {
	sorted := slices.Clone(tools)
	slices.SortStableFunc(sorted, func(a, b model.ToolFact) int {
		return cmp.Or(
			cmp.Compare(a.ToolID, b.ToolID),
			cmp.Compare(a.Name, b.Name),
			compareChainLocationPtr(a.MetadataLocation(), b.MetadataLocation()),
		)
	})
	byID := make(map[string]model.ToolFact, min(len(sorted), maxChainTools))
	ids := make([]string, 0, min(len(sorted), maxChainTools))
	for _, tool := range sorted {
		if tool.ToolID == "" {
			continue
		}
		if _, exists := byID[tool.ToolID]; exists {
			continue
		}
		if len(ids) >= maxChainTools {
			break
		}
		ids = append(ids, tool.ToolID)
		byID[tool.ToolID] = tool
	}
	return ids, byID
}

func mergeChainCapabilities(caps []facts.ToolCapabilitySummary, tools map[string]model.ToolFact) map[string]facts.ToolCapabilitySummary {
	merged := make(map[string]facts.ToolCapabilitySummary)
	for _, cap := range caps {
		if _, ok := tools[cap.ToolID]; !ok {
			continue
		}
		if existing, ok := merged[cap.ToolID]; ok {
			existing.WritesWorkspaceFile = existing.WritesWorkspaceFile || cap.WritesWorkspaceFile
			existing.ExecutesWorkspaceArtifact = existing.ExecutesWorkspaceArtifact || cap.ExecutesWorkspaceArtifact
			existing.ReadsPrivateData = existing.ReadsPrivateData || cap.ReadsPrivateData
			existing.IngestsUntrustedInput = existing.IngestsUntrustedInput || cap.IngestsUntrustedInput
			existing.ExternalEgress = existing.ExternalEgress || cap.ExternalEgress
			if cap.WorkspaceExecKind != "" && (existing.WorkspaceExecKind == "" || cap.WorkspaceExecKind < existing.WorkspaceExecKind) {
				existing.WorkspaceExecKind = cap.WorkspaceExecKind
			}
			merged[cap.ToolID] = existing
			continue
		}
		merged[cap.ToolID] = cap
	}
	return merged
}

func indexChainWrites(writes []facts.StateWrite, tools map[string]model.ToolFact) map[chainStateKey]*chainWriteBucket {
	raw := make(map[chainStateKey]map[string][]facts.StateWrite)
	for _, write := range writes {
		if write.IsScalar || write.SymbolID == "" || write.SourceParam == "" {
			continue
		}
		if _, ok := tools[write.ToolID]; !ok {
			continue
		}
		key := chainStateKey{symbolID: write.SymbolID, literalKey: write.LiteralKey}
		byTool := raw[key]
		if byTool == nil {
			byTool = make(map[string][]facts.StateWrite)
			raw[key] = byTool
		}
		byTool[write.ToolID] = append(byTool[write.ToolID], write)
	}
	buckets := make(map[chainStateKey]*chainWriteBucket, len(raw))
	for key, byTool := range raw {
		bucket := &chainWriteBucket{
			byTool: make(map[string][]facts.StateWrite, len(byTool)),
			tools:  make([]string, 0, len(byTool)),
		}
		for toolID, items := range byTool {
			slices.SortFunc(items, func(a, b facts.StateWrite) int {
				return cmp.Or(cmp.Compare(a.SourceParam, b.SourceParam), compareChainLocation(a.Location, b.Location))
			})
			items = slices.CompactFunc(items, func(a, b facts.StateWrite) bool {
				return a.SourceParam == b.SourceParam
			})
			bucket.byTool[toolID] = items
			bucket.tools = append(bucket.tools, toolID)
		}
		slices.Sort(bucket.tools)
		buckets[key] = bucket
	}
	return buckets
}

func indexChainReads(reads []facts.StateReadToSink, tools map[string]model.ToolFact, writes map[chainStateKey]*chainWriteBucket) map[chainStateKey][]facts.StateReadToSink {
	buckets := make(map[chainStateKey][]facts.StateReadToSink)
	for _, read := range reads {
		if read.SymbolID == "" {
			continue
		}
		if _, ok := tools[read.ToolID]; !ok {
			continue
		}
		key := chainStateKey{symbolID: read.SymbolID, literalKey: read.LiteralKey}
		if _, ok := writes[key]; !ok {
			continue
		}
		buckets[key] = append(buckets[key], read)
	}
	for key, items := range buckets {
		slices.SortFunc(items, func(a, b facts.StateReadToSink) int {
			return cmp.Or(
				cmp.Compare(a.ToolID, b.ToolID),
				cmp.Compare(a.SinkRuleID, b.SinkRuleID),
				cmp.Compare(a.SinkCallee, b.SinkCallee),
				compareChainLocation(a.Location, b.Location),
			)
		})
		items = slices.CompactFunc(items, func(a, b facts.StateReadToSink) bool {
			return a.ToolID == b.ToolID && a.SinkRuleID == b.SinkRuleID &&
				a.SinkCallee == b.SinkCallee && a.Location.Path == b.Location.Path
		})
		buckets[key] = items
	}
	return buckets
}

func appendSharedStateEdges(edges []chainEdge, writes map[chainStateKey]*chainWriteBucket, reads map[chainStateKey][]facts.StateReadToSink, serverByTool map[string]string, verify bool, edgeLimit int) []chainEdge {
	keys := make([]chainStateKey, 0, len(writes))
	for key := range writes {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b chainStateKey) int {
		return cmp.Or(cmp.Compare(a.symbolID, b.symbolID), cmp.Compare(a.literalKey, b.literalKey))
	})
	for _, key := range keys {
		if len(edges) >= edgeLimit {
			return edges
		}
		bucket := writes[key]
		keyReads := reads[key]
		if len(keyReads) == 0 {
			continue
		}
		for _, read := range keyReads {
			for _, toolID := range bucket.tools {
				if toolID == read.ToolID || serverByTool[toolID] != serverByTool[read.ToolID] {
					continue
				}
				for _, write := range bucket.byTool[toolID] {
					if len(edges) >= edgeLimit {
						return edges
					}
					edges = append(edges, buildSharedStateEdge(write, read, verify))
				}
			}
		}
	}
	return edges
}

func appendWriteExecEdges(edges []chainEdge, caps map[string]facts.ToolCapabilitySummary, tools map[string]model.ToolFact, serverByTool map[string]string, verify bool, edgeLimit int) []chainEdge {
	var writers, executors []string
	for toolID, capability := range caps {
		if capability.WritesWorkspaceFile {
			writers = append(writers, toolID)
		}
		if capability.ExecutesWorkspaceArtifact {
			executors = append(executors, toolID)
		}
	}
	slices.Sort(writers)
	slices.Sort(executors)
	for _, writerID := range writers {
		for _, executorID := range executors {
			if writerID == executorID || serverByTool[writerID] != serverByTool[executorID] {
				continue
			}
			if len(edges) >= edgeLimit {
				return edges
			}
			edges = append(edges, buildWriteExecEdge(writerID, executorID, caps[executorID], tools[executorID], verify))
		}
	}
	return edges
}

func buildSharedStateEdge(write facts.StateWrite, read facts.StateReadToSink, verify bool) chainEdge {
	sinkRuleID := CanonicalChainSinkRuleID(read.SinkRuleID)
	if sinkRuleID == "" {
		sinkRuleID = strings.TrimSpace(read.SinkRuleID)
	}
	anchor := strings.Join([]string{
		write.SymbolID,
		write.LiteralKey,
		write.SourceParam,
		sinkRuleID,
		read.SinkCallee,
	}, "\x00")
	fingerprint := model.ChainFingerprint(chainSharedStateSink, read.Location.Path, write.ToolID, read.ToolID, anchor)
	location := read.Location
	finding := staticFinding(
		chainSharedStateSink,
		read.ToolID,
		&location,
		fingerprint,
		model.EvidenceItem{
			Kind:   model.EvidenceInferred,
			Source: model.SourceTreeSitter,
			Detail: "shared_state_sink",
			RedactedExcerpt: fmt.Sprintf(
				"producer=%s source_param=%s symbol=%s literal_key=%s consumer=%s sink_rule=%s sink_callee=%s",
				write.ToolID, write.SourceParam, write.SymbolID, write.LiteralKey,
				read.ToolID, sinkRuleID, read.SinkCallee,
			),
		},
	)
	if verify {
		finding.DynamicStatus = model.NotApplicable
	}
	candidate := model.ChainCandidate{
		Kind:          "shared_state_sink",
		ProducerTools: []string{write.ToolID},
		ConsumerTool:  read.ToolID,
		SharedSymbol:  write.SymbolID,
		LiteralKey:    write.LiteralKey,
		SourceParam:   write.SourceParam,
		SinkRuleID:    sinkRuleID,
		SinkCallee:    read.SinkCallee,
		TaintContext: fmt.Sprintf(
			"source_param=%s symbol=%s literal_key=%s sink_rule=%s sink_callee=%s",
			write.SourceParam, write.SymbolID, write.LiteralKey, sinkRuleID, read.SinkCallee,
		),
	}
	return chainEdge{finding: finding, candidate: candidate}
}

func buildWriteExecEdge(writerID, executorID string, executorCap facts.ToolCapabilitySummary, executor model.ToolFact, verify bool) chainEdge {
	var locationPtr *model.Location
	path := ""
	if loc := executor.MetadataLocation(); loc != nil {
		copyLoc := *loc
		locationPtr = &copyLoc
		path = copyLoc.Path
	}
	anchor := "workspace_exec_kind\x00" + executorCap.WorkspaceExecKind
	fingerprint := model.ChainFingerprint(chainWriteExec, path, writerID, executorID, anchor)
	finding := staticFinding(
		chainWriteExec,
		executorID,
		locationPtr,
		fingerprint,
		model.EvidenceItem{
			Kind:   model.EvidenceInferred,
			Source: model.SourceTreeSitter,
			Detail: "write_exec",
			RedactedExcerpt: fmt.Sprintf(
				"writer=%s executor=%s workspace_exec_kind=%s",
				writerID, executorID, executorCap.WorkspaceExecKind,
			),
		},
	)
	if verify {
		finding.DynamicStatus = model.NotApplicable
	}
	candidate := model.ChainCandidate{
		Kind:          "write_exec",
		ProducerTools: []string{writerID},
		ConsumerTool:  executorID,
		SinkRuleID:    chainWriteExecSinkRule(executorCap.WorkspaceExecKind),
		TaintContext: fmt.Sprintf(
			"writer=%s executor=%s workspace_exec_kind=%s",
			writerID, executorID, executorCap.WorkspaceExecKind,
		),
	}
	return chainEdge{finding: finding, candidate: candidate}
}

func buildTrifectaCandidates(caps map[string]facts.ToolCapabilitySummary, serverByTool map[string]string) []model.ChainCandidate {
	grouped := make(map[string][]string)
	for toolID, capability := range caps {
		if !capability.ReadsPrivateData && !capability.IngestsUntrustedInput && !capability.ExternalEgress {
			continue
		}
		key := serverByTool[toolID]
		grouped[key] = append(grouped[key], toolID)
	}
	keys := make([]string, 0, len(grouped))
	for key := range grouped {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var candidates []model.ChainCandidate
	for _, key := range keys {
		toolIDs := grouped[key]
		slices.Sort(toolIDs)
		var participants []string
		var hasPrivate, hasUntrusted, hasEgress bool
		for _, toolID := range toolIDs {
			cap := caps[toolID]
			if !cap.ReadsPrivateData && !cap.IngestsUntrustedInput && !cap.ExternalEgress {
				continue
			}
			participants = append(participants, toolID)
			hasPrivate = hasPrivate || cap.ReadsPrivateData
			hasUntrusted = hasUntrusted || cap.IngestsUntrustedInput
			hasEgress = hasEgress || cap.ExternalEgress
		}
		if !hasPrivate || !hasUntrusted || !hasEgress {
			continue
		}
		bits := make([]string, 0, 3)
		if hasEgress {
			bits = append(bits, "external_egress")
		}
		if hasPrivate {
			bits = append(bits, "private_data")
		}
		if hasUntrusted {
			bits = append(bits, "untrusted_input")
		}
		candidates = append(candidates, model.ChainCandidate{
			Kind:          "lethal_trifecta",
			ProducerTools: participants,
			TrifectaBits:  bits,
		})
	}
	return candidates
}

func sortChainFindings(findings []model.Finding) []model.Finding {
	slices.SortFunc(findings, func(a, b model.Finding) int {
		return cmp.Or(
			cmp.Compare(chainSeverityRank(b.Severity), chainSeverityRank(a.Severity)),
			cmp.Compare(a.ID, b.ID),
			cmp.Compare(a.Fingerprint, b.Fingerprint),
			cmp.Compare(a.ToolID, b.ToolID),
			compareChainLocationPtr(a.Location, b.Location),
		)
	})
	return slices.CompactFunc(findings, func(a, b model.Finding) bool {
		return a.ID == b.ID && a.Fingerprint == b.Fingerprint
	})
}

func sortChainCandidates(candidates []model.ChainCandidate) []model.ChainCandidate {
	for i := range candidates {
		slices.Sort(candidates[i].ProducerTools)
		slices.Sort(candidates[i].TrifectaBits)
	}
	slices.SortFunc(candidates, compareChainCandidate)
	return slices.CompactFunc(candidates, func(a, b model.ChainCandidate) bool {
		return compareChainCandidate(a, b) == 0
	})
}

func compareChainCandidate(a, b model.ChainCandidate) int {
	return cmp.Or(
		cmp.Compare(a.Kind, b.Kind),
		cmp.Compare(a.ConsumerTool, b.ConsumerTool),
		cmp.Compare(a.SharedSymbol, b.SharedSymbol),
		cmp.Compare(a.LiteralKey, b.LiteralKey),
		cmp.Compare(a.SourceParam, b.SourceParam),
		cmp.Compare(a.SinkRuleID, b.SinkRuleID),
		cmp.Compare(a.SinkCallee, b.SinkCallee),
		slices.Compare(a.ProducerTools, b.ProducerTools),
		slices.Compare(a.TrifectaBits, b.TrifectaBits),
		cmp.Compare(a.TaintContext, b.TaintContext),
	)
}

func chainSeverityRank(severity model.Severity) int {
	switch severity {
	case model.Critical:
		return 5
	case model.High:
		return 4
	case model.Medium:
		return 3
	case model.Low:
		return 2
	case model.Info:
		return 1
	default:
		return 0
	}
}

func compareChainLocation(a, b model.Location) int {
	return cmp.Or(
		cmp.Compare(a.Path, b.Path),
		cmp.Compare(a.StartLine, b.StartLine),
		cmp.Compare(a.StartColumn, b.StartColumn),
		cmp.Compare(a.EndLine, b.EndLine),
		cmp.Compare(a.EndColumn, b.EndColumn),
	)
}

func compareChainLocationPtr(a, b *model.Location) int {
	if a == nil {
		if b == nil {
			return 0
		}
		return -1
	}
	if b == nil {
		return 1
	}
	return compareChainLocation(*a, *b)
}
