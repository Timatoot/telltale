package rules

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

func TestChainRuleCatalogMetadata(t *testing.T) {
	cases := []struct {
		id        string
		cwe       []string
		owasp     []string
		normative model.NormativeLevel
	}{
		{chainSharedStateSink, []string{"CWE-20", "CWE-284"}, []string{"MCP02", "MCP06"}, model.NormativeSHOULD},
		{chainWriteExec, []string{"CWE-94", "CWE-434"}, []string{"MCP02", "MCP05"}, model.NormativeMUST},
	}
	for _, tc := range cases {
		meta, ok := FindingMetadata(tc.id)
		if !ok {
			t.Fatalf("FindingMetadata(%q) returned ok=false", tc.id)
		}
		if meta.ID != tc.id || meta.Severity != model.High || meta.Family != model.FamilyToolChain ||
			meta.Title == "" || meta.Summary == "" || meta.Remediation == "" ||
			!slices.Equal(meta.Mappings.CWE, tc.cwe) || !slices.Equal(meta.Mappings.OWASP, tc.owasp) ||
			meta.NormativeLevel != tc.normative {
			t.Fatalf("metadata for %s = %+v", tc.id, meta)
		}
		if _, frozen := catalog[tc.id]; frozen {
			t.Fatalf("%s must stay outside the frozen Schema 1.2 catalog", tc.id)
		}
	}
}

func TestEvaluateToolChainsSharedStateSink(t *testing.T) {
	t.Parallel()
	producer := "py:server.py:producer"
	consumer := "py:server.py:consumer"
	loc := model.Location{Path: "server.py", StartLine: 17, StartColumn: 4, EndLine: 17, EndColumn: 39}
	tools := []model.ToolFact{{ToolID: consumer, Name: "consumer"}, {ToolID: producer, Name: "producer"}}
	writes := []facts.StateWrite{{
		ToolID: producer, SymbolID: "server.py:STATE", LiteralKey: "target", SourceParam: "target",
		Location: model.Location{Path: "server.py", StartLine: 8, StartColumn: 4},
	}}
	reads := []facts.StateReadToSink{{
		ToolID: consumer, SymbolID: "server.py:STATE", LiteralKey: "target",
		SinkRuleID: "cmd-exec", SinkCallee: "subprocess.run", Location: loc,
	}}
	anchor := strings.Join([]string{"server.py:STATE", "target", "target", "CMD-INJECTION", "subprocess.run"}, "\x00")
	wantFP := model.ChainFingerprint(chainSharedStateSink, loc.Path, producer, consumer, anchor)
	for _, verify := range []bool{false, true} {
		findings, candidates := EvaluateToolChains(tools, writes, reads, nil, verify)
		if len(findings) != 1 || len(candidates) != 1 {
			t.Fatalf("verify=%v findings=%+v candidates=%+v", verify, findings, candidates)
		}
		f := findings[0]
		wantDynamic := model.NotRun
		if verify {
			wantDynamic = model.NotApplicable
		}
		if f.ID != chainSharedStateSink || f.Fingerprint != wantFP ||
			f.Severity != model.High || f.Family != model.FamilyToolChain ||
			f.Origin != model.OriginStatic || f.StaticStatus != model.Suspected ||
			f.Confidence != model.ConfidenceMedium || f.DynamicStatus != wantDynamic ||
			f.ToolID != consumer || f.SurfaceID != consumer || f.Location == nil || *f.Location != loc ||
			!slices.Equal(f.Mappings.CWE, []string{"CWE-20", "CWE-284"}) ||
			!slices.Equal(f.Mappings.OWASP, []string{"MCP02", "MCP06"}) ||
			f.NormativeLevel != model.NormativeSHOULD {
			t.Fatalf("verify=%v finding = %+v", verify, f)
		}
		evidence := chainEvidenceText(f)
		for _, want := range []string{producer, "source_param=target", "symbol=server.py:STATE", "literal_key=target", "sink_rule=CMD-INJECTION", "sink_callee=subprocess.run"} {
			if !strings.Contains(evidence, want) {
				t.Fatalf("evidence missing %q: %q", want, evidence)
			}
		}
		candidate := candidates[0]
		if candidate.Kind != "shared_state_sink" || !slices.Equal(candidate.ProducerTools, []string{producer}) ||
			candidate.ConsumerTool != consumer || candidate.SharedSymbol != "server.py:STATE" ||
			candidate.LiteralKey != "target" || candidate.SourceParam != "target" ||
			candidate.SinkRuleID != "CMD-INJECTION" || candidate.SinkCallee != "subprocess.run" ||
			candidate.TaintContext == "" ||
			!strings.Contains(candidate.TaintContext, "target") ||
			!strings.Contains(candidate.TaintContext, "subprocess.run") {
			t.Fatalf("candidate = %+v", candidate)
		}
	}
}

func TestEvaluateToolChainsSharedStateNegatives(t *testing.T) {
	t.Parallel()
	producer := "py:server.py:producer"
	consumer := "py:server.py:consumer"
	tools := []model.ToolFact{{ToolID: producer}, {ToolID: consumer}}
	baseWrite := facts.StateWrite{
		ToolID: producer, SymbolID: "server.py:STATE", LiteralKey: "target", SourceParam: "target",
		Location: model.Location{Path: "server.py", StartLine: 4, StartColumn: 1},
	}
	baseRead := facts.StateReadToSink{
		ToolID: consumer, SymbolID: "server.py:STATE", LiteralKey: "target",
		SinkRuleID: "cmd-exec", SinkCallee: "subprocess.run",
		Location: model.Location{Path: "server.py", StartLine: 9, StartColumn: 1},
	}
	cases := []struct {
		name   string
		tools  []model.ToolFact
		writes []facts.StateWrite
		reads  []facts.StateReadToSink
	}{
		{name: "scalar write suppressed", tools: tools, writes: func() []facts.StateWrite {
			w := baseWrite
			w.IsScalar = true
			return []facts.StateWrite{w}
		}(), reads: []facts.StateReadToSink{baseRead}},
		{name: "same tool", tools: tools, writes: []facts.StateWrite{baseWrite}, reads: func() []facts.StateReadToSink {
			r := baseRead
			r.ToolID = producer
			return []facts.StateReadToSink{r}
		}()},
		{name: "literal key mismatch", tools: tools, writes: []facts.StateWrite{baseWrite}, reads: func() []facts.StateReadToSink {
			r := baseRead
			r.LiteralKey = "other"
			return []facts.StateReadToSink{r}
		}()},
		{name: "symbol mismatch", tools: tools, writes: []facts.StateWrite{baseWrite}, reads: func() []facts.StateReadToSink {
			r := baseRead
			r.SymbolID = "server.py:OTHER"
			return []facts.StateReadToSink{r}
		}()},
		{name: "empty symbol", tools: tools, writes: func() []facts.StateWrite {
			w := baseWrite
			w.SymbolID = ""
			return []facts.StateWrite{w}
		}(), reads: func() []facts.StateReadToSink {
			r := baseRead
			r.SymbolID = ""
			return []facts.StateReadToSink{r}
		}()},
		{name: "no source param", tools: tools, writes: func() []facts.StateWrite {
			w := baseWrite
			w.SourceParam = ""
			return []facts.StateWrite{w}
		}(), reads: []facts.StateReadToSink{baseRead}},
		{name: "different server instances", tools: []model.ToolFact{
			{ToolID: producer, ServerID: "server:a"},
			{ToolID: consumer, ServerID: "server:b"},
		}, writes: []facts.StateWrite{baseWrite}, reads: []facts.StateReadToSink{baseRead}},
		{name: "unanalyzed tools", tools: []model.ToolFact{{ToolID: "py:server.py:other"}}, writes: []facts.StateWrite{baseWrite}, reads: []facts.StateReadToSink{baseRead}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, candidates := EvaluateToolChains(tc.tools, tc.writes, tc.reads, nil, false)
			if len(findings) != 0 || len(candidates) != 0 {
				t.Fatalf("findings=%+v candidates=%+v", findings, candidates)
			}
			if candidates != nil {
				t.Fatalf("expected nil candidates, got %#v", candidates)
			}
		})
	}
}

func TestEvaluateToolChainsWriteExec(t *testing.T) {
	t.Parallel()
	writer := "ts:server.ts:writer"
	executor := "ts:server.ts:runner"
	writerLoc := model.Location{Path: "server.ts", StartLine: 5, StartColumn: 1, EndLine: 5, EndColumn: 20}
	executorLoc := model.Location{Path: "server.ts", StartLine: 12, StartColumn: 1, EndLine: 12, EndColumn: 25}
	tools := []model.ToolFact{
		{ToolID: executor, SourceLocation: &executorLoc},
		{ToolID: writer, SourceLocation: &writerLoc},
	}
	caps := []facts.ToolCapabilitySummary{
		{ToolID: executor, ExecutesWorkspaceArtifact: true, WorkspaceExecKind: "git"},
		{ToolID: writer, WritesWorkspaceFile: true},
	}
	wantAnchor := "workspace_exec_kind\x00git"
	wantFP := model.ChainFingerprint(chainWriteExec, executorLoc.Path, writer, executor, wantAnchor)
	for _, verify := range []bool{false, true} {
		findings, candidates := EvaluateToolChains(tools, nil, nil, caps, verify)
		if len(findings) != 1 || len(candidates) != 1 {
			t.Fatalf("verify=%v findings=%+v candidates=%+v", verify, findings, candidates)
		}
		f := findings[0]
		wantDynamic := model.NotRun
		if verify {
			wantDynamic = model.NotApplicable
		}
		if f.ID != chainWriteExec || f.Fingerprint != wantFP || f.Severity != model.High ||
			f.Family != model.FamilyToolChain || f.Origin != model.OriginStatic ||
			f.StaticStatus != model.Suspected || f.DynamicStatus != wantDynamic ||
			f.ToolID != executor || f.SurfaceID != executor ||
			f.Location == nil || *f.Location != executorLoc ||
			!slices.Equal(f.Mappings.CWE, []string{"CWE-94", "CWE-434"}) ||
			!slices.Equal(f.Mappings.OWASP, []string{"MCP02", "MCP05"}) ||
			f.NormativeLevel != model.NormativeMUST {
			t.Fatalf("verify=%v finding = %+v", verify, f)
		}
		evidence := chainEvidenceText(f)
		for _, want := range []string{writer, executor, "workspace_exec_kind=git"} {
			if !strings.Contains(evidence, want) {
				t.Fatalf("evidence missing %q: %q", want, evidence)
			}
		}
		candidate := candidates[0]
		if candidate.Kind != "write_exec" || !slices.Equal(candidate.ProducerTools, []string{writer}) ||
			candidate.ConsumerTool != executor || candidate.SinkRuleID != "CMD-INJECTION" ||
			!strings.Contains(candidate.TaintContext, "git") {
			t.Fatalf("candidate = %+v", candidate)
		}
	}
}

func TestEvaluateToolChainsWriteExecNegativesAndDedup(t *testing.T) {
	t.Parallel()
	writer := "py:server.py:both"
	other := "py:server.py:runner"
	tools := []model.ToolFact{{ToolID: writer}, {ToolID: other}}
	sameToolCaps := []facts.ToolCapabilitySummary{{
		ToolID: writer, WritesWorkspaceFile: true, ExecutesWorkspaceArtifact: true, WorkspaceExecKind: "script",
	}}
	if findings, candidates := EvaluateToolChains(tools, nil, nil, sameToolCaps, false); len(findings) != 0 || len(candidates) != 0 {
		t.Fatalf("same-tool write/exec emitted findings=%+v candidates=%+v", findings, candidates)
	}
	onlyWriter := []facts.ToolCapabilitySummary{{ToolID: writer, WritesWorkspaceFile: true}}
	if findings, candidates := EvaluateToolChains(tools, nil, nil, onlyWriter, false); len(findings) != 0 || len(candidates) != 0 {
		t.Fatalf("writer-only emitted findings=%+v candidates=%+v", findings, candidates)
	}
	crossServerTools := []model.ToolFact{
		{ToolID: writer, ServerID: "server:a"},
		{ToolID: other, ServerID: "server:b"},
	}
	crossServerCaps := []facts.ToolCapabilitySummary{
		{ToolID: writer, WritesWorkspaceFile: true},
		{ToolID: other, ExecutesWorkspaceArtifact: true, WorkspaceExecKind: "script"},
	}
	if findings, candidates := EvaluateToolChains(crossServerTools, nil, nil, crossServerCaps, false); len(findings) != 0 || len(candidates) != 0 {
		t.Fatalf("cross-server write/exec emitted findings=%+v candidates=%+v", findings, candidates)
	}
	duplicated := []facts.ToolCapabilitySummary{
		{ToolID: writer, WritesWorkspaceFile: true},
		{ToolID: other, ExecutesWorkspaceArtifact: true, WorkspaceExecKind: "script"},
		{ToolID: writer, WritesWorkspaceFile: true},
		{ToolID: other, ExecutesWorkspaceArtifact: true, WorkspaceExecKind: "script"},
	}
	findings, candidates := EvaluateToolChains(tools, nil, nil, duplicated, false)
	if len(findings) != 1 || len(candidates) != 1 {
		t.Fatalf("duplicate capabilities emitted findings=%+v candidates=%+v", findings, candidates)
	}
}

func TestEvaluateToolChainsTrifectaNonGating(t *testing.T) {
	t.Parallel()
	readTool := "py:server.py:read_secret"
	fetchTool := "py:server.py:fetch_url"
	sendTool := "py:server.py:send_mail"
	tools := []model.ToolFact{{ToolID: sendTool}, {ToolID: fetchTool}, {ToolID: readTool}}
	caps := []facts.ToolCapabilitySummary{
		{ToolID: sendTool, ExternalEgress: true},
		{ToolID: readTool, ReadsPrivateData: true},
		{ToolID: fetchTool, IngestsUntrustedInput: true},
	}
	for _, verify := range []bool{false, true} {
		findings, candidates := EvaluateToolChains(tools, nil, nil, caps, verify)
		if len(findings) != 0 {
			t.Fatalf("trifecta emitted findings: %+v", findings)
		}
		if len(candidates) != 1 {
			t.Fatalf("trifecta candidates = %+v", candidates)
		}
		candidate := candidates[0]
		wantProducers := []string{readTool, fetchTool, sendTool}
		slices.Sort(wantProducers)
		wantBits := []string{"external_egress", "private_data", "untrusted_input"}
		if candidate.Kind != "lethal_trifecta" || !slices.Equal(candidate.ProducerTools, wantProducers) ||
			!slices.Equal(candidate.TrifectaBits, wantBits) || candidate.ConsumerTool != "" {
			t.Fatalf("trifecta candidate = %+v", candidate)
		}
	}
	partial := []facts.ToolCapabilitySummary{
		{ToolID: readTool, ReadsPrivateData: true},
		{ToolID: fetchTool, IngestsUntrustedInput: true},
	}
	if findings, candidates := EvaluateToolChains(tools, nil, nil, partial, false); len(findings) != 0 || len(candidates) != 0 {
		t.Fatalf("partial trifecta emitted findings=%+v candidates=%+v", findings, candidates)
	}
	allBits := []facts.ToolCapabilitySummary{{
		ToolID: readTool, ReadsPrivateData: true, IngestsUntrustedInput: true, ExternalEgress: true,
	}}
	if findings, candidates := EvaluateToolChains(tools, nil, nil, allBits, false); len(findings) != 0 ||
		len(candidates) != 1 || !slices.Equal(candidates[0].ProducerTools, []string{readTool}) {
		t.Fatalf("single-tool trifecta findings=%+v candidates=%+v", findings, candidates)
	}
	crossServerBits := []model.ToolFact{
		{ToolID: readTool, ServerID: "server:a"},
		{ToolID: fetchTool, ServerID: "server:b"},
		{ToolID: sendTool, ServerID: "server:c"},
	}
	if findings, candidates := EvaluateToolChains(crossServerBits, nil, nil, []facts.ToolCapabilitySummary{
		{ToolID: readTool, ReadsPrivateData: true},
		{ToolID: fetchTool, IngestsUntrustedInput: true},
		{ToolID: sendTool, ExternalEgress: true},
	}, false); len(findings) != 0 || len(candidates) != 0 {
		t.Fatalf("cross-server trifecta findings=%+v candidates=%+v", findings, candidates)
	}
}

func TestEvaluateToolChainsToolCapAndDeterminism(t *testing.T) {
	t.Parallel()
	const totalTools = 300
	tools := make([]model.ToolFact, 0, totalTools)
	for i := range totalTools {
		id := fmt.Sprintf("py:server.py:tool-%03d", i)
		loc := model.Location{Path: "server.py", StartLine: i + 1, StartColumn: 1}
		tools = append(tools, model.ToolFact{ToolID: id, Name: fmt.Sprintf("tool-%03d", i), SourceLocation: &loc})
	}
	toolID := func(i int) string { return fmt.Sprintf("py:server.py:tool-%03d", i) }
	writes := []facts.StateWrite{
		{ToolID: toolID(0), SymbolID: "server.py:STATE", LiteralKey: "inside", SourceParam: "payload", Location: model.Location{Path: "server.py", StartLine: 10}},
		{ToolID: toolID(255), SymbolID: "server.py:STATE", LiteralKey: "boundary", SourceParam: "payload", Location: model.Location{Path: "server.py", StartLine: 11}},
		{ToolID: toolID(0), SymbolID: "server.py:STATE", LiteralKey: "excluded_read", SourceParam: "payload", Location: model.Location{Path: "server.py", StartLine: 12}},
		{ToolID: toolID(256), SymbolID: "server.py:STATE", LiteralKey: "excluded_write", SourceParam: "payload", Location: model.Location{Path: "server.py", StartLine: 13}},
	}
	reads := []facts.StateReadToSink{
		{ToolID: toolID(1), SymbolID: "server.py:STATE", LiteralKey: "inside", SinkRuleID: "cmd-exec", SinkCallee: "subprocess.run", Location: model.Location{Path: "server.py", StartLine: 20}},
		{ToolID: toolID(0), SymbolID: "server.py:STATE", LiteralKey: "boundary", SinkRuleID: "cmd-exec", SinkCallee: "subprocess.run", Location: model.Location{Path: "server.py", StartLine: 21}},
		{ToolID: toolID(299), SymbolID: "server.py:STATE", LiteralKey: "excluded_read", SinkRuleID: "cmd-exec", SinkCallee: "subprocess.run", Location: model.Location{Path: "server.py", StartLine: 22}},
		{ToolID: toolID(1), SymbolID: "server.py:STATE", LiteralKey: "excluded_write", SinkRuleID: "cmd-exec", SinkCallee: "subprocess.run", Location: model.Location{Path: "server.py", StartLine: 23}},
	}
	origTools := slices.Clone(tools)
	origWrites := slices.Clone(writes)
	origReads := slices.Clone(reads)

	findings, candidates := EvaluateToolChains(tools, writes, reads, nil, false)
	if len(findings) != 2 || len(candidates) != 2 {
		t.Fatalf("cap findings=%+v candidates=%+v", findings, candidates)
	}
	for _, candidate := range candidates {
		if candidate.Kind != "shared_state_sink" || candidate.LiteralKey != "inside" && candidate.LiteralKey != "boundary" {
			t.Fatalf("unexpected candidate = %+v", candidate)
		}
	}
	if !reflect.DeepEqual(tools, origTools) || !reflect.DeepEqual(writes, origWrites) || !reflect.DeepEqual(reads, origReads) {
		t.Fatal("EvaluateToolChains mutated its inputs")
	}

	revTools := slices.Clone(tools)
	slices.Reverse(revTools)
	revWrites := slices.Clone(writes)
	slices.Reverse(revWrites)
	revReads := slices.Clone(reads)
	slices.Reverse(revReads)
	againFindings, againCandidates := EvaluateToolChains(revTools, revWrites, revReads, nil, false)
	if !reflect.DeepEqual(findings, againFindings) || !reflect.DeepEqual(candidates, againCandidates) {
		t.Fatalf("input order changed output:\nfindings %+v\nagain %+v\ncandidates %+v\nagain %+v",
			findings, againFindings, candidates, againCandidates)
	}
}

func TestEvaluateToolChainsEdgeCapAndDeterminism(t *testing.T) {
	t.Parallel()
	tools := []model.ToolFact{
		{ToolID: "py:server.py:shared-consumer"},
		{ToolID: "py:server.py:shared-producer"},
	}
	writes := make([]facts.StateWrite, 0, 300)
	reads := make([]facts.StateReadToSink, 0, 300)
	for i := range 300 {
		key := fmt.Sprintf("key-%03d", i)
		writes = append(writes, facts.StateWrite{
			ToolID: "py:server.py:shared-producer", SymbolID: "server.py:STATE", LiteralKey: key,
			SourceParam: "payload", Location: model.Location{Path: "server.py", StartLine: i + 1},
		})
		reads = append(reads, facts.StateReadToSink{
			ToolID: "py:server.py:shared-consumer", SymbolID: "server.py:STATE", LiteralKey: key,
			SinkRuleID: "cmd-exec", SinkCallee: "subprocess.run", Location: model.Location{Path: "server.py", StartLine: i + 1},
		})
	}
	var caps []facts.ToolCapabilitySummary
	for i := range 20 {
		writerID := fmt.Sprintf("py:server.py:writer-%02d", i)
		executorID := fmt.Sprintf("py:server.py:executor-%02d", i)
		loc := model.Location{Path: "server.py", StartLine: i + 1}
		tools = append(tools,
			model.ToolFact{ToolID: writerID, SourceLocation: &loc},
			model.ToolFact{ToolID: executorID, SourceLocation: &loc},
		)
		caps = append(caps,
			facts.ToolCapabilitySummary{ToolID: writerID, WritesWorkspaceFile: true},
			facts.ToolCapabilitySummary{ToolID: executorID, ExecutesWorkspaceArtifact: true, WorkspaceExecKind: "script"},
		)
	}
	findings, candidates := EvaluateToolChains(tools, writes, reads, caps, false)
	if len(findings) != maxChainEdges || len(candidates) != maxChainEdges {
		t.Fatalf("capped findings=%d candidates=%d, want %d", len(findings), len(candidates), maxChainEdges)
	}
	counts := map[string]int{}
	for _, finding := range findings {
		counts[finding.ID]++
	}
	if counts[chainSharedStateSink] != 300 || counts[chainWriteExec] != maxChainEdges-300 {
		t.Fatalf("capped finding counts = %+v", counts)
	}
	if len(findings) > maxChainEdges {
		t.Fatalf("edge cap exceeded: %d", len(findings))
	}

	revTools := slices.Clone(tools)
	slices.Reverse(revTools)
	revWrites := slices.Clone(writes)
	slices.Reverse(revWrites)
	revReads := slices.Clone(reads)
	slices.Reverse(revReads)
	revCaps := slices.Clone(caps)
	slices.Reverse(revCaps)
	againFindings, againCandidates := EvaluateToolChains(revTools, revWrites, revReads, revCaps, false)
	if !reflect.DeepEqual(findings, againFindings) || !reflect.DeepEqual(candidates, againCandidates) {
		t.Fatal("edge cap selection is not deterministic across input order")
	}
}

func TestEvaluateToolChainsNoQuadraticBlowup(t *testing.T) {
	t.Parallel()
	const toolCount = 128
	const perTool = 64
	tools := make([]model.ToolFact, 0, toolCount)
	writes := make([]facts.StateWrite, 0, toolCount*perTool)
	reads := make([]facts.StateReadToSink, 0, toolCount*perTool)
	for i := range toolCount {
		toolID := fmt.Sprintf("py:server.py:tool-%03d", i)
		tools = append(tools, model.ToolFact{ToolID: toolID})
		for j := range perTool {
			writes = append(writes, facts.StateWrite{
				ToolID: toolID, SymbolID: "server.py:STATE", LiteralKey: "target",
				SourceParam: fmt.Sprintf("param-%02d", j),
				Location:    model.Location{Path: "server.py", StartLine: i*perTool + j + 1},
			})
			reads = append(reads, facts.StateReadToSink{
				ToolID: toolID, SymbolID: "server.py:STATE", LiteralKey: "target",
				SinkRuleID: "cmd-exec", SinkCallee: fmt.Sprintf("sink-%02d", j),
				Location: model.Location{Path: "server.py", StartLine: i*perTool + j + 1},
			})
		}
	}
	findings, candidates := EvaluateToolChains(tools, writes, reads, nil, false)
	if len(findings) != maxChainEdges || len(candidates) != maxChainEdges {
		t.Fatalf("large join findings=%d candidates=%d, want %d", len(findings), len(candidates), maxChainEdges)
	}
}

func TestEvaluateToolChainsDeduplicatesRepeatedFacts(t *testing.T) {
	t.Parallel()
	producer := "py:server.py:producer"
	consumer := "py:server.py:consumer"
	tools := []model.ToolFact{{ToolID: producer}, {ToolID: consumer}}
	write := facts.StateWrite{
		ToolID: producer, SymbolID: "server.py:STATE", LiteralKey: "target", SourceParam: "target",
		Location: model.Location{Path: "server.py", StartLine: 4, StartColumn: 1},
	}
	read := facts.StateReadToSink{
		ToolID: consumer, SymbolID: "server.py:STATE", LiteralKey: "target",
		SinkRuleID: "cmd-exec", SinkCallee: "subprocess.run",
		Location: model.Location{Path: "server.py", StartLine: 9, StartColumn: 1},
	}
	writes := []facts.StateWrite{write, write, write}
	reads := []facts.StateReadToSink{read, read, read}
	findings, candidates := EvaluateToolChains(tools, writes, reads, nil, false)
	if len(findings) != 1 || len(candidates) != 1 {
		t.Fatalf("dedup findings=%+v candidates=%+v", findings, candidates)
	}
}

func chainEvidenceText(f model.Finding) string {
	var b strings.Builder
	for _, item := range f.Evidence {
		b.WriteString(item.Detail)
		b.WriteByte(' ')
		b.WriteString(item.RedactedExcerpt)
		b.WriteByte('\n')
	}
	return b.String()
}
