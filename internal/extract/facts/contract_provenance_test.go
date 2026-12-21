package facts

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestContractArgvReadOnlyClosedRules(t *testing.T) {
	lit := func(values ...string) []ContractArgvElement {
		out := make([]ContractArgvElement, 0, len(values))
		for _, v := range values {
			out = append(out, ContractArgvElement{Literal: v, IsLiteral: true})
		}
		return out
	}
	dynamic := ContractArgvElement{}
	for _, elems := range [][]ContractArgvElement{
		lit("demo-cli", "--version"),
		lit("demo-tool", "version"),
		lit("demo-cli", "--help"),
		lit("ffmpeg", "-i", "-f", "null", "-"),
		append(lit("demo-cli", "models", "list"), dynamic),
		lit("osascript", "-e", `tell application "DemoApp" to get text of front document`),
		lit("ffprobe", "-show_format", "file.mp4"),
	} {
		if !ContractArgvReadOnly(elems) {
			t.Errorf("expected read-only argv %+v", elems)
		}
	}

	for _, tc := range []struct {
		name  string
		elems []ContractArgvElement
	}{
		{"shell binary", lit("bash", "-lc", "echo hi")},
		{"interpreter", lit("python3", "--version")},
		{"denied rm", lit("rm", "-rf", "x")},
		{"denied git", lit("git", "--version")},
		{"delete verb", lit("demo-cli", "models", "delete")},
		{"delete verb before dynamic then status", append(append(lit("demo-cli", "delete"), dynamic), lit("status")...)},
		{"dynamic leading command then info", []ContractArgvElement{{Literal: "demo-cli", IsLiteral: true}, {}, {Literal: "info", IsLiteral: true}}},
		{"destroy before flag then list", lit("demo-cli", "destroy", "--format", "list")},
		{"mutating flag short", lit("demo-cli", "list", "-o", "out.txt")},
		{"mutating flag redirect", lit("demo-cli", "list", ">", "out.txt")},
		{"mutating flag delete", lit("demo-cli", "list", "--delete")},
		{"ffmpeg output file", lit("ffmpeg", "-i", "in.mp4", "out.mp4")},
		{"ffmpeg trailing dynamic output", []ContractArgvElement{
			{Literal: "ffmpeg", IsLiteral: true}, {Literal: "-i", IsLiteral: true}, {},
			{Literal: "-f", IsLiteral: true}, {Literal: "null", IsLiteral: true}, {Literal: "-", IsLiteral: true}, {},
		}},
		{"osascript mutating", lit("osascript", "-e", `do shell script "rm -rf /"`)},
		{"osascript dynamic", []ContractArgvElement{{Literal: "osascript", IsLiteral: true}, {Literal: "-e", IsLiteral: true}, {}}},
		{"empty", nil},
		{"unresolved binary", []ContractArgvElement{{IsLiteral: false}, {Literal: "--version", IsLiteral: true}}},
	} {
		if ContractArgvReadOnly(tc.elems) {
			t.Errorf("%s: expected rejection for %+v", tc.name, tc.elems)
		}
	}
}

func TestContractLiteralProofs(t *testing.T) {
	if !ContractAppleScriptReadOnly(`tell application "DemoApp" to get name of every document`) {
		t.Fatal("safe AppleScript query rejected")
	}
	if !ContractAppleScriptReadOnly(`tell application "DemoApp" to get text of front document`) {
		t.Fatal("second safe AppleScript query rejected")
	}
	for _, script := range []string{
		`do shell script "rm -rf /"`,
		`tell application "DemoApp" to set name of front document to "x"`,
		`tell application "DemoApp" to close front document`,
		`tell application "DemoApp" to delete item 1`,
		`tell application "DemoApp" to write text to document`,
		`tell app "X" to get name; do  shell script "rm -rf /"`,
		"delete\tfront document",
		`tell application "DemoApp" to get name; do script "rm -rf /"`,
		`tell application "DemoApp" to get name; run script file`,
		`tell application "DemoApp" to get name; key code 36`,
		`tell application "DemoApp" to get name; store script s in f`,
	} {
		if ContractAppleScriptReadOnly(script) {
			t.Errorf("AppleScript %q should be rejected", script)
		}
	}
	if ContractStringLocalPath("HTTPS://example.com") || ContractStringLocalPath("http://localhost") || !ContractStringLocalPath("local/path") {
		t.Fatal("local path literal classification failed")
	}
	if ContractSafeTempSegment("../escape") || ContractSafeTempSegment("a/b") || ContractSafeTempSegment(`a\b`) || !ContractSafeTempSegment("input.tmp") {
		t.Fatal("safe temp segment classification failed")
	}
}

func TestCallChainContractRequirementPropagation(t *testing.T) {
	entryLoc := model.Location{Path: "app.py", StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 4}
	sinkLoc := model.Location{Path: "helper.py", StartLine: 3, EndLine: 3, StartColumn: 2, EndColumn: 8}
	helper := FunctionSummary{
		Path: "helper.py", Name: "helper",
		Params: []Formal{{Name: "args", Span: sinkLoc}, {Name: "location", Span: sinkLoc}},
		Sinks: []FunctionSink{{
			Match:    opengrep.SinkMatch{RuleID: "exec", Span: sinkLoc, NormalizedCallee: "subprocess.Popen"},
			Contract: []ContractRequirement{{Slot: Slot{Position: 1}, ReadOnlyArgv: true}},
		}},
	}
	networkHelper := FunctionSummary{
		Path: "net.py", Name: "load",
		Params: []Formal{{Name: "location", Span: sinkLoc}},
		Sinks: []FunctionSink{{
			Match:    opengrep.SinkMatch{RuleID: "network", Span: sinkLoc, NormalizedCallee: "requests.get"},
			Contract: []ContractRequirement{{Slot: Slot{Position: 1}, LocalPath: true}},
		}},
	}
	entry := FunctionSummary{
		Path: "app.py", Name: "entry", Params: []Formal{{Name: "x", Span: entryLoc}},
		Edges: []CallEdge{
			{Local: &helper, Span: entryLoc, ContractArgs: []ContractArg{{Position: 1, ReadOnlyArgv: true}}},
			{Local: &helper, Span: entryLoc, ContractArgs: []ContractArg{{Position: 1, ReadOnlyArgv: false}}},
			{Local: &networkHelper, Span: entryLoc, ContractArgs: []ContractArg{{Position: 1, LocalPath: true}}},
			{Local: &networkHelper, Span: entryLoc, ContractArgs: []ContractArg{{Position: 1, LocalPath: false}}},
		},
	}
	var r Result
	budget := 1 << 20
	Propagate(t.Context(), &entry, Surface{ID: "py:app.py:entry", Name: "entry", ToolID: "py:app.py:entry"}, nil, &r, &budget)

	var execSafe, execUnsafe, netSafe, netUnsafe int
	for _, m := range r.Matches {
		switch m.RuleID {
		case "exec":
			if m.Span != sinkLoc || m.NormalizedCallee != "subprocess.Popen" {
				t.Fatalf("unexpected exec match %+v", m)
			}
			switch {
			case m.ContractReadOnlySafe && m.ContractNonDestructive:
				execSafe++
			case !m.ContractReadOnlySafe && !m.ContractNonDestructive:
				execUnsafe++
			default:
				t.Fatalf("inconsistent exec provenance %+v", m)
			}
		case "network":
			if m.Span != sinkLoc || m.NormalizedCallee != "requests.get" {
				t.Fatalf("unexpected network match %+v", m)
			}
			if m.ContractUnreachableNetwork {
				netSafe++
			} else {
				netUnsafe++
			}
		}
	}
	if execSafe != 1 || execUnsafe != 1 || netSafe != 1 || netUnsafe != 1 {
		t.Fatalf("propagated matches = %+v (exec safe=%d unsafe=%d net safe=%d unsafe=%d)", r.Matches, execSafe, execUnsafe, netSafe, netUnsafe)
	}

	keywordEntry := FunctionSummary{
		Path: "app.py", Name: "keywordEntry", Params: []Formal{{Name: "x", Span: entryLoc}},
		Edges: []CallEdge{{Local: &helper, Span: entryLoc, ContractArgs: []ContractArg{{Keyword: "args", ReadOnlyArgv: true}}}},
	}
	var keywordResult Result
	budget = 1 << 20
	Propagate(t.Context(), &keywordEntry, Surface{ID: "py:app.py:keywordEntry", Name: "keywordEntry", ToolID: "py:app.py:keywordEntry"}, nil, &keywordResult, &budget)
	if len(keywordResult.Matches) != 1 || !keywordResult.Matches[0].ContractReadOnlySafe || !keywordResult.Matches[0].ContractNonDestructive {
		t.Fatalf("keyword argument requirement not matched: %+v", keywordResult.Matches)
	}

	// A requirement is only resolved across a one-hop caller edge.
	mid := FunctionSummary{Path: "app.py", Name: "mid", Params: []Formal{{Name: "args", Span: entryLoc}}}
	mid.Edges = []CallEdge{{Local: &helper, Span: entryLoc, ContractArgs: []ContractArg{{Position: 1, ReadOnlyArgv: true}}}}
	twoHop := FunctionSummary{
		Path: "app.py", Name: "entry2", Params: []Formal{{Name: "x", Span: entryLoc}},
		Edges: []CallEdge{{Local: &mid, Span: entryLoc, ContractArgs: []ContractArg{{Position: 1, ReadOnlyArgv: true}}}},
	}
	var r2 Result
	budget = 1 << 20
	Propagate(t.Context(), &twoHop, Surface{ID: "py:app.py:entry2", Name: "entry2", ToolID: "py:app.py:entry2"}, nil, &r2, &budget)
	if len(r2.Matches) != 1 || r2.Matches[0].ContractReadOnlySafe || r2.Matches[0].ContractNonDestructive {
		t.Fatalf("two-hop requirement unexpectedly satisfied: %+v", r2.Matches)
	}
	if !slices.Equal(r2.Matches[0].CallChain, []string{"entry2()", "app.py:mid()", "helper.py:helper()", "subprocess.Popen"}) {
		t.Fatalf("unexpected two-hop chain %+v", r2.Matches[0].CallChain)
	}
}

func TestCallChainContractFlagsPreserved(t *testing.T) {
	loc := model.Location{Path: "a.py", StartLine: 2, EndLine: 2, StartColumn: 3, EndColumn: 4}
	helper := FunctionSummary{Path: "a.py", Name: "helper", Sinks: []FunctionSink{{
		Match: opengrep.SinkMatch{RuleID: "fs-write", Span: loc, NormalizedCallee: "open",
			ContractReadOnlySafe: true, ContractNonDestructive: true, ContractIdempotentInit: true},
	}}}
	entry := FunctionSummary{Path: "a.py", Name: "entry", Edges: []CallEdge{{Local: &helper, Span: loc}}}
	var r Result
	budget := 1 << 20
	Propagate(t.Context(), &entry, Surface{ID: "py:a.py:entry", ToolID: "py:a.py:entry"}, nil, &r, &budget)
	if len(r.Matches) != 1 {
		t.Fatalf("matches = %+v", r.Matches)
	}
	m := r.Matches[0]
	if !m.ContractReadOnlySafe || !m.ContractNonDestructive || !m.ContractIdempotentInit {
		t.Fatalf("lost sink flags: %+v", m)
	}
}
