package facts

import (
	"cmp"
	"slices"

	"github.com/Timatoot/telltale/internal/model"
)

// StateWrite records a bounded, CST-free tool-parameter write into
// module-level or class-instance state.
type StateWrite struct {
	ToolID      string
	SymbolID    string // "<module>:<var>" or "class:<module>:<class>.<attr>"
	LiteralKey  string // optional dict/map literal key
	SourceParam string // tool parameter name feeding the write
	IsScalar    bool   // true for bool/int/float/literal-only writes
	Location    model.Location
}

// StateReadToSink records a read of module-level or class-instance state
// flowing into an attributed filesystem, command, SSRF, or SQL sink.
type StateReadToSink struct {
	ToolID     string
	SymbolID   string
	LiteralKey string
	SinkRuleID string
	SinkCallee string
	Location   model.Location
}

// ToolCapabilitySummary captures workspace and Lethal Trifecta capabilities
// for one extracted tool.
type ToolCapabilitySummary struct {
	ToolID                    string
	WritesWorkspaceFile       bool
	ExecutesWorkspaceArtifact bool
	WorkspaceExecKind         string // "script" | "git" | "dynamic_import"
	ReadsPrivateData          bool
	IngestsUntrustedInput     bool
	ExternalEgress            bool
}

func compareLocation(a, b model.Location) int {
	return cmp.Or(
		cmp.Compare(a.Path, b.Path),
		cmp.Compare(a.StartLine, b.StartLine),
		cmp.Compare(a.StartColumn, b.StartColumn),
		cmp.Compare(a.EndLine, b.EndLine),
		cmp.Compare(a.EndColumn, b.EndColumn),
	)
}

// SortChainFacts orders per-tool chain summaries deterministically in place.
func SortChainFacts(writes *[]StateWrite, reads *[]StateReadToSink, caps *[]ToolCapabilitySummary) {
	if writes != nil {
		slices.SortStableFunc(*writes, func(a, b StateWrite) int {
			return cmp.Or(
				cmp.Compare(a.ToolID, b.ToolID),
				cmp.Compare(a.SymbolID, b.SymbolID),
				cmp.Compare(a.LiteralKey, b.LiteralKey),
				cmp.Compare(a.SourceParam, b.SourceParam),
				compareLocation(a.Location, b.Location),
			)
		})
	}
	if reads != nil {
		slices.SortStableFunc(*reads, func(a, b StateReadToSink) int {
			return cmp.Or(
				cmp.Compare(a.ToolID, b.ToolID),
				cmp.Compare(a.SymbolID, b.SymbolID),
				cmp.Compare(a.LiteralKey, b.LiteralKey),
				cmp.Compare(a.SinkRuleID, b.SinkRuleID),
				cmp.Compare(a.SinkCallee, b.SinkCallee),
				compareLocation(a.Location, b.Location),
			)
		})
	}
	if caps != nil {
		slices.SortStableFunc(*caps, func(a, b ToolCapabilitySummary) int {
			return cmp.Compare(a.ToolID, b.ToolID)
		})
	}
}
