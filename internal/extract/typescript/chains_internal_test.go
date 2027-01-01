package typescript

import (
	"testing"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

func TestAppendTSChainCapEventBounded(t *testing.T) {
	body := &handlerBody{}
	f := &sourceFile{}
	for i := range 512 {
		f.appendTSChainCapEvent(body, model.Location{Path: "server.ts", StartLine: i + 1}, facts.ToolCapabilitySummary{WritesWorkspaceFile: true})
	}
	if len(body.chainCapEvents) != maxTSChainCapEvents {
		t.Fatalf("cap events = %d, want %d", len(body.chainCapEvents), maxTSChainCapEvents)
	}
}
