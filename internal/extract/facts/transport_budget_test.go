package facts

import (
	"reflect"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestTransportMountBranchBudgetAndDeterminism(t *testing.T) {
	var idx TransportIndex
	idx.Declare(1, "sse", model.Location{Path: "server.py", StartLine: 1})
	for parent := uintptr(2); parent < 42; parent++ {
		idx.Mount(1, parent)
		idx.Options(parent).Auth = parent%2 == 0
		idx.Options(parent).Bind(new("127.0.0.1"))
	}
	mods := []TransportModuleSummary{idx.ExportSummary("server.py", model.LangPython)}
	small := 300
	if got := LinkTransports(t.Context(), mods, &small); got != nil || small >= 0 {
		t.Fatalf("budget not enforced: %d %+v", small, got)
	}
	large := 1 << 20
	first := LinkTransports(t.Context(), mods, &large)
	large = 1 << 20
	second := LinkTransports(t.Context(), mods, &large)
	if len(first) != 40 || !reflect.DeepEqual(first, second) {
		t.Fatalf("nondeterministic expansion: %+v %+v", first, second)
	}
	for i, tr := range first {
		if tr.TransportID != model.TransportIDForLanguage(model.LangPython, "server.py", "sse", i+1) {
			t.Fatalf("%+v", tr)
		}
	}
}
