package verify

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestWeakPathGuardIsStaticOnly(t *testing.T) {
	for _, id := range []string{"FS-WEAK-PATH-GUARD", "FS-PATH-TRAVERSAL"} {
		f := model.Finding{ID: id, DynamicStatus: model.NotRun}
		if got := staticOnlyFinding(f); got != (id == "FS-WEAK-PATH-GUARD") {
			t.Fatalf("staticOnlyFinding(%s) = %v", id, got)
		}
	}
}
