//go:build staticacceptance

package probe

import (
	"context"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/report"
)

func TestExtensionsProbeSARIFSchema(t *testing.T) {
	tokenA := strings.Join([]string{"p1", "sarif", "principal", "a", "0123456789"}, "-")
	tokenB := strings.Join([]string{"p1", "sarif", "principal", "b", "9876543210"}, "-")

	t.Run("compliant 2026-07-28", func(t *testing.T) {
		mock := newP1MockServer(t, p1Compliant, tokenA, tokenB)
		result, err := Run(context.Background(), p1RunConfig(mock, tokenA, tokenB))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(result.Report.Findings) != 0 {
			t.Fatalf("compliant findings = %+v", result.Report.Findings)
		}
		sarifData, err := report.RenderSARIFWithSecrets(result.Report, report.RedactionSecrets{
			Extra: []string{tokenA, tokenB},
		}, nil)
		if err != nil {
			t.Fatalf("render SARIF: %v", err)
		}
		validateP0SARIFSchema(t, sarifData)
	})

	t.Run("vulnerable 2026-07-28 all 18 P1 IDs", func(t *testing.T) {
		mock := newP1MockServer(t, p1Vulnerable, tokenA, tokenB)
		result, err := Run(context.Background(), p1RunConfig(mock, tokenA, tokenB))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(result.Report.Findings) < len(p1AllFindingIDs()) {
			t.Fatalf("findings = %d, want at least %d", len(result.Report.Findings), len(p1AllFindingIDs()))
		}
		sarifData, err := report.RenderSARIFWithSecrets(result.Report, report.RedactionSecrets{
			Extra: []string{tokenA, tokenB},
		}, nil)
		if err != nil {
			t.Fatalf("render SARIF: %v", err)
		}
		validateP0SARIFSchema(t, sarifData)
	})
}
