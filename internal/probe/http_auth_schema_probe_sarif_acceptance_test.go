//go:build staticacceptance

package probe

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
)

func validateP0SARIFSchema(t *testing.T, data []byte) {
	t.Helper()
	schema := filepath.Join("..", "report", "testdata", "sarif-2.1.0.schema.json")
	if _, err := os.Stat(schema); err != nil {
		t.Fatalf("missing vendored SARIF schema: %v", err)
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile("report.sarif", data, 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "report.sarif")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "check-jsonschema", "--schemafile", schema, file)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("SARIF schema validation failed: %v\n%s", err, out)
	}
}

func TestHTTPOAuthSchemaProbeSARIFSchema(t *testing.T) {
	t.Run("compliant 2026-07-28", func(t *testing.T) {
		mock := newP0MockServer(t, p0Compliant, "", "")
		tlsConfig := mock.server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		result, err := Run(context.Background(), Config{
			TargetURL:          mock.url(),
			Endpoint:           mock.url(),
			Era:                "auto",
			AllowPrivateTarget: true,
			RequestTimeout:     5 * time.Second,
			ProbeBudget:        30 * time.Second,
			TLSConfig:          tlsConfig,
			Policy:             model.Policy{FailOn: "high"},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		sarifData, err := report.RenderSARIFWithSecrets(result.Report, report.RedactionSecrets{}, nil)
		if err != nil {
			t.Fatalf("render SARIF: %v", err)
		}
		validateP0SARIFSchema(t, sarifData)
	})

	t.Run("vulnerable 2026-07-28 all 25 live IDs", func(t *testing.T) {
		tokenA := strings.Join([]string{"p0", "sarif", "principal", "a", "0123456789"}, "-")
		tokenB := strings.Join([]string{"p0", "sarif", "principal", "b", "9876543210"}, "-")
		mock := newP0MockServer(t, p0Vulnerable, tokenA, tokenB)
		tlsConfig := mock.server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		result, err := Run(context.Background(), Config{
			TargetURL:            mock.url(),
			Endpoint:             mock.url(),
			Era:                  "auto",
			ActiveConformance:    true,
			AllowPrivateTarget:   true,
			TokenA:               tokenA,
			TokenB:               tokenB,
			RequestTimeout:       5 * time.Second,
			ProbeBudget:          30 * time.Second,
			TLSConfig:            tlsConfig,
			SecondaryDialContext: dialer.DialContext,
			Policy:               model.Policy{FailOn: "high"},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(result.Report.Findings) < len(p0AllLiveFindingIDs()) {
			t.Fatalf("findings = %d, want at least %d", len(result.Report.Findings), len(p0AllLiveFindingIDs()))
		}
		sarifData, err := report.RenderSARIFWithSecrets(result.Report, report.RedactionSecrets{Extra: []string{tokenA, tokenB}}, nil)
		if err != nil {
			t.Fatalf("render SARIF: %v", err)
		}
		validateP0SARIFSchema(t, sarifData)
	})
}
