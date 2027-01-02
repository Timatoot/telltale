//go:build staticacceptance

package probe

import (
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
)

func p2ValidateSARIF(t *testing.T, scan *model.ScanReport, secrets report.RedactionSecrets) {
	t.Helper()
	sarifData, err := report.RenderSARIFWithSecrets(scan, secrets, nil)
	if err != nil {
		t.Fatalf("render SARIF: %v", err)
	}
	validateP0SARIFSchema(t, sarifData)
}

func TestCardsEventsAuthH2ProbeSARIFSchema(t *testing.T) {
	t.Run("server cards and events compliant", func(t *testing.T) {
		mock := newP2CardsEventsMock(t, false)
		result := p2RunHTTPChecks(t, p2CardsEventsConfig(t, mock))
		p2ValidateSARIF(t, result.Report, report.RedactionSecrets{Extra: result.RedactionSecrets})
	})

	t.Run("server cards and events vulnerable", func(t *testing.T) {
		mock := newP2CardsEventsMock(t, true)
		result := p2RunHTTPChecks(t, p2CardsEventsConfig(t, mock))
		secrets := append([]string{}, result.RedactionSecrets...)
		secrets = append(secrets, p2EventsTokenA())
		p2ValidateSARIF(t, result.Report, report.RedactionSecrets{Extra: secrets})
	})

	t.Run("oauth dpop idjag wif compliant", func(t *testing.T) {
		mock := newP2OAuthMock(t, false)
		result := p2RunHTTPChecks(t, p2OAuthConfig(t, mock))
		p2ValidateSARIF(t, result.Report, report.RedactionSecrets{Extra: result.RedactionSecrets})
	})

	t.Run("oauth dpop idjag wif vulnerable", func(t *testing.T) {
		mock := newP2OAuthMock(t, true)
		result := p2RunHTTPChecks(t, p2OAuthConfig(t, mock))
		p2ValidateSARIF(t, result.Report, report.RedactionSecrets{
			Extra: []string{p2OAuthTokenA(), p2IDJAGRefreshToken()},
		})
	})

	t.Run("h2 stdio compliant", func(t *testing.T) {
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
			server:  &http2.Server{},
			handler: newH2ProbeHandler("clean"),
		})
		result, err := RunH2Stdio(t.Context(), h2TestConfig(session))
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		p2ValidateSARIF(t, result.Report, report.RedactionSecrets{})
	})

	t.Run("h2 stdio stdout pollution", func(t *testing.T) {
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
			server:  &http2.Server{},
			handler: newH2ProbeHandler("clean"),
			prefix:  []byte("debug: starting server\n"),
		})
		cfg := h2TestConfig(session)
		cfg.RequestTimeout = 500 * time.Millisecond
		cfg.ProbeBudget = 2 * time.Second
		result, err := RunH2Stdio(t.Context(), cfg)
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		p2ValidateSARIF(t, result.Report, report.RedactionSecrets{})
	})

	t.Run("h2 stdio unbounded settings", func(t *testing.T) {
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
			server: &http2.Server{
				MaxConcurrentStreams:     2048,
				MaxReadFrameSize:         2 << 20,
				MaxUploadBufferPerStream: 32 << 20,
			},
			handler:        newH2ProbeHandler("clean"),
			maxHeaderBytes: 1 << 20,
		})
		cfg := h2TestConfig(session)
		cfg.RequestTimeout = 3 * time.Second
		result, err := RunH2Stdio(t.Context(), cfg)
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		p2ValidateSARIF(t, result.Report, report.RedactionSecrets{})
	})
}
