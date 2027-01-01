package rawprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/version"
)

// EraNegotiation records the negotiated protocol era and captured result
// payloads from server/discover or legacy initialize.
type EraNegotiation struct {
	Era                  model.ProtocolEra
	FallbackUsed         bool
	AuthRequired         bool            // True when discovery/initialize returned HTTP 401
	AuthChallengeHeaders http.Header     // Cloned headers from the 401 challenge response
	DiscoverResult       json.RawMessage // Populated on 2026-07-28+
	InitializeResult     json.RawMessage // Populated on 2025-11-25
	SessionID            string          // Populated only on 2025-11-25
	SupportedVersions    []string        // Extracted from -32022 error.data.supported if returned
	StaleErrorCode       int             // Non-zero if server emitted draft -32004 instead of -32022
	Instructions         string          // Optional initialize or server/discover instructions text
	SupportsPrompts      bool            // True when capabilities.prompts was advertised as an object
}

// ErrInvalidEra is returned when a forced protocol era is not recognized.
var ErrInvalidEra = errors.New("rawprobe: invalid protocol era")

// NegotiationError is a typed protocol era negotiation failure carrying enough
// wire context for callers to classify it as inconclusive or auth-gated.
type NegotiationError struct {
	Era        model.ProtocolEra
	StatusCode int
	RPCCode    int
	Message    string
	Err        error
}

func (e *NegotiationError) Error() string {
	if e == nil {
		return "rawprobe: era negotiation failed"
	}
	var parts []string
	if e.Era != "" {
		parts = append(parts, "era="+string(e.Era))
	}
	if e.StatusCode != 0 {
		parts = append(parts, fmt.Sprintf("http=%d", e.StatusCode))
	}
	if e.RPCCode != 0 {
		parts = append(parts, fmt.Sprintf("rpc=%d", e.RPCCode))
	}
	if e.Message != "" {
		parts = append(parts, e.Message)
	}
	if e.Err != nil {
		parts = append(parts, e.Err.Error())
	}
	if len(parts) == 0 {
		return "rawprobe: era negotiation failed"
	}
	return "rawprobe: era negotiation failed: " + strings.Join(parts, ": ")
}

func (e *NegotiationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// NegotiateEra negotiates the MCP protocol era with the target.
//
// An empty or "auto" forcedEra probes 2026-07-28 server/discover and falls back
// to 2025-11-25 initialize only on explicit legacy signals. An explicit era is
// enforced strictly with no silent fallback.
func NegotiateEra(ctx context.Context, client *Client, forcedEra model.ProtocolEra) (EraNegotiation, error) {
	if client == nil {
		return EraNegotiation{}, errors.New("rawprobe: nil client")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	switch forcedEra {
	case "", "auto":
		return negotiateAuto(ctx, client)
	case model.Era20251125:
		return negotiateInitialize(ctx, client, false, 0, nil)
	case model.Era20260728:
		return negotiateDiscoverStrict(ctx, client, model.Era20260728)
	case model.Era2027Draft:
		return negotiateDiscoverStrict(ctx, client, model.Era2027Draft)
	default:
		return EraNegotiation{}, fmt.Errorf("%w: %q", ErrInvalidEra, forcedEra)
	}
}

func negotiateAuto(ctx context.Context, client *Client) (EraNegotiation, error) {
	era := model.Era20260728
	rpcResp, httpResp, err := sendDiscover(ctx, client, era)
	stale, supported := inspectRPCFailure(rpcResp)
	partial := EraNegotiation{Era: era, StaleErrorCode: stale, SupportedVersions: supported}

	if httpResp == nil {
		return partial, &NegotiationError{Era: era, Err: err}
	}
	if errors.Is(err, ErrResponseTruncated) {
		return partial, &NegotiationError{Era: era, StatusCode: httpResp.StatusCode, Err: err}
	}
	if err != nil {
		// Response body was not a decodable JSON-RPC envelope. Certain legacy
		// HTTP statuses still indicate missing server/discover support.
		switch httpResp.StatusCode {
		case http.StatusUnauthorized:
			if indicatesEra(httpResp.Headers, era) {
				partial.AuthRequired = true
				partial.AuthChallengeHeaders = httpResp.Headers.Clone()
				return partial, &NegotiationError{
					Era:        era,
					StatusCode: httpResp.StatusCode,
					Message:    "authentication required before discovery",
					Err:        err,
				}
			}
			return fallbackAfterUnauthorized(ctx, client, era, httpResp.Headers, stale, supported, err)
		case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
			return fallbackToInitialize(ctx, client, stale, supported)
		default:
			return partial, &NegotiationError{Era: era, StatusCode: httpResp.StatusCode, Err: err}
		}
	}

	if httpResp.StatusCode == http.StatusOK && rpcResp != nil {
		if rpcResp.IsSuccess() {
			instructions, supportsPrompts := negotiationHints(rpcResp.Result)
			return EraNegotiation{
				Era:             era,
				DiscoverResult:  rpcResp.Result,
				Instructions:    instructions,
				SupportsPrompts: supportsPrompts,
			}, nil
		}
		if rpcResp.Error != nil && isLegacyFallbackRPCError(rpcResp.Error.Code) {
			return fallbackToInitialize(ctx, client, stale, supported)
		}
		return partial, rpcErrorNegotiation(era, httpResp, rpcResp)
	}

	if httpResp.StatusCode == http.StatusUnauthorized {
		if indicatesEra(httpResp.Headers, era) {
			partial.AuthRequired = true
			partial.AuthChallengeHeaders = httpResp.Headers.Clone()
			return partial, &NegotiationError{
				Era:        era,
				StatusCode: httpResp.StatusCode,
				Message:    "authentication required before discovery",
			}
		}
		return fallbackAfterUnauthorized(ctx, client, era, httpResp.Headers, stale, supported, nil)
	}

	if rpcResp != nil && rpcResp.Error != nil {
		if isLegacyFallbackRPCError(rpcResp.Error.Code) {
			return fallbackToInitialize(ctx, client, stale, supported)
		}
		return partial, rpcErrorNegotiation(era, httpResp, rpcResp)
	}

	switch httpResp.StatusCode {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusBadRequest:
		return fallbackToInitialize(ctx, client, stale, supported)
	default:
		return partial, &NegotiationError{
			Era:        era,
			StatusCode: httpResp.StatusCode,
			Err:        fmt.Errorf("unexpected HTTP status %d", httpResp.StatusCode),
		}
	}
}

func negotiateDiscoverStrict(ctx context.Context, client *Client, era model.ProtocolEra) (EraNegotiation, error) {
	rpcResp, httpResp, err := sendDiscover(ctx, client, era)
	stale, supported := inspectRPCFailure(rpcResp)
	partial := EraNegotiation{Era: era, StaleErrorCode: stale, SupportedVersions: supported}
	if httpResp != nil && httpResp.StatusCode == http.StatusUnauthorized {
		partial.AuthRequired = true
		partial.AuthChallengeHeaders = httpResp.Headers.Clone()
	}
	if err != nil {
		return partial, &NegotiationError{Era: era, StatusCode: statusCode(httpResp), Err: err}
	}
	if httpResp == nil {
		return partial, &NegotiationError{Era: era, Err: errors.New("missing HTTP response")}
	}
	if httpResp.StatusCode != http.StatusOK {
		if rpcResp != nil && rpcResp.Error != nil {
			return partial, rpcErrorNegotiation(era, httpResp, rpcResp)
		}
		msg := ""
		if httpResp.StatusCode == http.StatusUnauthorized {
			msg = "authentication required before discovery"
		}
		return partial, &NegotiationError{
			Era:        era,
			StatusCode: httpResp.StatusCode,
			Message:    msg,
			Err:        fmt.Errorf("unexpected HTTP status %d", httpResp.StatusCode),
		}
	}
	if rpcResp == nil {
		return partial, &NegotiationError{Era: era, StatusCode: httpResp.StatusCode, Err: errors.New("missing JSON-RPC response")}
	}
	if !rpcResp.IsSuccess() {
		if rpcResp.Error != nil {
			return partial, rpcErrorNegotiation(era, httpResp, rpcResp)
		}
		return partial, &NegotiationError{Era: era, StatusCode: httpResp.StatusCode, Err: errors.New("missing JSON-RPC result")}
	}
	instructions, supportsPrompts := negotiationHints(rpcResp.Result)
	return EraNegotiation{
		Era:             era,
		DiscoverResult:  rpcResp.Result,
		Instructions:    instructions,
		SupportsPrompts: supportsPrompts,
	}, nil
}

// negotiationHints extracts optional top-level instructions and the
// capabilities.prompts advertisement from an initialize or server/discover
// result without making malformed optional fields fail negotiation.
func negotiationHints(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", false
	}
	var result struct {
		Instructions string `json:"instructions"`
		Capabilities struct {
			Prompts json.RawMessage `json:"prompts"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(trimmed, &result); err != nil {
		return "", false
	}
	prompts := bytes.TrimSpace(result.Capabilities.Prompts)
	return result.Instructions, len(prompts) > 0 && prompts[0] == '{'
}

func fallbackAfterUnauthorized(ctx context.Context, client *Client, discoverEra model.ProtocolEra, discoverHeaders http.Header, stale int, supported []string, discoverErr error) (EraNegotiation, error) {
	neg, err := fallbackToInitialize(ctx, client, stale, supported)
	if err == nil {
		return neg, nil
	}
	var negErr *NegotiationError
	if errors.As(err, &negErr) && negErr.StatusCode == http.StatusUnauthorized {
		// Both server/discover and initialize returned HTTP 401 without an era
		// signal: the endpoint requires authentication before MCP dispatch, so
		// retain the target era tentatively along with the challenge headers.
		return EraNegotiation{
			Era:                  discoverEra,
			AuthRequired:         true,
			AuthChallengeHeaders: discoverHeaders.Clone(),
			StaleErrorCode:       stale,
			SupportedVersions:    supported,
		}, &NegotiationError{
			Era:        discoverEra,
			StatusCode: http.StatusUnauthorized,
			Message:    "authentication required before discovery",
			Err:        discoverErr,
		}
	}
	return neg, err
}

func fallbackToInitialize(ctx context.Context, client *Client, stale int, supported []string) (EraNegotiation, error) {
	neg, err := negotiateInitialize(ctx, client, true, stale, supported)
	if err != nil {
		return neg, err
	}
	neg.FallbackUsed = true
	return neg, nil
}

func sendDiscover(ctx context.Context, client *Client, era model.ProtocolEra) (*RPCResponse, *Response, error) {
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json"},
	}
	if token := client.currentBearerToken(); token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	req := Request{
		Method:  http.MethodPost,
		Headers: headers,
		RawHeaders: [][2]string{
			{"MCP-Protocol-Version", string(era)},
			{"Mcp-Method", "server/discover"},
		},
	}
	rpcReq := RPCRequest{JSONRPC: "2.0", ID: 1, Method: "server/discover"}
	return client.postRPC(ctx, false, req, rpcReq)
}

func negotiateInitialize(ctx context.Context, client *Client, fallbackUsed bool, stale int, supported []string) (EraNegotiation, error) {
	era := model.Era20251125
	partial := EraNegotiation{
		Era:               era,
		FallbackUsed:      fallbackUsed,
		StaleErrorCode:    stale,
		SupportedVersions: supported,
	}
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json, text/event-stream"},
	}
	if token := client.currentBearerToken(); token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	params := struct {
		ProtocolVersion string            `json:"protocolVersion"`
		Capabilities    map[string]any    `json:"capabilities"`
		ClientInfo      map[string]string `json:"clientInfo"`
	}{
		ProtocolVersion: string(era),
		Capabilities:    map[string]any{},
		ClientInfo: map[string]string{
			"name":    "telltale",
			"version": version.Version,
		},
	}
	req := Request{Method: http.MethodPost, Headers: headers}
	rpcReq := RPCRequest{JSONRPC: "2.0", ID: 1, Method: "initialize", Params: params}
	rpcResp, httpResp, err := client.postRPC(ctx, false, req, rpcReq)
	if httpResp != nil && httpResp.StatusCode == http.StatusUnauthorized {
		partial.AuthRequired = true
		partial.AuthChallengeHeaders = httpResp.Headers.Clone()
	}
	if err != nil {
		return partial, &NegotiationError{Era: era, StatusCode: statusCode(httpResp), Err: err}
	}
	if httpResp == nil {
		return partial, &NegotiationError{Era: era, Err: errors.New("missing HTTP response")}
	}
	if httpResp.StatusCode != http.StatusOK {
		if rpcResp != nil && rpcResp.Error != nil {
			return partial, rpcErrorNegotiation(era, httpResp, rpcResp)
		}
		return partial, &NegotiationError{
			Era:        era,
			StatusCode: httpResp.StatusCode,
			Err:        fmt.Errorf("unexpected HTTP status %d", httpResp.StatusCode),
		}
	}
	if rpcResp == nil {
		return partial, &NegotiationError{Era: era, StatusCode: httpResp.StatusCode, Err: errors.New("missing JSON-RPC response")}
	}
	if !rpcResp.IsSuccess() {
		if rpcResp.Error != nil {
			return partial, rpcErrorNegotiation(era, httpResp, rpcResp)
		}
		return partial, &NegotiationError{Era: era, StatusCode: httpResp.StatusCode, Err: errors.New("missing JSON-RPC result")}
	}
	partial.InitializeResult = rpcResp.Result
	partial.SessionID = httpResp.Headers.Get("Mcp-Session-Id")
	partial.Instructions, partial.SupportsPrompts = negotiationHints(rpcResp.Result)
	return partial, nil
}

func statusCode(resp *Response) int {
	if resp == nil {
		return 0
	}
	return resp.StatusCode
}

func rpcErrorNegotiation(era model.ProtocolEra, httpResp *Response, rpcResp *RPCResponse) *NegotiationError {
	ne := &NegotiationError{Era: era, StatusCode: statusCode(httpResp)}
	if rpcResp != nil && rpcResp.Error != nil {
		ne.RPCCode = rpcResp.Error.Code
		ne.Message = rpcResp.Error.Message
	}
	return ne
}

func isLegacyFallbackRPCError(code int) bool {
	switch code {
	case ErrCodeUnsupportedProtocolVersion,
		ErrCodeDraftUnsupportedVersion,
		ErrCodeMethodNotFound:
		return true
	default:
		return false
	}
}

func inspectRPCFailure(rpcResp *RPCResponse) (stale int, supported []string) {
	if rpcResp == nil || rpcResp.Error == nil {
		return 0, nil
	}
	if rpcResp.Error.Code == ErrCodeDraftUnsupportedVersion {
		stale = ErrCodeDraftUnsupportedVersion
	}
	if rpcResp.Error.Code == ErrCodeUnsupportedProtocolVersion || rpcResp.Error.Code == ErrCodeDraftUnsupportedVersion {
		supported = parseSupportedVersions(rpcResp.Error.Data)
	}
	return stale, supported
}

func parseSupportedVersions(data json.RawMessage) []string {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var direct []string
	if err := json.Unmarshal(data, &direct); err == nil {
		return compactStrings(direct)
	}
	var object struct {
		Supported []string `json:"supported"`
	}
	if err := json.Unmarshal(data, &object); err == nil {
		return compactStrings(object.Supported)
	}
	return nil
}

func compactStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func indicatesEra(headers http.Header, era model.ProtocolEra) bool {
	if len(headers) == 0 {
		return false
	}
	needle := string(era)
	if strings.Contains(headers.Get("MCP-Protocol-Version"), needle) {
		return true
	}
	for _, value := range headers.Values("WWW-Authenticate") {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}
