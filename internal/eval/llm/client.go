package llm

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Timatoot/telltale/internal/rawprobe"
)

const (
	defaultLLMTimeout       = 60 * time.Second
	defaultMaxResponseBytes = 4 << 20 // 4 MiB
	maxResponseHeaderBytes  = 64 << 10
	errorSnippetBytes       = 240
)

// ProviderConfig configures a hardened pure-Go LLM provider client.
type ProviderConfig struct {
	Provider      string // "openai" | "anthropic" | "gemini"
	BaseURL       string
	Model         string
	APIKey        string
	AllowLocalLLM bool
	Budget        *TokenBudget
	// Timeout bounds each HTTP request independently of the parent context.
	// Zero defaults to 60 seconds.
	Timeout time.Duration
	// MaxResponseBytes caps response bodies. Zero defaults to 4 MiB.
	MaxResponseBytes int64
	// TLSConfig is optional and used by hermetic TLS tests or custom roots.
	TLSConfig *tls.Config
}

// HTTPStatusError reports a non-2xx LLM provider response. Message contains a
// bounded snippet with the API key scrubbed.
type HTTPStatusError struct {
	Provider   string
	StatusCode int
	Message    string
}

func (e *HTTPStatusError) Error() string {
	if e == nil {
		return "llm: HTTP status error"
	}
	if e.Message != "" {
		return fmt.Sprintf("llm: %s returned HTTP %d: %s", e.Provider, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("llm: %s returned HTTP %d", e.Provider, e.StatusCode)
}

// NewProvider builds a provider client for the configured dialect. Remote base
// URLs must use https://; http:// and loopback hosts are permitted only when
// AllowLocalLLM is set, and dial-time validation blocks metadata, link-local,
// multicast, unspecified, private, and (unless loopback-local) loopback ranges.
func NewProvider(cfg ProviderConfig) (Provider, error) {
	switch cfg.Provider {
	case "openai", "anthropic", "gemini":
	default:
		return nil, fmt.Errorf("llm: unsupported provider %q", cfg.Provider)
	}
	if cfg.Budget == nil {
		return nil, errors.New("llm: token budget is required")
	}
	if strings.TrimSpace(cfg.Model) == "" || strings.ContainsAny(cfg.Model, " \t\r\n\x00") {
		return nil, errors.New("llm: model must be a non-empty identifier without whitespace or control characters")
	}
	base, loopback, err := validateLLMBaseURL(cfg.BaseURL, cfg.AllowLocalLLM)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultLLMTimeout
	}
	if timeout < 0 {
		return nil, errors.New("llm: request timeout must not be negative")
	}
	maxBytes := cfg.MaxResponseBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxResponseBytes
	}
	if maxBytes < 0 {
		return nil, errors.New("llm: max response bytes must not be negative")
	}

	netDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	var dial rawprobe.DialFunc
	if loopback {
		dial = newLoopbackOnlyDialer(netDialer)
	} else {
		dial = rawprobe.NewHardenedDialer(false, netDialer)
	}

	transport := &http.Transport{
		Proxy:                  nil, // never honor ambient proxy environment variables
		DialContext:            dial,
		TLSClientConfig:        cloneTLSConfig(cfg.TLSConfig),
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		ExpectContinueTimeout:  time.Second,
		IdleConnTimeout:        timeout,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
	}
	httpClient := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	c := &client{
		provider:         cfg.Provider,
		baseURL:          strings.TrimRight(base.String(), "/"),
		model:            cfg.Model,
		apiKey:           cfg.APIKey,
		budget:           cfg.Budget,
		httpClient:       httpClient,
		timeout:          timeout,
		maxResponseBytes: maxBytes,
	}
	switch cfg.Provider {
	case "openai":
		return &openAIProvider{client: c}, nil
	case "anthropic":
		return &anthropicProvider{client: c}, nil
	default:
		return &geminiProvider{client: c}, nil
	}
}

func validateLLMBaseURL(raw string, allowLocal bool) (*url.URL, bool, error) {
	if raw == "" || strings.ContainsAny(raw, "\r\n\t\x00 ") || strings.Contains(raw, "\\") {
		return nil, false, errors.New("llm: base URL must be a valid URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return nil, false, errors.New("llm: base URL must be a valid URL")
	}
	if u.User != nil {
		return nil, false, errors.New("llm: base URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, false, errors.New("llm: base URL must not contain a query or fragment")
	}
	allowedLocal := isAllowedLocalLLMHost(u.Hostname())
	anyLoopback := isAnyLoopbackHost(u.Hostname())
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !allowLocal || !allowedLocal {
			return nil, false, errors.New("llm: base URL must use https:// (http:// is allowed only for loopback with AllowLocalLLM)")
		}
	default:
		return nil, false, errors.New("llm: base URL must use https://")
	}
	if anyLoopback && (!allowLocal || !allowedLocal) {
		return nil, false, errors.New("llm: loopback base URL requires AllowLocalLLM")
	}
	u.Scheme = scheme
	return u, allowedLocal, nil
}

func isAllowedLocalLLMHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func isAnyLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	if ip.Zone() != "" {
		return false
	}
	return ip.Unmap().IsLoopback()
}

func cloneTLSConfig(cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return nil
	}
	cloned := cfg.Clone()
	if cloned.MinVersion == 0 {
		cloned.MinVersion = tls.VersionTLS12
	}
	return cloned
}

// newLoopbackOnlyDialer validates resolved IPs at dial time and permits only
// loopback addresses. It dials the validated literal IP so DNS cannot rebind
// between validation and connect.
func newLoopbackOnlyDialer(dialer *net.Dialer) rawprobe.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("llm: split dial address %q: %w", addr, err)
		}
		if host == "" {
			return nil, fmt.Errorf("llm: empty dial host in %q", addr)
		}
		validate := func(ip netip.Addr) (netip.Addr, error) {
			if !ip.IsValid() || ip.Zone() != "" {
				return netip.Addr{}, &rawprobe.BlockedAddressError{Host: host, Addr: ip}
			}
			ip = ip.Unmap()
			if !ip.IsLoopback() {
				return netip.Addr{}, &rawprobe.BlockedAddressError{Host: host, Addr: ip}
			}
			return ip, nil
		}

		var resolved []netip.Addr
		if literal, parseErr := netip.ParseAddr(host); parseErr == nil {
			validated, valErr := validate(literal)
			if valErr != nil {
				return nil, valErr
			}
			resolved = []netip.Addr{validated}
		} else {
			ips, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if lookupErr != nil {
				return nil, fmt.Errorf("llm: resolve %q: %w", host, lookupErr)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("llm: resolve %q: no addresses", host)
			}
			for _, ip := range ips {
				validated, valErr := validate(ip)
				if valErr != nil {
					return nil, valErr
				}
				resolved = append(resolved, validated)
			}
		}

		var lastErr error
		for _, ip := range resolved {
			literalAddr := net.JoinHostPort(ip.String(), port)
			conn, dialErr := dialer.DialContext(ctx, network, literalAddr)
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, fmt.Errorf("llm: dial loopback: %w", lastErr)
	}
}

type client struct {
	provider         string
	baseURL          string
	model            string
	apiKey           string
	budget           *TokenBudget
	httpClient       *http.Client
	timeout          time.Duration
	maxResponseBytes int64
}

// postJSON sends one JSON POST request. A successful return hands off the
// reservation handle for the caller to settle via recordUsage or res.Release
// after response parsing. Any error path releases it internally.
func (c *client) postJSON(ctx context.Context, path string, headers map[string]string, payload any) ([]byte, *Reservation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("llm: encode %s request: %w", c.provider, err)
	}
	estimate := (len(body) + 3) / 4
	if estimate < 1 {
		estimate = 1
	}
	res, err := c.budget.ReserveExact(estimate)
	if err != nil {
		return nil, nil, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			res.Release()
		}
	}()

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, fmt.Errorf("llm: build %s request: %w", c.provider, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for key, value := range headers {
		if value != "" {
			req.Header.Set(key, value)
		}
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, c.wrapTransportError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if readErr != nil {
		return nil, nil, fmt.Errorf("llm: read %s response: %w", c.provider, readErr)
	}
	if int64(len(data)) > c.maxResponseBytes {
		return nil, nil, fmt.Errorf("llm: %s response exceeds %d byte limit", c.provider, c.maxResponseBytes)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, nil, &HTTPStatusError{
			Provider:   c.provider,
			StatusCode: resp.StatusCode,
			Message:    c.scrubText(string(data)),
		}
	}
	handedOff = true
	return data, res, nil
}

func (c *client) wrapTransportError(err error) error {
	message := err.Error()
	scrubbed := c.scrubKeyVariants(message)
	if scrubbed != message {
		return fmt.Errorf("llm: %s request failed: %s", c.provider, scrubbed)
	}
	return fmt.Errorf("llm: %s request failed: %w", c.provider, err)
}

func (c *client) scrubKeyVariants(text string) string {
	if c.apiKey == "" {
		return text
	}
	variants := []string{c.apiKey}
	if len(c.apiKey) >= 6 {
		variants = append(variants,
			base64.StdEncoding.EncodeToString([]byte(c.apiKey)),
			base64.RawURLEncoding.EncodeToString([]byte(c.apiKey)),
			url.QueryEscape(c.apiKey),
		)
		if encoded, err := json.Marshal(c.apiKey); err == nil && len(encoded) >= 2 {
			variants = append(variants, string(encoded[1:len(encoded)-1]))
		}
	}
	for _, variant := range variants {
		if variant != "" {
			text = strings.ReplaceAll(text, variant, "[REDACTED]")
		}
	}
	return text
}

func (c *client) scrubText(raw string) string {
	text := strings.TrimSpace(c.scrubKeyVariants(raw))
	text = strings.ToValidUTF8(text, "?")
	var b strings.Builder
	for _, r := range text {
		var chunk string
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			chunk = " "
		case unicode.IsControl(r) || r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\ufeff' ||
			(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069'):
			continue
		default:
			chunk = string(r)
		}
		if b.Len()+len(chunk) > errorSnippetBytes {
			break
		}
		b.WriteString(chunk)
	}
	out := strings.TrimSpace(b.String())
	if !utf8.ValidString(out) {
		out = strings.ToValidUTF8(out, "?")
	}
	return out
}

func (c *client) recordUsage(res *Reservation, usage Usage, responseBytes int) Usage {
	usage = normalizeUsage(usage.PromptTokens, usage.CompletionTokens, usage.TotalTokens)
	if usage.TotalTokens == 0 {
		// Providers that omit or zero usage must still debit estimated tokens
		// so --max-tokens cannot be bypassed.
		promptEst := max(res.Tokens(), 1)
		compEst := max((responseBytes+3)/4, 1)
		usage = normalizeUsage(promptEst, compEst, 0)
	}
	res.Record(usage)
	return usage
}

func normalizeUsage(prompt, completion, total int) Usage {
	if prompt < 0 {
		prompt = 0
	}
	if completion < 0 {
		completion = 0
	}
	if total < 0 {
		total = 0
	}
	sum := saturatingAdd(prompt, completion)
	if total < sum {
		total = sum
	}
	return Usage{
		PromptTokens:     prompt,
		CompletionTokens: completion,
		TotalTokens:      total,
	}
}

func normalizeInputSchema(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage(`{"type":"object"}`), nil
	}
	if !json.Valid(trimmed) {
		return nil, errors.New("input schema is not valid JSON")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, errors.New("input schema must be a JSON object")
	}
	return compactJSON(trimmed)
}

func normalizeToolCallArguments(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage(`{}`), nil
	}
	if !json.Valid(trimmed) {
		return nil, errors.New("tool arguments are not valid JSON")
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, errors.New("tool arguments must be a JSON object")
	}
	return compactJSON(trimmed)
}

func compactJSON(raw json.RawMessage) (json.RawMessage, error) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, fmt.Errorf("compact JSON: %w", err)
	}
	return json.RawMessage(buf.Bytes()), nil
}

func validateToolSpec(spec ToolSpec) (json.RawMessage, error) {
	if strings.TrimSpace(spec.Name) == "" {
		return nil, errors.New("llm: tool name must not be empty")
	}
	schema, err := normalizeInputSchema(spec.InputSchema)
	if err != nil {
		return nil, fmt.Errorf("llm: tool %q input schema: %w", spec.Name, err)
	}
	return schema, nil
}

func outputTokenLimit(req CompletionRequest) int {
	if req.MaxTokens <= 0 {
		return DefaultMaxOutputTokens
	}
	return req.MaxTokens
}

func optionalTemperature(value float64) *float64 {
	if value == 0 {
		return nil
	}
	return &value
}
