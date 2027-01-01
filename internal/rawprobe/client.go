package rawprobe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Timatoot/telltale/internal/version"
)

const (
	defaultRequestTimeout = 10 * time.Second
	defaultMaxBodyBytes   = 2 << 20 // 2 MiB
	maxResponseHeaderSize = 64 << 10
	maxParallelRequests   = 16
)

// Config configures a rawprobe Client. TargetURL is the user-supplied primary
// MCP endpoint; allow-private-target applies only to this endpoint.
type Config struct {
	TargetURL            string        // Primary MCP endpoint (http:// or https://)
	AllowPrivateTarget   bool          // Primary target only; secondary URLs NEVER allow private IPs
	RequestTimeout       time.Duration // Default 10s
	MaxResponseBytes     int64         // Default 2 << 20 (2 MiB)
	UserAgent            string        // Default "telltale/<version>"
	TLSConfig            *tls.Config   // Optional; used by offline httptest.NewTLSServer tests
	PrimaryDialContext   func(ctx context.Context, network, addr string) (net.Conn, error)
	SecondaryDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// PrimaryTransport, when non-nil, replaces the default primary HTTP
	// transport (for example, an HTTP/2-over-stdio pipe transport).
	PrimaryTransport http.RoundTripper
}

// Request is a single raw HTTP request. A nil Headers map sends no
// Origin/Mcp-* headers unless explicitly configured by the caller.
type Request struct {
	Method           string
	URL              string      // Defaults to client primary TargetURL when empty
	HostOverride     string      // Sets http.Request.Host verbatim (for DNS rebinding probes)
	Headers          http.Header // Exact headers; nil map sends no Origin/Mcp-* unless explicitly set
	RawHeaders       [][2]string // Optional exact-key/exact-value headers bypassing CanonicalMIMEHeaderKey
	Body             []byte
	MaxResponseBytes int64 // Per-request override (e.g., 5120 for CIMD 5 KiB cap); 0 uses client default
	SkipBody         bool  // Stop after reading response headers (e.g. open SSE probes)
}

// Response is a fully buffered, size-capped raw HTTP response.
type Response struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Truncated  bool
	Duration   time.Duration
}

// RPCRequest is a JSON-RPC 2.0 request envelope.
type RPCRequest struct {
	JSONRPC string `json:"jsonrpc"` // Always "2.0"
	ID      any    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// RPCResponse is a JSON-RPC 2.0 response preserving raw result/data bytes.
type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// IsSuccess reports whether the response carries a result and no error.
func (r *RPCResponse) IsSuccess() bool {
	return r != nil && r.JSONRPC == "2.0" && r.Error == nil && len(r.Result) > 0
}

// ErrResponseTruncated indicates a response body exceeded its configured cap.
var ErrResponseTruncated = errors.New("rawprobe: response body truncated")

// Client is an SSRF-hardened raw HTTP/MCP wire client.
type Client struct {
	cfg           Config
	primaryHTTP   *http.Client
	secondaryHTTP *http.Client

	authMu      sync.RWMutex
	bearerToken string
}

// NewClient validates cfg and constructs independent primary and secondary
// HTTP transports. Secondary URLs never permit private network access.
func NewClient(cfg Config) (*Client, error) {
	if cfg.TargetURL == "" {
		return nil, errors.New("rawprobe: TargetURL is required")
	}
	target, err := url.Parse(cfg.TargetURL)
	if err != nil {
		return nil, fmt.Errorf("rawprobe: parse TargetURL: %w", err)
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, fmt.Errorf("rawprobe: unsupported TargetURL scheme %q", target.Scheme)
	}
	if target.Host == "" {
		return nil, errors.New("rawprobe: TargetURL must include a host")
	}
	if cfg.RequestTimeout < 0 {
		return nil, errors.New("rawprobe: RequestTimeout must not be negative")
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = defaultRequestTimeout
	}
	if cfg.MaxResponseBytes < 0 {
		return nil, errors.New("rawprobe: MaxResponseBytes must not be negative")
	}
	if cfg.MaxResponseBytes == 0 {
		cfg.MaxResponseBytes = defaultMaxBodyBytes
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "telltale/" + version.Version
	}
	if cfg.TLSConfig != nil {
		cfg.TLSConfig = cfg.TLSConfig.Clone()
	}

	dialer := &net.Dialer{Timeout: cfg.RequestTimeout, KeepAlive: 30 * time.Second}
	primaryDial := DialFunc(NewHardenedDialer(cfg.AllowPrivateTarget, dialer))
	if cfg.PrimaryDialContext != nil {
		primaryDial = cfg.PrimaryDialContext
	}
	secondaryDial := DialFunc(NewHardenedDialer(false, dialer))
	if cfg.SecondaryDialContext != nil {
		secondaryDial = cfg.SecondaryDialContext
	}

	c := &Client{cfg: cfg}
	var primaryTransport http.RoundTripper = c.newTransport(primaryDial, false)
	if cfg.PrimaryTransport != nil {
		primaryTransport = cfg.PrimaryTransport
	}
	c.primaryHTTP = &http.Client{
		Transport:     primaryTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       cfg.RequestTimeout,
	}
	c.secondaryHTTP = &http.Client{
		Transport:     c.newTransport(secondaryDial, true),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       cfg.RequestTimeout,
	}
	return c, nil
}

func (c *Client) newTransport(dial DialFunc, disableKeepAlives bool) *http.Transport {
	return &http.Transport{
		Proxy:                  nil, // never honor ambient proxy environment variables
		DialContext:            dial,
		TLSClientConfig:        c.cfg.TLSConfig,
		TLSHandshakeTimeout:    c.cfg.RequestTimeout,
		ResponseHeaderTimeout:  c.cfg.RequestTimeout,
		ExpectContinueTimeout:  time.Second,
		IdleConnTimeout:        c.cfg.RequestTimeout,
		DisableCompression:     true,
		DisableKeepAlives:      disableKeepAlives,
		MaxResponseHeaderBytes: maxResponseHeaderSize,
	}
}

// TargetURL returns the configured primary endpoint.
func (c *Client) TargetURL() string { return c.cfg.TargetURL }

// SetBearerToken configures the bearer token used by negotiation and
// PostJSONRPC. It is only ever sent as an explicit Authorization header.
func (c *Client) SetBearerToken(token string) {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	c.bearerToken = token
}

func (c *Client) currentBearerToken() string {
	c.authMu.RLock()
	defer c.authMu.RUnlock()
	return c.bearerToken
}

// Do executes a request against the user-supplied primary target using the
// primary transport (private addresses allowed only with AllowPrivateTarget).
func (c *Client) Do(ctx context.Context, req Request) (*Response, error) {
	return c.do(ctx, req, false)
}

// DoSecondary executes a request for a server-supplied secondary URL. Private
// addresses are always blocked regardless of AllowPrivateTarget.
func (c *Client) DoSecondary(ctx context.Context, req Request) (*Response, error) {
	return c.do(ctx, req, true)
}

// DoParallel executes requests concurrently against the user-supplied primary
// target using the primary transport, bounded to at most maxParallelRequests in
// flight. All worker goroutines wait on a shared start barrier that is released
// once every worker is ready, so paired requests are dispatched together.
// Results and per-request errors are returned in input index order without
// sharing mutable state between workers.
func (c *Client) DoParallel(ctx context.Context, reqs []Request) ([]*Response, []error) {
	responses := make([]*Response, len(reqs))
	errs := make([]error, len(reqs))
	if len(reqs) == 0 {
		return responses, errs
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		for i := range errs {
			errs[i] = fmt.Errorf("rawprobe: parallel request canceled: %w", err)
		}
		return responses, errs
	}

	workers := len(reqs)
	if workers > maxParallelRequests {
		workers = maxParallelRequests
	}
	jobs := make(chan int, len(reqs))
	for i := range reqs {
		jobs <- i
	}
	close(jobs)

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			<-start
			for idx := range jobs {
				resp, err := c.Do(ctx, reqs[idx])
				responses[idx] = resp
				if err != nil {
					errs[idx] = err
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	return responses, errs
}

func (c *Client) do(ctx context.Context, req Request, secondary bool) (*Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	rawURL := req.URL
	if rawURL == "" {
		if secondary {
			return nil, errors.New("rawprobe: secondary request requires a URL")
		}
		rawURL = c.cfg.TargetURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("rawprobe: parse request URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("rawprobe: unsupported request URL scheme %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, errors.New("rawprobe: request URL must include a host")
	}

	var bodyReader io.Reader
	if req.Body != nil {
		bodyReader = bytes.NewReader(req.Body)
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, method, rawURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("rawprobe: build request: %w", err)
	}
	if req.HostOverride != "" {
		httpReq.Host = req.HostOverride
	}

	hasUserAgent := false
	for key, values := range req.Headers {
		if strings.EqualFold(key, "User-Agent") && len(values) > 0 {
			hasUserAgent = true
		}
		if strings.EqualFold(key, "Host") {
			if req.HostOverride == "" && len(values) > 0 {
				httpReq.Host = values[len(values)-1]
			}
			continue
		}
		httpReq.Header[key] = append(httpReq.Header[key], values...)
	}
	for _, header := range req.RawHeaders {
		key, value := header[0], header[1]
		if key == "" {
			continue
		}
		if strings.EqualFold(key, "User-Agent") {
			hasUserAgent = true
		}
		if strings.EqualFold(key, "Host") {
			if req.HostOverride == "" {
				httpReq.Host = value
			}
			continue
		}
		httpReq.Header[key] = append(httpReq.Header[key], value)
	}
	if !hasUserAgent && c.cfg.UserAgent != "" {
		httpReq.Header["User-Agent"] = []string{c.cfg.UserAgent}
	}

	limit := req.MaxResponseBytes
	if limit <= 0 {
		limit = c.cfg.MaxResponseBytes
	}
	start := time.Now()
	httpClient := c.primaryHTTP
	if secondary {
		httpClient = c.secondaryHTTP
	}
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("rawprobe: request %s: %w", method, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if req.SkipBody {
		return &Response{
			StatusCode: resp.StatusCode,
			Headers:    resp.Header,
			Duration:   time.Since(start),
		}, nil
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if readErr != nil {
		return nil, fmt.Errorf("rawprobe: read response: %w", readErr)
	}
	truncated := int64(len(body)) > limit
	if truncated {
		body = body[:limit]
	}
	return &Response{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header,
		Body:       body,
		Truncated:  truncated,
		Duration:   time.Since(start),
	}, nil
}

// DecodeRPCResponse parses a JSON-RPC 2.0 response envelope.
func DecodeRPCResponse(body []byte) (*RPCResponse, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, errors.New("rawprobe: empty JSON-RPC response body")
	}
	var rpcResp RPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil, fmt.Errorf("rawprobe: decode JSON-RPC response: %w", err)
	}
	if rpcResp.JSONRPC != "2.0" {
		return nil, fmt.Errorf("rawprobe: invalid JSON-RPC version %q", rpcResp.JSONRPC)
	}
	if rpcResp.Error == nil && len(rpcResp.Result) == 0 {
		return nil, errors.New("rawprobe: JSON-RPC response has neither result nor error")
	}
	return &rpcResp, nil
}

// PostJSONRPC sends a JSON-RPC request to the primary target and decodes the
// response envelope. A truncated body is reported as ErrResponseTruncated.
func (c *Client) PostJSONRPC(ctx context.Context, rpcReq RPCRequest) (*RPCResponse, *Response, error) {
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json"},
	}
	if token := c.currentBearerToken(); token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	return c.postRPC(ctx, false, Request{Method: http.MethodPost, Headers: headers}, rpcReq)
}

func (c *Client) postRPC(ctx context.Context, secondary bool, req Request, rpcReq RPCRequest) (*RPCResponse, *Response, error) {
	if rpcReq.JSONRPC == "" {
		rpcReq.JSONRPC = "2.0"
	}
	if rpcReq.Method == "" {
		return nil, nil, errors.New("rawprobe: JSON-RPC method is required")
	}
	payload, err := json.Marshal(rpcReq)
	if err != nil {
		return nil, nil, fmt.Errorf("rawprobe: encode JSON-RPC request: %w", err)
	}
	if req.Method == "" {
		req.Method = http.MethodPost
	}
	req.Body = payload
	var resp *Response
	if secondary {
		resp, err = c.DoSecondary(ctx, req)
	} else {
		resp, err = c.Do(ctx, req)
	}
	if err != nil {
		return nil, nil, err
	}
	if resp.Truncated {
		return nil, resp, ErrResponseTruncated
	}
	rpcResp, err := DecodeRPCResponse(resp.Body)
	if err != nil {
		return nil, resp, err
	}
	return rpcResp, resp, nil
}
