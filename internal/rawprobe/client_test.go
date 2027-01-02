package rawprobe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/version"
)

func TestErrorCodesAndClassification(t *testing.T) {
	if ErrCodeHeaderMismatch != -32020 ||
		ErrCodeMissingRequiredClientCapability != -32021 ||
		ErrCodeUnsupportedProtocolVersion != -32022 ||
		ErrCodeCallbackEndpointError != -32027 ||
		ErrCodeInvalidParams != -32602 ||
		ErrCodeMethodNotFound != -32601 ||
		ErrCodeRetiredURLElicitationRequired != -32042 {
		t.Fatal("finalized error code constants drifted")
	}
	if ErrCodeDraftHeaderMismatch != -32001 ||
		ErrCodeDraftMissingCapability != -32003 ||
		ErrCodeDraftUnsupportedVersion != -32004 ||
		ErrCodeDraftCallbackError != -32015 ||
		ErrCodeDraftResourceNotFound != -32002 {
		t.Fatal("draft error code constants drifted")
	}

	draftMappings := map[int]int{
		ErrCodeDraftHeaderMismatch:     ErrCodeHeaderMismatch,
		ErrCodeDraftMissingCapability:  ErrCodeMissingRequiredClientCapability,
		ErrCodeDraftUnsupportedVersion: ErrCodeUnsupportedProtocolVersion,
		ErrCodeDraftCallbackError:      ErrCodeCallbackEndpointError,
		ErrCodeDraftResourceNotFound:   ErrCodeInvalidParams,
	}
	for draft, want := range draftMappings {
		if !IsStaleDraftCode(draft) {
			t.Errorf("IsStaleDraftCode(%d) = false, want true", draft)
		}
		got, ok := FinalizedErrorCode(draft)
		if !ok || got != want {
			t.Errorf("FinalizedErrorCode(%d) = (%d, %v), want (%d, true)", draft, got, ok, want)
		}
	}
	for _, finalized := range []int{ErrCodeHeaderMismatch, ErrCodeMissingRequiredClientCapability, ErrCodeUnsupportedProtocolVersion, ErrCodeCallbackEndpointError, ErrCodeInvalidParams, ErrCodeMethodNotFound, ErrCodeRetiredURLElicitationRequired} {
		if !IsFinalizedWireCode(finalized) {
			t.Errorf("IsFinalizedWireCode(%d) = false, want true", finalized)
		}
		if IsStaleDraftCode(finalized) {
			t.Errorf("IsStaleDraftCode(%d) = true, want false", finalized)
		}
		if _, ok := FinalizedErrorCode(finalized); ok {
			t.Errorf("FinalizedErrorCode(%d) unexpectedly mapped", finalized)
		}
	}
	if IsStaleDraftCode(0) || IsFinalizedWireCode(0) {
		t.Fatal("zero code misclassified")
	}
}

func TestIsBlockedAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.0.0.2", "::1",
		"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "fe80::1", "224.0.0.1", "ff02::1",
		"0.0.0.0", "::", "0.1.2.3",
		"100.64.0.1", "100.127.255.254",
		"192.0.2.5", "198.18.0.1", "198.51.100.1", "203.0.113.1",
		"fc00::1", "fd12::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		if !IsBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("IsBlockedAddr(%s) = false, want true", s)
		}
	}
	allowed := []string{
		"8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111",
		"172.15.255.255", "172.32.0.1", "100.63.255.255", "100.128.0.0",
		"192.0.3.1", "198.17.255.255", "198.20.0.1",
	}
	for _, s := range allowed {
		if IsBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("IsBlockedAddr(%s) = true, want false", s)
		}
	}
	if !IsBlockedAddr(netip.Addr{}) {
		t.Fatal("IsBlockedAddr(invalid) = false, want true")
	}
}

func startAcceptOnce(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("ok"))
	}()
	cleanup := func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Errorf("accept goroutine did not finish")
		}
	}
	t.Cleanup(cleanup)
	return ln.Addr().String(), cleanup
}

func TestHardenedDialerBlocksLoopbackAndUnmaps(t *testing.T) {
	addr, _ := startAcceptOnce(t)
	dial := NewHardenedDialer(false, &net.Dialer{Timeout: time.Second})
	_, err := dial(context.Background(), "tcp", addr)
	var blocked *BlockedAddressError
	if !errors.As(err, &blocked) {
		t.Fatalf("dial loopback error = %v, want *BlockedAddressError", err)
	}
	if blocked.Addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("blocked addr = %v, want 127.0.0.1", blocked.Addr)
	}

	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	mapped := net.JoinHostPort("::ffff:127.0.0.1", port)
	_, err = dial(context.Background(), "tcp", mapped)
	if !errors.As(err, &blocked) {
		t.Fatalf("dial mapped loopback error = %v, want *BlockedAddressError", err)
	}
	if blocked.Addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("mapped blocked addr = %v, want unmapped 127.0.0.1", blocked.Addr)
	}
}

func TestHardenedDialerAllowsPrivateWhenConfigured(t *testing.T) {
	addr, _ := startAcceptOnce(t)
	dial := NewHardenedDialer(true, &net.Dialer{Timeout: time.Second})
	conn, err := dial(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial with allowPrivate: %v", err)
	}
	defer func() { _ = conn.Close() }()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read server greeting: %v", err)
	}
	if string(buf) != "ok" {
		t.Fatalf("greeting = %q, want ok", string(buf))
	}
}

func TestHardenedDialerDNSFailClosedAndLiteralDial(t *testing.T) {
	original := lookupNetIP
	t.Cleanup(func() { lookupNetIP = original })

	t.Run("dual homed blocked", func(t *testing.T) {
		var calls atomic.Int32
		lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			calls.Add(1)
			if network != "ip" || host != "dual.test" {
				return nil, fmt.Errorf("unexpected lookup %s %s", network, host)
			}
			return []netip.Addr{
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("93.184.216.34"),
			}, nil
		}
		dial := NewHardenedDialer(false, &net.Dialer{Timeout: time.Second})
		_, err := dial(context.Background(), "tcp", "dual.test:443")
		var blocked *BlockedAddressError
		if !errors.As(err, &blocked) {
			t.Fatalf("dual-homed dial error = %v, want *BlockedAddressError", err)
		}
		if blocked.Host != "dual.test" || blocked.Addr != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("blocked = %+v", blocked)
		}
		if calls.Load() != 1 {
			t.Fatalf("resolver calls = %d, want 1", calls.Load())
		}
	})

	t.Run("mapped dns result blocked", func(t *testing.T) {
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("::ffff:10.0.0.5")}, nil
		}
		dial := NewHardenedDialer(false, &net.Dialer{Timeout: time.Second})
		_, err := dial(context.Background(), "tcp", "mapped.test:443")
		var blocked *BlockedAddressError
		if !errors.As(err, &blocked) {
			t.Fatalf("mapped dns dial error = %v, want *BlockedAddressError", err)
		}
		if blocked.Addr != netip.MustParseAddr("10.0.0.5") {
			t.Fatalf("blocked addr = %v, want unmapped 10.0.0.5", blocked.Addr)
		}
	})

	t.Run("validated literal ip is dialed", func(t *testing.T) {
		addr, _ := startAcceptOnce(t)
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("split addr: %v", err)
		}
		var calls atomic.Int32
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
			calls.Add(1)
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		dial := NewHardenedDialer(true, &net.Dialer{Timeout: time.Second})
		conn, err := dial(context.Background(), "tcp", net.JoinHostPort("example.test", port))
		if err != nil {
			t.Fatalf("dial resolved literal: %v", err)
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 2)
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ok" {
			t.Fatalf("read greeting = %q, err=%v", string(buf), err)
		}
		if calls.Load() != 1 {
			t.Fatalf("resolver calls = %d, want 1", calls.Load())
		}
	})

	t.Run("resolution error propagates", func(t *testing.T) {
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, errors.New("dns failed")
		}
		dial := NewHardenedDialer(false, &net.Dialer{Timeout: time.Second})
		_, err := dial(context.Background(), "tcp", "broken.test:443")
		if err == nil || !strings.Contains(err.Error(), "dns failed") {
			t.Fatalf("dial error = %v, want wrapped resolution error", err)
		}
	})
}

func TestNewClientValidationAndDefaults(t *testing.T) {
	invalid := []Config{
		{},
		{TargetURL: "ftp://example.com"},
		{TargetURL: "http://"},
		{TargetURL: "http://example.com", RequestTimeout: -time.Second},
		{TargetURL: "http://example.com", MaxResponseBytes: -1},
	}
	for i, cfg := range invalid {
		if _, err := NewClient(cfg); err == nil {
			t.Errorf("invalid config %d accepted", i)
		}
	}

	c, err := NewClient(Config{TargetURL: "https://example.com/mcp"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c.cfg.RequestTimeout != defaultRequestTimeout {
		t.Fatalf("timeout = %v, want %v", c.cfg.RequestTimeout, defaultRequestTimeout)
	}
	if c.cfg.MaxResponseBytes != defaultMaxBodyBytes {
		t.Fatalf("max bytes = %d, want %d", c.cfg.MaxResponseBytes, defaultMaxBodyBytes)
	}
	if !strings.HasPrefix(c.cfg.UserAgent, "telltale/") {
		t.Fatalf("user agent = %q", c.cfg.UserAgent)
	}
	if c.cfg.UserAgent != "telltale/"+version.Version {
		t.Fatalf("user agent = %q, want telltale/%s", c.cfg.UserAgent, version.Version)
	}
	pt, ok := c.primaryHTTP.Transport.(*http.Transport)
	if !ok || pt.Proxy != nil || pt.DisableKeepAlives {
		t.Fatalf("primary transport misconfigured: %#v", c.primaryHTTP.Transport)
	}
	st, ok := c.secondaryHTTP.Transport.(*http.Transport)
	if !ok || st.Proxy != nil || !st.DisableKeepAlives {
		t.Fatalf("secondary transport misconfigured: %#v", c.secondaryHTTP.Transport)
	}
	for _, hc := range []*http.Client{c.primaryHTTP, c.secondaryHTTP} {
		err := hc.CheckRedirect(&http.Request{}, []*http.Request{})
		if !errors.Is(err, http.ErrUseLastResponse) {
			t.Fatalf("CheckRedirect = %v, want http.ErrUseLastResponse", err)
		}
	}
	if c.TargetURL() != "https://example.com/mcp" {
		t.Fatalf("TargetURL = %q", c.TargetURL())
	}
}

func TestClientDoHeaderHostAndBodyFidelity(t *testing.T) {
	type captured struct {
		method string
		uri    string
		host   string
		header http.Header
		body   []byte
	}
	gotCh := make(chan captured, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotCh <- captured{
			method: r.Method,
			uri:    r.RequestURI,
			host:   r.Host,
			header: r.Header.Clone(),
			body:   body,
		}
		w.Header().Set("X-Reply", "yes")
		_, _ = w.Write([]byte("response-body"))
	}))
	defer srv.Close()

	c := mustNewTestClient(t, Config{TargetURL: srv.URL, AllowPrivateTarget: true})
	headers := http.Header{}
	headers.Add("X-Custom", "one")
	headers.Add("X-Custom", "two")
	resp, err := c.Do(context.Background(), Request{
		Method:       http.MethodPost,
		URL:          srv.URL + "/rpc?x=1",
		HostOverride: "spoofed.example:8443",
		Headers:      headers,
		RawHeaders: [][2]string{
			{"X-Exact-Case", "ExactValue"},
		},
		Body: []byte(`{"hello":"world"}`),
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "response-body" || resp.Truncated {
		t.Fatalf("unexpected response: %+v body=%q", resp, resp.Body)
	}
	if resp.Duration <= 0 {
		t.Fatal("response duration not recorded")
	}
	if resp.Headers.Get("X-Reply") != "yes" {
		t.Fatalf("response headers = %v", resp.Headers)
	}

	got := <-gotCh
	if got.method != http.MethodPost {
		t.Errorf("method = %q", got.method)
	}
	if got.uri != "/rpc?x=1" {
		t.Errorf("request URI = %q", got.uri)
	}
	if got.host != "spoofed.example:8443" {
		t.Errorf("host = %q, want spoofed.example:8443", got.host)
	}
	if string(got.body) != `{"hello":"world"}` {
		t.Errorf("body = %q", string(got.body))
	}
	for _, forbidden := range []string{"Origin", "Mcp-Session-Id", "Mcp-Method", "Mcp-Name", "Mcp-Protocol-Version", "Authorization"} {
		if _, ok := got.header[forbidden]; ok {
			t.Errorf("unexpected implicit header %s present", forbidden)
		}
	}
	if values := got.header.Values("X-Custom"); len(values) != 2 || values[0] != "one" || values[1] != "two" {
		t.Errorf("X-Custom = %v", values)
	}
	if got.header.Get("X-Exact-Case") != "ExactValue" {
		t.Errorf("X-Exact-Case = %q", got.header.Get("X-Exact-Case"))
	}
	if ua := got.header.Values("User-Agent"); len(ua) != 1 || ua[0] != "telltale/"+version.Version {
		t.Errorf("User-Agent = %v", ua)
	}
}

func TestClientRawHeaderCaseAndHostOnWire(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	if tcp, ok := ln.(*net.TCPListener); ok {
		_ = tcp.SetDeadline(time.Now().Add(5 * time.Second))
	}
	requestCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			requestCh <- ""
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		var b strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				break
			}
			b.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		requestCh <- b.String()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()

	c := mustNewTestClient(t, Config{TargetURL: "http://" + ln.Addr().String(), AllowPrivateTarget: true})
	resp, err := c.Do(context.Background(), Request{
		Method:       http.MethodGet,
		HostOverride: "rebind.example:9999",
		Headers:      http.Header{"X-Canonical": {"yes"}},
		RawHeaders: [][2]string{
			{"MCP-Protocol-Version", "2026-07-28"},
			{"X-Exact-Case", "MixedValue"},
		},
	})
	if err != nil {
		t.Fatalf("Do raw: %v", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "ok" {
		t.Fatalf("response = %+v body=%q", resp, resp.Body)
	}
	raw := <-requestCh
	for _, want := range []string{
		"Host: rebind.example:9999\r\n",
		"MCP-Protocol-Version: 2026-07-28\r\n",
		"X-Exact-Case: MixedValue\r\n",
		"X-Canonical: yes\r\n",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("raw request missing %q:\n%s", want, raw)
		}
	}
}

func TestClientPostJSONRPC(t *testing.T) {
	var seenBody []byte
	var seenHeader http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeader = r.Header.Clone()
		seenBody, _ = io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/err":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"unsupported","data":{"supported":["2025-11-25"],"requested":"2026-07-28"}}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}
	}))
	defer srv.Close()

	c := mustNewTestClient(t, Config{TargetURL: srv.URL, AllowPrivateTarget: true})
	c.SetBearerToken("secret-token")
	rpcResp, httpResp, err := c.PostJSONRPC(context.Background(), RPCRequest{
		ID:     1,
		Method: "test/method",
		Params: map[string]any{"x": "y"},
	})
	if err != nil {
		t.Fatalf("PostJSONRPC: %v", err)
	}
	if httpResp.StatusCode != 200 || !rpcResp.IsSuccess() || string(rpcResp.Result) != `{"ok":true}` {
		t.Fatalf("unexpected rpc response: %+v http=%+v", rpcResp, httpResp)
	}
	if seenHeader.Get("Content-Type") != "application/json" || seenHeader.Get("Accept") != "application/json" {
		t.Fatalf("JSON headers = %v", seenHeader)
	}
	if seenHeader.Get("Authorization") != "Bearer secret-token" {
		t.Fatalf("Authorization = %q", seenHeader.Get("Authorization"))
	}
	var sent RPCRequest
	if err := json.Unmarshal(seenBody, &sent); err != nil {
		t.Fatalf("decode sent body: %v", err)
	}
	if sent.JSONRPC != "2.0" || sent.Method != "test/method" {
		t.Fatalf("sent rpc = %+v", sent)
	}

	// Do must not implicitly attach the configured bearer token.
	_, err = c.Do(context.Background(), Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if seenHeader.Get("Authorization") != "" {
		t.Fatalf("Do auto-injected Authorization: %q", seenHeader.Get("Authorization"))
	}

	errClient := mustNewTestClient(t, Config{TargetURL: srv.URL + "/err", AllowPrivateTarget: true})
	errResp, _, err := errClient.PostJSONRPC(context.Background(), RPCRequest{ID: 1, Method: "x"})
	if err != nil {
		t.Fatalf("PostJSONRPC error envelope: %v", err)
	}
	if errResp.Error == nil || errResp.Error.Code != ErrCodeUnsupportedProtocolVersion {
		t.Fatalf("rpc error = %+v", errResp.Error)
	}
	if strings.Contains(string(errResp.Error.Data), "secret") {
		t.Fatalf("unexpected data: %s", errResp.Error.Data)
	}
}

func TestDecodeRPCResponseValidation(t *testing.T) {
	valid := []string{
		`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`,
		`{"jsonrpc":"2.0","id":1,"result":null}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"not found"}}`,
	}
	for _, body := range valid {
		if _, err := DecodeRPCResponse([]byte(body)); err != nil {
			t.Errorf("DecodeRPCResponse(%s) error: %v", body, err)
		}
	}
	invalid := []string{
		``,
		`   `,
		`not-json`,
		`[]`,
		`{"jsonrpc":"1.0","id":1,"result":{}}`,
		`{"jsonrpc":"2.0","id":1}`,
		`{"jsonrpc":"2.0","id":1,"result":} `,
	}
	for _, body := range invalid {
		if _, err := DecodeRPCResponse([]byte(body)); err == nil {
			t.Errorf("DecodeRPCResponse(%s) unexpectedly succeeded", body)
		}
	}
}

func TestClientNeverFollowsRedirectsOrRetries(t *testing.T) {
	var targetHits, retryHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/target", http.StatusFound)
	})
	mux.HandleFunc("/target", func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte("followed"))
	})
	mux.HandleFunc("/retry", func(w http.ResponseWriter, r *http.Request) {
		retryHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("busy"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := mustNewTestClient(t, Config{TargetURL: srv.URL, AllowPrivateTarget: true})
	resp, err := c.Do(context.Background(), Request{URL: srv.URL + "/redirect"})
	if err != nil {
		t.Fatalf("Do redirect: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if resp.Headers.Get("Location") != "/target" {
		t.Fatalf("Location = %q", resp.Headers.Get("Location"))
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was followed %d times", targetHits.Load())
	}

	secClient := mustNewTestClient(t, Config{
		TargetURL:          srv.URL,
		AllowPrivateTarget: true,
		SecondaryDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	secResp, err := secClient.DoSecondary(context.Background(), Request{URL: srv.URL + "/redirect"})
	if err != nil {
		t.Fatalf("DoSecondary redirect: %v", err)
	}
	if secResp.StatusCode != http.StatusFound || targetHits.Load() != 0 {
		t.Fatalf("secondary followed redirect: status=%d hits=%d", secResp.StatusCode, targetHits.Load())
	}

	resp, err = c.Do(context.Background(), Request{URL: srv.URL + "/retry"})
	if err != nil {
		t.Fatalf("Do retry: %v", err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable || retryHits.Load() != 1 {
		t.Fatalf("retry behavior: status=%d hits=%d", resp.StatusCode, retryHits.Load())
	}
}

func TestClientResponseSizeCapsAndStreaming(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), 100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			chunk := bytes.Repeat([]byte("x"), 1024)
			for i := 0; i < 64; i++ {
				select {
				case <-r.Context().Done():
					return
				default:
				}
				if _, err := w.Write(chunk); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	c := mustNewTestClient(t, Config{
		TargetURL:          srv.URL,
		AllowPrivateTarget: true,
		MaxResponseBytes:   32,
	})

	resp, err := c.Do(context.Background(), Request{})
	if err != nil {
		t.Fatalf("Do default cap: %v", err)
	}
	if len(resp.Body) != 32 || !resp.Truncated {
		t.Fatalf("default cap: len=%d truncated=%v", len(resp.Body), resp.Truncated)
	}

	resp, err = c.Do(context.Background(), Request{MaxResponseBytes: 16})
	if err != nil {
		t.Fatalf("Do override cap: %v", err)
	}
	if len(resp.Body) != 16 || !resp.Truncated {
		t.Fatalf("override cap: len=%d truncated=%v", len(resp.Body), resp.Truncated)
	}

	resp, err = c.Do(context.Background(), Request{MaxResponseBytes: 100})
	if err != nil {
		t.Fatalf("Do exact cap: %v", err)
	}
	if len(resp.Body) != 100 || resp.Truncated {
		t.Fatalf("exact cap: len=%d truncated=%v", len(resp.Body), resp.Truncated)
	}

	start := time.Now()
	resp, err = c.Do(context.Background(), Request{URL: srv.URL + "/stream", MaxResponseBytes: 64})
	if err != nil {
		t.Fatalf("Do stream: %v", err)
	}
	if len(resp.Body) != 64 || !resp.Truncated {
		t.Fatalf("stream cap: len=%d truncated=%v", len(resp.Body), resp.Truncated)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("streaming cap took too long: %v", elapsed)
	}
}

func TestClientTimeoutsBoundHeaderAndBodyReads(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/slow-header", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(5 * time.Second):
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("/slow-body", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := mustNewTestClient(t, Config{
		TargetURL:          srv.URL,
		AllowPrivateTarget: true,
		RequestTimeout:     120 * time.Millisecond,
	})
	for _, path := range []string{"/slow-header", "/slow-body"} {
		start := time.Now()
		_, err := c.Do(context.Background(), Request{URL: srv.URL + path})
		if err == nil {
			t.Fatalf("Do(%s) succeeded, want timeout error", path)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("Do(%s) took %v, timeout not enforced", path, elapsed)
		}
	}
}

func TestClientPrimaryAndSecondarySSRFIsolation(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// Default primary policy blocks loopback.
	defaultClient := mustNewTestClient(t, Config{TargetURL: srv.URL})
	_, err := defaultClient.Do(context.Background(), Request{})
	var blocked *BlockedAddressError
	if !errors.As(err, &blocked) {
		t.Fatalf("default primary loopback error = %v, want *BlockedAddressError", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("blocked primary request reached server")
	}

	// Primary hook supports hermetic tests without relaxing production policy.
	hooked := mustNewTestClient(t, Config{
		TargetURL: srv.URL,
		PrimaryDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	if _, err := hooked.Do(context.Background(), Request{}); err != nil {
		t.Fatalf("primary hook Do: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("primary hook hits = %d", hits.Load())
	}

	// Secondary URLs remain blocked even when the primary target allows private IPs.
	allowedPrimary := mustNewTestClient(t, Config{TargetURL: srv.URL, AllowPrivateTarget: true})
	if _, err := allowedPrimary.Do(context.Background(), Request{}); err != nil {
		t.Fatalf("allowed primary Do: %v", err)
	}
	before := hits.Load()
	_, err = allowedPrimary.DoSecondary(context.Background(), Request{URL: srv.URL + "/metadata"})
	if !errors.As(err, &blocked) {
		t.Fatalf("secondary loopback error = %v, want *BlockedAddressError", err)
	}
	if hits.Load() != before {
		t.Fatalf("blocked secondary request reached server")
	}

	// Secondary test hook permits offline tests against httptest servers.
	hookedSecondary := mustNewTestClient(t, Config{
		TargetURL: srv.URL,
		SecondaryDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	if _, err := hookedSecondary.DoSecondary(context.Background(), Request{URL: srv.URL + "/metadata"}); err != nil {
		t.Fatalf("secondary hook: %v", err)
	}
	if _, err := hookedSecondary.DoSecondary(context.Background(), Request{}); err == nil {
		t.Fatal("secondary request without URL succeeded")
	}

	// Secondary transport must have keep-alives disabled.
	st := hookedSecondary.secondaryHTTP.Transport.(*http.Transport)
	if !st.DisableKeepAlives {
		t.Fatal("secondary transport keep-alives enabled")
	}
	if _, err := hookedSecondary.Do(context.Background(), Request{URL: "ftp://example.com/x"}); err == nil {
		t.Fatal("non-http URL accepted")
	}
}

func TestClientTLSServerWithConfig(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	defer srv.Close()
	transport, ok := srv.Client().Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatal("unexpected httptest TLS transport")
	}

	noTLS := mustNewTestClient(t, Config{TargetURL: srv.URL, AllowPrivateTarget: true})
	if _, err := noTLS.Do(context.Background(), Request{}); err == nil {
		t.Fatal("self-signed TLS succeeded without TLSConfig")
	}

	withTLS := mustNewTestClient(t, Config{
		TargetURL:          srv.URL,
		AllowPrivateTarget: true,
		TLSConfig:          transport.TLSClientConfig.Clone(),
	})
	resp, err := withTLS.Do(context.Background(), Request{})
	if err != nil {
		t.Fatalf("TLS Do: %v", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "secure" {
		t.Fatalf("TLS response = %+v body=%q", resp, string(resp.Body))
	}
}

func mustNewTestClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

type rpcDispatchServer struct {
	server *httptest.Server
	mu     sync.Mutex
	// requests records each decoded JSON-RPC method and selected headers.
	requests []rpcSeenRequest
}

type rpcSeenRequest struct {
	method  string
	headers http.Header
	params  json.RawMessage
}

func newRPCDispatchServer(t *testing.T, handler func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request)) *rpcDispatchServer {
	t.Helper()
	d := &rpcDispatchServer{}
	d.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			return
		}
		var envelope struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			t.Errorf("decode request JSON: %v body=%q", err, string(body))
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		seen := rpcSeenRequest{method: envelope.Method, headers: r.Header.Clone(), params: envelope.Params}
		d.mu.Lock()
		d.requests = append(d.requests, seen)
		d.mu.Unlock()
		handler(w, seen, r)
	}))
	t.Cleanup(d.server.Close)
	return d
}

func (d *rpcDispatchServer) countMethod(method string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, req := range d.requests {
		if req.method == method {
			n++
		}
	}
	return n
}

func (d *rpcDispatchServer) requestsSnapshot() []rpcSeenRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]rpcSeenRequest(nil), d.requests...)
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

func TestNegotiateEraAutoDiscoverSuccess(t *testing.T) {
	d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
		if seen.method != "server/discover" {
			t.Errorf("method = %q, want server/discover", seen.method)
		}
		if req.Method != http.MethodPost {
			t.Errorf("HTTP method = %q", req.Method)
		}
		if seen.headers.Get("MCP-Protocol-Version") != "2026-07-28" {
			t.Errorf("MCP-Protocol-Version = %q", seen.headers.Get("MCP-Protocol-Version"))
		}
		if seen.headers.Get("Mcp-Method") != "server/discover" {
			t.Errorf("Mcp-Method = %q", seen.headers.Get("Mcp-Method"))
		}
		if seen.headers.Get("Content-Type") != "application/json" || seen.headers.Get("Accept") != "application/json" {
			t.Errorf("headers = %v", seen.headers)
		}
		if seen.headers.Get("Mcp-Session-Id") != "" || seen.headers.Get("Origin") != "" {
			t.Errorf("unexpected implicit headers: %v", seen.headers)
		}
		writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}`)
	})
	c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})

	for _, forced := range []model.ProtocolEra{"", "auto", model.Era20260728} {
		neg, err := NegotiateEra(context.Background(), c, forced)
		if err != nil {
			t.Fatalf("NegotiateEra(%q): %v", forced, err)
		}
		if neg.Era != model.Era20260728 || neg.FallbackUsed || neg.InitializeResult != nil || neg.SessionID != "" {
			t.Fatalf("NegotiateEra(%q) = %+v", forced, neg)
		}
		if !strings.Contains(string(neg.DiscoverResult), "protocolVersion") {
			t.Fatalf("DiscoverResult = %s", neg.DiscoverResult)
		}
	}
}

func TestNegotiateEraAutoFallbackTriggers(t *testing.T) {
	type trigger struct {
		name           string
		discoverStatus int
		discoverBody   string
		wantStale      int
		wantSupported  []string
	}
	triggers := []trigger{
		{name: "404 plain", discoverStatus: 404, discoverBody: "not found"},
		{name: "405", discoverStatus: 405, discoverBody: ""},
		{name: "400 plain", discoverStatus: 400, discoverBody: "unknown method"},
		{
			name:           "rpc -32022 with supported",
			discoverStatus: 200,
			discoverBody:   `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"unsupported","data":{"supported":["2025-11-25","2024-11-05"],"requested":"2026-07-28"}}}`,
			wantSupported:  []string{"2025-11-25", "2024-11-05"},
		},
		{
			name:           "rpc stale -32004",
			discoverStatus: 200,
			discoverBody:   `{"jsonrpc":"2.0","id":1,"error":{"code":-32004,"message":"unsupported draft","data":{"supported":["2025-11-25"]}}}`,
			wantStale:      ErrCodeDraftUnsupportedVersion,
			wantSupported:  []string{"2025-11-25"},
		},
		{
			name:           "rpc -32601",
			discoverStatus: 200,
			discoverBody:   `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`,
		},
		{
			name:           "http 400 rpc -32022",
			discoverStatus: 400,
			discoverBody:   `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"unsupported","data":{"supported":["2025-11-25"]}}}`,
			wantSupported:  []string{"2025-11-25"},
		},
	}

	for _, tc := range triggers {
		t.Run(tc.name, func(t *testing.T) {
			var initSeen rpcSeenRequest
			d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
				switch seen.method {
				case "server/discover":
					if tc.discoverStatus != 200 {
						w.WriteHeader(tc.discoverStatus)
					}
					_, _ = io.WriteString(w, tc.discoverBody)
				case "initialize":
					initSeen = seen
					if seen.headers.Get("Accept") != "application/json, text/event-stream" {
						t.Errorf("initialize Accept = %q", seen.headers.Get("Accept"))
					}
					if seen.headers.Get("MCP-Protocol-Version") != "" {
						t.Errorf("initialize unexpectedly sent MCP-Protocol-Version = %q", seen.headers.Get("MCP-Protocol-Version"))
					}
					if seen.headers.Get("Mcp-Session-Id") != "" {
						t.Errorf("initialize sent session header")
					}
					var params struct {
						ProtocolVersion string `json:"protocolVersion"`
						ClientInfo      struct {
							Name    string `json:"name"`
							Version string `json:"version"`
						} `json:"clientInfo"`
						Capabilities map[string]any `json:"capabilities"`
					}
					if err := json.Unmarshal(seen.params, &params); err != nil {
						t.Errorf("decode initialize params: %v", err)
					}
					if params.ProtocolVersion != "2025-11-25" || params.ClientInfo.Name != "telltale" || params.ClientInfo.Version != version.Version || params.Capabilities == nil {
						t.Errorf("initialize params = %+v", params)
					}
					w.Header().Set("Mcp-Session-Id", "session-abc")
					writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}`)
				default:
					t.Errorf("unexpected method %q", seen.method)
				}
			})
			c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
			neg, err := NegotiateEra(context.Background(), c, "auto")
			if err != nil {
				t.Fatalf("NegotiateEra: %v", err)
			}
			if neg.Era != model.Era20251125 || !neg.FallbackUsed {
				t.Fatalf("negotiation = %+v, want 2025-11-25 fallback", neg)
			}
			if neg.SessionID != "session-abc" {
				t.Fatalf("SessionID = %q", neg.SessionID)
			}
			if !strings.Contains(string(neg.InitializeResult), "2025-11-25") {
				t.Fatalf("InitializeResult = %s", neg.InitializeResult)
			}
			if neg.StaleErrorCode != tc.wantStale {
				t.Fatalf("StaleErrorCode = %d, want %d", neg.StaleErrorCode, tc.wantStale)
			}
			if fmt.Sprint(neg.SupportedVersions) != fmt.Sprint(tc.wantSupported) {
				t.Fatalf("SupportedVersions = %v, want %v", neg.SupportedVersions, tc.wantSupported)
			}
			if d.countMethod("server/discover") != 1 || d.countMethod("initialize") != 1 {
				t.Fatalf("request counts = %+v", d.requestsSnapshot())
			}
			if initSeen.method != "initialize" {
				t.Fatalf("initialize was not observed")
			}
		})
	}
}

func TestNegotiateEraSupportedVersionsArrayData(t *testing.T) {
	if got := parseSupportedVersions(json.RawMessage(`["2025-11-25"," 2025-11-25 ",""]`)); fmt.Sprint(got) != "[2025-11-25]" {
		t.Fatalf("parseSupportedVersions array = %v", got)
	}
	if got := parseSupportedVersions(json.RawMessage(`{"supported":["2025-11-25"]}`)); fmt.Sprint(got) != "[2025-11-25]" {
		t.Fatalf("parseSupportedVersions object = %v", got)
	}
	if got := parseSupportedVersions(json.RawMessage(`null`)); got != nil {
		t.Fatalf("parseSupportedVersions null = %v", got)
	}
}

func TestNegotiateEraExplicitStillStrict(t *testing.T) {
	t.Run("explicit 2026-07-28 no fallback", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			switch seen.method {
			case "server/discover":
				if seen.headers.Get("MCP-Protocol-Version") != "2026-07-28" {
					t.Errorf("era header = %q", seen.headers.Get("MCP-Protocol-Version"))
				}
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, "missing")
			case "initialize":
				t.Errorf("initialize must not be called for forced era")
				writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			}
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, model.Era20260728)
		if err == nil {
			t.Fatal("forced era succeeded on 404 discovery")
		}
		var negErr *NegotiationError
		if !errors.As(err, &negErr) || negErr.Era != model.Era20260728 || negErr.StatusCode != 404 {
			t.Fatalf("error = %v (%+v)", err, negErr)
		}
		if neg.Era != model.Era20260728 || neg.FallbackUsed {
			t.Fatalf("partial negotiation = %+v", neg)
		}
		if d.countMethod("initialize") != 0 {
			t.Fatal("forced era silently fell back to initialize")
		}
	})

	t.Run("explicit 2026 captures stale and supported", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			writeJSON(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32004,"message":"draft","data":{"supported":["2026-01-01"]}}}`)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, model.Era20260728)
		if err == nil {
			t.Fatal("forced era succeeded on draft error")
		}
		if neg.StaleErrorCode != ErrCodeDraftUnsupportedVersion || fmt.Sprint(neg.SupportedVersions) != "[2026-01-01]" {
			t.Fatalf("partial = %+v", neg)
		}
		if d.countMethod("initialize") != 0 {
			t.Fatal("forced era silently fell back")
		}
	})

	t.Run("explicit 2025-11-25 uses initialize only", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			if seen.method != "initialize" {
				t.Errorf("method = %q, want initialize", seen.method)
			}
			w.Header().Set("Mcp-Session-Id", "legacy-session")
			writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, model.Era20251125)
		if err != nil {
			t.Fatalf("NegotiateEra: %v", err)
		}
		if neg.Era != model.Era20251125 || neg.FallbackUsed || neg.SessionID != "legacy-session" {
			t.Fatalf("neg = %+v", neg)
		}
		if d.countMethod("server/discover") != 0 {
			t.Fatal("explicit legacy era probed server/discover")
		}
	})

	t.Run("explicit 2025-11-25 initialize error", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			writeJSON(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad params"}}`)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, model.Era20251125)
		if err == nil {
			t.Fatal("initialize error ignored")
		}
		var negErr *NegotiationError
		if !errors.As(err, &negErr) || negErr.RPCCode != ErrCodeInvalidParams || neg.Era != model.Era20251125 {
			t.Fatalf("error = %v (%+v)", err, negErr)
		}
		if neg.Era != model.Era20251125 {
			t.Fatalf("partial era = %q", neg.Era)
		}
	})

	t.Run("explicit 2027-draft strict", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			if seen.method != "server/discover" {
				t.Errorf("method = %q", seen.method)
			}
			if seen.headers.Get("MCP-Protocol-Version") != "2027-draft" {
				t.Errorf("era header = %q", seen.headers.Get("MCP-Protocol-Version"))
			}
			writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2027-draft"}}`)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, model.Era2027Draft)
		if err != nil {
			t.Fatalf("NegotiateEra draft: %v", err)
		}
		if neg.Era != model.Era2027Draft || neg.FallbackUsed {
			t.Fatalf("neg = %+v", neg)
		}
	})

	t.Run("invalid forced era", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			t.Errorf("request sent for invalid era")
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		_, err := NegotiateEra(context.Background(), c, model.ProtocolEra("bogus"))
		if !errors.Is(err, ErrInvalidEra) {
			t.Fatalf("error = %v, want ErrInvalidEra", err)
		}
		if len(d.requestsSnapshot()) != 0 {
			t.Fatal("invalid era sent a request")
		}
	})

	t.Run("nil client", func(t *testing.T) {
		if _, err := NegotiateEra(context.Background(), nil, "auto"); err == nil {
			t.Fatal("nil client accepted")
		}
	})
}

func TestNegotiateEraAuthChallengeAndToken(t *testing.T) {
	t.Run("401 indicating 2026 records tentative era without fallback", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			if seen.method == "initialize" {
				t.Errorf("initialize called after era-indicating 401")
			}
			w.Header().Set("MCP-Protocol-Version", "2026-07-28")
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp", version="2026-07-28"`)
			w.WriteHeader(http.StatusUnauthorized)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, "auto")
		if err == nil {
			t.Fatal("401 unexpectedly succeeded")
		}
		var negErr *NegotiationError
		if !errors.As(err, &negErr) || negErr.StatusCode != http.StatusUnauthorized {
			t.Fatalf("error = %v (%+v)", err, negErr)
		}
		if neg.Era != model.Era20260728 {
			t.Fatalf("tentative era = %q, want 2026-07-28", neg.Era)
		}
		if d.countMethod("initialize") != 0 {
			t.Fatal("fell back after era-indicating 401")
		}
	})

	t.Run("401 without era indication falls back", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			switch seen.method {
			case "server/discover":
				w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
				w.WriteHeader(http.StatusUnauthorized)
			case "initialize":
				w.Header().Set("Mcp-Session-Id", "sess-after-auth")
				writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)
			}
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, "auto")
		if err != nil {
			t.Fatalf("NegotiateEra: %v", err)
		}
		if neg.Era != model.Era20251125 || !neg.FallbackUsed || neg.SessionID != "sess-after-auth" {
			t.Fatalf("neg = %+v", neg)
		}
	})

	t.Run("bearer token sent to discover and initialize", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			if seen.headers.Get("Authorization") != "Bearer tok-a" {
				t.Errorf("%s Authorization = %q", seen.method, seen.headers.Get("Authorization"))
			}
			switch seen.method {
			case "server/discover":
				w.WriteHeader(http.StatusNotFound)
			case "initialize":
				writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)
			}
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		c.SetBearerToken("tok-a")
		neg, err := NegotiateEra(context.Background(), c, "auto")
		if err != nil {
			t.Fatalf("NegotiateEra with token: %v", err)
		}
		if neg.Era != model.Era20251125 || !neg.FallbackUsed {
			t.Fatalf("neg = %+v", neg)
		}
	})
}

func TestNegotiateEraMalformedAndTruncated(t *testing.T) {
	t.Run("200 invalid json no fallback", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			if seen.method == "initialize" {
				t.Errorf("unexpected fallback after malformed discover")
			}
			writeJSON(w, `not-json`)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, "auto")
		if err == nil {
			t.Fatal("malformed discover succeeded")
		}
		var negErr *NegotiationError
		if !errors.As(err, &negErr) || negErr.StatusCode != 200 {
			t.Fatalf("error = %v (%+v)", err, negErr)
		}
		if neg.Era != model.Era20260728 {
			t.Fatalf("era = %q", neg.Era)
		}
		if d.countMethod("initialize") != 0 {
			t.Fatal("malformed 200 triggered legacy fallback")
		}
	})

	t.Run("truncated discover body is inconclusive error", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			if seen.method == "initialize" {
				t.Errorf("unexpected fallback after truncated discover")
			}
			writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}`)
		})
		c := mustNewTestClient(t, Config{
			TargetURL:          d.server.URL,
			AllowPrivateTarget: true,
			MaxResponseBytes:   12,
		})
		_, err := NegotiateEra(context.Background(), c, "")
		if !errors.Is(err, ErrResponseTruncated) {
			t.Fatalf("error = %v, want ErrResponseTruncated", err)
		}
		if d.countMethod("initialize") != 0 {
			t.Fatal("truncated response triggered fallback")
		}
	})

	t.Run("missing result and error", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			writeJSON(w, `{"jsonrpc":"2.0","id":1}`)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		if _, err := NegotiateEra(context.Background(), c, "auto"); err == nil {
			t.Fatal("missing result/error succeeded")
		}
	})

	t.Run("initialize malformed after fallback", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			if seen.method == "server/discover" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeJSON(w, `not-json`)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, "auto")
		if err == nil {
			t.Fatal("malformed initialize succeeded")
		}
		if neg.Era != model.Era20251125 {
			t.Fatalf("era = %q, want 2025-11-25", neg.Era)
		}
		var negErr *NegotiationError
		if !errors.As(err, &negErr) || negErr.Era != model.Era20251125 {
			t.Fatalf("error = %v (%+v)", err, negErr)
		}
	})

	t.Run("transport failure", func(t *testing.T) {
		closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		target := closed.URL
		closed.Close()
		c := mustNewTestClient(t, Config{TargetURL: target, AllowPrivateTarget: true, RequestTimeout: 200 * time.Millisecond})
		_, err := NegotiateEra(context.Background(), c, "auto")
		if err == nil {
			t.Fatal("transport failure ignored")
		}
	})
}

func TestIsBlockedAddrZonesAndReservedRanges(t *testing.T) {
	blocked := []string{
		"192.0.0.1",
		"100::1",
		"2001:db8::1",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::127.0.0.1",
		"64:ff9b::127.0.0.1%eth0",
		"fe80::1%eth0",
		"::1%lo",
		"2606:4700:4700::1111%eth0",
	}
	for _, s := range blocked {
		if !IsBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("IsBlockedAddr(%s) = false, want true", s)
		}
	}

	dial := NewHardenedDialer(false, &net.Dialer{Timeout: time.Second})
	_, err := dial(context.Background(), "tcp", net.JoinHostPort("64:ff9b::127.0.0.1%eth0", "443"))
	var blockedErr *BlockedAddressError
	if !errors.As(err, &blockedErr) {
		t.Fatalf("dial zoned NAT64 error = %v, want *BlockedAddressError", err)
	}
}

func TestNegotiateEraAuthRequiredPreservesChallengeAndEra(t *testing.T) {
	const prmHeader = `Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource"`

	t.Run("auto 401 on discover and initialize keeps 2026 era and challenge headers", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			w.Header().Set("WWW-Authenticate", prmHeader)
			w.WriteHeader(http.StatusUnauthorized)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, "auto")
		if err == nil {
			t.Fatal("401 unexpectedly succeeded")
		}
		var negErr *NegotiationError
		if !errors.As(err, &negErr) || negErr.StatusCode != http.StatusUnauthorized || negErr.Era != model.Era20260728 {
			t.Fatalf("error = %v (%+v)", err, negErr)
		}
		if neg.Era != model.Era20260728 || neg.FallbackUsed || !neg.AuthRequired {
			t.Fatalf("negotiation = %+v", neg)
		}
		if got := neg.AuthChallengeHeaders.Get("WWW-Authenticate"); got != prmHeader {
			t.Fatalf("WWW-Authenticate = %q, want %q", got, prmHeader)
		}
		if d.countMethod("server/discover") != 1 || d.countMethod("initialize") != 1 {
			t.Fatalf("request counts = %+v", d.requestsSnapshot())
		}
	})

	t.Run("auto 401 with 2026 header marks AuthRequired without fallback", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			w.Header().Set("MCP-Protocol-Version", "2026-07-28")
			w.Header().Set("WWW-Authenticate", prmHeader)
			w.WriteHeader(http.StatusUnauthorized)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, "auto")
		if err == nil || !neg.AuthRequired || neg.Era != model.Era20260728 ||
			neg.AuthChallengeHeaders.Get("WWW-Authenticate") != prmHeader ||
			d.countMethod("initialize") != 0 {
			t.Fatalf("neg=%+v err=%v", neg, err)
		}
	})

	for _, era := range []model.ProtocolEra{model.Era20260728, model.Era20251125, model.Era2027Draft} {
		t.Run("forced "+string(era)+" 401 sets AuthRequired", func(t *testing.T) {
			d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
				w.Header().Set("WWW-Authenticate", prmHeader)
				w.WriteHeader(http.StatusUnauthorized)
			})
			c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
			neg, err := NegotiateEra(context.Background(), c, era)
			if err == nil || !neg.AuthRequired || neg.Era != era ||
				neg.AuthChallengeHeaders.Get("WWW-Authenticate") != prmHeader {
				t.Fatalf("forced %s: neg=%+v err=%v", era, neg, err)
			}
		})
	}
}

func TestClientDoSkipBodyHandlesOpenSSEStream(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "event: endpoint\ndata: /messages\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	c := mustNewTestClient(t, Config{
		TargetURL:          srv.URL + "/sse",
		AllowPrivateTarget: true,
		RequestTimeout:     500 * time.Millisecond,
	})
	resp, err := c.Do(context.Background(), Request{
		Method:   http.MethodGet,
		Headers:  http.Header{"Accept": []string{"text/event-stream"}},
		SkipBody: true,
	})
	if err != nil {
		t.Fatalf("Do(SkipBody=true) on open SSE stream failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Headers.Get("Content-Type"), "text/event-stream") || len(resp.Body) != 0 {
		t.Fatalf("unexpected SSE response: status=%d ct=%q body=%q", resp.StatusCode, resp.Headers.Get("Content-Type"), resp.Body)
	}
}

func TestClientDoParallelSynchronizedDispatchAndOrder(t *testing.T) {
	var arrived atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if arrived.Add(1) == 2 {
			close(release)
		}
		select {
		case <-release:
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		_, _ = w.Write([]byte("reply:" + string(body)))
	}))
	t.Cleanup(srv.Close)

	c := mustNewTestClient(t, Config{TargetURL: srv.URL, AllowPrivateTarget: true})
	responses, errs := c.DoParallel(context.Background(), []Request{
		{Method: http.MethodPost, Body: []byte("first")},
		{Method: http.MethodPost, Body: []byte("second")},
	})
	if len(responses) != 2 || len(errs) != 2 {
		t.Fatalf("DoParallel lengths = (%d, %d), want (2, 2)", len(responses), len(errs))
	}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("DoParallel error[%d] = %v", i, err)
		}
	}
	if responses[0] == nil || responses[1] == nil {
		t.Fatalf("DoParallel responses = %v", responses)
	}
	if got := string(responses[0].Body); got != "reply:first" {
		t.Fatalf("response[0].Body = %q, want reply:first", got)
	}
	if got := string(responses[1].Body); got != "reply:second" {
		t.Fatalf("response[1].Body = %q, want reply:second", got)
	}
}

func TestClientDoParallelBoundedConcurrencyAndDeterministicOrder(t *testing.T) {
	var active, maxActive, arrived atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		if arrived.Add(1) == maxParallelRequests {
			close(release)
		}
		select {
		case <-release:
		case <-time.After(2 * time.Second):
			active.Add(-1)
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		body, _ := io.ReadAll(r.Body)
		active.Add(-1)
		_, _ = w.Write([]byte("reply:" + string(body)))
	}))
	t.Cleanup(srv.Close)

	const requestCount = 20
	reqs := make([]Request, requestCount)
	for i := range reqs {
		reqs[i] = Request{Method: http.MethodPost, Body: []byte(fmt.Sprintf("%02d", i))}
	}
	c := mustNewTestClient(t, Config{TargetURL: srv.URL, AllowPrivateTarget: true})
	responses, errs := c.DoParallel(context.Background(), reqs)
	if len(responses) != requestCount || len(errs) != requestCount {
		t.Fatalf("DoParallel lengths = (%d, %d), want %d", len(responses), len(errs), requestCount)
	}
	for i := range reqs {
		if errs[i] != nil {
			t.Fatalf("DoParallel error[%d] = %v", i, errs[i])
		}
		if responses[i] == nil {
			t.Fatalf("DoParallel response[%d] is nil", i)
		}
		if want := fmt.Sprintf("reply:%02d", i); string(responses[i].Body) != want {
			t.Fatalf("response[%d].Body = %q, want %q", i, responses[i].Body, want)
		}
	}
	if got := maxActive.Load(); got > maxParallelRequests {
		t.Fatalf("max active requests = %d, want <= %d", got, maxParallelRequests)
	}
	if got := maxActive.Load(); got < 2 {
		t.Fatalf("max active requests = %d, want concurrent execution", got)
	}
}

func TestClientDoParallelCancellation(t *testing.T) {
	t.Run("pre-canceled", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)

		c := mustNewTestClient(t, Config{TargetURL: srv.URL, AllowPrivateTarget: true})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		responses, errs := c.DoParallel(ctx, []Request{{}, {}})
		if len(responses) != 2 || len(errs) != 2 {
			t.Fatalf("DoParallel lengths = (%d, %d), want (2, 2)", len(responses), len(errs))
		}
		for i := range responses {
			if responses[i] != nil {
				t.Fatalf("response[%d] = %+v, want nil", i, responses[i])
			}
			if !errors.Is(errs[i], context.Canceled) {
				t.Fatalf("error[%d] = %v, want context.Canceled", i, errs[i])
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("pre-canceled DoParallel sent %d requests", hits.Load())
		}
	})

	t.Run("in-flight", func(t *testing.T) {
		started := make(chan struct{}, 4)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started <- struct{}{}
			<-r.Context().Done()
		}))
		t.Cleanup(srv.Close)

		c := mustNewTestClient(t, Config{
			TargetURL:          srv.URL,
			AllowPrivateTarget: true,
			RequestTimeout:     5 * time.Second,
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			for range 2 {
				select {
				case <-started:
				case <-time.After(2 * time.Second):
					return
				}
			}
			cancel()
		}()

		begin := time.Now()
		responses, errs := c.DoParallel(ctx, []Request{{}, {}})
		if elapsed := time.Since(begin); elapsed > 2*time.Second {
			t.Fatalf("DoParallel cancellation took %v, want prompt return", elapsed)
		}
		if len(responses) != 2 || len(errs) != 2 {
			t.Fatalf("DoParallel lengths = (%d, %d), want (2, 2)", len(responses), len(errs))
		}
		for i := range responses {
			if responses[i] != nil {
				t.Fatalf("response[%d] = %+v, want nil", i, responses[i])
			}
			if !errors.Is(errs[i], context.Canceled) {
				t.Fatalf("error[%d] = %v, want context.Canceled", i, errs[i])
			}
		}
	})
}
