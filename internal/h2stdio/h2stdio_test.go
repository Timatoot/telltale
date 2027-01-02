package h2stdio_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/Timatoot/telltale/internal/h2stdio"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/probe"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

type discardWriteCloser struct{ io.Writer }

func (discardWriteCloser) Close() error { return nil }

type notifyReadCloser struct {
	io.ReadCloser
	once    sync.Once
	started chan struct{}
}

func (r *notifyReadCloser) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	return r.ReadCloser.Read(p)
}

type settingEntry struct {
	id    uint16
	value uint32
}

func encodeSettingsFrame(entries ...settingEntry) []byte {
	frame := make([]byte, 9+len(entries)*6)
	var payload uint32
	for range entries {
		payload += 6
	}
	var lengthBytes [4]byte
	binary.BigEndian.PutUint32(lengthBytes[:], payload)
	copy(frame[:3], lengthBytes[1:])
	frame[3] = h2stdio.FrameTypeSettings
	for i, entry := range entries {
		offset := 9 + i*6
		binary.BigEndian.PutUint16(frame[offset:], entry.id)
		binary.BigEndian.PutUint32(frame[offset+2:], entry.value)
	}
	return frame
}

func readConnAll(t *testing.T, conn *h2stdio.PipeConn, want []byte) {
	t.Helper()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadAll bytes = %x, want %x", got, want)
	}
}

func TestPipeConnSniffsValidSettingsFrame(t *testing.T) {
	t.Parallel()
	frame := encodeSettingsFrame(
		settingEntry{id: h2stdio.SettingMaxConcurrentStreams, value: 100},
		settingEntry{id: h2stdio.SettingMaxHeaderListSize, value: 4096},
		settingEntry{id: h2stdio.SettingMaxFrameSize, value: 16384},
		settingEntry{id: h2stdio.SettingInitialWindowSize, value: 65535},
	)
	conn := h2stdio.NewPipeConn(io.NopCloser(bytes.NewReader(frame)), discardWriteCloser{io.Discard})
	t.Cleanup(func() { _ = conn.Close() })
	readConnAll(t, conn, frame)
	result := conn.SniffResult()
	if !result.Complete || result.Pollution || !result.SettingsObserved || result.Incomplete {
		t.Fatalf("SniffResult = %+v, want clean complete SETTINGS", result)
	}
	if result.ClientPreface {
		t.Fatalf("ClientPreface unexpectedly true: %+v", result)
	}
	for id, want := range map[uint16]uint32{
		h2stdio.SettingMaxConcurrentStreams: 100,
		h2stdio.SettingMaxHeaderListSize:    4096,
		h2stdio.SettingMaxFrameSize:         16384,
		h2stdio.SettingInitialWindowSize:    65535,
	} {
		got, ok := result.Settings.Value(id)
		if !ok || got != want {
			t.Fatalf("setting 0x%X = %d (present %t), want %d", id, got, ok, want)
		}
	}
	if violations := h2stdio.SettingsViolations(result.Settings); len(violations) != 0 {
		t.Fatalf("violations = %+v, want none", violations)
	}
}

func TestPipeConnDetectsStdoutPollutionBeforeSettings(t *testing.T) {
	t.Parallel()
	frame := encodeSettingsFrame(settingEntry{id: h2stdio.SettingMaxConcurrentStreams, value: 100})
	data := append([]byte("debug: starting server\n"), frame...)
	conn := h2stdio.NewPipeConn(io.NopCloser(bytes.NewReader(data)), discardWriteCloser{io.Discard})
	t.Cleanup(func() { _ = conn.Close() })
	readConnAll(t, conn, data)
	result := conn.SniffResult()
	if !result.Complete || !result.Pollution || result.SettingsObserved {
		t.Fatalf("SniffResult = %+v, want complete stdout pollution", result)
	}
	if !strings.Contains(result.Excerpt, "debug: starting server") {
		t.Fatalf("Excerpt = %q, want debug line", result.Excerpt)
	}
	if strings.ContainsAny(result.Excerpt, "\r\n") {
		t.Fatalf("Excerpt retained raw line break: %q", result.Excerpt)
	}
}

func TestPipeConnPollutionExcerptIsSanitizedAndRedacted(t *testing.T) {
	t.Parallel()
	const secret = "super-secret-token-value-1234567890"
	pollution := []byte("\x1b[31mStarting MCP...\x1b[0m Bearer " + secret + "\n")
	conn := h2stdio.NewPipeConn(io.NopCloser(bytes.NewReader(pollution)), discardWriteCloser{io.Discard})
	t.Cleanup(func() { _ = conn.Close() })
	readConnAll(t, conn, pollution)
	result := conn.SniffResult()
	if !result.Complete || !result.Pollution {
		t.Fatalf("SniffResult = %+v, want pollution", result)
	}
	if strings.ContainsAny(result.Excerpt, "\x1b\r\n") {
		t.Fatalf("Excerpt leaked raw control bytes: %q", result.Excerpt)
	}
	if !strings.Contains(result.Excerpt, "<U+001B>") {
		t.Fatalf("Excerpt did not escape ANSI escape: %q", result.Excerpt)
	}
	if strings.Contains(result.Excerpt, secret) {
		t.Fatalf("Excerpt leaked secret token: %q", result.Excerpt)
	}
	if !strings.Contains(result.Excerpt, "[REDACTED]") {
		t.Fatalf("Excerpt did not redact credential: %q", result.Excerpt)
	}
}

func TestPipeConnSniffsClientPreface(t *testing.T) {
	t.Parallel()
	preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	conn := h2stdio.NewPipeConn(io.NopCloser(bytes.NewReader(preface)), discardWriteCloser{io.Discard})
	t.Cleanup(func() { _ = conn.Close() })
	readConnAll(t, conn, preface)
	result := conn.SniffResult()
	if !result.Complete || !result.ClientPreface || result.Pollution || result.SettingsObserved {
		t.Fatalf("SniffResult = %+v, want client preface", result)
	}
}

func TestPipeConnSniffsTruncatedAndEmptyInputs(t *testing.T) {
	t.Parallel()
	t.Run("empty EOF", func(t *testing.T) {
		conn := h2stdio.NewPipeConn(io.NopCloser(bytes.NewReader(nil)), discardWriteCloser{io.Discard})
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := io.ReadAll(conn); err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		result := conn.SniffResult()
		if !result.Complete || !result.Incomplete || result.Pollution || result.SettingsObserved {
			t.Fatalf("SniffResult = %+v, want incomplete empty EOF", result)
		}
		// Repeated Read after EOF returns io.EOF immediately without blocking.
		n, err := conn.Read(make([]byte, 8))
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("repeated Read after EOF = (%d, %v), want (0, io.EOF)", n, err)
		}
	})
	t.Run("partial pollution", func(t *testing.T) {
		data := []byte("hello")
		conn := h2stdio.NewPipeConn(io.NopCloser(bytes.NewReader(data)), discardWriteCloser{io.Discard})
		t.Cleanup(func() { _ = conn.Close() })
		readConnAll(t, conn, data)
		result := conn.SniffResult()
		if !result.Complete || !result.Pollution || !strings.Contains(result.Excerpt, "hello") {
			t.Fatalf("SniffResult = %+v, want partial pollution", result)
		}
	})
	t.Run("truncated settings frame", func(t *testing.T) {
		frame := encodeSettingsFrame(settingEntry{id: h2stdio.SettingMaxConcurrentStreams, value: 100})
		data := frame[:9]
		conn := h2stdio.NewPipeConn(io.NopCloser(bytes.NewReader(data)), discardWriteCloser{io.Discard})
		t.Cleanup(func() { _ = conn.Close() })
		readConnAll(t, conn, data)
		result := conn.SniffResult()
		if !result.Complete || !result.Incomplete || result.Pollution || result.SettingsObserved {
			t.Fatalf("SniffResult = %+v, want incomplete valid SETTINGS frame", result)
		}
	})
}

func TestSettingsViolationsExactBounds(t *testing.T) {
	t.Parallel()
	clean := h2stdio.Settings{Observed: true, Values: map[uint16]uint32{
		h2stdio.SettingMaxConcurrentStreams: h2stdio.MaxConcurrentStreamsBound,
		h2stdio.SettingMaxHeaderListSize:    h2stdio.MaxHeaderListSizeBound,
		h2stdio.SettingMaxFrameSize:         h2stdio.MaxFrameSizeBound,
		h2stdio.SettingInitialWindowSize:    h2stdio.InitialWindowSizeBound,
	}}
	if violations := h2stdio.SettingsViolations(clean); len(violations) != 0 {
		t.Fatalf("at-exact-bound violations = %+v, want none", violations)
	}

	absent := h2stdio.Settings{Observed: true, Values: map[uint16]uint32{}}
	violations := h2stdio.SettingsViolations(absent)
	if len(violations) != 2 {
		t.Fatalf("absent violations = %+v, want 2", violations)
	}
	if violations[0].SettingID != h2stdio.SettingMaxConcurrentStreams || violations[0].Present ||
		violations[0].Name != "SETTINGS_MAX_CONCURRENT_STREAMS" || violations[0].Bound != 1024 ||
		!strings.Contains(violations[0].Detail(), "0x3") || !strings.Contains(violations[0].Detail(), "absent") {
		t.Fatalf("first absent violation = %+v detail=%q", violations[0], violations[0].Detail())
	}
	if violations[1].SettingID != h2stdio.SettingMaxHeaderListSize || violations[1].Present ||
		violations[1].Name != "SETTINGS_MAX_HEADER_LIST_SIZE" || violations[1].Bound != 65536 ||
		!strings.Contains(violations[1].Detail(), "0x6") || !strings.Contains(violations[1].Detail(), "absent") {
		t.Fatalf("second absent violation = %+v detail=%q", violations[1], violations[1].Detail())
	}

	over := h2stdio.Settings{Observed: true, Values: map[uint16]uint32{
		h2stdio.SettingMaxConcurrentStreams: h2stdio.MaxConcurrentStreamsBound + 1,
		h2stdio.SettingMaxHeaderListSize:    h2stdio.MaxHeaderListSizeBound + 1,
		h2stdio.SettingMaxFrameSize:         h2stdio.MaxFrameSizeBound + 1,
		h2stdio.SettingInitialWindowSize:    h2stdio.InitialWindowSizeBound + 1,
	}}
	violations = h2stdio.SettingsViolations(over)
	if len(violations) != 4 {
		t.Fatalf("over-bound violations = %+v, want 4", violations)
	}
	wantIDs := []uint16{
		h2stdio.SettingMaxConcurrentStreams,
		h2stdio.SettingMaxHeaderListSize,
		h2stdio.SettingMaxFrameSize,
		h2stdio.SettingInitialWindowSize,
	}
	wantValues := []uint32{1025, 65537, 1048577, 16777217}
	for i, violation := range violations {
		if violation.SettingID != wantIDs[i] || !violation.Present || violation.Value != wantValues[i] {
			t.Fatalf("violation[%d] = %+v, want id=0x%X value=%d", i, violation, wantIDs[i], wantValues[i])
		}
		detail := violation.Detail()
		if !strings.Contains(detail, violation.Name) || !strings.Contains(detail, strconv.FormatUint(uint64(wantValues[i]), 10)) {
			t.Fatalf("violation[%d] detail = %q", i, detail)
		}
	}

	// Present zero values are observed values, not absence.
	if got := h2stdio.SettingsViolations(h2stdio.Settings{Observed: true, Values: map[uint16]uint32{
		h2stdio.SettingMaxConcurrentStreams: 0,
		h2stdio.SettingMaxHeaderListSize:    0,
	}}); len(got) != 0 {
		t.Fatalf("explicit zero bounds flagged: %+v", got)
	}
}

func TestPipeConnDeadlines(t *testing.T) {
	t.Parallel()
	t.Run("read deadline is resumable", func(t *testing.T) {
		peerRead, peerWrite := io.Pipe()
		conn := h2stdio.NewPipeConn(peerRead, discardWriteCloser{io.Discard})
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		buf := make([]byte, 32)
		_, err := conn.Read(buf)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read error = %v, want deadline exceeded", err)
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("deadline error does not implement timeout net.Error: %v", err)
		}

		frame := encodeSettingsFrame(settingEntry{id: h2stdio.SettingMaxConcurrentStreams, value: 50})
		go func() {
			_, _ = peerWrite.Write(frame)
		}()
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline reset: %v", err)
		}
		got := make([]byte, len(frame))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("ReadFull after reset: %v", err)
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("ReadFull bytes = %x, want %x", got, frame)
		}
		if result := conn.SniffResult(); !result.Complete || !result.SettingsObserved || result.Pollution {
			t.Fatalf("SniffResult after reset = %+v", result)
		}
	})

	t.Run("write deadline", func(t *testing.T) {
		peerRead, peerWrite := io.Pipe()
		conn := h2stdio.NewPipeConn(peerRead, peerWrite)
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetWriteDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		if _, err := conn.Write([]byte("blocked")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write error = %v, want deadline exceeded", err)
		}
	})

	t.Run("set deadline applies to both directions", func(t *testing.T) {
		peerRead, peerWrite := io.Pipe()
		conn := h2stdio.NewPipeConn(peerRead, discardWriteCloser{io.Discard})
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read error = %v, want deadline exceeded", err)
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			t.Fatalf("clear SetDeadline: %v", err)
		}
		go func() { _, _ = peerWrite.Write([]byte("123456789")) }()
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("Read after clearing deadline: %v", err)
		}
	})
}

type pipeServerOptions struct {
	server         http2.Server
	handler        http.Handler
	maxHeaderBytes int
	before         func(io.Writer)
}

type prefixConn struct {
	net.Conn
	prefix []byte
	once   sync.Once
}

func (c *prefixConn) Write(p []byte) (int, error) {
	var writeErr error
	c.once.Do(func() {
		if _, err := c.Conn.Write(c.prefix); err != nil {
			writeErr = err
		}
	})
	if writeErr != nil {
		return 0, writeErr
	}
	return c.Conn.Write(p)
}

func startPipeServer(t *testing.T, opts pipeServerOptions) *h2stdio.Transport {
	t.Helper()
	if opts.handler == nil {
		opts.handler = http.NotFoundHandler()
	}
	if opts.maxHeaderBytes <= 0 {
		opts.maxHeaderBytes = 60 << 10
	}
	clientToServerR, clientToServerW := io.Pipe()
	serverToClientR, serverToClientW := io.Pipe()
	serverConn := h2stdio.NewPipeConn(clientToServerR, serverToClientW)
	var prefix []byte
	if opts.before != nil {
		var buf bytes.Buffer
		opts.before(&buf)
		prefix = buf.Bytes()
	}
	var serveConn net.Conn = serverConn
	if len(prefix) > 0 {
		serveConn = &prefixConn{Conn: serverConn, prefix: prefix}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		opts.server.ServeConn(serveConn, &http2.ServeConnOpts{
			Handler:    opts.handler,
			BaseConfig: &http.Server{MaxHeaderBytes: opts.maxHeaderBytes, ReadHeaderTimeout: 5 * time.Second},
		})
	}()
	transport := h2stdio.NewTransport(serverToClientR, clientToServerW)
	t.Cleanup(func() {
		_ = transport.Close()
		_ = serverConn.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
	return transport
}

func TestTransportCleanRoundTrip(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("request protocol = %s, want HTTP/2", r.Proto)
		}
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	})
	transport := startPipeServer(t, pipeServerOptions{handler: handler})
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	for i := range 2 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://h2-stdio.local/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if err != nil {
			t.Fatalf("NewRequest %d: %v", i, err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do %d: %v", i, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("ReadAll %d: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 || !strings.Contains(string(body), `"ok":true`) {
			t.Fatalf("response %d = status %d proto %s body %q", i, resp.StatusCode, resp.Proto, body)
		}
	}
	if requests.Load() != 2 {
		t.Fatalf("requests = %d, want 2", requests.Load())
	}
	result := transport.Conn().SniffResult()
	if !result.Complete || result.Pollution || !result.SettingsObserved {
		t.Fatalf("SniffResult = %+v, want clean settings", result)
	}
	if violations := h2stdio.SettingsViolations(result.Settings); len(violations) != 0 {
		t.Fatalf("violations = %+v, want none", violations)
	}
}

func TestTransportStdoutPollution(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	})
	transport := startPipeServer(t, pipeServerOptions{
		handler: handler,
		before: func(w io.Writer) {
			_, _ = io.WriteString(w, "debug: starting server\n")
		},
	})
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://h2-stdio.local/mcp", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("request unexpectedly succeeded against polluted stdout")
	}
	result := transport.Conn().SniffResult()
	if !result.Complete || !result.Pollution || result.SettingsObserved {
		t.Fatalf("SniffResult = %+v, want pollution", result)
	}
	if !strings.Contains(result.Excerpt, "debug: starting server") {
		t.Fatalf("Excerpt = %q, want debug line", result.Excerpt)
	}
}

func TestTransportSettingsDOSBounds(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	server := http2.Server{
		MaxConcurrentStreams:     2048,
		MaxReadFrameSize:         2 << 20,
		MaxUploadBufferPerStream: 32 << 20,
	}
	transport := startPipeServer(t, pipeServerOptions{
		server:         server,
		handler:        handler,
		maxHeaderBytes: 1 << 20,
	})
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://h2-stdio.local/mcp", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = resp.Body.Close()
	result := transport.Conn().SniffResult()
	if !result.Complete || result.Pollution || !result.SettingsObserved {
		t.Fatalf("SniffResult = %+v, want observed settings", result)
	}
	violations := h2stdio.SettingsViolations(result.Settings)
	if len(violations) != 4 {
		t.Fatalf("violations = %+v, want 4", violations)
	}
	want := map[uint16]uint32{
		h2stdio.SettingMaxConcurrentStreams: 2048,
		h2stdio.SettingMaxHeaderListSize:    1048896,
		h2stdio.SettingMaxFrameSize:         2 << 20,
		h2stdio.SettingInitialWindowSize:    32 << 20,
	}
	for _, violation := range violations {
		value, ok := want[violation.SettingID]
		if !ok || violation.Value != value {
			t.Fatalf("violation = %+v, want value %d", violation, value)
		}
		if !strings.Contains(violation.Detail(), violation.Name) || !strings.Contains(violation.Detail(), strconv.FormatUint(uint64(violation.Value), 10)) {
			t.Fatalf("violation detail = %q", violation.Detail())
		}
	}
}

func TestTransportTimeoutAndCancellation(t *testing.T) {
	t.Parallel()
	t.Run("stalled server preface", func(t *testing.T) {
		clientToServerR, clientToServerW := io.Pipe()
		serverToClientR, serverToClientW := io.Pipe()
		serverConn := h2stdio.NewPipeConn(clientToServerR, serverToClientW)
		transport := h2stdio.NewTransport(serverToClientR, clientToServerW)
		t.Cleanup(func() {
			_ = transport.Close()
			_ = serverConn.Close()
		})
		client := &http.Client{Transport: transport, Timeout: 120 * time.Millisecond}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://h2-stdio.local/mcp", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		start := time.Now()
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
			t.Fatal("request unexpectedly succeeded against stalled server")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("stalled request returned after %s, want bounded timeout", elapsed)
		}
	})

	t.Run("slow handler", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		})
		transport := startPipeServer(t, pipeServerOptions{handler: handler})
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://h2-stdio.local/mcp", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		start := time.Now()
		client := &http.Client{Transport: transport}
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
			t.Fatal("request unexpectedly succeeded against slow handler")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("slow handler request returned after %s, want bounded timeout", elapsed)
		}
	})
}

type probeTestHandler struct {
	mode string
}

func newProbeTestHandler(mode string) http.Handler {
	m := probeTestHandler{mode: mode}
	return m
}

func (m probeTestHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 2 {
		http.Error(w, "expected h2", http.StatusHTTPVersionNotSupported)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if m.mode != "accept-all" {
		if r.Header.Get("MCP-Protocol-Version") != "2027-draft" ||
			r.Header.Get("Mcp-Method") != req.Method {
			writeProbeRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
			return
		}
		if req.Method == "tools/call" &&
			(r.Header.Get("Mcp-Name") == "" || r.Header.Get("Mcp-Name") != req.Params.Name) {
			writeProbeRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
			return
		}
		for key, values := range r.Header {
			if !strings.HasPrefix(strings.ToLower(key), "mcp-param-") {
				continue
			}
			if len(values) != 1 || !validProbeBase64Header(values[0]) {
				writeProbeRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
				return
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	switch req.Method {
	case "server/discover":
		if m.mode == "invalid-cache" {
			writeProbeRPCResult(w, req.ID, map[string]any{
				"_meta": map[string]any{
					"io.modelcontextprotocol/cache": map[string]any{"cacheScope": "public"},
				},
			})
			return
		}
		writeProbeRPCResult(w, req.ID, map[string]any{"capabilities": map[string]any{}})
	case "tools/list":
		if m.mode == "bad-schema" {
			writeProbeRPCResult(w, req.ID, map[string]any{"tools": []any{
				map[string]any{
					"name":        "remote",
					"description": "ok",
					"inputSchema": map[string]any{
						"type": "object",
						"$ref": "https://evil.example/schema.json",
					},
				},
			}})
			return
		}
		writeProbeRPCResult(w, req.ID, map[string]any{"tools": []any{
			map[string]any{
				"name":        "echo",
				"description": "Echo text",
				"inputSchema": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"text": map[string]any{"type": "string", "pattern": "^[a-z]{1,32}$"},
					},
				},
			},
		}})
	case "resources/templates/list":
		writeProbeRPCResult(w, req.ID, map[string]any{"resourceTemplates": []any{
			map[string]any{"name": "doc", "uriTemplate": "doc://{id}"},
		}})
	case "prompts/list":
		writeProbeRPCResult(w, req.ID, map[string]any{"prompts": []any{}})
	case "resources/list":
		writeProbeRPCResult(w, req.ID, map[string]any{"resources": []any{}})
	default:
		writeProbeRPCResult(w, req.ID, map[string]any{})
	}
}

func validProbeBase64Header(value string) bool {
	if !strings.HasPrefix(value, "=?base64?") || !strings.HasSuffix(value, "?=") {
		return false
	}
	trimmed := strings.TrimSuffix(strings.TrimPrefix(value, "=?base64?"), "?=")
	_, err := base64.StdEncoding.DecodeString(trimmed)
	return err == nil
}

func writeProbeRPCResult(w http.ResponseWriter, id int, result any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeProbeRPCError(w http.ResponseWriter, status, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"error":   map[string]any{"code": code, "message": message},
	})
}

func newPipeCheckContext(t *testing.T, transport *h2stdio.Transport) *probe.CheckContext {
	t.Helper()
	client, err := rawprobe.NewClient(rawprobe.Config{
		TargetURL:        "http://h2-stdio.local/mcp",
		PrimaryTransport: transport,
		RequestTimeout:   3 * time.Second,
		MaxResponseBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("rawprobe.NewClient: %v", err)
	}
	return &probe.CheckContext{
		Context:   t.Context(),
		Client:    client,
		Era:       model.Era2027Draft,
		Endpoint:  "h2-stdio://stdio",
		TargetURL: "http://h2-stdio.local/mcp",
	}
}

func findingsByRule(findings []model.Finding, ruleID string) []model.Finding {
	var filtered []model.Finding
	for _, finding := range findings {
		if finding.ID == ruleID {
			filtered = append(filtered, finding)
		}
	}
	return filtered
}

func TestProbeChecksOverH2Stdio(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		mode       string
		wantHeader string
		wantCache  string
		wantSchema string
	}{
		{name: "compliant"},
		{name: "vulnerable header smuggling", mode: "accept-all", wantHeader: "HTTP-HEADER-BODY-SMUGGLING"},
		{name: "vulnerable cache contract", mode: "invalid-cache", wantCache: "HTTP-CACHE-CONTRACT-INVALID"},
		{name: "vulnerable schema remote ref", mode: "bad-schema", wantSchema: "SCHEMA-REMOTE-REF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			transport := startPipeServer(t, pipeServerOptions{handler: newProbeTestHandler(tc.mode)})
			cc := newPipeCheckContext(t, transport)

			header := probe.CheckHeaderSmuggling(cc)
			cache := probe.CheckCache(cc)
			schema := probe.CheckSchemaLint(cc)
			for _, result := range []probe.CheckResult{header, cache, schema} {
				if result.Status != probe.StatusCompleted {
					t.Fatalf("check %s status = %s detail=%q", result.Name, result.Status, result.Detail)
				}
			}
			if tc.wantHeader == "" {
				if got := findingsByRule(header.Findings, "HTTP-HEADER-BODY-SMUGGLING"); len(got) != 0 {
					t.Fatalf("unexpected header findings: %+v", got)
				}
			} else if got := findingsByRule(header.Findings, tc.wantHeader); len(got) == 0 {
				t.Fatalf("%s missing from header findings: %+v", tc.wantHeader, header.Findings)
			}
			if tc.wantCache == "" {
				if got := findingsByRule(cache.Findings, "HTTP-CACHE-CONTRACT-INVALID"); len(got) != 0 {
					t.Fatalf("unexpected cache findings: %+v", got)
				}
			} else if got := findingsByRule(cache.Findings, tc.wantCache); len(got) == 0 {
				t.Fatalf("%s missing from cache findings: %+v", tc.wantCache, cache.Findings)
			}
			if tc.wantSchema == "" {
				if got := findingsByRule(schema.Findings, "SCHEMA-REMOTE-REF"); len(got) != 0 {
					t.Fatalf("unexpected schema findings: %+v", got)
				}
			} else if got := findingsByRule(schema.Findings, tc.wantSchema); len(got) == 0 {
				t.Fatalf("%s missing from schema findings: %+v", tc.wantSchema, schema.Findings)
			}

			sniff := transport.Conn().SniffResult()
			if !sniff.Complete || sniff.Pollution || !sniff.SettingsObserved {
				t.Fatalf("SniffResult = %+v, want clean observed settings", sniff)
			}
			if violations := h2stdio.SettingsViolations(sniff.Settings); len(violations) != 0 {
				t.Fatalf("violations = %+v, want none", violations)
			}
		})
	}
}

func TestPipeConnSettingsACKAndConcurrentDeadlines(t *testing.T) {
	t.Parallel()
	t.Run("leading SETTINGS ACK skipped before parameter SETTINGS", func(t *testing.T) {
		ack := []byte{0, 0, 0, h2stdio.FrameTypeSettings, 0x01, 0, 0, 0, 0}
		settings := encodeSettingsFrame(
			settingEntry{id: h2stdio.SettingMaxConcurrentStreams, value: 128},
			settingEntry{id: h2stdio.SettingMaxHeaderListSize, value: 8192},
		)
		wire := append(append([]byte(nil), ack...), settings...)
		conn := h2stdio.NewPipeConn(io.NopCloser(bytes.NewReader(wire)), discardWriteCloser{io.Discard})
		t.Cleanup(func() { _ = conn.Close() })
		readConnAll(t, conn, wire)
		sniff := conn.SniffResult()
		if !sniff.Complete || sniff.Incomplete || sniff.Pollution || !sniff.SettingsObserved {
			t.Fatalf("SniffResult = %+v, want valid SETTINGS after ACK", sniff)
		}
		if violations := h2stdio.SettingsViolations(sniff.Settings); len(violations) != 0 {
			t.Fatalf("violations = %+v, want none", violations)
		}
	})

	t.Run("malformed SETTINGS ACK with non-zero length flags pollution", func(t *testing.T) {
		badACK := encodeSettingsFrame(settingEntry{id: h2stdio.SettingMaxConcurrentStreams, value: 128})
		badACK[4] = 0x01
		conn := h2stdio.NewPipeConn(io.NopCloser(bytes.NewReader(badACK)), discardWriteCloser{io.Discard})
		t.Cleanup(func() { _ = conn.Close() })
		readConnAll(t, conn, badACK)
		sniff := conn.SniffResult()
		if !sniff.Complete || !sniff.Pollution || sniff.SettingsObserved {
			t.Fatalf("SniffResult = %+v, want pollution for non-zero SETTINGS ACK", sniff)
		}
	})

	t.Run("concurrent SetReadDeadline unblocks active Read", func(t *testing.T) {
		peerRead, _ := io.Pipe()
		started := make(chan struct{})
		conn := h2stdio.NewPipeConn(&notifyReadCloser{ReadCloser: peerRead, started: started}, discardWriteCloser{io.Discard})
		t.Cleanup(func() { _ = conn.Close() })
		errCh := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 16))
			errCh <- err
		}()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("Read did not start")
		}
		if err := conn.SetReadDeadline(time.Now()); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		select {
		case err := <-errCh:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("unblocked Read err = %v, want ErrDeadlineExceeded", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Read remained blocked after concurrent SetReadDeadline")
		}
	})
}
