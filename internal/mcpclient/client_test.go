package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
)

// Tests drive the peer synchronously. A session deadline also unblocks the
// fixture's pipe operations if the client fails to send a required message.
type peer struct {
	client *Client
	in     *bufio.Reader
	out    *io.PipeWriter
	stderr *io.PipeWriter
}

func newPeer(t *testing.T) *peer {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	pr, cw := io.Pipe()
	cr, pw := io.Pipe()
	er, ew := io.Pipe()
	c := New(ctx, cw, cr, er)
	t.Cleanup(func() {
		cancel()
		if err := c.Close(); err != nil {
			t.Error(err)
		}
		_ = pr.Close()
		_ = pw.Close()
		_ = ew.Close()
	})
	return &peer{client: c, in: bufio.NewReader(pr), out: pw, stderr: ew}
}

func async[T any](fn func() T) <-chan T {
	result := make(chan T, 1)
	go func() { result <- fn() }()
	return result
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for client")
		var zero T
		return zero
	}
}

func (p *peer) read(t *testing.T) envelope {
	t.Helper()
	line, err := p.in.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var msg envelope
	if err := json.Unmarshal(line, &msg); err != nil || msg.Version != "2.0" {
		t.Fatalf("invalid outgoing message %q", line)
	}
	return msg
}

func (p *peer) send(t *testing.T, data string) {
	t.Helper()
	if _, err := io.WriteString(p.out, data); err != nil {
		t.Fatal(err)
	}
}

func (p *peer) result(t *testing.T, id json.RawMessage, result string) {
	t.Helper()
	p.send(t, fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":%s}\n", id, result))
}

func (p *peer) beginHandshake(t *testing.T) (json.RawMessage, <-chan error) {
	t.Helper()
	done := async(func() error { return p.client.Initialize(t.Context()) })
	msg := p.read(t)
	var params struct {
		Version string                     `json:"protocolVersion"`
		Caps    map[string]json.RawMessage `json:"capabilities"`
		Info    implementation             `json:"clientInfo"`
	}
	if msg.Method != "initialize" || len(msg.ID) == 0 || json.Unmarshal(msg.Params, &params) != nil ||
		params.Version != "2025-11-25" || params.Caps == nil || len(params.Caps) != 0 ||
		params.Info.Name != "telltale" || params.Info.Version == "" {
		t.Fatalf("unexpected handshake %+v", msg)
	}
	return msg.ID, done
}

func (p *peer) initialize(t *testing.T) {
	t.Helper()
	id, done := p.beginHandshake(t)
	p.result(t, id, `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}`)
	msg := p.read(t)
	if msg.Method != "notifications/initialized" || msg.ID != nil {
		t.Fatalf("unexpected notification %+v", msg)
	}
	if err := receive(t, done); err != nil {
		t.Fatal(err)
	}
}

func wantError(t *testing.T, actual, want error) {
	t.Helper()
	if !errors.Is(actual, want) {
		t.Fatalf("got %v, want %v", actual, want)
	}
}

func TestHandshakeAndPeerTraffic(t *testing.T) {
	p := newPeer(t)
	p.initialize(t)
	for _, request := range []struct{ method, id string }{
		{"roots/list", `"peer-id"`}, {"sampling/createMessage", "1"},
	} {
		p.send(t, fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"method\":%q,\"id\":%s}\n", request.method, request.id))
		msg := p.read(t)
		var rpcErr RPCError
		if string(msg.ID) != request.id || msg.Result != nil || json.Unmarshal(msg.Error, &rpcErr) != nil || rpcErr.Code != -32601 {
			t.Fatalf("unexpected peer request reply %+v", msg)
		}
	}

	done := async(func() error {
		result, err := p.client.CallTool(t.Context(), "echo", map[string]any{"word": "hello"})
		if err != nil {
			return err
		}
		if !result.IsError || len(result.Content) != 1 || string(result.Content[0]) != `{"type":"text","text":"hello"}` ||
			string(result.StructuredContent) != `{"count":1}` || !bytes.HasPrefix(result.RawFrame, []byte("  {")) {
			return errors.New("tool result lost content, structuredContent, isError or original frame")
		}
		return nil
	})
	msg := p.read(t)
	if msg.Method != "tools/call" || string(msg.Params) != `{"name":"echo","arguments":{"word":"hello"}}` {
		t.Fatalf("unexpected call %+v", msg)
	}
	p.send(t, fmt.Sprintf("  {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"hello\"}],\"structuredContent\":{\"count\":1},\"isError\":true}}\n", msg.ID))
	if err := receive(t, done); err != nil {
		t.Fatal(err)
	}
	p.send(t, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/other\"}\n")
	// A peer request is a synchronization barrier for prior notifications.
	barrier := func() {
		p.send(t, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n")
		_ = p.read(t)
	}
	barrier()
	if len(p.client.Evidence()) != 0 {
		t.Fatal("unexpected evidence for unknown notification")
	}
	for range 3 {
		p.send(t, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n")
	}
	barrier()
	evidence := p.client.Evidence()
	if len(evidence) != 1 || evidence[0].Kind != model.EvidenceObserved || evidence[0].Source != model.SourceMCPStdio ||
		evidence[0].Detail != "notifications/tools/list_changed" {
		t.Fatalf("unexpected evidence %+v", evidence)
	}
}

func TestCallErrors(t *testing.T) {
	for _, tc := range []string{"RPC error", "EOF", "partial EOF", "invalid result"} {
		t.Run(tc, func(t *testing.T) {
			p := newPeer(t)
			p.initialize(t)
			type outcome struct {
				r   CallResult
				err error
			}
			done := async(func() outcome {
				r, err := p.client.CallTool(t.Context(), "echo", nil)
				return outcome{r, err}
			})
			msg := p.read(t)
			switch tc {
			case "RPC error":
				frame := fmt.Sprintf(` {"jsonrpc":"2.0","id":%s,"error":{"code":-1,"message":"private peer text","data":{"key":"value"}}}`, msg.ID)
				p.send(t, frame+"\n")
				got := receive(t, done)
				var e *RPCError
				if !errors.As(got.err, &e) || e.Code != -1 || string(got.r.RawFrame) != frame || strings.Contains(e.Error(), "private") {
					t.Fatal("JSON-RPC error or its raw frame was lost or exposed")
				}
			case "invalid result":
				p.result(t, msg.ID, `{}`)
				wantError(t, receive(t, done).err, ErrProtocolViolation)
			default:
				if tc == "partial EOF" {
					p.send(t, `{"jsonrpc":"2.0"`)
				}
				_ = p.out.Close()
				wantError(t, receive(t, done).err, ErrServerCrash)
			}
		})
	}
}

func TestUnsupportedVersion(t *testing.T) {
	p := newPeer(t)
	id, done := p.beginHandshake(t)
	p.result(t, id, `{"protocolVersion":"2025-06-18"}`)
	wantError(t, receive(t, done), ErrHandshakeFailed)
	_, err := p.in.ReadByte()
	wantError(t, err, io.EOF)
}

func TestStdoutBudgets(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
		want error
	}{
		{"noise at limit", strings.Repeat("x", (64<<10)-2) + "\n\n", nil},
		{"noise over limit", strings.Repeat("x", (64<<10)-1) + "\n\n", ErrProtocolViolation},
		{"no newline at cap", strings.Repeat("x", 2<<20), ErrResponseTruncated},
		{"oversized frame", strings.Repeat("x", 2<<20) + "\n", ErrResponseTruncated},
		{"invalid envelope", "{\"jsonrpc\":\"1.0\",\"id\":1,\"result\":{}}\n", ErrProtocolViolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeer(t)
			id, done := p.beginHandshake(t)
			// The client may close before the final byte of an oversized write.
			_, _ = io.WriteString(p.out, tc.line)
			if tc.want == nil {
				frame := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25"}}`, id)
				p.send(t, frame+strings.Repeat(" ", (2<<20)-len(frame)-1)+"\n")
				_ = p.read(t)
			}
			wantError(t, receive(t, done), tc.want)
		})
	}
}

func TestIDDiscardBudget(t *testing.T) {
	for _, n := range []int{16, 17} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			p := newPeer(t)
			id, handshake := p.beginHandshake(t)
			for range 8 {
				p.result(t, json.RawMessage(`"1"`), `{}`) // A string ID cannot match numeric 1.
			}
			p.result(t, id, `{"protocolVersion":"2025-11-25"}`)
			_ = p.read(t)
			wantError(t, receive(t, handshake), nil)
			done := async(func() error {
				_, err := p.client.CallTool(t.Context(), "echo", nil)
				return err
			})
			call := p.read(t)
			for range n - 8 {
				p.result(t, id, `{}`) // Duplicate completed initialize ID.
			}
			if n == 17 {
				wantError(t, receive(t, done), ErrProtocolViolation)
			} else {
				p.result(t, call.ID, `{"content":[]}`)
				wantError(t, receive(t, done), nil)
			}
		})
	}
}

func TestPagination(t *testing.T) {
	const tool = `{"name":"echo","description":"text","inputSchema":{"type":"object"},"annotations":{"destructiveHint":false}}`
	for _, tc := range []struct {
		name            string
		pages           int
		lastTools       int
		continueAtLimit bool
		repeat          bool
		want            error
	}{
		{"two pages", 2, 1, false, false, nil},
		{"repeated cursor", 2, 1, false, true, ErrProtocolViolation},
		{"page boundary", 50, 1, false, false, nil},
		{"page overflow", 50, 1, true, false, ErrProtocolViolation},
		{"tool boundary", 2, 999, false, false, nil},
		{"tool overflow in page", 2, 1000, false, false, ErrProtocolViolation},
		{"tool continuation", 2, 999, true, false, ErrProtocolViolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeer(t)
			p.initialize(t)
			type outcome struct {
				tools []LiveTool
				err   error
			}
			done := async(func() outcome {
				tools, err := p.client.ListTools(t.Context())
				return outcome{tools, err}
			})
			var cursor *string
			for page := 1; page <= tc.pages; page++ {
				msg := p.read(t)
				var params listParams
				if msg.Method != "tools/list" || json.Unmarshal(msg.Params, &params) != nil ||
					(params.Cursor == nil) != (cursor == nil) || cursor != nil && *params.Cursor != *cursor {
					t.Fatalf("unexpected list request on page %d: %+v", page, msg)
				}
				next := ""
				if page < tc.pages || tc.continueAtLimit || tc.repeat {
					token := strconv.Itoa(page)
					if tc.repeat {
						token = "same"
					}
					cursor = &token
					next = fmt.Sprintf(`,"nextCursor":%q`, token)
				}
				count := 1
				if page == tc.pages {
					count = tc.lastTools
				}
				items := strings.Repeat(tool+",", count)
				p.result(t, msg.ID, `{"tools":[`+strings.TrimSuffix(items, ",")+`]`+next+`}`)
			}
			got := receive(t, done)
			wantError(t, got.err, tc.want)
			if tc.want != nil {
				if got.tools != nil {
					t.Fatal("partial inventory returned")
				}
				_, err := p.in.ReadByte()
				wantError(t, err, io.EOF)
				return
			}
			if len(got.tools) != tc.pages-1+tc.lastTools {
				t.Fatalf("got %d tools", len(got.tools))
			}
			first := got.tools[0]
			if first.Name != "echo" || first.Description == nil || *first.Description != "text" ||
				string(first.InputSchema) != `{"type":"object"}` || first.Annotations.ReadOnlyHint != nil ||
				first.Annotations.DestructiveHint == nil || *first.Annotations.DestructiveHint {
				t.Fatalf("lost wire tool metadata: %+v", first)
			}
		})
	}
}

func TestDeadlinesAndClose(t *testing.T) {
	for _, tc := range []struct {
		name            string
		readRequest     bool
		sessionDeadline bool
		explicitClose   bool
	}{
		{"blocked read RPC", true, false, false},
		{"blocked write RPC", false, false, false},
		{"blocked read session", true, true, false},
		{"blocked write session", false, true, false},
		{"close during read", true, false, true},
		{"close during write", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, rpc := t.Context(), t.Context()
			timeout, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
			defer cancel()
			if tc.sessionDeadline {
				session = timeout
			} else if !tc.explicitClose {
				rpc = timeout
			}
			pr, cw := io.Pipe()
			cr, pw := io.Pipe()
			er, ew := io.Pipe()
			t.Cleanup(func() {
				_ = pr.Close()
				_ = pw.Close()
				_ = ew.Close()
			})
			// Wait until Write actually starts before asserting it is interrupted.
			started := make(chan struct{})
			c := New(session, &signalWrite{cw, started}, cr, er)
			t.Cleanup(func() { _ = c.Close() })
			done := async(func() error { return c.Initialize(rpc) })
			receive(t, started)
			if tc.readRequest {
				if _, err := bufio.NewReader(pr).ReadBytes('\n'); err != nil {
					t.Fatal(err)
				}
			}
			if tc.explicitClose {
				wantError(t, receive(t, async(c.Close)), nil)
				wantError(t, receive(t, done), io.ErrClosedPipe)
			} else {
				err := receive(t, done)
				wantError(t, err, ErrTimeout)
				wantError(t, err, context.DeadlineExceeded)
			}
			wantError(t, receive(t, async(c.Close)), nil)
			_, err := pr.Read(make([]byte, 1))
			wantError(t, err, io.EOF)
			for _, w := range []*io.PipeWriter{pw, ew} {
				_, err = w.Write([]byte{'x'})
				wantError(t, err, io.ErrClosedPipe)
			}
		})
	}
}

type signalWrite struct {
	io.WriteCloser
	started chan struct{}
}

func (s *signalWrite) Write(p []byte) (int, error) {
	close(s.started)
	return s.WriteCloser.Write(p)
}

func TestStderrRing(t *testing.T) {
	p := newPeer(t)
	p.initialize(t)
	chunk := strings.Repeat("a", 64<<10)
	for _, s := range []string{"discarded prefix", chunk, chunk, " tail; password=example\x1b"} {
		if _, err := io.WriteString(p.stderr, s); err != nil {
			t.Fatal(err)
		}
	}
	_ = p.stderr.Close()
	wantError(t, p.client.Close(), nil)
	raw := p.client.stderr.tail()
	if len(raw) != 64<<10 || !strings.HasSuffix(raw, " tail; password=example\x1b") || strings.Contains(raw, "prefix") {
		t.Fatal("incorrect retained stderr tail")
	}
}

func TestStderrRedaction(t *testing.T) {
	p := newPeer(t)
	if _, err := io.WriteString(p.stderr, "password=example\x1b canary"); err != nil {
		t.Fatal(err)
	}
	wantError(t, p.client.Close(), nil)
	if got := p.client.StderrExcerpt("canary"); got != "password=[REDACTED]<U+001B> [REDACTED]" {
		t.Errorf("sanitized stderr %q", got)
	}
}

func TestStderrTargetEnvRedaction(t *testing.T) {
	p := newPeer(t)
	const value, other = "synthetic value\nwith a newline", "another synthetic value"
	if _, err := io.WriteString(p.stderr, "failed with "+value+" "+other+" canary"); err != nil {
		t.Fatal(err)
	}
	wantError(t, p.client.Close(), nil)
	secrets := report.RedactionSecrets{Canary: "canary", Extra: []string{value, other}}
	const want = "failed with [REDACTED] [REDACTED] [REDACTED]"
	if got := p.client.StderrExcerptWithSecrets(secrets); got != want {
		t.Errorf("sanitized stderr with secrets %q", got)
	}
	if got := p.client.StderrExcerpt("canary", value, other); got != want {
		t.Errorf("sanitized stderr excerpt %q", got)
	}
}

func TestToolAnnotationsJSONUnmarshal(t *testing.T) {
	t.Parallel()
	const raw = `{"name":"read_file","inputSchema":{"type":"object"},"annotations":{"title":"Read File","readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}}`
	var tool LiveTool
	if err := json.Unmarshal([]byte(raw), &tool); err != nil {
		t.Fatalf("unmarshal LiveTool: %v", err)
	}
	if tool.Annotations.Title == nil || *tool.Annotations.Title != "Read File" ||
		tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint ||
		tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint ||
		tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
		t.Fatalf("unexpected annotations: %+v", tool.Annotations)
	}
}

func TestValidBlockRejectsNonStrictBase64(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"nonzero pad bits", `{"type":"image","mimeType":"image/png","data":"AB=="}`},
		{"invalid base64 char", `{"type":"audio","mimeType":"audio/wav","data":"QUJD$==="}`},
		{"trailing garbage after padding", `{"type":"resource","resource":{"uri":"file:///a","blob":"QUJD=extra"}}`},
		{"missing resource_link name", `{"type":"resource_link","uri":"file:///a"}`},
		{"missing audio mimeType", `{"type":"audio","data":"QUJD"}`},
		{"resource without text or blob", `{"type":"resource","resource":{"uri":"file:///a"}}`},
		{"resource with both text and blob", `{"type":"resource","resource":{"uri":"file:///a","text":"ok","blob":"QUJD"}}`},
		{"resource with text and invalid blob", `{"type":"resource","resource":{"uri":"file:///a","text":"ok","blob":"QUJD=extra"}}`},
		{"resource with non-string mimeType", `{"type":"resource","resource":{"uri":"file:///a","mimeType":123,"text":"ok"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if validBlock(json.RawMessage(tc.raw)) {
				t.Fatalf("validBlock(%s) = true, want false", tc.raw)
			}
		})
	}
	// Valid standard, URL-safe, and unpadded base64 must still be accepted.
	for _, okRaw := range []string{
		`{"type":"image","mimeType":"image/png","data":"QUJD"}`,
		`{"type":"audio","mimeType":"audio/wav","data":"-_8="}`,
		`{"type":"resource","resource":{"uri":"file:///a","blob":"AA"}}`,
		`{"type":"resource","resource":{"uri":"file:///a","text":"hello"}}`,
		`{"type":"resource","resource":{"uri":"file:///a","text":"hello","blob":null}}`,
	} {
		if !validBlock(json.RawMessage(okRaw)) {
			t.Fatalf("validBlock(%s) = false, want true", okRaw)
		}
	}
}

func TestLifecycleStateMachineErrors(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p := newPeer(t)

	// Operations before Initialize must fail with ErrHandshakeFailed.
	if _, err := p.client.ListTools(ctx); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("ListTools pre-init = %v, want ErrHandshakeFailed", err)
	}
	if _, err := p.client.ListResources(ctx); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("ListResources pre-init = %v, want ErrHandshakeFailed", err)
	}
	if _, err := p.client.CallTool(ctx, "x", nil); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("CallTool pre-init = %v, want ErrHandshakeFailed", err)
	}
	if _, err := p.client.ReadResource(ctx, "file:///x"); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("ReadResource pre-init = %v, want ErrHandshakeFailed", err)
	}

	id, done := p.beginHandshake(t)
	p.result(t, id, `{"protocolVersion":"2025-11-25"}`)
	_ = p.read(t) // notifications/initialized
	if err := receive(t, done); err != nil {
		t.Fatalf("first Initialize: %v", err)
	}

	// Second Initialize must fail with ErrProtocolViolation.
	if err := p.client.Initialize(ctx); !errors.Is(err, ErrProtocolViolation) {
		t.Fatalf("second Initialize = %v, want ErrProtocolViolation", err)
	}
	// Outgoing frame exceeding 2 MiB must fail with ErrProtocolViolation.
	big := map[string]any{"blob": strings.Repeat("a", frameLimit+1)}
	if _, err := p.client.CallTool(ctx, "big", big); !errors.Is(err, ErrProtocolViolation) {
		t.Fatalf("oversized CallTool = %v, want ErrProtocolViolation", err)
	}
}

type stderrDrainSignal struct {
	io.ReadCloser
	reads   atomic.Int32
	drained chan struct{}
}

func (r *stderrDrainSignal) Read(p []byte) (int, error) {
	if r.reads.Add(1) == 2 {
		close(r.drained)
	}
	return r.ReadCloser.Read(p)
}

func TestCrashDrainsStderr(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	allowStderrClose := make(chan struct{})
	drained := &stderrDrainSignal{ReadCloser: errR, drained: make(chan struct{})}
	t.Cleanup(func() {
		_ = inR.Close()
		_ = outW.Close()
		_ = errW.Close()
	})
	c := New(ctx, inW, outR, drained)
	t.Cleanup(func() { _ = c.Close() })

	peerDone := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(inR)
		if !sc.Scan() {
			peerDone <- sc.Err()
			return
		}
		var initReq envelope
		if err := json.Unmarshal(sc.Bytes(), &initReq); err != nil {
			peerDone <- err
			return
		}
		if _, err := fmt.Fprintf(outW, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25"}}`+"\n", initReq.ID); err != nil {
			peerDone <- err
			return
		}
		if !sc.Scan() { // notifications/initialized
			peerDone <- sc.Err()
			return
		}
		if !sc.Scan() { // tools/call
			peerDone <- sc.Err()
			return
		}
		const crashMsg = "PermissionError: [Errno 13] Permission denied: '/app/.cache'\n"
		if _, err := io.WriteString(errW, crashMsg); err != nil {
			peerDone <- err
			return
		}
		// Close stdout before stderr to mirror a process exiting while stderr flushes.
		_ = outW.Close()
		<-allowStderrClose
		_ = errW.Close()
		peerDone <- nil
	}()

	if err := c.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, err = c.CallTool(t.Context(), "probe", nil)
	wantError(t, err, ErrServerCrash)
	select {
	case <-drained.drained:
	case <-time.After(time.Second):
		t.Fatal("stderr reader did not drain crash output")
	}
	close(allowStderrClose)
	if err := <-peerDone; err != nil {
		t.Fatal(err)
	}
	if got := c.StderrExcerpt(""); !strings.Contains(got, "PermissionError: [Errno 13] Permission denied: '/app/.cache'") {
		t.Fatalf("lost crash stderr output: %q", got)
	}
}

func TestCallContentBlocks(t *testing.T) {
	for _, tc := range []struct {
		item  string
		valid bool
	}{
		{`null`, false}, {`{}`, false}, {`42`, false}, {`{"type":"text","text":null}`, false},
		{`{"type":"text","text":""}`, true}, {`{"type":"image","data":"AA=="}`, false},
		{`{"type":"image","mimeType":"image/png","data":"AA=="}`, true},
		{`{"type":"image","mimeType":"image/png","data":"-_8"}`, true},
		{`{"type":"audio","mimeType":"audio/wav","data":"AA=="}`, true},
		{`{"type":"resource","resource":{"uri":"local:sample","text":"hello"}}`, true},
		{`{"type":"resource","resource":{"uri":"local:sample","blob":"-_8="}}`, true},
		{`{"type":"resource","resource":{"uri":"local:sample"}}`, false},
		{`{"type":"resource_link","name":"sample","uri":"local:sample"}`, true},
		{`{"type":"unknown"}`, false},
		{`{"type":"text","Text":"wrong case"}`, false}, {`{"type":"image","mimeType":"image/png","data":"!"}`, false},
	} {
		t.Run(tc.item, func(t *testing.T) {
			p := newPeer(t)
			p.initialize(t)
			done := async(func() error {
				_, err := p.client.CallTool(t.Context(), "echo", nil)
				return err
			})
			msg := p.read(t)
			p.result(t, msg.ID, `{"content":[`+tc.item+`]}`)
			var want error
			if !tc.valid {
				want = ErrProtocolViolation
			}
			wantError(t, receive(t, done), want)
		})
	}
	t.Run("null optional fields and RawFrame preserved on invalid block", func(t *testing.T) {
		for _, tc := range []struct {
			name, result string
			want         error
		}{
			{"null optionals", `{"content":[],"isError":null,"structuredContent":null}`, nil},
			{"non-object structuredContent", `{"content":[],"structuredContent":[]}`, ErrProtocolViolation},
			{"invalid block preserves RawFrame", `{"content":[{"type":"unknown","secret":"canary-frame"}]}`, ErrProtocolViolation},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := newPeer(t)
				p.initialize(t)
				type outcome struct {
					r   CallResult
					err error
				}
				done := async(func() outcome {
					r, err := p.client.CallTool(t.Context(), "echo", nil)
					return outcome{r, err}
				})
				msg := p.read(t)
				p.result(t, msg.ID, tc.result)
				got := receive(t, done)
				wantError(t, got.err, tc.want)
				if !bytes.Contains(got.r.RawFrame, []byte(`"result":`)) {
					t.Fatalf("missing RawFrame: %q", got.r.RawFrame)
				}
			})
		}
	})
}

func TestListToolsDecodesTopLevelAndAnnotationTitle(t *testing.T) {
	p := newPeer(t)
	p.initialize(t)
	type outcome struct {
		tools []LiveTool
		err   error
	}
	done := async(func() outcome {
		tools, err := p.client.ListTools(t.Context())
		return outcome{tools, err}
	})
	msg := p.read(t)
	p.result(t, msg.ID, `{"tools":[{"name":"both","title":"Top Title","description":"Desc","inputSchema":{"type":"object"},"annotations":{"title":"Ann Title","readOnlyHint":true}}]}`)
	got := receive(t, done)
	if got.err != nil || len(got.tools) != 1 {
		t.Fatalf("ListTools: %v %+v", got.err, got.tools)
	}
	tool := got.tools[0]
	if tool.Title == nil || *tool.Title != "Top Title" || tool.Annotations.Title == nil || *tool.Annotations.Title != "Ann Title" {
		t.Fatalf("decoded titles = top:%v ann:%v", tool.Title, tool.Annotations.Title)
	}
}

func TestResourcePagination(t *testing.T) {
	title, desc, mime := "Example", "Fixture resource", "text/plain"
	const metadata = `"name":"sample","title":"Example","description":"Fixture resource","mimeType":"text/plain"}`
	t.Run("resources", func(t *testing.T) {
		testResourceList(t, (*Client).ListResources, "resources/list", "resources", `{"uri":"local:sample",`+metadata,
			LiveResource{URI: "local:sample", Name: "sample", Title: &title, Description: &desc, MimeType: &mime})
	})
	t.Run("templates", func(t *testing.T) {
		testResourceList(t, (*Client).ListResourceTemplates, "resources/templates/list", "resourceTemplates", `{"uriTemplate":"local:{name}",`+metadata,
			LiveResourceTemplate{URITemplate: "local:{name}", Name: "sample", Title: &title, Description: &desc, MimeType: &mime})
	})
}

func testResourceList[T any](t *testing.T, list func(*Client, context.Context) ([]T, error), method, key, item string, wantItem T) {
	t.Helper()
	type outcome struct {
		items []T
		err   error
	}
	for _, tc := range []struct {
		name          string
		pages         int
		lastItems     int
		continueLimit bool
		repeat        bool
		want          error
	}{
		{"two pages", 2, 1, false, false, nil},
		{"repeated cursor", 2, 1, false, true, ErrProtocolViolation},
		{"page boundary", 50, 1, false, false, nil},
		{"page overflow", 50, 1, true, false, ErrProtocolViolation},
		{"item boundary", 2, 999, false, false, nil},
		{"item overflow in page", 2, 1000, false, false, ErrProtocolViolation},
		{"item continuation", 2, 999, true, false, ErrProtocolViolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeer(t)
			p.initialize(t)
			done := async(func() outcome {
				items, err := list(p.client, t.Context())
				return outcome{items, err}
			})
			wantParams := "{}"
			for page := 1; page <= tc.pages; page++ {
				req := p.read(t)
				if req.Method != method || string(req.Params) != wantParams {
					t.Fatalf("unexpected request on page %d: %+v", page, req)
				}
				next := ""
				if page < tc.pages || tc.continueLimit || tc.repeat {
					cursor := strconv.Itoa(page)
					if tc.repeat {
						cursor = "same"
					}
					wantParams = fmt.Sprintf(`{"cursor":%q}`, cursor)
					next = fmt.Sprintf(`,"nextCursor":%q`, cursor)
				}
				count := 1
				if page == tc.pages {
					count = tc.lastItems
				}
				items := strings.TrimSuffix(strings.Repeat(item+",", count), ",")
				p.result(t, req.ID, fmt.Sprintf(`{%q:[%s]%s}`, key, items, next))
			}
			got := receive(t, done)
			wantError(t, got.err, tc.want)
			if tc.want != nil {
				if got.items != nil {
					t.Fatal("partial inventory returned")
				}
				_, err := p.in.ReadByte()
				wantError(t, err, io.EOF)
				return
			}
			if len(got.items) != tc.pages-1+tc.lastItems || !reflect.DeepEqual(got.items[0], wantItem) {
				t.Fatalf("unexpected inventory of %d items", len(got.items))
			}
		})
	}

	for _, code := range []int{-32601, -32603} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			p := newPeer(t)
			p.initialize(t)
			done := async(func() outcome {
				items, err := list(p.client, t.Context())
				return outcome{items, err}
			})
			req := p.read(t)
			if req.Method != method {
				t.Fatalf("unexpected method %q", req.Method)
			}
			p.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":"fixture response"}}`+"\n", req.ID, code))
			got := receive(t, done)
			if len(got.items) != 0 {
				t.Fatalf("unexpected inventory: %+v", got.items)
			}
			if code == -32601 {
				wantError(t, got.err, nil)
			} else if e, ok := errors.AsType[*RPCError](got.err); !ok || e.Code != code {
				t.Fatalf("got %v, want RPCError %d", got.err, code)
			}
			// The tools-only peer can still answer tool inventory requests.
			tools := async(func() error {
				_, err := p.client.ListTools(t.Context())
				return err
			})
			req = p.read(t)
			if req.Method != "tools/list" {
				t.Fatalf("unexpected method %q", req.Method)
			}
			p.result(t, req.ID, `{"tools":[]}`)
			wantError(t, receive(t, tools), nil)
		})
	}

	t.Run("mid-pagination -32601", func(t *testing.T) {
		p := newPeer(t)
		p.initialize(t)
		done := async(func() outcome {
			items, err := list(p.client, t.Context())
			return outcome{items, err}
		})
		req := p.read(t)
		if req.Method != method {
			t.Fatalf("unexpected method %q", req.Method)
		}
		p.result(t, req.ID, fmt.Sprintf(`{%q:[%s],"nextCursor":"p2"}`, key, item))
		req = p.read(t)
		if req.Method != method || string(req.Params) != `{"cursor":"p2"}` {
			t.Fatalf("unexpected second page request: %+v", req)
		}
		p.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"not found"}}`+"\n", req.ID))
		got := receive(t, done)
		if got.items != nil {
			t.Fatalf("partial inventory returned: %+v", got.items)
		}
		if e, ok := errors.AsType[*RPCError](got.err); !ok || e.Code != -32601 {
			t.Fatalf("got %v, want RPCError -32601", got.err)
		}
	})

	for _, tc := range []struct{ name, payload string }{
		{"null array", fmt.Sprintf(`{%q:null}`, key)},
		{"missing key", `{}`},
		{"missing required uri", fmt.Sprintf(`{%q:[{"name":"sample"}]}`, key)},
		{"missing required name", fmt.Sprintf(`{%q:[{"uri":"local:sample","uriTemplate":"local:{name}"}]}`, key)},
		{"wrong optional field type", fmt.Sprintf(`{%q:[{"uri":"local:sample","uriTemplate":"local:{name}","name":"sample","mimeType":3}]}`, key)},
	} {
		t.Run("malformed/"+tc.name, func(t *testing.T) {
			p := newPeer(t)
			p.initialize(t)
			done := async(func() outcome {
				items, err := list(p.client, t.Context())
				return outcome{items, err}
			})
			req := p.read(t)
			p.result(t, req.ID, tc.payload)
			got := receive(t, done)
			wantError(t, got.err, ErrProtocolViolation)
			if got.items != nil {
				t.Fatalf("partial inventory returned: %+v", got.items)
			}
			_, err := p.in.ReadByte()
			wantError(t, err, io.EOF)
		})
	}
}

func TestListToolsMethodNotFoundError(t *testing.T) {
	p := newPeer(t)
	p.initialize(t)
	done := async(func() error {
		_, err := p.client.ListTools(t.Context())
		return err
	})
	req := p.read(t)
	if req.Method != "tools/list" {
		t.Fatalf("unexpected method %q", req.Method)
	}
	p.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}`+"\n", req.ID))
	err := receive(t, done)
	if e, ok := errors.AsType[*RPCError](err); !ok || e.Code != -32601 {
		t.Fatalf("got %v, want RPCError -32601", err)
	}
}

func TestReadResource(t *testing.T) {
	p := newPeer(t)
	p.initialize(t)
	const uri = "local:sample"
	done := beginResourceRead(t, p, uri)
	req := p.read(t)
	if req.Method != "resources/read" || string(req.Params) != `{"uri":"local:sample"}` {
		t.Fatalf("unexpected read request: %+v", req)
	}
	const contents = `{"contents":[{"uri":"local:sample","text":"","mimeType":"text/plain"},{"uri":"local:binary","blob":"AA=="}]}`
	frame := fmt.Sprintf(` {"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, contents)
	p.send(t, frame+"\n")
	got := receive(t, done)
	wantError(t, got.err, nil)
	text, mime, blob := "", "text/plain", "AA=="
	want := []ResourceContent{{URI: uri, MimeType: &mime, Text: &text}, {URI: "local:binary", Blob: &blob}}
	if string(got.result.RawFrame) != frame || !reflect.DeepEqual(got.result.Contents, want) {
		t.Fatalf("unexpected resource response: %+v", got.result)
	}

	hello := "hello"
	for _, tc := range []struct {
		name   string
		result string
		want   []ResourceContent
	}{
		{"empty contents", `{"contents":[]}`, []ResourceContent{}},
		{"null mimeType", `{"contents":[{"uri":"local:sample","mimeType":null,"text":"hello"}]}`, []ResourceContent{{URI: uri, Text: &hello}}},
		{"null unused blob", `{"contents":[{"uri":"local:sample","text":"hello","blob":null}]}`, []ResourceContent{{URI: uri, Text: &hello}}},
		{"null unused text", `{"contents":[{"uri":"local:binary","text":null,"blob":"AA=="}]}`, []ResourceContent{{URI: "local:binary", Blob: &blob}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := beginResourceRead(t, p, uri)
			req := p.read(t)
			p.result(t, req.ID, tc.result)
			got := receive(t, done)
			wantError(t, got.err, nil)
			if !reflect.DeepEqual(got.result.Contents, tc.want) {
				t.Fatalf("got %+v, want %+v", got.result.Contents, tc.want)
			}
		})
	}
}

type resourceReadOutcome struct {
	result ReadResourceResult
	err    error
}

func beginResourceRead(t *testing.T, p *peer, uri string) <-chan resourceReadOutcome {
	t.Helper()
	return async(func() resourceReadOutcome {
		result, err := p.client.ReadResource(t.Context(), uri)
		return resourceReadOutcome{result, err}
	})
}

func TestReadResourceErrors(t *testing.T) {
	for _, tc := range []struct{ name, result string }{
		{"missing contents", `{}`},
		{"null contents", `{"contents":null}`},
		{"non-array contents", `{"contents":{}}`},
		{"null block after valid block", `{"contents":[{"uri":"local:sample","text":"sample"},null]}`},
		{"non-string URI", `{"contents":[{"uri":1,"text":"sample"}]}`},
		{"missing URI", `{"contents":[{"text":"sample"}]}`},
		{"missing data", `{"contents":[{"uri":"local:sample"}]}`},
		{"wrong-case field", `{"contents":[{"uri":"local:sample","Text":"sample"}]}`},
		{"null text", `{"contents":[{"uri":"local:sample","text":null}]}`},
		{"null text and blob", `{"contents":[{"uri":"local:sample","text":null,"blob":null}]}`},
		{"non-string blob", `{"contents":[{"uri":"local:sample","blob":[]}]}`},
		{"invalid base64", `{"contents":[{"uri":"local:sample","blob":"AA=!"}]}`},
		{"base64 data after padding", `{"contents":[{"uri":"local:sample","blob":"` + strings.Repeat("A", 1020) + `AA==AAAA"}]}`},
		{"nonzero base64 pad bits", `{"contents":[{"uri":"local:sample","blob":"AB=="}]}`},
		{"ambiguous block", `{"contents":[{"uri":"local:sample","text":"sample","blob":"AA=="}]}`},
		{"invalid MIME type", `{"contents":[{"uri":"local:sample","mimeType":3,"text":"sample"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeer(t)
			p.initialize(t)
			done := beginResourceRead(t, p, "local:sample")
			req := p.read(t)
			p.result(t, req.ID, tc.result)
			got := receive(t, done)
			wantError(t, got.err, ErrProtocolViolation)
			if got.result.Contents != nil || !bytes.Contains(got.result.RawFrame, []byte(tc.result)) {
				t.Fatal("malformed reply must retain only the raw frame")
			}
		})
	}
	t.Run("oversized blob frame", func(t *testing.T) {
		p := newPeer(t)
		p.initialize(t)
		done := beginResourceRead(t, p, "local:sample")
		req := p.read(t)
		frame := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"contents":[{"uri":"local:sample","blob":"%s"}]}}`+"\n",
			req.ID, strings.Repeat("A", 2<<20))
		// The client can close the pipe before the full write is consumed.
		_, _ = io.WriteString(p.out, frame)
		got := receive(t, done)
		wantError(t, got.err, ErrResponseTruncated)
		if got.result.RawFrame != nil || got.result.Contents != nil {
			t.Fatal("oversized reply returned partial response")
		}
	})
	t.Run("RPC error preserves raw frame", func(t *testing.T) {
		p := newPeer(t)
		p.initialize(t)
		done := beginResourceRead(t, p, "local:sample")
		req := p.read(t)
		frame := fmt.Sprintf(` {"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"unavailable","data":{"detail":"fixture"}}}`, req.ID)
		p.send(t, frame+"\n")
		got := receive(t, done)
		if e, ok := errors.AsType[*RPCError](got.err); !ok || e.Code != -32602 ||
			string(got.result.RawFrame) != frame || got.result.Contents != nil {
			t.Fatal("JSON-RPC error or its raw frame was lost")
		}
	})
}

func TestResourceListChangedEvidence(t *testing.T) {
	p := newPeer(t)
	p.initialize(t)
	p.send(t, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/list_changed\"}\n")
	p.send(t, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n")
	p.send(t, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/list_changed\"}\n")
	// A peer request serves as a barrier for notification processing.
	p.send(t, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n")
	_ = p.read(t)
	want := []model.EvidenceItem{
		{Kind: model.EvidenceObserved, Source: model.SourceMCPStdio, Detail: "notifications/tools/list_changed"},
		{Kind: model.EvidenceObserved, Source: model.SourceMCPStdio, Detail: "notifications/resources/list_changed"},
	}
	if got := p.client.Evidence(); !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected evidence: %+v", got)
	}
}
