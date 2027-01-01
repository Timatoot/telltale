package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
	"github.com/Timatoot/telltale/internal/version"
)

const (
	protocolVersion  = "2025-11-25"
	frameLimit       = 2 << 20 // Includes the terminating newline.
	noiseLimit       = 64 << 10
	stderrLimit      = 64 << 10
	discardLimit     = 16
	pageLimit        = 50
	itemLimit        = 1000
	listTools        = "tools/list"
	listResources    = "resources/list"
	listTemplates    = "resources/templates/list"
	listPrompts      = "prompts/list"
	toolsChanged     = "notifications/tools/list_changed"
	resourcesChanged = "notifications/resources/list_changed"
)

type reply struct {
	frame  []byte
	result json.RawMessage
	err    *RPCError
}

// Client serializes operations while continuously servicing incoming traffic,
// including notifications between RPCs. Close joins all transport workers.
type Client struct {
	ctx   context.Context
	stop  context.CancelCauseFunc
	stdin io.WriteCloser
	gate  chan struct{}

	// Only the operation holding gate advances nextID or changes initialized.
	nextID      int64
	initialized bool
	writeMu     sync.Mutex
	pendingMu   sync.Mutex
	pendingID   string
	pending     chan reply

	workers             sync.WaitGroup
	closeOnce           sync.Once
	closing             chan struct{}
	closeErr            error // Published by workers.Wait.
	toolListChanged     atomic.Bool
	resourceListChanged atomic.Bool
	instructions        atomic.Pointer[string]
	supportsPrompts     atomic.Bool
	stderr              stderrRing
}

// New takes ownership of the pipes. Their Close methods must interrupt pending
// I/O. A session without an explicit deadline uses telltale's session default.
func New(session context.Context, stdin io.WriteCloser, stdout, stderr io.ReadCloser) *Client {
	release := func() {}
	if _, ok := session.Deadline(); !ok {
		session, release = context.WithTimeout(session, config.DefaultTimeout)
	}
	ctx, stop := context.WithCancelCause(session)
	c := &Client{ctx: ctx, stop: stop, stdin: stdin, gate: make(chan struct{}, 1), closing: make(chan struct{})}
	readDone := make(chan struct{})
	stderrDone := make(chan struct{})
	c.workers.Go(func() {
		<-ctx.Done()
		stdinErr := stdin.Close()
		if errors.Is(context.Cause(ctx), ErrServerCrash) {
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-readDone:
				select {
				case <-stderrDone:
				case <-c.closing:
				case <-timer.C:
				}
			case <-c.closing:
			case <-timer.C:
			}
			timer.Stop()
		}
		c.closeErr = errors.Join(stdinErr, stdout.Close(), stderr.Close())
		release()
	})
	c.workers.Go(func() {
		defer close(stderrDone)
		_, _ = io.Copy(&c.stderr, stderr)
	})
	c.workers.Go(func() {
		defer close(readDone)
		c.stop(c.readLoop(stdout))
	})
	return c
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() { close(c.closing) })
	c.stop(io.ErrClosedPipe)
	c.workers.Wait()
	return c.closeErr
}

// ServerInstructions returns the initialize instructions sent by the server,
// or nil when the server omitted them. The returned pointer is an owned copy.
func (c *Client) ServerInstructions() *string {
	instructions := c.instructions.Load()
	if instructions == nil {
		return nil
	}
	value := *instructions
	return &value
}

// SupportsPrompts reports whether initialize advertised capabilities.prompts.
func (c *Client) SupportsPrompts() bool { return c.supportsPrompts.Load() }

// Evidence records one observed fact per list-changed notification type.
func (c *Client) Evidence() []model.EvidenceItem {
	var evidence []model.EvidenceItem
	if c.toolListChanged.Load() {
		evidence = append(evidence, model.EvidenceItem{Kind: model.EvidenceObserved, Source: model.SourceMCPStdio, Detail: toolsChanged})
	}
	if c.resourceListChanged.Load() {
		evidence = append(evidence, model.EvidenceItem{Kind: model.EvidenceObserved, Source: model.SourceMCPStdio, Detail: resourcesChanged})
	}
	return evidence
}

// StderrExcerpt returns a sanitized snapshot of the retained stderr tail.
func (c *Client) StderrExcerpt(canary string, extraSecrets ...string) string {
	return c.StderrExcerptWithSecrets(report.RedactionSecrets{Canary: canary, Extra: extraSecrets})
}

// StderrExcerptWithSecrets also scrubs explicitly supplied target values.
func (c *Client) StderrExcerptWithSecrets(secrets report.RedactionSecrets) string {
	return secrets.Sanitize(c.stderr.tail(), stderrLimit)
}

type stderrRing struct {
	mu   sync.Mutex
	buf  [stderrLimit]byte
	end  int
	size int
}

func (r *stderrRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(p)
	if n >= len(r.buf) {
		p = p[n-len(r.buf):]
	}
	first := copy(r.buf[r.end:], p)
	copy(r.buf[:], p[first:])
	r.end = (r.end + len(p)) % len(r.buf)
	r.size = min(len(r.buf), r.size+len(p))
	return n, nil
}

func (r *stderrRing) tail() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.size < len(r.buf) {
		return string(r.buf[:r.size])
	}
	return string(r.buf[r.end:]) + string(r.buf[:r.end])
}

func transportError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(ErrTimeout, err)
	}
	return err
}

// operate owns the request sequence for the entire handshake, list, or call.
// Cancellation during an operation invalidates its session and interrupts both
// pipes, including a write of a -32601 reply blocked in the reader worker.
func (c *Client) operate(ctx context.Context, fn func() error) error {
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return transportError(ctx.Err())
	case <-c.ctx.Done():
		return transportError(context.Cause(c.ctx))
	}
	if err := ctx.Err(); err != nil {
		return transportError(err)
	}
	if err := context.Cause(c.ctx); err != nil {
		return transportError(err)
	}
	done := make(chan struct{})
	cancel := context.AfterFunc(ctx, func() {
		c.stop(ctx.Err())
		close(done)
	})
	err := fn()
	if !cancel() {
		<-done
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		c.stop(ctxErr)
		return transportError(ctxErr)
	}
	return err
}

func (c *Client) write(msg envelope) error {
	line, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("encode MCP message: %w", err)
	}
	if len(line) >= frameLimit {
		return ErrProtocolViolation
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.stdin.Write(append(line, '\n'))
	if err != nil || n != len(line)+1 {
		c.stop(ErrServerCrash)
		return transportError(context.Cause(c.ctx))
	}
	return nil
}

func (c *Client) exchange(method string, params any) (reply, error) {
	data, err := json.Marshal(params)
	if err != nil {
		return reply{}, fmt.Errorf("encode MCP params: %w", err)
	}
	c.nextID++
	id := strconv.FormatInt(c.nextID, 10)
	ch := make(chan reply, 1)
	c.pendingMu.Lock()
	c.pendingID, c.pending = id, ch
	c.pendingMu.Unlock()
	if err := c.write(envelope{Version: "2.0", ID: json.RawMessage(id), Method: method, Params: data}); err != nil {
		c.stop(err)
		return reply{}, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-c.ctx.Done():
		// A peer can close stdout immediately after a complete final reply.
		select {
		case r := <-ch:
			return r, nil
		default:
			return reply{}, transportError(context.Cause(c.ctx))
		}
	}
}

func (c *Client) readLoop(stdout io.Reader) error {
	reader := bufio.NewReaderSize(stdout, frameLimit)
	var noise, discards int
	for c.ctx.Err() == nil {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return ErrResponseTruncated
		}
		if err != nil {
			return ErrServerCrash
		}
		if !json.Valid(line) {
			noise += len(line)
			if noise > noiseLimit {
				return ErrProtocolViolation
			}
			continue
		}
		var msg envelope
		if !utf8.Valid(line) || json.Unmarshal(line, &msg) != nil || msg.Version != "2.0" {
			return ErrProtocolViolation
		}
		if msg.Method != "" {
			if err := c.peerMethod(msg); err != nil {
				return err
			}
			continue
		}
		if !validID(msg.ID) || (msg.Error == nil) == (msg.Result == nil) {
			return ErrProtocolViolation
		}
		r := reply{result: msg.Result}
		if msg.Error != nil {
			var e struct {
				Code    *int            `json:"code"`
				Message *string         `json:"message"`
				Data    json.RawMessage `json:"data"`
			}
			if json.Unmarshal(msg.Error, &e) != nil || e.Code == nil || e.Message == nil {
				return ErrProtocolViolation
			}
			r.err = &RPCError{Code: *e.Code, Message: *e.Message, Data: e.Data}
		}
		c.pendingMu.Lock()
		if c.pending != nil && c.pendingID == string(msg.ID) {
			r.frame = bytes.Clone(line[:len(line)-1])
			c.pending <- r
			c.pending = nil
		} else {
			discards++
		}
		c.pendingMu.Unlock()
		if discards > discardLimit {
			return ErrProtocolViolation
		}
	}
	return context.Cause(c.ctx)
}

// Called only for raw IDs from syntactically valid JSON.
func validID(id json.RawMessage) bool {
	if len(id) == 0 {
		return false
	}
	return id[0] == '"' || ((id[0] == '-' || id[0] >= '0' && id[0] <= '9') && !bytes.ContainsAny(id, ".eE"))
}

func (c *Client) peerMethod(msg envelope) error {
	if msg.Result != nil || msg.Error != nil {
		return ErrProtocolViolation
	}
	if msg.ID == nil {
		switch msg.Method {
		case toolsChanged:
			c.toolListChanged.Store(true)
		case resourcesChanged:
			c.resourceListChanged.Store(true)
		}
		return nil
	}
	if !validID(msg.ID) {
		return ErrProtocolViolation
	}
	return c.write(envelope{Version: "2.0", ID: msg.ID, Error: json.RawMessage(`{"code":-32601,"message":"Method not found"}`)})
}

// Initialize negotiates the pinned revision and completes the MCP handshake.
func (c *Client) Initialize(ctx context.Context) error {
	return c.InitializeWithClientInfo(ctx, "telltale", version.Version)
}

// InitializeWithClientInfo negotiates the pinned revision using the supplied
// client identity. Empty values fall back to the default telltale identity.
func (c *Client) InitializeWithClientInfo(ctx context.Context, name, clientVersion string) error {
	if name == "" {
		name = "telltale"
	}
	if clientVersion == "" {
		clientVersion = version.Version
	}
	return c.operate(ctx, func() error {
		if c.initialized {
			return ErrProtocolViolation
		}
		r, err := c.exchange("initialize", initializeParams{
			ProtocolVersion: protocolVersion,
			ClientInfo:      implementation{Name: name, Version: clientVersion},
		})
		if err != nil {
			return err
		}
		var result initializeResult
		if r.err != nil || json.Unmarshal(r.result, &result) != nil || result.ProtocolVersion != protocolVersion {
			c.stop(ErrHandshakeFailed)
			return ErrHandshakeFailed
		}
		if result.Instructions != nil {
			value := *result.Instructions
			c.instructions.Store(&value)
		} else {
			c.instructions.Store(nil)
		}
		advertised := bytes.TrimSpace(result.Capabilities.Prompts)
		c.supportsPrompts.Store(len(advertised) > 0 && advertised[0] == '{')
		if err := c.write(envelope{Version: "2.0", Method: "notifications/initialized"}); err != nil {
			return err
		}
		c.initialized = true
		return nil
	})
}

// appendPage decodes one item at a time to enforce the inventory bound before
// allocating a slice proportional to the peer's claimed number of items.
func appendPage[T any](items []T, raw json.RawMessage, valid func(T) bool) ([]T, error) {
	if len(raw) == 0 || raw[0] != '[' {
		return nil, ErrProtocolViolation
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, ErrProtocolViolation
	}
	for dec.More() {
		if len(items) >= itemLimit {
			return nil, ErrProtocolViolation
		}
		var item T
		if dec.Decode(&item) != nil || !valid(item) {
			return nil, ErrProtocolViolation
		}
		items = append(items, item)
	}
	return items, nil
}

// ListTools returns only complete inventories. A continuation beyond either
// bound or a cursor cycle invalidates the session and the whole inventory.
func (c *Client) ListTools(ctx context.Context) ([]LiveTool, error) {
	return c.ListToolsWithMeta(ctx, nil)
}

// ListToolsWithMeta sends an optional _meta object on every tools/list page.
func (c *Client) ListToolsWithMeta(ctx context.Context, meta map[string]any) ([]LiveTool, error) {
	return listInventory(ctx, c, listTools, meta, func(tool LiveTool) bool {
		return tool.Name != "" && len(tool.InputSchema) != 0 && tool.InputSchema[0] == '{'
	})
}

// ListPrompts returns a complete prompt inventory. An unadvertised peer that
// answers the first prompts/list page with -32601 (method not found) is
// reported through ErrMethodNotSupported so callers can treat prompts cleanly.
func (c *Client) ListPrompts(ctx context.Context) ([]LivePrompt, error) {
	return listInventory(ctx, c, listPrompts, nil, func(prompt LivePrompt) bool {
		if prompt.Name == "" {
			return false
		}
		for _, argument := range prompt.Arguments {
			if argument.Name == "" {
				return false
			}
		}
		return true
	})
}

func listInventory[T any](ctx context.Context, c *Client, method string, meta map[string]any, valid func(T) bool) ([]T, error) {
	var items []T
	err := c.operate(ctx, func() error {
		if !c.initialized {
			return ErrHandshakeFailed
		}
		var cursor *string
		seen := make(map[string]bool)
		for page := 1; ; page++ {
			r, err := c.exchange(method, listParams{Cursor: cursor, Meta: meta})
			if err != nil {
				return err
			}
			if r.err != nil {
				if page == 1 && r.err.Code == -32601 {
					if method == listPrompts && !c.SupportsPrompts() {
						return ErrMethodNotSupported
					}
					if method == listResources || method == listTemplates {
						items = nil
						return nil
					}
				}
				return r.err
			}
			var result listResult
			if json.Unmarshal(r.result, &result) != nil {
				c.stop(ErrProtocolViolation)
				return ErrProtocolViolation
			}
			var raw json.RawMessage
			switch method {
			case listTools:
				raw = result.Tools
			case listResources:
				raw = result.Resources
			case listTemplates:
				raw = result.ResourceTemplates
			case listPrompts:
				raw = result.Prompts
			}
			items, err = appendPage(items, raw, valid)
			if err != nil {
				c.stop(err)
				return err
			}
			cursor = result.NextCursor
			if cursor == nil {
				return nil
			}
			if seen[*cursor] || page == pageLimit || len(items) == itemLimit {
				c.stop(ErrProtocolViolation)
				return ErrProtocolViolation
			}
			seen[*cursor] = true
		}
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

type promptParams struct {
	Name      string            `json:"name"`
	Arguments map[string]string `json:"arguments"`
}

// GetPrompt sends a read-only prompts/get request and preserves the full
// matching response frame, including JSON-RPC errors.
func (c *Client) GetPrompt(ctx context.Context, name string, args map[string]string) (GetPromptResult, error) {
	var result GetPromptResult
	err := c.operate(ctx, func() error {
		if !c.initialized {
			return ErrHandshakeFailed
		}
		if args == nil {
			args = map[string]string{}
		}
		r, err := c.exchange("prompts/get", promptParams{Name: name, Arguments: args})
		if err != nil {
			return err
		}
		result.RawFrame = r.frame
		if r.err != nil {
			return r.err
		}
		if !result.decode(r.result) {
			result = GetPromptResult{RawFrame: r.frame}
			c.stop(ErrProtocolViolation)
			return ErrProtocolViolation
		}
		return nil
	})
	return result, err
}

// CallTool preserves the full matching response, including JSON-RPC errors.
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (CallResult, error) {
	var result CallResult
	err := c.operate(ctx, func() error {
		if !c.initialized {
			return ErrHandshakeFailed
		}
		if args == nil {
			args = map[string]any{}
		}
		r, err := c.exchange("tools/call", callParams{Name: name, Arguments: args})
		if err != nil {
			return err
		}
		result.RawFrame = r.frame
		if r.err != nil {
			return r.err
		}
		if !result.decode(r.result) {
			result = CallResult{RawFrame: r.frame}
			c.stop(ErrProtocolViolation)
			return ErrProtocolViolation
		}
		return nil
	})
	return result, err
}
