package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestInitializeCapabilitiesAndInstructions(t *testing.T) {
	t.Run("omitted", func(t *testing.T) {
		p := newPeer(t)
		p.initialize(t)
		if got := p.client.ServerInstructions(); got != nil {
			t.Fatalf("ServerInstructions = %q, want nil", *got)
		}
		if p.client.SupportsPrompts() {
			t.Fatal("SupportsPrompts = true, want false")
		}
	})
	for _, tc := range []struct {
		name         string
		capabilities string
		wantPrompts  bool
	}{
		{"prompts object", `{"prompts":{}}`, true},
		{"prompts listChanged", `{"prompts":{"listChanged":true},"tools":{}}`, true},
		{"null prompts", `{"prompts":null}`, false},
		{"non-object prompts", `{"prompts":true}`, false},
		{"absent prompts", `{"tools":{}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeer(t)
			id, done := p.beginHandshake(t)
			p.result(t, id, `{"protocolVersion":"2025-11-25","instructions":"Use tools carefully.","capabilities":`+tc.capabilities+`}`)
			if msg := p.read(t); msg.Method != "notifications/initialized" {
				t.Fatalf("unexpected notification %+v", msg)
			}
			if err := receive(t, done); err != nil {
				t.Fatal(err)
			}
			instructions := p.client.ServerInstructions()
			if instructions == nil || *instructions != "Use tools carefully." {
				t.Fatalf("ServerInstructions = %v", instructions)
			}
			*instructions = "mutated"
			if again := p.client.ServerInstructions(); again == nil || *again != "Use tools carefully." {
				t.Fatalf("ServerInstructions returned aliased pointer: %v", again)
			}
			if got := p.client.SupportsPrompts(); got != tc.wantPrompts {
				t.Fatalf("SupportsPrompts = %t, want %t", got, tc.wantPrompts)
			}
		})
	}
	t.Run("blank instructions pointer preserved", func(t *testing.T) {
		p := newPeer(t)
		id, done := p.beginHandshake(t)
		p.result(t, id, `{"protocolVersion":"2025-11-25","instructions":""}`)
		_ = p.read(t)
		if err := receive(t, done); err != nil {
			t.Fatal(err)
		}
		if got := p.client.ServerInstructions(); got == nil || *got != "" {
			t.Fatalf("ServerInstructions = %v, want pointer to empty string", got)
		}
	})
	t.Run("malformed instructions fails handshake", func(t *testing.T) {
		p := newPeer(t)
		id, done := p.beginHandshake(t)
		p.result(t, id, `{"protocolVersion":"2025-11-25","instructions":3}`)
		wantError(t, receive(t, done), ErrHandshakeFailed)
	})
}

func TestListPromptsPaginationAndMetadata(t *testing.T) {
	p := newPeer(t)
	p.initialize(t)
	type outcome struct {
		prompts []LivePrompt
		err     error
	}
	done := async(func() outcome {
		prompts, err := p.client.ListPrompts(t.Context())
		return outcome{prompts, err}
	})
	first := p.read(t)
	if first.Method != "prompts/list" || string(first.Params) != `{}` {
		t.Fatalf("unexpected first request %+v", first)
	}
	p.result(t, first.ID, `{"prompts":[{"name":"summary","title":"Summary","description":"Summarize text","arguments":[{"name":"text","description":"Input text","required":true},{"name":"style","required":false}]}],"nextCursor":"page-2"}`)
	second := p.read(t)
	if second.Method != "prompts/list" || string(second.Params) != `{"cursor":"page-2"}` {
		t.Fatalf("unexpected second request %+v", second)
	}
	p.result(t, second.ID, `{"prompts":[{"name":"plain"}]}`)
	got := receive(t, done)
	if got.err != nil || len(got.prompts) != 2 {
		t.Fatalf("ListPrompts: %v %+v", got.err, got.prompts)
	}
	title, description, argDescription := "Summary", "Summarize text", "Input text"
	want := []LivePrompt{
		{Name: "summary", Title: &title, Description: &description, Arguments: []LivePromptArgument{
			{Name: "text", Description: &argDescription, Required: true},
			{Name: "style"},
		}},
		{Name: "plain"},
	}
	if !reflect.DeepEqual(got.prompts, want) {
		t.Fatalf("prompts = %+v, want %+v", got.prompts, want)
	}
}

func TestListPromptsBoundsAndErrors(t *testing.T) {
	type outcome struct {
		prompts []LivePrompt
		err     error
	}
	newList := func(t *testing.T) (*peer, <-chan outcome) {
		t.Helper()
		p := newPeer(t)
		p.initialize(t)
		return p, async(func() outcome {
			prompts, err := p.client.ListPrompts(t.Context())
			return outcome{prompts, err}
		})
	}
	for _, tc := range []struct {
		name          string
		pages         int
		lastItems     int
		continueLimit bool
		repeat        bool
		want          error
	}{
		{"repeated cursor", 2, 1, false, true, ErrProtocolViolation},
		{"page overflow", 50, 1, true, false, ErrProtocolViolation},
		{"item boundary", 2, 999, false, false, nil},
		{"item overflow", 2, 1000, false, false, ErrProtocolViolation},
		{"item continuation", 2, 999, true, false, ErrProtocolViolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, done := newList(t)
			const item = `{"name":"sample"}`
			cursor := ""
			for page := 1; page <= tc.pages; page++ {
				req := p.read(t)
				if req.Method != "prompts/list" {
					t.Fatalf("unexpected method %q", req.Method)
				}
				wantParams := "{}"
				if cursor != "" {
					wantParams = fmt.Sprintf(`{"cursor":%q}`, cursor)
				}
				if string(req.Params) != wantParams {
					t.Fatalf("page %d params = %s, want %s", page, req.Params, wantParams)
				}
				next := ""
				if page < tc.pages || tc.continueLimit || tc.repeat {
					token := strconv.Itoa(page)
					if tc.repeat {
						token = "same"
					}
					cursor = token
					next = fmt.Sprintf(`,"nextCursor":%q`, token)
				}
				count := 1
				if page == tc.pages {
					count = tc.lastItems
				}
				items := strings.TrimSuffix(strings.Repeat(item+",", count), ",")
				p.result(t, req.ID, `{"prompts":[`+items+`]`+next+`}`)
			}
			got := receive(t, done)
			wantError(t, got.err, tc.want)
			if tc.want != nil && got.prompts != nil {
				t.Fatalf("partial inventory returned: %+v", got.prompts)
			}
		})
	}

	t.Run("unadvertised method not found", func(t *testing.T) {
		p, done := newList(t)
		req := p.read(t)
		if req.Method != "prompts/list" {
			t.Fatalf("unexpected method %q", req.Method)
		}
		p.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}`+"\n", req.ID))
		got := receive(t, done)
		if !errors.Is(got.err, ErrMethodNotSupported) || got.prompts != nil {
			t.Fatalf("ListPrompts = %+v, %v; want ErrMethodNotSupported", got.prompts, got.err)
		}
		tools := async(func() error {
			_, err := p.client.ListTools(t.Context())
			return err
		})
		req = p.read(t)
		if req.Method != "tools/list" {
			t.Fatalf("session unusable after -32601: %+v", req)
		}
		p.result(t, req.ID, `{"tools":[]}`)
		wantError(t, receive(t, tools), nil)
	})

	t.Run("advertised method not found returns rpc error", func(t *testing.T) {
		p := newPeer(t)
		id, handshake := p.beginHandshake(t)
		p.result(t, id, `{"protocolVersion":"2025-11-25","capabilities":{"prompts":{}}}`)
		_ = p.read(t)
		if err := receive(t, handshake); err != nil {
			t.Fatal(err)
		}
		done := async(func() outcome {
			prompts, err := p.client.ListPrompts(t.Context())
			return outcome{prompts, err}
		})
		req := p.read(t)
		p.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}`+"\n", req.ID))
		got := receive(t, done)
		if rpcErr, ok := errors.AsType[*RPCError](got.err); !ok || rpcErr.Code != -32601 || got.prompts != nil {
			t.Fatalf("err = %v prompts=%+v, want RPCError -32601", got.err, got.prompts)
		}
	})

	t.Run("other rpc error", func(t *testing.T) {
		p, done := newList(t)
		req := p.read(t)
		p.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"internal"}}`+"\n", req.ID))
		got := receive(t, done)
		if rpcErr, ok := errors.AsType[*RPCError](got.err); !ok || rpcErr.Code != -32603 {
			t.Fatalf("err = %v, want RPCError -32603", got.err)
		}
	})

	t.Run("mid-pagination -32601", func(t *testing.T) {
		p, done := newList(t)
		req := p.read(t)
		p.result(t, req.ID, `{"prompts":[{"name":"one"}],"nextCursor":"p2"}`)
		req = p.read(t)
		p.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"not found"}}`+"\n", req.ID))
		got := receive(t, done)
		if got.prompts != nil {
			t.Fatalf("partial inventory returned: %+v", got.prompts)
		}
		if rpcErr, ok := errors.AsType[*RPCError](got.err); !ok || rpcErr.Code != -32601 {
			t.Fatalf("err = %v, want RPCError -32601", got.err)
		}
	})

	for _, tc := range []struct{ name, payload string }{
		{"null array", `{"prompts":null}`},
		{"missing key", `{}`},
		{"missing name", `{"prompts":[{"description":"x"}]}`},
		{"missing argument name", `{"prompts":[{"name":"sample","arguments":[{"required":true}]}]}`},
		{"wrong title type", `{"prompts":[{"name":"sample","title":3}]}`},
		{"wrong argument required type", `{"prompts":[{"name":"sample","arguments":[{"name":"x","required":"yes"}]}]}`},
	} {
		t.Run("malformed/"+tc.name, func(t *testing.T) {
			p, done := newList(t)
			req := p.read(t)
			p.result(t, req.ID, tc.payload)
			got := receive(t, done)
			wantError(t, got.err, ErrProtocolViolation)
			if got.prompts != nil {
				t.Fatalf("partial inventory returned: %+v", got.prompts)
			}
			_, err := p.in.ReadByte()
			wantError(t, err, io.EOF)
		})
	}
}

func TestGetPrompt(t *testing.T) {
	t.Run("arguments and result decoding", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			args     map[string]string
			wantArgs string
		}{
			{"nil args", nil, `{"name":"summary","arguments":{}}`},
			{"provided args", map[string]string{"style": "short"}, `{"name":"summary","arguments":{"style":"short"}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := newPeer(t)
				p.initialize(t)
				type outcome struct {
					result GetPromptResult
					err    error
				}
				done := async(func() outcome {
					result, err := p.client.GetPrompt(t.Context(), "summary", tc.args)
					return outcome{result, err}
				})
				req := p.read(t)
				if req.Method != "prompts/get" || string(req.Params) != tc.wantArgs {
					t.Fatalf("unexpected request %+v params=%s", req, req.Params)
				}
				const payload = `{"description":"Summary prompt","messages":[{"role":"user","content":{"type":"text","text":"hello"}},{"role":"assistant","content":{"type":"resource","resource":{"uri":"local:sample","text":"body"}}}]}`
				frame := fmt.Sprintf(` {"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, payload)
				p.send(t, frame+"\n")
				got := receive(t, done)
				if got.err != nil {
					t.Fatal(got.err)
				}
				description := "Summary prompt"
				if got.result.Description == nil || *got.result.Description != description ||
					string(got.result.RawFrame) != frame || len(got.result.Messages) != 2 {
					t.Fatalf("unexpected result %+v", got.result)
				}
				text, ok := got.result.Messages[0].Text()
				if got.result.Messages[0].Role != "user" || !ok || text != "hello" {
					t.Fatalf("unexpected first message %+v", got.result.Messages[0])
				}
				if _, ok := got.result.Messages[1].Text(); ok {
					t.Fatalf("resource message decoded as text: %+v", got.result.Messages[1])
				}
			})
		}
	})

	t.Run("null description and empty messages", func(t *testing.T) {
		p := newPeer(t)
		p.initialize(t)
		type outcome struct {
			result GetPromptResult
			err    error
		}
		done := async(func() outcome {
			result, err := p.client.GetPrompt(t.Context(), "empty", nil)
			return outcome{result, err}
		})
		req := p.read(t)
		p.result(t, req.ID, `{"description":null,"messages":[]}`)
		got := receive(t, done)
		if got.err != nil || got.result.Description != nil || got.result.Messages == nil || len(got.result.Messages) != 0 {
			t.Fatalf("GetPrompt = %+v, %v", got.result, got.err)
		}
	})

	t.Run("rpc error preserves raw frame", func(t *testing.T) {
		p := newPeer(t)
		p.initialize(t)
		type outcome struct {
			result GetPromptResult
			err    error
		}
		done := async(func() outcome {
			result, err := p.client.GetPrompt(t.Context(), "missing", nil)
			return outcome{result, err}
		})
		req := p.read(t)
		frame := fmt.Sprintf(` {"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"unknown prompt","data":{"detail":"fixture"}}}`, req.ID)
		p.send(t, frame+"\n")
		got := receive(t, done)
		if rpcErr, ok := errors.AsType[*RPCError](got.err); !ok || rpcErr.Code != -32602 ||
			string(got.result.RawFrame) != frame || got.result.Messages != nil {
			t.Fatalf("unexpected error outcome %+v", got)
		}
	})

	for _, tc := range []struct{ name, result string }{
		{"missing messages", `{}`},
		{"null messages", `{"messages":null}`},
		{"non-array messages", `{"messages":{}}`},
		{"null message", `{"messages":[null]}`},
		{"invalid role", `{"messages":[{"role":"system","content":{"type":"text","text":"x"}}]}`},
		{"invalid content block", `{"messages":[{"role":"user","content":{"type":"unknown"}}]}`},
		{"non-string text", `{"messages":[{"role":"user","content":{"type":"text","text":3}}]}`},
		{"non-string description", `{"description":3,"messages":[]}`},
	} {
		t.Run("malformed/"+tc.name, func(t *testing.T) {
			p := newPeer(t)
			p.initialize(t)
			type outcome struct {
				result GetPromptResult
				err    error
			}
			done := async(func() outcome {
				result, err := p.client.GetPrompt(t.Context(), "sample", nil)
				return outcome{result, err}
			})
			req := p.read(t)
			frame := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, tc.result)
			p.send(t, frame+"\n")
			got := receive(t, done)
			wantError(t, got.err, ErrProtocolViolation)
			if got.result.Messages != nil || string(got.result.RawFrame) != frame {
				t.Fatalf("malformed reply must retain only raw frame: %+v", got.result)
			}
		})
	}

	t.Run("oversized frame", func(t *testing.T) {
		p := newPeer(t)
		p.initialize(t)
		type outcome struct {
			result GetPromptResult
			err    error
		}
		done := async(func() outcome {
			result, err := p.client.GetPrompt(t.Context(), "sample", nil)
			return outcome{result, err}
		})
		req := p.read(t)
		frame := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"messages":[{"role":"user","content":{"type":"text","text":"%s"}}]}}`+"\n",
			req.ID, strings.Repeat("A", 2<<20))
		_, _ = io.WriteString(p.out, frame)
		got := receive(t, done)
		wantError(t, got.err, ErrResponseTruncated)
		if got.result.RawFrame != nil || got.result.Messages != nil {
			t.Fatalf("oversized reply returned partial response: %+v", got.result)
		}
	})
}

func TestPromptLifecycleErrors(t *testing.T) {
	p := newPeer(t)
	if _, err := p.client.ListPrompts(t.Context()); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("ListPrompts pre-init = %v, want ErrHandshakeFailed", err)
	}
	if _, err := p.client.GetPrompt(t.Context(), "sample", nil); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("GetPrompt pre-init = %v, want ErrHandshakeFailed", err)
	}
	p.initialize(t)
}

func TestPromptMessageContentJSON(t *testing.T) {
	var message PromptMessage
	if err := json.Unmarshal([]byte(`{"role":"user","content":{"type":"text","text":"line one\nline two"}}`), &message); err != nil {
		t.Fatal(err)
	}
	text, ok := message.Text()
	if !ok || text != "line one\nline two" || message.Role != "user" {
		t.Fatalf("unexpected message %+v text=%q ok=%t", message, text, ok)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := newPeer(t)
	p.initialize(t)
	if _, err := p.client.ListPrompts(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ListPrompts = %v, want context.Canceled", err)
	}
	p = newPeer(t)
	p.initialize(t)
	if _, err := p.client.GetPrompt(ctx, "sample", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled GetPrompt = %v, want context.Canceled", err)
	}
}
