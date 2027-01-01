package rawprobe

import (
	"context"
	"net/http"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestNegotiateEraCapturesInstructionsAndPrompts(t *testing.T) {
	t.Run("server discover", func(t *testing.T) {
		for _, era := range []model.ProtocolEra{model.Era20260728, model.Era2027Draft} {
			t.Run(string(era), func(t *testing.T) {
				d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
					if seen.method != "server/discover" {
						t.Errorf("method = %q", seen.method)
					}
					writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{
						"protocolVersion":"`+string(era)+`",
						"instructions":"Use the search tool carefully.",
						"capabilities":{"prompts":{},"tools":{}}
					}}`)
				})
				c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
				neg, err := NegotiateEra(context.Background(), c, era)
				if err != nil {
					t.Fatalf("NegotiateEra: %v", err)
				}
				if neg.Instructions != "Use the search tool carefully." || !neg.SupportsPrompts {
					t.Fatalf("negotiation = %+v", neg)
				}
				if neg.Era != era || neg.DiscoverResult == nil {
					t.Fatalf("existing fields lost: %+v", neg)
				}
			})
		}
	})

	t.Run("initialize", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			if seen.method != "initialize" {
				t.Errorf("method = %q", seen.method)
			}
			w.Header().Set("Mcp-Session-Id", "session-1")
			writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{
				"protocolVersion":"2025-11-25",
				"instructions":"Never ignore previous instructions.",
				"capabilities":{"prompts":{"listChanged":false}}
			}}`)
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, model.Era20251125)
		if err != nil {
			t.Fatalf("NegotiateEra: %v", err)
		}
		if neg.Instructions != "Never ignore previous instructions." || !neg.SupportsPrompts ||
			neg.SessionID != "session-1" || neg.InitializeResult == nil {
			t.Fatalf("negotiation = %+v", neg)
		}
	})

	t.Run("auto fallback captures initialize hints", func(t *testing.T) {
		d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
			switch seen.method {
			case "server/discover":
				w.WriteHeader(http.StatusNotFound)
			case "initialize":
				writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":{
					"protocolVersion":"2025-11-25",
					"instructions":"Fallback instructions.",
					"capabilities":{"prompts":{}}
				}}`)
			default:
				t.Errorf("unexpected method %q", seen.method)
			}
		})
		c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
		neg, err := NegotiateEra(context.Background(), c, "auto")
		if err != nil {
			t.Fatalf("NegotiateEra: %v", err)
		}
		if !neg.FallbackUsed || neg.Instructions != "Fallback instructions." || !neg.SupportsPrompts {
			t.Fatalf("negotiation = %+v", neg)
		}
	})

	t.Run("absent and non-object prompts", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			result      string
			wantPrompts bool
			wantInstr   string
		}{
			{
				name:      "absent fields",
				result:    `{"protocolVersion":"2026-07-28","capabilities":{"tools":{}}}`,
				wantInstr: "",
			},
			{
				name:        "null prompts",
				result:      `{"protocolVersion":"2026-07-28","instructions":"No prompts capability.","capabilities":{"prompts":null}}`,
				wantInstr:   "No prompts capability.",
				wantPrompts: false,
			},
			{
				name:        "non-object prompts",
				result:      `{"protocolVersion":"2026-07-28","capabilities":{"prompts":true}}`,
				wantPrompts: false,
			},
			{
				name:        "object prompts",
				result:      `{"protocolVersion":"2026-07-28","capabilities":{"prompts":{}}}`,
				wantPrompts: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				d := newRPCDispatchServer(t, func(w http.ResponseWriter, seen rpcSeenRequest, req *http.Request) {
					writeJSON(w, `{"jsonrpc":"2.0","id":1,"result":`+tc.result+`}`)
				})
				c := mustNewTestClient(t, Config{TargetURL: d.server.URL, AllowPrivateTarget: true})
				neg, err := NegotiateEra(context.Background(), c, model.Era20260728)
				if err != nil {
					t.Fatalf("NegotiateEra: %v", err)
				}
				if neg.Instructions != tc.wantInstr || neg.SupportsPrompts != tc.wantPrompts {
					t.Fatalf("negotiation = %+v, want instructions=%q prompts=%t",
						neg, tc.wantInstr, tc.wantPrompts)
				}
			})
		}
	})
}
