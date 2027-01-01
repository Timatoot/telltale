package typescript_test

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func countTSSamplingIssues(issues []model.SamplingIssue, ruleID string) int {
	count := 0
	for _, issue := range issues {
		if issue.RuleID == ruleID {
			count++
		}
	}
	return count
}

func TestTSSamplingContextExtraction(t *testing.T) {
	for _, tc := range []struct {
		name       string
		src        string
		overshare  int
		thisServer int
	}{
		{
			name: "all_servers",
			src: `export async function handler(server: any) {
  return server.server.createMessage({ messages: [], includeContext: "allServers" });
}
`,
			overshare: 1,
		},
		{
			name: "direct_create_message_all_servers",
			src: `export function handler(createMessage: any) {
  return createMessage({ messages: [], include_context: "allServers" });
}
`,
			overshare: 1,
		},
		{
			name: "this_server_unguarded",
			src: `export async function handler(server: any) {
  return server.server.createMessage({ messages: [], includeContext: "thisServer" });
}
`,
			thisServer: 1,
		},
		{
			name: "this_server_guarded",
			src: `export async function handler(server: any, approved: boolean) {
  if (!approved) throw new Error("denied");
  return server.server.createMessage({ messages: [], includeContext: "thisServer" });
}
`,
		},
		{
			name: "this_server_guarded_by_elicit",
			src: `export async function handler(server: any) {
  const approval = await server.server.elicitInput({ message: "Allow sharing?" });
  if (!approval) throw new Error("denied");
  return server.server.createMessage({ messages: [], includeContext: "thisServer" });
}
`,
		},
		{
			name: "this_server_comment_does_not_guard",
			src: `export async function handler(server: any) {
  // approved consent confirmed permission
  return server.server.createMessage({ messages: [], includeContext: "thisServer" });
}
`,
			thisServer: 1,
		},
		{
			name: "this_server_string_does_not_guard",
			src: `export async function handler(server: any) {
  const note = "approved consent confirmed permission";
  return server.server.createMessage({ messages: [], includeContext: "thisServer" });
}
`,
			thisServer: 1,
		},
		{
			name: "this_server_false_bool_does_not_guard",
			src: `export async function handler(server: any) {
  const approved = false;
  const consent = false;
  return server.server.createMessage({ messages: [], includeContext: "thisServer" });
}
`,
			thisServer: 1,
		},
		{
			name: "unrelated_camera_sample_not_sampling",
			src: `export function handler(camera: any) {
  const first = camera.sample({ includeContext: "allServers" });
  const second = camera.createMessage({ messages: [], includeContext: "allServers" });
  return [first, second];
}
`,
		},
		{
			name: "none_or_omitted",
			src: `export async function handler(server: any) {
  const a = await server.server.createMessage({ messages: [], includeContext: "none" });
  const b = await server.server.createMessage({ messages: [] });
  return [a, b];
}
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extractSource(t, "server.ts", tc.src)
			if got := countTSSamplingIssues(r.SamplingIssues, "SAMPLING-CONTEXT-OVERSHARE"); got != tc.overshare {
				t.Fatalf("overshare count = %d, want %d: %+v", got, tc.overshare, r.SamplingIssues)
			}
			if got := countTSSamplingIssues(r.SamplingIssues, "SAMPLING-CONTEXT-THISSERVER"); got != tc.thisServer {
				t.Fatalf("thisServer count = %d, want %d: %+v", got, tc.thisServer, r.SamplingIssues)
			}
		})
	}
}

func TestTSSamplingUnboundedLoops(t *testing.T) {
	for _, tc := range []struct {
		name  string
		src   string
		count int
	}{
		{
			name: "while_true",
			src: `export async function handler(server: any) {
  while (true) {
    await server.server.createMessage({ messages: [] });
  }
}
`,
			count: 1,
		},
		{
			name: "while_condition",
			src: `export async function handler(server: any, running: boolean) {
  while (running) {
    await server.server.createMessage({ messages: [] });
  }
}
`,
			count: 1,
		},
		{
			name: "for_infinite",
			src: `export async function handler(server: any) {
  for (;;) {
    await server.server.createMessage({ messages: [] });
  }
}
`,
			count: 1,
		},
		{
			name: "counter_capped_while",
			src: `export async function handler(server: any) {
  let attempts = 0;
  while (true) {
    await server.server.createMessage({ messages: [] });
    attempts++;
    if (attempts >= 10) break;
  }
}
`,
		},
		{
			name: "bounded_while_header",
			src: `export async function handler(server: any) {
  let attempts = 0;
  while (attempts < MAX_STEPS) {
    await server.server.createMessage({ messages: [] });
    attempts += 1;
  }
}
`,
		},
		{
			name: "bounded_for",
			src: `export async function handler(server: any) {
  for (let i = 0; i < MAX_STEPS; i++) {
    await server.server.createMessage({ messages: [] });
  }
}
`,
		},
		{
			name: "while_without_sampling",
			src: `export function handler() {
  while (true) {
    console.log("tick");
  }
}
`,
		},
		{
			name: "unrelated_camera_sample_in_loop",
			src: `export function handler(camera: any) {
  while (true) {
    const frame = camera.sample();
  }
}
`,
		},
		{
			name: "unrelated_camera_create_message_in_loop",
			src: `export function handler(camera: any) {
  while (true) {
    camera.createMessage({ messages: [] });
  }
}
`,
		},
		{
			name: "sampling_client_create_message_in_loop",
			src: `export function handler(client: any) {
  while (true) {
    client.createMessage({ messages: [] });
  }
}
`,
			count: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extractSource(t, "server.ts", tc.src)
			if got := countTSSamplingIssues(r.SamplingIssues, "SAMPLING-UNBOUNDED-TOOL-LOOP"); got != tc.count {
				t.Fatalf("unbounded loop count = %d, want %d: %+v", got, tc.count, r.SamplingIssues)
			}
		})
	}
}
