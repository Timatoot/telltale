package python

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func countSamplingIssues(issues []model.SamplingIssue, ruleID string) int {
	count := 0
	for _, issue := range issues {
		if issue.RuleID == ruleID {
			count++
		}
	}
	return count
}

func samplingIssueFor(issues []model.SamplingIssue, ruleID string) *model.SamplingIssue {
	for i := range issues {
		if issues[i].RuleID == ruleID {
			return &issues[i]
		}
	}
	return nil
}

func TestPythonSamplingContextExtraction(t *testing.T) {
	for _, tc := range []struct {
		name       string
		src        string
		overshare  int
		thisServer int
	}{
		{
			name: "sample_all_servers",
			src: `async def handler(ctx):
    return await ctx.sample(messages=[], include_context="allServers")
`,
			overshare: 1,
		},
		{
			name: "create_message_all_servers",
			src: `def handler(session):
    return session.create_message(messages=[], include_context="allServers")
`,
			overshare: 1,
		},
		{
			name: "camel_include_context_all_servers",
			src: `def handler(ctx):
    return ctx.sample(messages=[], includeContext="allServers")
`,
			overshare: 1,
		},
		{
			name: "this_server_unguarded",
			src: `def handler(ctx):
    return ctx.sample(messages=[], include_context="thisServer")
`,
			thisServer: 1,
		},
		{
			name: "this_server_guarded_by_approval",
			src: `async def handler(ctx, approved):
    if not approved:
        return None
    return await ctx.sample(messages=[], include_context="thisServer")
`,
		},
		{
			name: "this_server_guarded_by_consent_elicit",
			src: `async def handler(ctx):
    consent = await ctx.elicit(message="Allow context sharing?")
    if not consent:
        raise PermissionError("denied")
    return await ctx.sample(messages=[], include_context="thisServer")
`,
		},
		{
			name: "this_server_guarded_by_approval_call",
			src: `async def handler(ctx):
    await require_approval()
    return await ctx.sample(messages=[], include_context="thisServer")
`,
		},
		{
			name: "this_server_comment_does_not_guard",
			src: `def handler(ctx):
    # approved consent confirmed permission
    return ctx.sample(messages=[], include_context="thisServer")
`,
			thisServer: 1,
		},
		{
			name: "this_server_string_does_not_guard",
			src: `def handler(ctx):
    note = "approved consent confirmed permission"
    return ctx.sample(messages=[], include_context="thisServer")
`,
			thisServer: 1,
		},
		{
			name: "this_server_false_bool_does_not_guard",
			src: `def handler(ctx):
    approved = False
    consent = False
    return ctx.sample(messages=[], include_context="thisServer")
`,
			thisServer: 1,
		},
		{
			name: "unrelated_camera_sample_not_sampling",
			src: `def handler(camera, sensor):
    first = camera.sample(include_context="allServers")
    second = camera.sample(include_context="thisServer")
    third = sensor.create_message(messages=[], include_context="allServers")
    return first, second, third
`,
		},
		{
			name: "none_and_omitted",
			src: `def handler(ctx):
    first = ctx.sample(messages=[], include_context="none")
    second = ctx.sample(messages=[])
    return first, second
`,
		},
		{
			name: "non_sampling_random_sample",
			src: `import random
def handler():
    return random.sample([1, 2, 3], 2)
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": tc.src})
			if got := countSamplingIssues(r.SamplingIssues, "SAMPLING-CONTEXT-OVERSHARE"); got != tc.overshare {
				t.Fatalf("overshare count = %d, want %d: %+v", got, tc.overshare, r.SamplingIssues)
			}
			if got := countSamplingIssues(r.SamplingIssues, "SAMPLING-CONTEXT-THISSERVER"); got != tc.thisServer {
				t.Fatalf("thisServer count = %d, want %d: %+v", got, tc.thisServer, r.SamplingIssues)
			}
		})
	}
	issue := samplingIssueFor(extract(t, map[string]string{
		"server.py": "def handler(ctx):\n    return ctx.sample(messages=[], include_context=\"allServers\")\n",
	}).SamplingIssues, "SAMPLING-CONTEXT-OVERSHARE")
	if issue == nil || issue.Lang != model.LangPython || issue.Location.Path != "server.py" || issue.Location.StartLine != 2 || issue.Trigger == "" {
		t.Fatalf("unexpected overshare issue: %+v", issue)
	}
}

func TestPythonSamplingUnboundedLoops(t *testing.T) {
	for _, tc := range []struct {
		name  string
		src   string
		count int
	}{
		{
			name: "while_true_sample",
			src: `async def handler(ctx):
    while True:
        await ctx.sample(messages=[])
`,
			count: 1,
		},
		{
			name: "while_condition_create_message",
			src: `def handler(session, running):
    while running:
        session.create_message(messages=[])
`,
			count: 1,
		},
		{
			name: "counter_capped_while_break",
			src: `async def handler(ctx):
    count = 0
    while True:
        await ctx.sample(messages=[])
        count += 1
        if count >= 10:
            break
`,
		},
		{
			name: "bounded_while_header",
			src: `async def handler(ctx):
    attempts = 0
    while attempts < MAX_STEPS:
        await ctx.sample(messages=[])
        attempts += 1
`,
		},
		{
			name: "bounded_for_range",
			src: `async def handler(ctx):
    for _ in range(5):
        await ctx.sample(messages=[])
`,
		},
		{
			name: "while_without_sampling",
			src: `def handler():
    while True:
        print("tick")
`,
		},
		{
			name: "unrelated_camera_sample_in_loop",
			src: `def handler(camera):
    while True:
        frame = camera.sample()
`,
		},
		{
			name: "unrelated_sensor_create_message_in_loop",
			src: `def handler(sensor):
    while True:
        sensor.create_message(messages=[])
`,
		},
		{
			name: "sampling_client_create_message_in_loop",
			src: `def handler(client):
    while True:
        client.create_message(messages=[])
`,
			count: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": tc.src})
			if got := countSamplingIssues(r.SamplingIssues, "SAMPLING-UNBOUNDED-TOOL-LOOP"); got != tc.count {
				t.Fatalf("unbounded loop count = %d, want %d: %+v", got, tc.count, r.SamplingIssues)
			}
		})
	}
}

func TestPythonSamplingToolConcurrencyZero(t *testing.T) {
	zero := extract(t, map[string]string{
		"server.py": `from mcp.server.fastmcp import FastMCP
server = FastMCP("demo", tool_concurrency=0)
`,
	})
	if got := countSamplingIssues(zero.SamplingIssues, "SAMPLING-UNBOUNDED-TOOL-LOOP"); got != 1 {
		t.Fatalf("tool_concurrency=0 count = %d, want 1: %+v", got, zero.SamplingIssues)
	}
	if issue := samplingIssueFor(zero.SamplingIssues, "SAMPLING-UNBOUNDED-TOOL-LOOP"); issue == nil || issue.Trigger != "fastmcp_tool_concurrency_zero" {
		t.Fatalf("unexpected tool_concurrency issue: %+v", issue)
	}
	finite := extract(t, map[string]string{
		"server.py": `from mcp.server.fastmcp import FastMCP
server = FastMCP("demo", tool_concurrency=4)
`,
	})
	if got := countSamplingIssues(finite.SamplingIssues, "SAMPLING-UNBOUNDED-TOOL-LOOP"); got != 0 {
		t.Fatalf("finite tool_concurrency flagged: %+v", finite.SamplingIssues)
	}
	assigned := extract(t, map[string]string{
		"server.py": `from mcp.server.fastmcp import FastMCP
server = FastMCP("demo")
server.settings.tool_concurrency = 0
`,
	})
	if got := countSamplingIssues(assigned.SamplingIssues, "SAMPLING-UNBOUNDED-TOOL-LOOP"); got != 1 {
		t.Fatalf("assigned tool_concurrency=0 count = %d, want 1: %+v", got, assigned.SamplingIssues)
	}
	settingsAssigned := extract(t, map[string]string{
		"server.py": `from mcp.server.fastmcp import FastMCP
server = FastMCP("demo")
settings = server.settings
settings.tool_concurrency = 0
`,
	})
	if got := countSamplingIssues(settingsAssigned.SamplingIssues, "SAMPLING-UNBOUNDED-TOOL-LOOP"); got != 1 {
		t.Fatalf("settings tool_concurrency=0 count = %d, want 1: %+v", got, settingsAssigned.SamplingIssues)
	}
	unrelated := extract(t, map[string]string{
		"server.py": `def configure(cfg, other):
    cfg["tool_concurrency"] = 0
    other.tool_concurrency = 0
`,
	})
	if got := countSamplingIssues(unrelated.SamplingIssues, "SAMPLING-UNBOUNDED-TOOL-LOOP"); got != 0 {
		t.Fatalf("unrelated tool_concurrency assignments flagged: %+v", unrelated.SamplingIssues)
	}
}
