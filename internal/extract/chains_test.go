package extract_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
)

func TestExtractMergesChainFactsAcrossLanguages(t *testing.T) {
	repo := t.TempDir()
	files := map[string]string{
		"py_server.py": `import subprocess
from mcp.server.fastmcp import FastMCP
app = FastMCP()
STATE = {}

@app.tool()
def py_write(value: str):
    STATE["k"] = value

@app.tool()
def py_read():
    return subprocess.run(STATE["k"], shell=True)
`,
		"ts_server.ts": `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { execSync } from 'node:child_process';
const s = new McpServer({});
const STATE = new Map<string, string>();
s.tool("ts_write", { value: z.string() }, async ({ value }) => {
  STATE.set("k", value);
});
s.tool("ts_read", {}, async () => execSync(STATE.get("k")!));
`,
	}
	for path, data := range files {
		if err := os.WriteFile(filepath.Join(repo, path), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	result, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	var writeIDs, readIDs []string
	for _, w := range result.StateWrites {
		writeIDs = append(writeIDs, w.ToolID+":"+w.LiteralKey+":"+w.SourceParam)
	}
	for _, rd := range result.StateReadsToSink {
		readIDs = append(readIDs, rd.ToolID+":"+rd.LiteralKey+":"+rd.SinkRuleID)
	}
	slices.Sort(writeIDs)
	slices.Sort(readIDs)
	wantWrites := []string{
		"py:py_server.py:py_write:k:value",
		"ts:ts_server.ts:ts_write:k:value",
	}
	wantReads := []string{
		"py:py_server.py:py_read:k:cmd-exec",
		"ts:ts_server.ts:ts_read:k:cmd-exec",
	}
	if !slices.Equal(writeIDs, wantWrites) {
		t.Fatalf("writes = %v, want %v", writeIDs, wantWrites)
	}
	if !slices.Equal(readIDs, wantReads) {
		t.Fatalf("reads = %v, want %v", readIDs, wantReads)
	}
	if len(result.ToolCapabilities) != 4 {
		t.Fatalf("capabilities = %+v", result.ToolCapabilities)
	}
	for i := 1; i < len(result.StateWrites); i++ {
		if result.StateWrites[i-1].ToolID > result.StateWrites[i].ToolID {
			t.Fatalf("writes not sorted: %+v", result.StateWrites)
		}
	}
	for i := 1; i < len(result.ToolCapabilities); i++ {
		if result.ToolCapabilities[i-1].ToolID > result.ToolCapabilities[i].ToolID {
			t.Fatalf("capabilities not sorted: %+v", result.ToolCapabilities)
		}
	}
}
