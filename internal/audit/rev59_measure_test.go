//go:build rev59measure

package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/audit"
	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/report"
	"github.com/Timatoot/telltale/internal/rules"
)

type stageMetrics struct {
	SnapshotDur    time.Duration
	SnapshotFiles  int
	SnapshotBytes  int64
	SnapshotSkip   int
	OpengrepDur    time.Duration
	OpengrepMaxRSS int64 // KiB from child wait4 rusage
	OpengrepOutB   int
	OpengrepHits   int
	OpengrepErrs   int
	OpengrepSkip   int
	ExtractDur     time.Duration
	RulesDur       time.Duration
	SerializeDur   time.Duration
	ReportBytes    int
	TotalDur       time.Duration
	GoAllocBytes   uint64
	GoMallocs      uint64
	GoHeapPeak     uint64
	ActiveStage    string
	TimedOut       bool
	Err            string
	ToolsFound     int
	FindingsFound  int
	CoverageComp   bool
}

func snapshotBytes(snap *ingest.Snapshot) int64 {
	var total int64
	for _, rel := range snap.Files {
		info, err := snap.Root().Stat(rel)
		if err == nil {
			total += info.Size()
		}
	}
	return total
}

func measureRepo(t *testing.T, repoDir string, timeout time.Duration, jobs int) stageMetrics {
	t.Helper()
	var m stageMetrics
	runtime.GC()
	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	totalStart := time.Now()

	// Stage 1: Snapshot
	m.ActiveStage = "snapshot"
	t0 := time.Now()
	snap, err := ingest.CreateSnapshotWithOptions(ctx, repoDir, ingest.Options{})
	m.SnapshotDur = time.Since(t0)
	if err != nil {
		m.TotalDur = time.Since(totalStart)
		m.TimedOut = ctx.Err() == context.DeadlineExceeded
		m.Err = err.Error()
		return m
	}
	defer func() { _ = snap.Close() }()
	m.SnapshotFiles = len(snap.Files)
	m.SnapshotSkip = len(snap.FilesSkipped)
	m.SnapshotBytes = snapshotBytes(snap)

	var msSnap runtime.MemStats
	runtime.ReadMemStats(&msSnap)
	peakHeap := max(msBefore.HeapInuse, msSnap.HeapInuse)

	// Stage 2: Opengrep (via real SinkAnalyzer)
	m.ActiveStage = "opengrep"
	t1 := time.Now()
	analyzer := opengrep.SinkAnalyzer{Jobs: jobs}
	sinks, err := analyzer.Analyze(ctx, snap)
	m.OpengrepDur = time.Since(t1)
	if err != nil {
		m.TotalDur = time.Since(totalStart)
		m.TimedOut = ctx.Err() == context.DeadlineExceeded
		m.Err = err.Error()
		return m
	}
	m.OpengrepHits = len(sinks.Matches)
	m.OpengrepErrs = len(sinks.ParseErrors)
	m.OpengrepSkip = len(sinks.FilesSkipped)

	var msOG runtime.MemStats
	runtime.ReadMemStats(&msOG)
	peakHeap = max(peakHeap, msOG.HeapInuse)

	// Stage 3: Tree-sitter extraction & cross-file linking
	m.ActiveStage = "extract"
	t2 := time.Now()
	extRes, err := extract.ExtractWithMatches(ctx, snap, sinks.Matches)
	m.ExtractDur = time.Since(t2)
	if err != nil {
		m.TotalDur = time.Since(totalStart)
		m.TimedOut = ctx.Err() == context.DeadlineExceeded
		m.Err = err.Error()
		return m
	}

	var msExt runtime.MemStats
	runtime.ReadMemStats(&msExt)
	peakHeap = max(peakHeap, msExt.HeapInuse)

	// Stage 4: Rules evaluation
	m.ActiveStage = "rules"
	t3 := time.Now()
	eval := rules.EvaluateSurfaces(extRes.Tools, extRes.Resources, extRes.Matches, false)
	findings := slices.Concat(
		eval.Findings,
		rules.EvaluateTransports(extRes.Transports, false),
		rules.EvaluateOAuth(extRes.Transports, extRes.OAuthScopeDetected, extRes.OAuthConfigIssues, sinks.Matches, false),
	)
	scan := model.ScanReport{
		Target:        model.Target{RepoName: filepath.Base(repoDir), Mode: "static", Languages: slices.Clone(snap.Languages)},
		SchemaVersion: model.SchemaVersion,
		Tool:          model.Tool{Name: "telltale", Version: "measure", RuntimeBackend: "none", OpengrepVersion: "2.0.0"},
		Inventory:     eval.Inventory,
		Resources:     eval.Resources,
		Transports:    extRes.Transports,
		Findings:      findings,
		Coverage: model.Coverage{
			FilesScanned:            len(snap.Files) - len(sinks.FilesSkipped),
			FilesSkipped:            slices.Concat(snap.FilesSkipped, sinks.FilesSkipped),
			ToolsDiscovered:         len(extRes.Tools),
			TransportsDiscovered:    len(extRes.Transports),
			ResourcesDiscovered:     len(eval.Resources),
			ParseErrors:             slices.Concat(extRes.ParseErrors, sinks.ParseErrors),
			UnresolvedDescriptions:  extRes.UnresolvedDescriptions,
			UnresolvedRegistrations: extRes.UnresolvedRegistrations,
		},
	}
	scan.ApplyPolicy(audit.Policy(config.Config{FailOn: config.DefaultFailOn}))
	m.RulesDur = time.Since(t3)

	// Stage 5: Report serialization
	m.ActiveStage = "serialize"
	t4 := time.Now()
	data, err := report.RenderJSON(&scan, "")
	m.SerializeDur = time.Since(t4)
	if err != nil {
		m.TotalDur = time.Since(totalStart)
		m.Err = err.Error()
		return m
	}
	m.ReportBytes = len(data)
	m.TotalDur = time.Since(totalStart)
	m.ActiveStage = "done"
	m.ToolsFound = len(extRes.Tools)
	m.FindingsFound = len(scan.Findings)
	m.CoverageComp = len(scan.Coverage.FilesSkipped) == 0 && len(scan.Coverage.ParseErrors) == 0 && len(scan.Coverage.UnresolvedRegistrations) == 0

	runtime.ReadMemStats(&msAfter)
	peakHeap = max(peakHeap, msAfter.HeapInuse)
	m.GoAllocBytes = msAfter.TotalAlloc - msBefore.TotalAlloc
	m.GoMallocs = msAfter.Mallocs - msBefore.Mallocs
	m.GoHeapPeak = peakHeap
	return m
}

// measureOpengrepDirect measures the exact child process RSS, startup+execution time,
// and stdout bytes for opengrep scan with the exact production flags.
func measureOpengrepDirect(t *testing.T, snapDir, rulesDir string, timeout time.Duration, jobs int) (dur time.Duration, maxRSSKiB int64, stdoutBytes int, timedOut bool, exitCode int, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args := []string{
		"scan", "--config", rulesDir,
		"--json", "--quiet", "--disable-nosem",
		"--max-target-bytes", "1048576", "--timeout", "15",
		"-j", strconv.Itoa(jobs),
		"--project-root", snapDir, snapDir,
	}
	cmd := exec.CommandContext(ctx, "opengrep", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	start := time.Now()
	runErr := cmd.Run()
	dur = time.Since(start)
	stdoutBytes = stdout.Len()
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
		if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok && ru != nil {
			maxRSSKiB = ru.Maxrss
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return dur, maxRSSKiB, stdoutBytes, true, exitCode, ctx.Err()
	}
	if runErr != nil && exitCode != 3 {
		return dur, maxRSSKiB, stdoutBytes, false, exitCode, fmt.Errorf("%w: %s", runErr, stderr.String())
	}
	return dur, maxRSSKiB, stdoutBytes, false, exitCode, nil
}

func writeSynthFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func makeLargeTSFile(targetBytes int, kind string) string {
	var b strings.Builder
	b.WriteString(`import * as fs from "node:fs";
import * as path from "node:path";
import { execFile } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const ROOT = "/srv/workspace";
const server = new McpServer({ name: "synth-large", version: "1.0.0" });

`)
	if kind == "mcp-tools" {
		i := 0
		for b.Len() < targetBytes {
			fmt.Fprintf(&b, `export async function handleAction%d(inputPath: string, query: string, targetUrl: string) {
  const cleaned = inputPath.replace(/[^a-zA-Z0-9_-]/g, "_");
  const full = path.resolve(ROOT, cleaned);
  if (!full.startsWith(ROOT + path.sep)) {
    throw new Error("outside root");
  }
  const real = fs.realpathSync(full);
  if (!real.startsWith(ROOT + path.sep)) {
    throw new Error("symlink escape");
  }
  const data = fs.readFileSync(real, "utf8");
  const url = new URL("https://api.example.com/v1/items/" + encodeURIComponent(query));
  const resp = await fetch(url.toString(), { method: "GET" });
  return { data, status: resp.status, note: targetUrl.length };
}

server.registerTool("tool_%d", {
  description: "Synthetic tool %d performing structured operations.",
  inputSchema: {
    inputPath: z.string(),
    query: z.string(),
    targetUrl: z.string(),
  },
}, async ({ inputPath, query, targetUrl }) => {
  const res = await handleAction%d(inputPath, query, targetUrl);
  return { content: [{ type: "text", text: JSON.stringify(res) }] };
});

`, i, i, i, i)
			i++
		}
	} else {
		// Wrapper/service-style file with many helper functions, string templates, fs/path/execFile patterns
		i := 0
		for b.Len() < targetBytes {
			fmt.Fprintf(&b, `export class ServiceWorker%d {
  private readonly baseDir = "/srv/data";
  async processItem%d(itemName: string, options: { mode?: string; tag?: string }) {
    const mode = options.mode ?? "default";
    const tag = options.tag ?? "none";
    const safeName = itemName.replace(/[^a-zA-Z0-9_-]/g, "_");
    const dest = path.join(this.baseDir, mode, safeName + ".json");
    const normalized = path.resolve(dest);
    if (!normalized.startsWith(this.baseDir + path.sep)) {
      return { ok: false, reason: "invalid path" };
    }
    const payload = JSON.stringify({ id: %d, tag, mode, ts: Date.now() });
    if (payload.length > 1024) {
      execFile("echo", ["--", safeName], () => {});
    }
    return { ok: true, size: payload.length, dest: normalized };
  }
}

`, i, i, i)
			i++
		}
	}
	return b.String()
}

func makeSmallTSFile(i int) string {
	return fmt.Sprintf(`import * as fs from "node:fs";
import * as path from "node:path";

export function helper%d(name: string, root: string): string {
  const safe = name.replace(/[^a-zA-Z0-9_-]/g, "_");
  const target = path.resolve(root, safe);
  if (!target.startsWith(root + path.sep)) {
    throw new Error("denied");
  }
  return fs.readFileSync(target, "utf8");
}
`, i)
}

func makeSmallPyFile(i int) string {
	return fmt.Sprintf(`from pathlib import Path
import httpx

BASE = Path("/srv/data").resolve()

async def fetch_item_%d(item_id: str) -> str:
    safe = "".join(ch for ch in item_id if ch.isalnum())
    p = (BASE / f"{safe}.txt").resolve()
    if not p.is_relative_to(BASE):
        raise ValueError("denied")
    async with httpx.AsyncClient(base_url="https://api.example.com") as client:
        r = await client.get(f"/v1/items/{safe}")
        return p.read_text() + r.text
`, i)
}

func buildWorkloads(t *testing.T, base string) []struct {
	name string
	dir  string
} {
	t.Helper()
	var workloads []struct {
		name string
		dir  string
	}

	// W1: Many small TS files (400 files across 20 dirs)
	w1 := filepath.Join(base, "w1-many-small-files")
	writeSynthFile(t, filepath.Join(w1, "src", "server.ts"), `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { helper0 } from "./pkg0/mod0";
const server = new McpServer({ name: "many-small", version: "1.0.0" });
server.registerTool("read_item", { description: "Read an item", inputSchema: { name: z.string() } }, async ({ name }) => {
  return { content: [{ type: "text", text: helper0(name, "/srv/data") }] };
});
`)
	for i := range 400 {
		writeSynthFile(t, filepath.Join(w1, "src", fmt.Sprintf("pkg%d", i/20), fmt.Sprintf("mod%d.ts", i)), makeSmallTSFile(i))
	}
	workloads = append(workloads, struct{ name, dir string }{"W1_many_small_400ts", w1})

	// W2: Few large TS files (models DeadSno__agent-steward: 380KB, 264KB, 171KB)
	w2 := filepath.Join(base, "w2-agent-steward-like")
	writeSynthFile(t, filepath.Join(w2, "src", "index.ts"), makeLargeTSFile(380*1024, "mcp-tools"))
	writeSynthFile(t, filepath.Join(w2, "src", "core", "ps-wrapper.ts"), makeLargeTSFile(264*1024, "service"))
	writeSynthFile(t, filepath.Join(w2, "src", "server.ts"), makeLargeTSFile(171*1024, "mcp-tools"))
	for i := range 20 {
		writeSynthFile(t, filepath.Join(w2, "src", "utils", fmt.Sprintf("u%d.ts", i)), makeSmallTSFile(i))
	}
	workloads = append(workloads, struct{ name, dir string }{"W2_few_large_380k_264k_171k", w2})

	// W3: Deep paths (depth 50 with files at multiple levels)
	w3 := filepath.Join(base, "w3-deep-paths")
	cur := w3
	for d := range 50 {
		cur = filepath.Join(cur, fmt.Sprintf("d%02d", d))
		writeSynthFile(t, filepath.Join(cur, fmt.Sprintf("mod_%02d.ts", d)), makeSmallTSFile(d))
		writeSynthFile(t, filepath.Join(cur, fmt.Sprintf("py_%02d.py", d)), makeSmallPyFile(d))
	}
	workloads = append(workloads, struct{ name, dir string }{"W3_deep_paths_50", w3})

	// W4: Large excluded dirs + scripts/data (models koala73__worldmonitor ~120MB bloat + many files)
	w4 := filepath.Join(base, "w4-worldmonitor-like")
	blob1M := bytes.Repeat([]byte("A"), 1<<20)
	for _, ex := range []string{"demos", "docs", "public", "vendor", "node_modules"} {
		for i := range 20 {
			p := filepath.Join(w4, ex, fmt.Sprintf("sub%d", i%4), fmt.Sprintf("asset_%d.bin", i))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, blob1M, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Also some .ts/.js files inside excluded dirs
		for i := range 50 {
			writeSynthFile(t, filepath.Join(w4, ex, fmt.Sprintf("ignored_%d.ts", i)), makeSmallTSFile(i))
		}
	}
	// Non-excluded scripts/data with JSON/CSV blobs (ignored by ext) + some TS scripts
	for i := range 40 {
		p := filepath.Join(w4, "scripts", "data", fmt.Sprintf("dataset_%d.json", i))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, blob1M, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 60 {
		writeSynthFile(t, filepath.Join(w4, "scripts", fmt.Sprintf("gen_%d.ts", i)), makeSmallTSFile(i))
	}
	for i := range 80 {
		writeSynthFile(t, filepath.Join(w4, "src", fmt.Sprintf("mod_%d.ts", i)), makeSmallTSFile(i))
	}
	writeSynthFile(t, filepath.Join(w4, "src", "mcp.ts"), makeLargeTSFile(40*1024, "mcp-tools"))
	workloads = append(workloads, struct{ name, dir string }{"W4_large_excluded_140MB", w4})

	// W5: Mixed Python + TypeScript (100 py + 100 ts)
	w5 := filepath.Join(base, "w5-mixed-py-ts")
	writeSynthFile(t, filepath.Join(w5, "py", "server.py"), `from mcp.server.fastmcp import FastMCP
from pathlib import Path
mcp = FastMCP("mixed")
@mcp.tool()
def read_doc(name: str) -> str:
    """Read a doc."""
    return Path("/srv/docs", name).read_text()
`)
	for i := range 100 {
		writeSynthFile(t, filepath.Join(w5, "py", fmt.Sprintf("mod_%d.py", i)), makeSmallPyFile(i))
		writeSynthFile(t, filepath.Join(w5, "ts", fmt.Sprintf("mod_%d.ts", i)), makeSmallTSFile(i))
	}
	writeSynthFile(t, filepath.Join(w5, "ts", "server.ts"), makeLargeTSFile(30*1024, "mcp-tools"))
	workloads = append(workloads, struct{ name, dir string }{"W5_mixed_100py_100ts", w5})

	return workloads
}

func TestREV59BaselineMeasurement(t *testing.T) {
	reps := 3
	if v := os.Getenv("REV59_REPS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			reps = n
		}
	}
	timeout := 60 * time.Second
	jobs := max(1, min(4, runtime.NumCPU()))

	verOut, err := exec.Command("opengrep", "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("opengrep --version: %v (%s)", err, verOut)
	}
	t.Logf("ENV: Go=%s OS=%s/%s CPUs=%d Jobs=%d Opengrep=%s Reps=%d Timeout=%s",
		runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), jobs, strings.TrimSpace(string(verOut)), reps, timeout)

	base := t.TempDir()
	workloads := buildWorkloads(t, base)

	// Also locate rules dir for direct child-RSS measurement
	rulesDir, err := filepath.Abs("../opengrep/rules")
	if err != nil {
		t.Fatal(err)
	}

	for _, wl := range workloads {
		var runs []stageMetrics
		for r := range reps {
			m := measureRepo(t, wl.dir, timeout, jobs)
			runs = append(runs, m)
			t.Logf("[%s rep=%d] total=%s snap=%s(files=%d bytes=%d skip=%d) og=%s(hits=%d errs=%d skip=%d) ext=%s rules=%s ser=%s(repB=%d) goAlloc=%dMB goHeapPeak=%dMB timedOut=%v stage=%s err=%q",
				wl.name, r+1,
				m.TotalDur.Round(time.Millisecond),
				m.SnapshotDur.Round(time.Millisecond), m.SnapshotFiles, m.SnapshotBytes, m.SnapshotSkip,
				m.OpengrepDur.Round(time.Millisecond), m.OpengrepHits, m.OpengrepErrs, m.OpengrepSkip,
				m.ExtractDur.Round(time.Millisecond),
				m.RulesDur.Round(time.Millisecond),
				m.SerializeDur.Round(time.Millisecond), m.ReportBytes,
				m.GoAllocBytes/(1<<20), m.GoHeapPeak/(1<<20),
				m.TimedOut, m.ActiveStage, m.Err)
		}

		// Measure child process peak RSS once on a fresh snapshot of this workload
		snap, err := ingest.CreateSnapshotWithOptions(context.Background(), wl.dir, ingest.Options{})
		if err != nil {
			t.Fatalf("%s snapshot for direct og: %v", wl.name, err)
		}
		ogDur, rssKiB, outB, ogTO, rc, ogErr := measureOpengrepDirect(t, snap.Dir(), rulesDir, timeout, jobs)
		_ = snap.Close()
		t.Logf("[%s child-rss] ogDur=%s childMaxRSS=%.1fMB stdout=%dB timedOut=%v rc=%d err=%v",
			wl.name, ogDur.Round(time.Millisecond), float64(rssKiB)/1024.0, outB, ogTO, rc, ogErr)

		// Compute median & worst total and stage durations
		totals := make([]time.Duration, len(runs))
		ogDurs := make([]time.Duration, len(runs))
		snapDurs := make([]time.Duration, len(runs))
		extDurs := make([]time.Duration, len(runs))
		for i, m := range runs {
			totals[i] = m.TotalDur
			ogDurs[i] = m.OpengrepDur
			snapDurs[i] = m.SnapshotDur
			extDurs[i] = m.ExtractDur
		}
		slices.Sort(totals)
		slices.Sort(ogDurs)
		slices.Sort(snapDurs)
		slices.Sort(extDurs)
		med := len(runs) / 2
		t.Logf("SUMMARY %-28s median_total=%-8s worst_total=%-8s | med_snap=%-6s med_og=%-8s med_ext=%-6s | childRSS=%.1fMB | tools=%d findings=%d complete=%v",
			wl.name,
			totals[med].Round(time.Millisecond), totals[len(totals)-1].Round(time.Millisecond),
			snapDurs[med].Round(time.Millisecond), ogDurs[med].Round(time.Millisecond), extDurs[med].Round(time.Millisecond),
			float64(rssKiB)/1024.0,
			runs[0].ToolsFound, runs[0].FindingsFound, runs[0].CoverageComp)
	}
}

// TestREV59RuleBreakdown isolates per-YAML-rule execution time on W2 (the 380KB/264KB/171KB TS workload)
// and on a single empty/tiny file (startup + rule parse/compile overhead).
func TestREV59RuleBreakdown(t *testing.T) {
	base := t.TempDir()
	w2 := filepath.Join(base, "w2")
	writeSynthFile(t, filepath.Join(w2, "src", "index.ts"), makeLargeTSFile(380*1024, "mcp-tools"))
	writeSynthFile(t, filepath.Join(w2, "src", "core", "ps-wrapper.ts"), makeLargeTSFile(264*1024, "service"))
	writeSynthFile(t, filepath.Join(w2, "src", "server.ts"), makeLargeTSFile(171*1024, "mcp-tools"))

	tiny := filepath.Join(base, "tiny")
	writeSynthFile(t, filepath.Join(tiny, "a.ts"), "export const x = 1;\n")
	writeSynthFile(t, filepath.Join(tiny, "a.py"), "x = 1\n")

	rulesDir, err := filepath.Abs("../opengrep/rules")
	if err != nil {
		t.Fatal(err)
	}

	// 1. All rules on tiny (measures rule loading/parsing/compilation overhead)
	durTiny, rssTiny, outTiny, toTiny, rcTiny, errTiny := measureOpengrepDirect(t, tiny, rulesDir, 60*time.Second, 4)
	t.Logf("ALL RULES on tiny (1 ts + 1 py): dur=%s rss=%.1fMB out=%dB to=%v rc=%d err=%v",
		durTiny.Round(time.Millisecond), float64(rssTiny)/1024.0, outTiny, toTiny, rcTiny, errTiny)

	// 2. Per-file rule breakdown on tiny AND on W2
	var ruleFiles []string
	err = filepath.WalkDir(rulesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".yaml") {
			ruleFiles = append(ruleFiles, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ruleFiles)

	type row struct {
		rel     string
		bytes   int64
		tinyDur time.Duration
		w2Dur   time.Duration
		w2RSS   int64
		w2TO    bool
		w2Hits  int
	}
	var rows []row
	for _, rf := range ruleFiles {
		rel, _ := filepath.Rel(rulesDir, rf)
		info, _ := os.Stat(rf)
		dTiny, _, _, _, _, _ := measureOpengrepDirect(t, tiny, rf, 30*time.Second, 4)
		dW2, rssW2, _, toW2, _, errW2 := measureOpengrepDirect(t, w2, rf, 30*time.Second, 4)
		if errW2 != nil && !toW2 {
			t.Logf("rule %s error: %v", rel, errW2)
		}
		rows = append(rows, row{rel: rel, bytes: info.Size(), tinyDur: dTiny, w2Dur: dW2, w2RSS: rssW2, w2TO: toW2})
	}
	slices.SortFunc(rows, func(a, b row) int {
		if a.w2Dur > b.w2Dur {
			return -1
		}
		if a.w2Dur < b.w2Dur {
			return 1
		}
		return 0
	})
	t.Logf("%-42s %9s %9s %9s %9s %s", "RULE", "BYTES", "TINY_DUR", "W2_DUR", "W2_RSS", "TO")
	for _, r := range rows {
		t.Logf("%-42s %9d %9s %9s %7.1fMB %v",
			r.rel, r.bytes,
			r.tinyDur.Round(time.Millisecond),
			r.w2Dur.Round(time.Millisecond),
			float64(r.w2RSS)/1024.0,
			r.w2TO)
	}
	// Also keep json import used
	var _ json.RawMessage
}

func TestREV59DeepDive(t *testing.T) {
	base := t.TempDir()
	w2 := filepath.Join(base, "w2")
	writeSynthFile(t, filepath.Join(w2, "index.ts"), makeLargeTSFile(380*1024, "mcp-tools"))
	writeSynthFile(t, filepath.Join(w2, "ps-wrapper.ts"), makeLargeTSFile(264*1024, "service"))
	writeSynthFile(t, filepath.Join(w2, "server.ts"), makeLargeTSFile(171*1024, "mcp-tools"))

	// Also test a 380KB Python file!
	pyBig := filepath.Join(base, "pybig")
	var pyB strings.Builder
	pyB.WriteString("from pathlib import Path\nimport httpx\nimport os\n\nBASE = Path('/srv/data').resolve()\n\n")
	for i := 0; pyB.Len() < 380*1024; i++ {
		fmt.Fprintf(&pyB, `async def handle_item_%d(item_id: str, url: str) -> str:
    safe = "".join(ch for ch in item_id if ch.isalnum())
    p = (BASE / f"{safe}.txt").resolve()
    if not p.is_relative_to(BASE):
        raise ValueError("denied")
    async with httpx.AsyncClient(base_url="https://api.example.com") as client:
        r = await client.get(f"/v1/items/{safe}")
        return p.read_text() + r.text

`, i)
	}
	writeSynthFile(t, filepath.Join(pyBig, "big.py"), pyB.String())

	// Also test a real-world-ish worldmonitor-scale repo: 800 TS/JS files (~4 MB source) + 50MB excluded
	wm := filepath.Join(base, "wm800")
	for i := range 800 {
		writeSynthFile(t, filepath.Join(wm, "src", fmt.Sprintf("mod%d", i/40), fmt.Sprintf("file_%d.ts", i)), makeSmallTSFile(i)+makeSmallTSFile(i+1000))
	}

	rulesDir, err := filepath.Abs("../opengrep/rules")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Check --time on sql_taint, cmd_taint, contract_exec_net, ssrf_redirect_taint on W2
	for _, rel := range []string{
		"typescript/sql_taint.yaml",
		"typescript/cmd_taint.yaml",
		"typescript/contract_exec_net.yaml",
		"typescript/ssrf_redirect_taint.yaml",
	} {
		rf := filepath.Join(rulesDir, rel)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, "opengrep", "scan", "--config", rf,
			"--json", "--time", "--disable-nosem", "--max-target-bytes", "1048576", "--timeout", "15", "-j", "4",
			"--project-root", w2, w2)
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		start := time.Now()
		runErr := cmd.Run()
		dur := time.Since(start)
		cancel()
		var parsed struct {
			Time struct {
				RulesParseTime float64 `json:"rules_parse_time"`
				MaxMemoryBytes int64   `json:"max_memory_bytes"`
				Targets        []struct {
					Path       string    `json:"path"`
					ParseTime  float64   `json:"parse_time"`
					MatchTimes []float64 `json:"match_times"`
					RunTime    float64   `json:"run_time"`
				} `json:"targets"`
			} `json:"time"`
		}
		_ = json.Unmarshal(stdout.Bytes(), &parsed)
		t.Logf("W2 %-38s dur=%-8s err=%v parseRule=%.3fs maxMem=%.1fMB", rel, dur.Round(time.Millisecond), runErr, parsed.Time.RulesParseTime, float64(parsed.Time.MaxMemoryBytes)/(1<<20))
		for _, tgt := range parsed.Time.Targets {
			t.Logf("   %-20s parse=%.3fs match=%v run=%.3fs", filepath.Base(tgt.Path), tgt.ParseTime, tgt.MatchTimes, tgt.RunTime)
		}
	}

	// 2. Check all rules on 380KB Python file
	durPy, rssPy, outPy, toPy, rcPy, errPy := measureOpengrepDirect(t, pyBig, rulesDir, 60*time.Second, 4)
	t.Logf("PY 380KB (all rules): dur=%s rss=%.1fMB out=%dB to=%v rc=%d err=%v",
		durPy.Round(time.Millisecond), float64(rssPy)/1024.0, outPy, toPy, rcPy, errPy)

	// 3. Check all rules on 800 TS files (worldmonitor-scale source)
	durWM, rssWM, outWM, toWM, rcWM, errWM := measureOpengrepDirect(t, wm, rulesDir, 60*time.Second, 4)
	t.Logf("WM 800 TS files (all rules): dur=%s rss=%.1fMB out=%dB to=%v rc=%d err=%v",
		durWM.Round(time.Millisecond), float64(rssWM)/1024.0, outWM, toWM, rcWM, errWM)

	// 4. Check all rules on testdata/corpus/*
	corpusRoot, _ := filepath.Abs("../../testdata/corpus")
	entries, err := os.ReadDir(corpusRoot)
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			m := measureRepo(t, filepath.Join(corpusRoot, e.Name()), 60*time.Second, 4)
			t.Logf("CORPUS %-28s total=%-8s snap=%-5s og=%-8s ext=%-5s files=%d hits=%d tools=%d err=%q",
				e.Name(), m.TotalDur.Round(time.Millisecond), m.SnapshotDur.Round(time.Millisecond),
				m.OpengrepDur.Round(time.Millisecond), m.ExtractDur.Round(time.Millisecond),
				m.SnapshotFiles, m.OpengrepHits, m.ToolsFound, m.Err)
		}
	}
}

func TestREV59Diagnose(t *testing.T) {
	base := t.TempDir()
	writeSynthFile(t, filepath.Join(base, "index.ts"), makeLargeTSFile(380*1024, "mcp-tools"))
	writeSynthFile(t, filepath.Join(base, "ps-wrapper.ts"), makeLargeTSFile(264*1024, "service"))
	writeSynthFile(t, filepath.Join(base, "server.ts"), makeLargeTSFile(171*1024, "mcp-tools"))

	rulesDir, err := filepath.Abs("../opengrep/rules")
	if err != nil {
		t.Fatal(err)
	}

	for _, rel := range []string{
		"typescript/fs_write_taint.yaml",
		"typescript/fs_delete_taint.yaml",
		"typescript/fs_read.yaml",
		"typescript/fs_weak_guard.yaml",
		"typescript/ssrf_taint.yaml",
	} {
		rf := filepath.Join(rulesDir, rel)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, "opengrep", "scan", "--config", rf,
			"--json", "--time", "--disable-nosem", "--max-target-bytes", "1048576", "--timeout", "15", "-j", "1",
			"--project-root", base, base)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		start := time.Now()
		runErr := cmd.Run()
		dur := time.Since(start)
		cancel()
		var parsed struct {
			Results []json.RawMessage `json:"results"`
			Errors  []json.RawMessage `json:"errors"`
			Time    json.RawMessage   `json:"time"`
		}
		_ = json.Unmarshal(stdout.Bytes(), &parsed)
		t.Logf("=== %s === dur=%s err=%v hits=%d errs=%d time=%s",
			rel, dur.Round(time.Millisecond), runErr, len(parsed.Results), len(parsed.Errors), string(parsed.Time))
		if len(parsed.Errors) > 0 {
			t.Logf("  errors: %s", string(parsed.Errors[0]))
		}
	}
}

