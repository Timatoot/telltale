package typescript_test

import (
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func tsProvenanceSpan(t *testing.T, path, src, marker, snippet string) model.Location {
	t.Helper()
	start := 0
	if marker != "" {
		i := strings.Index(src, marker)
		if i < 0 {
			t.Fatalf("missing marker %q", marker)
		}
		start = i + len(marker)
	}
	idx := strings.Index(src[start:], snippet)
	if idx < 0 {
		t.Fatalf("missing snippet %q after %q", snippet, marker)
	}
	idx += start
	lineOf := func(offset int) (line, col int) {
		before := src[:offset]
		line = 1 + strings.Count(before, "\n")
		last := strings.LastIndex(before, "\n")
		col = offset - last
		return line, col
	}
	sl, sc := lineOf(idx)
	el, ec := lineOf(idx + len(snippet))
	return model.Location{Path: path, StartLine: sl, StartColumn: sc, EndLine: el, EndColumn: ec}
}

func tsProvenanceHit(rule string, loc model.Location) opengrep.SinkMatch {
	return opengrep.SinkMatch{RuleID: rule, Span: loc}
}

func tsProvenanceMatch(t *testing.T, r extract.Result, rule string, span model.Location, toolSuffix string) opengrep.SinkMatch {
	t.Helper()
	var found []opengrep.SinkMatch
	for _, m := range r.Matches {
		if m.RuleID != rule || m.Span != span {
			continue
		}
		if toolSuffix != "" && !strings.HasSuffix(m.ToolID, ":"+toolSuffix) {
			continue
		}
		found = append(found, m)
	}
	if len(found) != 1 {
		t.Fatalf("matches for %s at %+v tool %q = %+v (all %+v)", rule, span, toolSuffix, found, r.Matches)
	}
	return found[0]
}

func TestContractProvenanceOwnedTempTS(t *testing.T) {
	const path = "server.ts"
	src := setup + `import { promises as fs } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
s.tool('positive_cleanup', {text:z.string()}, async ({text}) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'demo-'));
  try {
    const scratch = path.join(dir, 'out.txt');
    await fs.writeFile(scratch, text);
    return scratch;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
s.tool('negative_rename_out', {text:z.string()}, async ({text}) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'demo-'));
  try {
    const scratch = path.join(dir, 'out.txt');
    await fs.rename(scratch, '/etc/out');
    return scratch;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
s.tool('conditional_cleanup', {text:z.string(), cleanup:z.boolean()}, async ({text, cleanup}) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'demo-'));
  const scratch = path.join(dir, 'out.txt');
  if (cleanup) {
    try {
      await fs.writeFile(scratch, text);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
});
s.tool('write_outside_try', {text:z.string()}, async ({text}) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'demo-'));
  const scratch = path.join(dir, 'out.txt');
  await fs.writeFile(scratch, text);
  try {
    return scratch;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
s.tool('positive_resolve', {text:z.string()}, async ({text}) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'demo-'));
  try {
    const scratch = path.resolve(dir, 'nested', 'out.txt');
    await fs.writeFile(scratch, text);
    return scratch;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
s.tool('negative_no_finally', {text:z.string()}, async ({text}) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'demo-'));
  const scratch = path.join(dir, 'out.txt');
  await fs.writeFile(scratch, text);
  return scratch;
});
s.tool('negative_param_join', {text:z.string(), name:z.string()}, async ({text, name}) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'demo-'));
  const scratch = path.join(dir, name);
  await fs.writeFile(scratch, text);
  return scratch;
});
s.tool('negative_dotdot', {text:z.string()}, async ({text}) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'demo-'));
  const scratch = path.join(dir, '..', 'escape.txt');
  await fs.writeFile(scratch, text);
  return scratch;
});
`
	posCleanup := tsProvenanceSpan(t, path, src, "s.tool('positive_cleanup'", "fs.writeFile(scratch, text)")
	posCleanupRm := tsProvenanceSpan(t, path, src, "s.tool('positive_cleanup'", "rm(dir, { recursive: true, force: true })")
	posResolve := tsProvenanceSpan(t, path, src, "s.tool('positive_resolve'", "fs.writeFile(scratch, text)")
	renameOut := tsProvenanceSpan(t, path, src, "s.tool('negative_rename_out'", "fs.rename(scratch, '/etc/out')")
	noFinally := tsProvenanceSpan(t, path, src, "s.tool('negative_no_finally'", "fs.writeFile(scratch, text)")
	paramJoin := tsProvenanceSpan(t, path, src, "s.tool('negative_param_join'", "fs.writeFile(scratch, text)")
	dotdot := tsProvenanceSpan(t, path, src, "s.tool('negative_dotdot'", "fs.writeFile(scratch, text)")
	conditional := tsProvenanceSpan(t, path, src, "s.tool('conditional_cleanup'", "fs.writeFile(scratch, text)")
	outsideTry := tsProvenanceSpan(t, path, src, "s.tool('write_outside_try'", "fs.writeFile(scratch, text)")
	r := scan(t, map[string]string{path: src},
		tsProvenanceHit("fs-overwrite", posCleanup),
		tsProvenanceHit("fs-delete", posCleanupRm),
		tsProvenanceHit("fs-overwrite", posResolve),
		tsProvenanceHit("fs-overwrite", renameOut),
		tsProvenanceHit("fs-overwrite", noFinally),
		tsProvenanceHit("fs-overwrite", paramJoin),
		tsProvenanceHit("fs-overwrite", dotdot),
		tsProvenanceHit("fs-overwrite", conditional),
		tsProvenanceHit("fs-overwrite", outsideTry),
	)
	for _, tc := range []struct {
		name, rule, tool     string
		span                 model.Location
		nonDestructive, safe bool
	}{
		{"positive_cleanup", "fs-overwrite", "positive_cleanup", posCleanup, true, true},
		{"positive_cleanup_rm", "fs-delete", "positive_cleanup", posCleanupRm, true, true},
		{"positive_resolve", "fs-overwrite", "positive_resolve", posResolve, true, true},
		{"negative_rename_out", "fs-overwrite", "negative_rename_out", renameOut, false, false},
		{"negative_no_finally", "fs-overwrite", "negative_no_finally", noFinally, true, false},
		{"negative_param_join", "fs-overwrite", "negative_param_join", paramJoin, false, false},
		{"negative_dotdot", "fs-overwrite", "negative_dotdot", dotdot, false, false},
		{"conditional_cleanup", "fs-overwrite", "conditional_cleanup", conditional, true, false},
		{"write_outside_try", "fs-overwrite", "write_outside_try", outsideTry, true, false},
	} {
		m := tsProvenanceMatch(t, r, tc.rule, tc.span, tc.tool)
		if m.ContractNonDestructive != tc.nonDestructive || m.ContractReadOnlySafe != tc.safe {
			t.Errorf("%s: nonDestructive=%v readOnlySafe=%v, want %v/%v", tc.name, m.ContractNonDestructive, m.ContractReadOnlySafe, tc.nonDestructive, tc.safe)
		}
	}
}

func TestContractProvenanceExclusiveCreateAndAtomicRenameTS(t *testing.T) {
	const path = "server.ts"
	src := setup + `import { promises as fs } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
const cacheDir = path.join(process.cwd(), '.cache', 'blobs');
s.tool('exclusive_cleanup', {text:z.string()}, async ({text}) => {
  const target = path.join('out', 'note.txt');
  const handle = await fs.open(target, 'wx');
  try {
    await handle.writeFile(text);
    await handle.close();
  } catch (err) {
    await handle.close().catch(() => undefined);
    await fs.rm(target, { force: true });
    throw err;
  }
});
s.tool('nonexclusive_cleanup', {text:z.string()}, async ({text}) => {
  const target = path.join('out', 'note.txt');
  const handle = await fs.open(target, 'w');
  try {
    await handle.writeFile(text);
  } catch (err) {
    await fs.rm(target, { force: true });
    throw err;
  }
});
s.tool('other_cleanup', {text:z.string()}, async ({text}) => {
  const target = path.join('out', 'note.txt');
  const other = path.join('out', 'other.txt');
  await fs.writeFile(target, text, { flag: 'wx' });
  try {
    return target;
  } catch (err) {
    await fs.rm(other, { force: true });
    throw err;
  }
});
s.tool('atomic_write', {key:z.string()}, async ({key}) => {
  const data = Buffer.from(key);
  const digest = crypto.createHash('sha256').update(data).digest('hex');
  const target = path.join(cacheDir, digest);
  const tmp = target + '.' + process.pid + '.tmp';
  try {
    await fs.writeFile(tmp, data, { flag: 'wx' });
    try { await fs.rename(tmp, target); } catch { await fs.rm(tmp, { force: true }); }
  } catch (err) {
    await fs.rm(tmp, { force: true });
    throw err;
  }
});
s.tool('atomic_nonexclusive', {key:z.string()}, async ({key}) => {
  const data = Buffer.from(key);
  const digest = crypto.createHash('sha256').update(data).digest('hex');
  const target = path.join(cacheDir, digest);
  const tmp = target + '.' + process.pid + '.tmp';
  await fs.writeFile(tmp, data);
  await fs.rename(tmp, target);
  return digest;
});
`
	exclRemove := tsProvenanceSpan(t, path, src, "s.tool('exclusive_cleanup'", "fs.rm(target, { force: true })")
	nonExclRemove := tsProvenanceSpan(t, path, src, "s.tool('nonexclusive_cleanup'", "fs.rm(target, { force: true })")
	otherRemove := tsProvenanceSpan(t, path, src, "s.tool('other_cleanup'", "fs.rm(other, { force: true })")
	atomicRename := tsProvenanceSpan(t, path, src, "s.tool('atomic_write'", "fs.rename(tmp, target)")
	atomicInnerRemove := tsProvenanceSpan(t, path, src, "try { await fs.rename", "fs.rm(tmp, { force: true })")
	atomicOuterRemove := tsProvenanceSpan(t, path, src, "await fs.rename(tmp, target); } catch { await fs.rm(tmp, { force: true }); }", "fs.rm(tmp, { force: true })")
	atomicBadRename := tsProvenanceSpan(t, path, src, "s.tool('atomic_nonexclusive'", "fs.rename(tmp, target)")
	r := scan(t, map[string]string{path: src},
		tsProvenanceHit("fs-delete", exclRemove),
		tsProvenanceHit("fs-delete", nonExclRemove),
		tsProvenanceHit("fs-delete", otherRemove),
		tsProvenanceHit("fs-overwrite", atomicRename),
		tsProvenanceHit("fs-delete", atomicInnerRemove),
		tsProvenanceHit("fs-delete", atomicOuterRemove),
		tsProvenanceHit("fs-overwrite", atomicBadRename),
	)
	for _, tc := range []struct {
		name, rule, tool string
		span             model.Location
		nonDestructive   bool
	}{
		{"exclusive", "fs-delete", "exclusive_cleanup", exclRemove, true},
		{"nonexclusive", "fs-delete", "nonexclusive_cleanup", nonExclRemove, false},
		{"other", "fs-delete", "other_cleanup", otherRemove, false},
		{"atomic_rename", "fs-overwrite", "atomic_write", atomicRename, true},
		{"atomic_inner_remove", "fs-delete", "atomic_write", atomicInnerRemove, true},
		{"atomic_outer_remove", "fs-delete", "atomic_write", atomicOuterRemove, true},
		{"atomic_nonexclusive", "fs-overwrite", "atomic_nonexclusive", atomicBadRename, false},
	} {
		m := tsProvenanceMatch(t, r, tc.rule, tc.span, tc.tool)
		if m.ContractNonDestructive != tc.nonDestructive {
			t.Errorf("%s: nonDestructive=%v, want %v", tc.name, m.ContractNonDestructive, tc.nonDestructive)
		}
		if tc.name == "atomic_rename" && m.ContractReadOnlySafe {
			t.Errorf("persistent atomic rename must not be marked read-only safe")
		}
	}
}

func TestContractProvenanceIdempotentInitTS(t *testing.T) {
	const path = "server.ts"
	src := setup + `import { promises as fs } from 'node:fs';
import path from 'node:path';
s.tool('idempotent_dir', {}, {readOnlyHint:true}, async () => {
  const dir = path.resolve('store');
  await fs.mkdir(dir, { recursive: true });
  await fs.chmod(dir, 0o700);
  return dir;
});
s.tool('mkdir_default', {}, {readOnlyHint:true}, async () => {
  await fs.mkdir('store2');
});
s.tool('standalone_chmod', {}, {readOnlyHint:true}, async () => {
  const dir = path.resolve('store3');
  await fs.chmod(dir, 0o700);
});
s.tool('param_dir', {dir:z.string()}, {readOnlyHint:true}, async ({dir}) => {
  await fs.mkdir(dir, { recursive: true });
});
s.tool('mixed', {text:z.string()}, {readOnlyHint:true}, async ({text}) => {
  const dir = path.resolve('store4');
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(path.join(dir, 'out.txt'), text);
});
`
	mkdirPos := tsProvenanceSpan(t, path, src, "s.tool('idempotent_dir'", "fs.mkdir(dir, { recursive: true })")
	chmodPos := tsProvenanceSpan(t, path, src, "s.tool('idempotent_dir'", "fs.chmod(dir, 0o700)")
	defaultPos := tsProvenanceSpan(t, path, src, "s.tool('mkdir_default'", "fs.mkdir('store2')")
	standalonePos := tsProvenanceSpan(t, path, src, "s.tool('standalone_chmod'", "fs.chmod(dir, 0o700)")
	paramPos := tsProvenanceSpan(t, path, src, "s.tool('param_dir'", "fs.mkdir(dir, { recursive: true })")
	mixedMkdir := tsProvenanceSpan(t, path, src, "s.tool('mixed'", "fs.mkdir(dir, { recursive: true })")
	mixedWrite := tsProvenanceSpan(t, path, src, "s.tool('mixed'", "fs.writeFile(path.join(dir, 'out.txt'), text)")
	r := scan(t, map[string]string{path: src},
		tsProvenanceHit("fs-write", mkdirPos),
		tsProvenanceHit("fs-write", chmodPos),
		tsProvenanceHit("fs-write", defaultPos),
		tsProvenanceHit("fs-write", standalonePos),
		tsProvenanceHit("fs-write", paramPos),
		tsProvenanceHit("fs-write", mixedMkdir),
		tsProvenanceHit("fs-overwrite", mixedWrite),
	)
	for _, tc := range []struct {
		name, rule, tool string
		span             model.Location
		init, safe       bool
	}{
		{"mkdir", "fs-write", "idempotent_dir", mkdirPos, true, true},
		{"chmod", "fs-write", "idempotent_dir", chmodPos, true, true},
		{"mkdir_default", "fs-write", "mkdir_default", defaultPos, false, false},
		{"standalone_chmod", "fs-write", "standalone_chmod", standalonePos, false, false},
		{"param_dir", "fs-write", "param_dir", paramPos, false, false},
		{"mixed_mkdir", "fs-write", "mixed", mixedMkdir, true, true},
		{"mixed_write", "fs-overwrite", "mixed", mixedWrite, false, false},
	} {
		m := tsProvenanceMatch(t, r, tc.rule, tc.span, tc.tool)
		if m.ContractIdempotentInit != tc.init || m.ContractNonDestructive != tc.safe {
			t.Errorf("%s: init=%v nonDestructive=%v, want %v/%v", tc.name, m.ContractIdempotentInit, m.ContractNonDestructive, tc.init, tc.safe)
		}
	}
	findings := rules.Evaluate(r.Tools, r.Matches, false).Findings
	var readOnlySpans []model.Location
	for _, f := range findings {
		if f.ID == "CONTRACT-READONLY-WRITE" && f.ToolID == "ts:server.ts:mixed" {
			readOnlySpans = append(readOnlySpans, *f.Location)
		}
	}
	if len(readOnlySpans) != 1 || readOnlySpans[0] != mixedWrite {
		t.Fatalf("mixed tool CONTRACT-READONLY-WRITE spans = %+v, want %+v", readOnlySpans, mixedWrite)
	}
}

func TestContractProvenanceReadOnlySubprocessTS(t *testing.T) {
	const path = "server.ts"
	src := setup + `import { spawn, spawnSync, execFile, execFileSync, execSync } from 'node:child_process';
function runCli(args: string[]) { return spawn(args[0], args.slice(1)); }
s.tool('positive_version', {}, {readOnlyHint:true, destructiveHint:false}, () => spawnSync('demo-cli', ['--version']));
s.tool('positive_ffmpeg', {path:z.string()}, {readOnlyHint:true, destructiveHint:false}, ({path}) => spawn('ffmpeg', ['-i', path, '-f', 'null', '-']));
s.tool('positive_list', {query:z.string()}, {readOnlyHint:true, destructiveHint:false}, ({query}) => execFile('demo-cli', ['models', 'list', query]));
s.tool('positive_osascript', {}, {readOnlyHint:true, destructiveHint:false}, () => execFileSync('osascript', ['-e', 'tell application "DemoApp" to get text of front document']));
s.tool('positive_helper_list', {query:z.string()}, {readOnlyHint:true, destructiveHint:false}, ({query}) => runCli(['demo-cli', 'models', 'list', query]));
s.tool('negative_helper_delete', {id:z.string()}, {readOnlyHint:true, destructiveHint:false}, ({id}) => runCli(['demo-cli', 'models', 'delete', id]));
s.tool('negative_shell', {}, {readOnlyHint:true, destructiveHint:false}, () => spawn('demo-cli', ['--version'], { shell: true }));
s.tool('negative_rm', {path:z.string()}, {readOnlyHint:true, destructiveHint:false}, ({path}) => spawn('rm', ['-rf', path]));
s.tool('negative_delete', {id:z.string()}, {readOnlyHint:true, destructiveHint:false}, ({id}) => execFile('demo-cli', ['delete', id]));
s.tool('negative_dynamic_args', {args:z.array(z.string())}, {readOnlyHint:true, destructiveHint:false}, ({args}) => execFile('ffprobe', args));
s.tool('negative_splat', {extra:z.array(z.string())}, {readOnlyHint:true, destructiveHint:false}, ({extra}) => execFile('demo-cli', ['list', ...extra]));
s.tool('negative_helper_splat', {extra:z.array(z.string())}, {readOnlyHint:true, destructiveHint:false}, ({extra}) => runCli(['demo-cli', 'list', ...extra]));
s.tool('negative_ffmpeg', {path:z.string()}, {readOnlyHint:true, destructiveHint:false}, ({path}) => spawn('ffmpeg', ['-i', path, 'out.mp4']));
s.tool('negative_osascript_nonliteral', {script:z.string()}, {readOnlyHint:true, destructiveHint:false}, ({script}) => execFile('osascript', ['-e', script]));
s.tool('negative_osascript_mutating', {}, {readOnlyHint:true, destructiveHint:false}, () => execFile('osascript', ['-e', 'do shell script "rm -rf /"']));
s.tool('negative_exec_sync', {}, {readOnlyHint:true, destructiveHint:false}, () => execSync('demo-cli --version'));
`
	helperSpawn := tsProvenanceSpan(t, path, src, "function runCli", "spawn(args[0], args.slice(1))")
	posVersion := tsProvenanceSpan(t, path, src, "s.tool('positive_version'", "spawnSync('demo-cli', ['--version'])")
	posFFmpeg := tsProvenanceSpan(t, path, src, "s.tool('positive_ffmpeg'", "spawn('ffmpeg', ['-i', path, '-f', 'null', '-'])")
	posList := tsProvenanceSpan(t, path, src, "s.tool('positive_list'", "execFile('demo-cli', ['models', 'list', query])")
	posOsa := tsProvenanceSpan(t, path, src, "s.tool('positive_osascript'", "execFileSync('osascript', ['-e', 'tell application \"DemoApp\" to get text of front document'])")
	negShell := tsProvenanceSpan(t, path, src, "s.tool('negative_shell'", "spawn('demo-cli', ['--version'], { shell: true })")
	negRM := tsProvenanceSpan(t, path, src, "s.tool('negative_rm'", "spawn('rm', ['-rf', path])")
	negDelete := tsProvenanceSpan(t, path, src, "s.tool('negative_delete'", "execFile('demo-cli', ['delete', id])")
	negDynamicArgs := tsProvenanceSpan(t, path, src, "s.tool('negative_dynamic_args'", "execFile('ffprobe', args)")
	negSplat := tsProvenanceSpan(t, path, src, "s.tool('negative_splat'", "execFile('demo-cli', ['list', ...extra])")
	negFFmpeg := tsProvenanceSpan(t, path, src, "s.tool('negative_ffmpeg'", "spawn('ffmpeg', ['-i', path, 'out.mp4'])")
	negOsa := tsProvenanceSpan(t, path, src, "s.tool('negative_osascript_nonliteral'", "execFile('osascript', ['-e', script])")
	negOsaMut := tsProvenanceSpan(t, path, src, "s.tool('negative_osascript_mutating'", "execFile('osascript', ['-e', 'do shell script \"rm -rf /\"'])")
	negExecSync := tsProvenanceSpan(t, path, src, "s.tool('negative_exec_sync'", "execSync('demo-cli --version')")
	r := scan(t, map[string]string{path: src},
		tsProvenanceHit("exec", helperSpawn),
		tsProvenanceHit("exec", posVersion),
		tsProvenanceHit("exec", posFFmpeg),
		tsProvenanceHit("exec", posList),
		tsProvenanceHit("exec", posOsa),
		tsProvenanceHit("exec", negShell),
		tsProvenanceHit("exec", negRM),
		tsProvenanceHit("exec", negDelete),
		tsProvenanceHit("exec", negDynamicArgs),
		tsProvenanceHit("exec", negSplat),
		tsProvenanceHit("exec", negFFmpeg),
		tsProvenanceHit("exec", negOsa),
		tsProvenanceHit("exec", negOsaMut),
		tsProvenanceHit("exec", negExecSync),
	)
	for _, tc := range []struct {
		name, tool string
		span       model.Location
		safe       bool
	}{
		{"positive_version", "positive_version", posVersion, true},
		{"positive_ffmpeg", "positive_ffmpeg", posFFmpeg, true},
		{"positive_list", "positive_list", posList, true},
		{"positive_osascript", "positive_osascript", posOsa, true},
		{"positive_helper_list", "positive_helper_list", helperSpawn, true},
		{"negative_helper_delete", "negative_helper_delete", helperSpawn, false},
		{"negative_shell", "negative_shell", negShell, false},
		{"negative_rm", "negative_rm", negRM, false},
		{"negative_delete", "negative_delete", negDelete, false},
		{"negative_dynamic_args", "negative_dynamic_args", negDynamicArgs, false},
		{"negative_splat", "negative_splat", negSplat, false},
		{"negative_helper_splat", "negative_helper_splat", helperSpawn, false},
		{"negative_ffmpeg", "negative_ffmpeg", negFFmpeg, false},
		{"negative_osascript_nonliteral", "negative_osascript_nonliteral", negOsa, false},
		{"negative_osascript_mutating", "negative_osascript_mutating", negOsaMut, false},
		{"negative_exec_sync", "negative_exec_sync", negExecSync, false},
	} {
		m := tsProvenanceMatch(t, r, "exec", tc.span, tc.tool)
		if m.ContractReadOnlySafe != tc.safe || m.ContractNonDestructive != tc.safe {
			t.Errorf("%s: readOnlySafe=%v nonDestructive=%v, want %v", tc.name, m.ContractReadOnlySafe, m.ContractNonDestructive, tc.safe)
		}
	}
}

func TestContractProvenanceNetworkGuardTS(t *testing.T) {
	const path = "server.ts"
	src := setup + `import path from 'node:path';
function loadAsset(location: string) {
  if (location.startsWith('http://') || location.startsWith('https://')) {
    return fetch(location);
  }
  return location;
}
function loadUnguarded(url: string) {
  return fetch(url);
}
s.tool('local_static', {}, {openWorldHint:false}, () => loadAsset('local/file.txt'));
s.tool('local_join', {}, {openWorldHint:false}, () => loadAsset(path.join(process.cwd(), 'data', 'file.txt')));
s.tool('raw_param', {url:z.string()}, {openWorldHint:false}, ({url}) => loadAsset(url));
s.tool('literal_https', {}, {openWorldHint:false}, () => loadAsset('https://example.com/a'));
s.tool('unguarded', {url:z.string()}, {openWorldHint:false}, ({url}) => loadUnguarded(url));
`
	guarded := tsProvenanceSpan(t, path, src, "function loadAsset", "fetch(location)")
	unguarded := tsProvenanceSpan(t, path, src, "function loadUnguarded", "fetch(url)")
	r := scan(t, map[string]string{path: src},
		tsProvenanceHit("network", guarded),
		tsProvenanceHit("network", unguarded),
	)
	for _, tc := range []struct {
		name, tool string
		span       model.Location
		want       bool
	}{
		{"local_static", "local_static", guarded, true},
		{"local_join", "local_join", guarded, true},
		{"raw_param", "raw_param", guarded, false},
		{"literal_https", "literal_https", guarded, false},
		{"unguarded", "unguarded", unguarded, false},
	} {
		m := tsProvenanceMatch(t, r, "network", tc.span, tc.tool)
		if m.ContractUnreachableNetwork != tc.want {
			t.Errorf("%s: unreachableNetwork=%v, want %v", tc.name, m.ContractUnreachableNetwork, tc.want)
		}
	}
	findings := rules.Evaluate(r.Tools, r.Matches, false).Findings
	got := map[string]bool{}
	for _, f := range findings {
		if f.ID == "CONTRACT-OPENWORLD-NETWORK" {
			got[f.ToolID] = true
		}
	}
	if got["ts:server.ts:local_static"] || got["ts:server.ts:local_join"] {
		t.Errorf("unexpected unreachable open-world findings: %+v", got)
	}
	if !got["ts:server.ts:raw_param"] || !got["ts:server.ts:literal_https"] || !got["ts:server.ts:unguarded"] {
		t.Errorf("missing true open-world findings: %+v", got)
	}
}
