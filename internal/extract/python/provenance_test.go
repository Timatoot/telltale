package python

import (
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func provenanceSpan(t *testing.T, path, src, marker, snippet string) model.Location {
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

func provenanceHit(rule string, loc model.Location) opengrep.SinkMatch {
	return opengrep.SinkMatch{RuleID: rule, Span: loc}
}

func provenanceResult(t *testing.T, src string, hits []opengrep.SinkMatch) Result {
	t.Helper()
	snap, _ := snapshot(t, map[string]string{"server.py": src})
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("extraction errors: %+v %+v", r.ParseErrors, r.UnresolvedRegistrations)
	}
	return r
}

func provenanceMatch(t *testing.T, r Result, rule string, span model.Location, toolSuffix string) opengrep.SinkMatch {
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

func TestContractProvenanceOwnedTempScratch(t *testing.T) {
	const path = "server.py"
	src := server + `import os
import shutil
import tempfile
from pathlib import Path

@app.tool()
def positive_cleanup(text):
    workdir = tempfile.mkdtemp(prefix='demo-')
    child = os.path.join(workdir, 'input.tmp')
    try:
        open(child, 'w').write(text)
        os.remove(child)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

@app.tool()
def positive_pathlib(text):
    workdir = tempfile.mkdtemp()
    child = Path(workdir) / 'nested' / 'out.txt'
    try:
        open(child, 'w').write(text)
    finally:
        shutil.rmtree(workdir)

@app.tool()
def negative_no_finally(text):
    workdir = tempfile.mkdtemp()
    child = os.path.join(workdir, 'input.tmp')
    open(child, 'w').write(text)

@app.tool()
def negative_user_join(user_name, text):
    workdir = tempfile.mkdtemp()
    child = os.path.join(workdir, user_name)
    open(child, 'w').write(text)
    shutil.rmtree(workdir)

@app.tool()
def negative_dotdot(text):
    workdir = tempfile.mkdtemp()
    child = os.path.join(workdir, '..', 'escape.txt')
    open(child, 'w').write(text)
    shutil.rmtree(workdir)
`
	openPos := provenanceSpan(t, path, src, "def positive_cleanup", "open(child, 'w')")
	removePos := provenanceSpan(t, path, src, "def positive_cleanup", "os.remove(child)")
	rmtreePos := provenanceSpan(t, path, src, "def positive_cleanup", "shutil.rmtree(workdir, ignore_errors=True)")
	pathlibPos := provenanceSpan(t, path, src, "def positive_pathlib", "open(child, 'w')")
	noFinallyPos := provenanceSpan(t, path, src, "def negative_no_finally", "open(child, 'w')")
	userJoinPos := provenanceSpan(t, path, src, "def negative_user_join", "open(child, 'w')")
	dotdotPos := provenanceSpan(t, path, src, "def negative_dotdot", "open(child, 'w')")
	hits := []opengrep.SinkMatch{
		provenanceHit("fs-write", openPos),
		provenanceHit("fs-delete", removePos),
		provenanceHit("fs-delete", rmtreePos),
		provenanceHit("fs-write", pathlibPos),
		provenanceHit("fs-write", noFinallyPos),
		provenanceHit("fs-write", userJoinPos),
		provenanceHit("fs-write", dotdotPos),
	}
	r := provenanceResult(t, src, hits)
	for _, tc := range []struct {
		name, rule, tool     string
		span                 model.Location
		nonDestructive, safe bool
	}{
		{"positive_cleanup", "fs-write", "positive_cleanup", openPos, true, true},
		{"positive_cleanup_remove", "fs-delete", "positive_cleanup", removePos, true, true},
		{"positive_cleanup_rmtree", "fs-delete", "positive_cleanup", rmtreePos, true, true},
		{"positive_pathlib", "fs-write", "positive_pathlib", pathlibPos, true, true},
		{"negative_no_finally", "fs-write", "negative_no_finally", noFinallyPos, true, false},
		{"negative_user_join", "fs-write", "negative_user_join", userJoinPos, false, false},
		{"negative_dotdot", "fs-write", "negative_dotdot", dotdotPos, false, false},
	} {
		m := provenanceMatch(t, r, tc.rule, tc.span, tc.tool)
		if m.ContractNonDestructive != tc.nonDestructive || m.ContractReadOnlySafe != tc.safe {
			t.Errorf("%s: nonDestructive=%v readOnlySafe=%v, want %v/%v", tc.name, m.ContractNonDestructive, m.ContractReadOnlySafe, tc.nonDestructive, tc.safe)
		}
	}
}

func TestContractProvenanceExclusiveCreateAndAtomicRename(t *testing.T) {
	const path = "server.py"
	src := server + `import hashlib
import os

@app.tool()
def exclusive_cleanup(text):
    target = os.path.join('out', 'note.txt')
    try:
        with open(target, 'x', encoding='utf-8') as fh:
            fh.write(text)
    except Exception:
        os.remove(target)
        raise

@app.tool()
def nonexclusive_cleanup(text):
    target = os.path.join('out', 'note.txt')
    try:
        with open(target, 'w', encoding='utf-8') as fh:
            fh.write(text)
    except Exception:
        os.remove(target)
        raise

@app.tool()
def other_cleanup(text):
    target = os.path.join('out', 'note.txt')
    other = os.path.join('out', 'other.txt')
    try:
        open(target, 'x').write(text)
    except Exception:
        os.remove(other)
        raise

@app.tool()
def atomic_write(data):
    digest = hashlib.sha256(data).hexdigest()
    target = os.path.join('cache', digest)
    tmp = os.path.join('cache', 'tmp-atomic')
    with open(tmp, 'x') as fh:
        fh.write(data)
    os.replace(tmp, target)

@app.tool()
def atomic_write_nonexclusive(data):
    digest = hashlib.sha256(data).hexdigest()
    target = os.path.join('cache', digest)
    tmp = os.path.join('cache', 'tmp-atomic')
    with open(tmp, 'w') as fh:
        fh.write(data)
    os.replace(tmp, target)
`
	exclRemove := provenanceSpan(t, path, src, "def exclusive_cleanup", "os.remove(target)")
	nonExclRemove := provenanceSpan(t, path, src, "def nonexclusive_cleanup", "os.remove(target)")
	otherRemove := provenanceSpan(t, path, src, "def other_cleanup", "os.remove(other)")
	atomicRename := provenanceSpan(t, path, src, "def atomic_write(data)", "os.replace(tmp, target)")
	atomicBadRename := provenanceSpan(t, path, src, "def atomic_write_nonexclusive", "os.replace(tmp, target)")
	r := provenanceResult(t, src, []opengrep.SinkMatch{
		provenanceHit("fs-delete", exclRemove),
		provenanceHit("fs-delete", nonExclRemove),
		provenanceHit("fs-delete", otherRemove),
		provenanceHit("fs-overwrite", atomicRename),
		provenanceHit("fs-overwrite", atomicBadRename),
	})
	for _, tc := range []struct {
		name, rule  string
		span        model.Location
		tool        string
		destructive bool
	}{
		{"exclusive", "fs-delete", exclRemove, "exclusive_cleanup", false},
		{"nonexclusive", "fs-delete", nonExclRemove, "nonexclusive_cleanup", true},
		{"other", "fs-delete", otherRemove, "other_cleanup", true},
		{"atomic", "fs-overwrite", atomicRename, "atomic_write", false},
		{"atomic_nonexclusive", "fs-overwrite", atomicBadRename, "atomic_write_nonexclusive", true},
	} {
		m := provenanceMatch(t, r, tc.rule, tc.span, tc.tool)
		if m.ContractNonDestructive != !tc.destructive {
			t.Errorf("%s: nonDestructive=%v, want %v", tc.name, m.ContractNonDestructive, !tc.destructive)
		}
	}
	if m := provenanceMatch(t, r, "fs-overwrite", atomicRename, "atomic_write"); m.ContractReadOnlySafe {
		t.Errorf("persistent atomic write must not be marked read-only safe")
	}
}

func TestContractProvenanceIdempotentInit(t *testing.T) {
	const path = "server.py"
	src := server + `import os
from pathlib import Path

@app.tool(readOnlyHint=True)
def idempotent_dir():
    p = Path('store')
    p.mkdir(parents=True, exist_ok=True)
    p.chmod(0o700)
    return p

@app.tool(readOnlyHint=True)
def non_idempotent_dir():
    os.mkdir('store2')

@app.tool(readOnlyHint=True)
def path_mkdir_default():
    p = Path('store2b')
    p.mkdir()

@app.tool(readOnlyHint=True)
def standalone_chmod():
    p = Path('store3')
    p.chmod(0o700)

@app.tool(readOnlyHint=True)
def param_dir(path):
    os.makedirs(path, exist_ok=True)

@app.tool(readOnlyHint=True)
def mixed_mkdir_and_write(text):
    p = Path('store4')
    p.mkdir(exist_ok=True)
    (p / 'out.txt').write_text(text)
`
	mkdirPos := provenanceSpan(t, path, src, "def idempotent_dir", "p.mkdir(parents=True, exist_ok=True)")
	chmodPos := provenanceSpan(t, path, src, "def idempotent_dir", "p.chmod(0o700)")
	nonIdempotent := provenanceSpan(t, path, src, "def non_idempotent_dir", "os.mkdir('store2')")
	pathMkdirDefault := provenanceSpan(t, path, src, "def path_mkdir_default", "p.mkdir()")
	standalone := provenanceSpan(t, path, src, "def standalone_chmod", "p.chmod(0o700)")
	paramDir := provenanceSpan(t, path, src, "def param_dir", "os.makedirs(path, exist_ok=True)")
	mixedMkdir := provenanceSpan(t, path, src, "def mixed_mkdir_and_write", "p.mkdir(exist_ok=True)")
	mixedWrite := provenanceSpan(t, path, src, "def mixed_mkdir_and_write", "(p / 'out.txt').write_text(text)")
	r := provenanceResult(t, src, []opengrep.SinkMatch{
		provenanceHit("fs-write", mkdirPos),
		provenanceHit("fs-write", chmodPos),
		provenanceHit("fs-write", nonIdempotent),
		provenanceHit("fs-write", pathMkdirDefault),
		provenanceHit("fs-write", standalone),
		provenanceHit("fs-write", paramDir),
		provenanceHit("fs-write", mixedMkdir),
		provenanceHit("fs-overwrite", mixedWrite),
	})
	for _, tc := range []struct {
		name, rule string
		span       model.Location
		tool       string
		init, safe bool
	}{
		{"mkdir", "fs-write", mkdirPos, "idempotent_dir", true, true},
		{"chmod", "fs-write", chmodPos, "idempotent_dir", true, true},
		{"non_idempotent", "fs-write", nonIdempotent, "non_idempotent_dir", false, false},
		{"path_mkdir_default", "fs-write", pathMkdirDefault, "path_mkdir_default", false, false},
		{"standalone_chmod", "fs-write", standalone, "standalone_chmod", false, false},
		{"param_dir", "fs-write", paramDir, "param_dir", false, false},
		{"mixed_mkdir", "fs-write", mixedMkdir, "mixed_mkdir_and_write", true, true},
		{"mixed_write", "fs-overwrite", mixedWrite, "mixed_mkdir_and_write", false, false},
	} {
		m := provenanceMatch(t, r, tc.rule, tc.span, tc.tool)
		if m.ContractIdempotentInit != tc.init || m.ContractNonDestructive != tc.safe {
			t.Errorf("%s: init=%v nonDestructive=%v, want %v/%v", tc.name, m.ContractIdempotentInit, m.ContractNonDestructive, tc.init, tc.safe)
		}
	}
	findings := rules.Evaluate(r.Tools, r.Matches, false).Findings
	var readOnlySpans []model.Location
	for _, f := range findings {
		if f.ID == "CONTRACT-READONLY-WRITE" && f.ToolID == "py:server.py:mixed_mkdir_and_write" {
			readOnlySpans = append(readOnlySpans, *f.Location)
		}
	}
	if len(readOnlySpans) != 1 || readOnlySpans[0] != mixedWrite {
		t.Fatalf("mixed tool CONTRACT-READONLY-WRITE spans = %+v, want write_text %+v", readOnlySpans, mixedWrite)
	}
}

func TestContractProvenanceReadOnlySubprocess(t *testing.T) {
	const path = "server.py"
	src := server + `import asyncio
import os
import subprocess

def run_cli(args):
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, _ = proc.communicate()
    return out

def _run_query(script):
    return subprocess.run(['osascript', '-e', script], capture_output=True, text=True).stdout

@app.tool(readOnlyHint=True, destructiveHint=False)
def positive_version():
    return subprocess.run(['demo-cli', '--version'], capture_output=True).stdout

@app.tool(readOnlyHint=True, destructiveHint=False)
def positive_ffmpeg(path):
    return subprocess.run(['ffmpeg', '-i', path, '-f', 'null', '-'], capture_output=True).stderr

@app.tool(readOnlyHint=True, destructiveHint=False)
def positive_shared_list(query):
    return run_cli(['demo-cli', 'models', 'list', query])

@app.tool(readOnlyHint=True, destructiveHint=False)
def positive_shared_osascript():
    return _run_query('tell application "DemoApp" to get text of front document')

@app.tool(readOnlyHint=True, destructiveHint=False)
def positive_osascript_literal():
    return subprocess.run(['osascript', '-e', 'tell application "DemoApp" to get name of every document'], capture_output=True)

@app.tool(readOnlyHint=True, destructiveHint=False)
async def positive_async_version():
    await asyncio.create_subprocess_exec('demo-cli', '--version')

@app.tool(readOnlyHint=True, destructiveHint=False)
def negative_shell():
    return subprocess.run(['demo-cli', '--version'], shell=True)

@app.tool(readOnlyHint=True, destructiveHint=False)
def negative_rm(path):
    return subprocess.run(['rm', '-rf', path])

@app.tool(readOnlyHint=True, destructiveHint=False)
def negative_delete(id):
    return subprocess.run(['demo-cli', 'delete', id])

@app.tool(readOnlyHint=True, destructiveHint=False)
def negative_shared_delete(id):
    return run_cli(['demo-cli', 'models', 'delete', id])

@app.tool(readOnlyHint=True, destructiveHint=False)
def negative_splat(extra):
    return subprocess.run(['demo-cli', 'list', *extra])

@app.tool(readOnlyHint=True, destructiveHint=False)
def negative_shared_splat(extra):
    return run_cli(['demo-cli', 'list', *extra])

@app.tool(readOnlyHint=True, destructiveHint=False)
async def negative_async_splat(extra):
    await asyncio.create_subprocess_exec('demo-cli', 'list', *extra)

@app.tool(readOnlyHint=True, destructiveHint=False)
def negative_osascript_nonliteral(script):
    return subprocess.run(['osascript', '-e', script])

@app.tool(readOnlyHint=True, destructiveHint=False)
def negative_osascript_mutating():
    return subprocess.run(['osascript', '-e', 'do shell script "rm -rf /"'])

@app.tool(readOnlyHint=True, destructiveHint=False)
def negative_os_system():
    return os.system('demo-cli --version')
`
	helperPopen := provenanceSpan(t, path, src, "def run_cli", "subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)")
	helperOsa := provenanceSpan(t, path, src, "def _run_query", "subprocess.run(['osascript', '-e', script], capture_output=True, text=True)")
	posVersion := provenanceSpan(t, path, src, "def positive_version", "subprocess.run(['demo-cli', '--version'], capture_output=True)")
	posFFmpeg := provenanceSpan(t, path, src, "def positive_ffmpeg", "subprocess.run(['ffmpeg', '-i', path, '-f', 'null', '-'], capture_output=True)")
	posOsa := provenanceSpan(t, path, src, "def positive_osascript_literal", "subprocess.run(['osascript', '-e', 'tell application \"DemoApp\" to get name of every document'], capture_output=True)")
	posAsync := provenanceSpan(t, path, src, "def positive_async_version", "asyncio.create_subprocess_exec('demo-cli', '--version')")
	negShell := provenanceSpan(t, path, src, "def negative_shell", "subprocess.run(['demo-cli', '--version'], shell=True)")
	negRM := provenanceSpan(t, path, src, "def negative_rm", "subprocess.run(['rm', '-rf', path])")
	negDelete := provenanceSpan(t, path, src, "def negative_delete", "subprocess.run(['demo-cli', 'delete', id])")
	negSplat := provenanceSpan(t, path, src, "def negative_splat", "subprocess.run(['demo-cli', 'list', *extra])")
	negAsyncSplat := provenanceSpan(t, path, src, "def negative_async_splat", "asyncio.create_subprocess_exec('demo-cli', 'list', *extra)")
	negOsa := provenanceSpan(t, path, src, "def negative_osascript_nonliteral", "subprocess.run(['osascript', '-e', script])")
	negOsaMut := provenanceSpan(t, path, src, "def negative_osascript_mutating", `subprocess.run(['osascript', '-e', 'do shell script "rm -rf /"'])`)
	negOSSystem := provenanceSpan(t, path, src, "def negative_os_system", "os.system('demo-cli --version')")
	r := provenanceResult(t, src, []opengrep.SinkMatch{
		provenanceHit("exec", helperPopen),
		provenanceHit("exec", helperOsa),
		provenanceHit("exec", posVersion),
		provenanceHit("exec", posFFmpeg),
		provenanceHit("exec", posOsa),
		provenanceHit("exec", posAsync),
		provenanceHit("exec", negShell),
		provenanceHit("exec", negRM),
		provenanceHit("exec", negDelete),
		provenanceHit("exec", negSplat),
		provenanceHit("exec", negAsyncSplat),
		provenanceHit("exec", negOsa),
		provenanceHit("exec", negOsaMut),
		provenanceHit("exec", negOSSystem),
	})
	for _, tc := range []struct {
		name, spanTool string
		span           model.Location
		safe           bool
	}{
		{"positive_version", "positive_version", posVersion, true},
		{"positive_ffmpeg", "positive_ffmpeg", posFFmpeg, true},
		{"positive_osascript_literal", "positive_osascript_literal", posOsa, true},
		{"positive_async", "positive_async_version", posAsync, true},
		{"positive_shared_list", "positive_shared_list", helperPopen, true},
		{"positive_shared_osascript", "positive_shared_osascript", helperOsa, true},
		{"negative_shell", "negative_shell", negShell, false},
		{"negative_rm", "negative_rm", negRM, false},
		{"negative_delete", "negative_delete", negDelete, false},
		{"negative_shared_delete", "negative_shared_delete", helperPopen, false},
		{"negative_splat", "negative_splat", negSplat, false},
		{"negative_shared_splat", "negative_shared_splat", helperPopen, false},
		{"negative_async_splat", "negative_async_splat", negAsyncSplat, false},
		{"negative_osascript_nonliteral", "negative_osascript_nonliteral", negOsa, false},
		{"negative_osascript_mutating", "negative_osascript_mutating", negOsaMut, false},
		{"negative_os_system", "negative_os_system", negOSSystem, false},
	} {
		m := provenanceMatch(t, r, "exec", tc.span, tc.spanTool)
		if m.ContractReadOnlySafe != tc.safe || m.ContractNonDestructive != tc.safe {
			t.Errorf("%s: readOnlySafe=%v nonDestructive=%v, want %v", tc.name, m.ContractReadOnlySafe, m.ContractNonDestructive, tc.safe)
		}
	}
}

func TestContractProvenanceMultiTargetAndFinallyScope(t *testing.T) {
	const path = "server.py"
	src := server + `import os
import shutil
import tempfile

@app.tool()
def copy_out(text):
    workdir = tempfile.mkdtemp(prefix='demo-')
    child = os.path.join(workdir, 'input.tmp')
    try:
        open(child, 'w').write(text)
        shutil.copy(child, '/etc/out')
    finally:
        shutil.rmtree(workdir)

@app.tool()
def conditional_cleanup(text, cleanup):
    workdir = tempfile.mkdtemp(prefix='demo-')
    child = os.path.join(workdir, 'input.tmp')
    if cleanup:
        try:
            open(child, 'w').write(text)
        finally:
            shutil.rmtree(workdir)

@app.tool()
def write_outside_try(text):
    workdir = tempfile.mkdtemp(prefix='demo-')
    child = os.path.join(workdir, 'input.tmp')
    open(child, 'w').write(text)
    try:
        return child
    finally:
        shutil.rmtree(workdir)
`
	copyPos := provenanceSpan(t, path, src, "def copy_out", "shutil.copy(child, '/etc/out')")
	conditionalPos := provenanceSpan(t, path, src, "def conditional_cleanup", "open(child, 'w')")
	outsideTryPos := provenanceSpan(t, path, src, "def write_outside_try", "open(child, 'w')")
	r := provenanceResult(t, src, []opengrep.SinkMatch{
		provenanceHit("fs-write", copyPos),
		provenanceHit("fs-write", conditionalPos),
		provenanceHit("fs-write", outsideTryPos),
	})
	for _, tc := range []struct {
		name, tool           string
		span                 model.Location
		nonDestructive, safe bool
	}{
		{"copy_out", "copy_out", copyPos, false, false},
		{"conditional_cleanup", "conditional_cleanup", conditionalPos, true, false},
		{"write_outside_try", "write_outside_try", outsideTryPos, true, false},
	} {
		m := provenanceMatch(t, r, "fs-write", tc.span, tc.tool)
		if m.ContractNonDestructive != tc.nonDestructive || m.ContractReadOnlySafe != tc.safe {
			t.Errorf("%s: nonDestructive=%v readOnlySafe=%v, want %v/%v", tc.name, m.ContractNonDestructive, m.ContractReadOnlySafe, tc.nonDestructive, tc.safe)
		}
	}
}

func TestContractProvenanceNetworkGuard(t *testing.T) {
	const path = "server.py"
	src := server + `import os
from pathlib import Path
from urllib.parse import urlparse
import requests

WORKSPACE = Path(os.environ.get('WORKSPACE_DIR', '.'))

def load_asset(location: str):
    if location.startswith('http://') or location.startswith('https://'):
        return requests.get(location, timeout=5)
    return Path(location).read_bytes()

def load_urlparse(location: str):
    if urlparse(location).scheme in ('http', 'https'):
        return requests.get(location)
    return Path(location).read_bytes()

def load_urlparse_not_in(location: str):
    if urlparse(location).scheme not in ('http', 'https'):
        return requests.get(location)
    return Path(location).read_bytes()

def load_urlparse_extra_scheme(location: str):
    if urlparse(location).scheme in ('http', 'https', ''):
        return requests.get(location)
    return Path(location).read_bytes()

def load_unguarded(url):
    return requests.get(url)

@app.tool(openWorldHint=False)
def local_tool(name: str):
    local_path = WORKSPACE / Path(name).name
    return load_asset(str(local_path))

@app.tool(openWorldHint=False)
def urlparse_local_tool():
    return load_urlparse('local/file.txt')

@app.tool(openWorldHint=False)
def urlparse_not_in_tool():
    return load_urlparse_not_in('local/file.txt')

@app.tool(openWorldHint=False)
def urlparse_extra_scheme_tool():
    return load_urlparse_extra_scheme('local/file.txt')

@app.tool(openWorldHint=False)
def literal_local_tool():
    return load_asset('local/file.txt')

@app.tool(openWorldHint=False)
def raw_param_tool(url: str):
    return load_asset(url)

@app.tool(openWorldHint=False)
def literal_https_tool():
    return load_asset('https://example.com/a')

@app.tool(openWorldHint=False)
def unguarded_tool(url: str):
    return load_unguarded(url)
`
	guarded := provenanceSpan(t, path, src, "def load_asset", "requests.get(location, timeout=5)")
	urlparseGuarded := provenanceSpan(t, path, src, "def load_urlparse", "requests.get(location)")
	urlparseNotIn := provenanceSpan(t, path, src, "def load_urlparse_not_in", "requests.get(location)")
	urlparseExtra := provenanceSpan(t, path, src, "def load_urlparse_extra_scheme", "requests.get(location)")
	unguarded := provenanceSpan(t, path, src, "def load_unguarded", "requests.get(url)")
	r := provenanceResult(t, src, []opengrep.SinkMatch{
		provenanceHit("network", guarded),
		provenanceHit("network", urlparseGuarded),
		provenanceHit("network", urlparseNotIn),
		provenanceHit("network", urlparseExtra),
		provenanceHit("network", unguarded),
	})
	for _, tc := range []struct {
		name, tool string
		span       model.Location
		want       bool
	}{
		{"local", "local_tool", guarded, true},
		{"urlparse_local", "urlparse_local_tool", urlparseGuarded, true},
		{"urlparse_not_in", "urlparse_not_in_tool", urlparseNotIn, false},
		{"urlparse_extra_scheme", "urlparse_extra_scheme_tool", urlparseExtra, false},
		{"literal_local", "literal_local_tool", guarded, true},
		{"raw_param", "raw_param_tool", guarded, false},
		{"literal_https", "literal_https_tool", guarded, false},
		{"unguarded", "unguarded_tool", unguarded, false},
	} {
		m := provenanceMatch(t, r, "network", tc.span, tc.tool)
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
	if got["py:server.py:local_tool"] || got["py:server.py:urlparse_local_tool"] || got["py:server.py:literal_local_tool"] {
		t.Errorf("unexpected unreachable open-world findings: %+v", got)
	}
	if !got["py:server.py:urlparse_not_in_tool"] || !got["py:server.py:urlparse_extra_scheme_tool"] {
		t.Errorf("missing unreachable-guard findings: %+v", got)
	}
	if !got["py:server.py:raw_param_tool"] || !got["py:server.py:literal_https_tool"] || !got["py:server.py:unguarded_tool"] {
		t.Errorf("missing true open-world findings: %+v", got)
	}
}
