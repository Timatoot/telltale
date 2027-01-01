package opengrep

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
)

// Each scan must use the embedded rules, the private stage and exactly the
// same argument vector. Keep the fake on an isolated PATH.
func fake(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
if [ "$1" = "--version" ]; then
    [ "$#" = 1 ]
    echo "${VERSION:-2.0.0}"
    exit 0
fi
[ "$1" = scan ]
[ "$2" = --config ]
[ "$3" = "$PWD/rules" ]
[ -f "$3/python/fs_read.yaml" ]
[ -f "$3/typescript/fs_read.yaml" ]
for f in fs_read contract_exec_net contract_fs_write cmd_taint fs_write_taint fs_delete_taint ssrf_taint sql_taint; do
    [ ! -e "$3/python/$f.py" ]
    [ ! -e "$3/typescript/$f.ts" ]
done
[ ! -e "$3/typescript/v3_taint.js" ]
[ "${PWD%/*}" = "$RUN_DIR" ]
[ "$4 $5 $6 $7 $8 $9 ${10}" = "--json --quiet --disable-nosem --max-target-bytes 1048576 --timeout 15" ]
[ "${11}" = "--taint-intrafile" ]
[ "${12}" = "-j" ]
[ "${14}" = "--project-root" ]
target=${15}
if [ "$target" != "$PWD/fixture" ] && [ "$target" != "$PWD/interfile" ]; then
    for f in fs_read contract_exec_net contract_fs_write cmd_taint fs_write_taint fs_delete_taint ssrf_taint sql_taint; do
        [ -f "$3/python/$f.yaml" ]
        [ -f "$3/typescript/$f.yaml" ]
    done
fi
if [ "${EXPECT_INTERFILE:-0}" = 1 ] && [ "$target" != "$PWD/fixture" ]; then
    [ "$#" = 22 ]
    [ "${13}" = 1 ]
    [ "${16}" = --enable-interfile ]
    [ "${17}" = --interfile-dedup-by=source-sink ]
    [ "${18} ${19} ${20} ${21}" = "--max-memory 2048 --interfile-timeout 30" ]
    [ "${22}" = "$target" ]
else
    [ "$#" = 16 ]
    [ "${13}" = "$EXPECT_JOBS" ]
    [ "${16}" = "$target" ]
fi
` + body
	if err := os.WriteFile(filepath.Join(dir, "opengrep"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: private synthetic executable in t.TempDir().
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("EXPECT_JOBS", "1")
	t.Setenv("VERSION", "2.0.0")
	t.Setenv("EXPECT_INTERFILE", "0")
}

func writeFakeOpengrep(t *testing.T, dir, script string) {
	t.Helper()
	path := filepath.Join(dir, "opengrep")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func readCallsLog(t *testing.T, dir string) []byte {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile("calls.log")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func analyzer(t *testing.T) SinkAnalyzer {
	t.Helper()
	a := SinkAnalyzer{RunDir: t.TempDir()}
	t.Setenv("RUN_DIR", a.RunDir)
	t.Cleanup(func() {
		entries, err := os.ReadDir(a.RunDir)
		if err != nil || len(entries) != 0 {
			t.Errorf("stage cleanup: %v, %v", entries, err)
		}
	})
	return a
}

func snapshot(t *testing.T, a SinkAnalyzer) *ingest.Snapshot {
	t.Helper()
	s, err := ingest.CreateSnapshot(t.Context(), "../../testdata/fixtures/opengrep", a.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func fatal(t *testing.T, err error) {
	t.Helper()
	var f *FatalError
	if !errors.As(err, &f) || f.ExitCode() != 2 {
		t.Fatalf("expected fatal exit 2, got %v", err)
	}
}

const fixtureMatches = `"results":[{"check_id":"rules.python.fs-read","path":"selftest_fixture.py","start":{"line":2,"col":15},"end":{"line":2,"col":19}},{"check_id":"rules.typescript.fs-read","path":"selftest_fixture.ts","start":{"line":4,"col":28},"end":{"line":4,"col":32}},{"check_id":"rules.typescript.fs-read","path":"selftest_fixture.js","start":{"line":4,"col":28},"end":{"line":4,"col":32}}]`

const cleanScan = `[ -s "$target/selftest_fixture.py" ]
[ -s "$target/selftest_fixture.ts" ]
[ -s "$target/selftest_fixture.js" ]
printf '{` + fixtureMatches + `,"errors":[],"paths":{"scanned":["%s/selftest_fixture.js","selftest_fixture.py","%s/selftest_fixture.ts"]}}' "$target" "$target"`

func TestPreflight(t *testing.T) {
	for _, tc := range []struct {
		name, version, body string
		success             bool
	}{
		{"supported", "2.0.0+local", cleanScan, true},
		{"no matches", "2.0.0", strings.Replace(cleanScan, fixtureMatches, `"results":[]`, 1), false},
		{"wrong JS rule", "2.0.0", strings.Replace(cleanScan, `fs-read","path":"selftest_fixture.js`, `network","path":"selftest_fixture.js`, 1), false},
		{"old", "1.9.0", cleanScan, false},
		{"new", "3.0.0", cleanScan, false},
		{"prerelease below minimum", "2.0.0-beta.1", cleanScan, false},
		{"invalid semver", "2.00.1", cleanScan, false},
		{"rejected flag", "2.0.0", "exit 2", false},
		{"all fixtures skipped", "2.0.0", `echo '{"results":[],"errors":[],"paths":{"scanned":[]}}'`, false},
		{"python skipped", "2.0.0", `echo '{"results":[],"errors":[],"paths":{"scanned":["selftest_fixture.ts","selftest_fixture.js"]}}'`, false},
		{"typescript skipped", "2.0.0", `echo '{"results":[],"errors":[],"paths":{"scanned":["selftest_fixture.py","selftest_fixture.js"]}}'`, false},
		{"javascript skipped", "2.0.0", `echo '{"results":[],"errors":[],"paths":{"scanned":["selftest_fixture.py","selftest_fixture.ts"]}}'`, false},
		{"fixture diagnostic", "2.0.0", strings.Replace(cleanScan, `"errors":[]`, `"errors":[{"type":"Timeout"}]`, 1), false},
		{"reported path skip", "2.0.0", strings.Replace(cleanScan, `"scanned":`, `"skipped":[{"path":"selftest_fixture.ts"}],"scanned":`, 1), false},
		{"reported rule skip", "2.0.0", strings.Replace(cleanScan, `"errors":[]`, `"errors":[],"skipped_rules":[{"rule_id":"rules.typescript.fs-read"}]`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := analyzer(t)
			fake(t, tc.body)
			t.Setenv("VERSION", tc.version)
			got, err := a.Preflight(t.Context())
			if !tc.success {
				fatal(t, err)
				return
			}
			if err != nil || got != tc.version {
				t.Fatalf("preflight = %q, %v", got, err)
			}
		})
	}
	t.Run("missing executable", func(t *testing.T) {
		a := analyzer(t)
		t.Setenv("PATH", t.TempDir())
		_, err := a.Preflight(t.Context())
		fatal(t, err)
	})
}

func TestInterfilePreflight(t *testing.T) {
	const match = `{"check_id":"fs-read","path":"selftest_interfile_helper.%[1]s","start":{"line":2,"col":15},"end":{"line":2,"col":23},"extra":{"dataflow_trace":[{"kind":"source","location":{"path":"selftest_interfile_%[2]s.%[1]s","start":{"line":1,"col":1},"end":{"line":1,"col":5}}}]}}`
	// A helper's own parameter can produce a local match even if the flag is ignored.
	scan := func(pythonSource, tsSource string) string {
		return fmt.Sprintf(`echo '{"results":[%s,%s],"errors":[],"paths":{"scanned":["selftest_interfile_entry.py","selftest_interfile_helper.py","selftest_interfile_entry.ts","selftest_interfile_helper.ts"]}}'`,
			fmt.Sprintf(match, "py", pythonSource), fmt.Sprintf(match, "ts", tsSource))
	}
	clean := scan("entry", "entry")
	for _, tc := range []struct{ name, body, reason string }{
		{"success", clean, ""},
		{"unsupported flag", "exit 2", "exit status 2"},
		{"missing Python flow", scan("helper", "entry"), "missing fs-read trace"},
		{"missing TS flow", scan("entry", "helper"), "missing fs-read trace"},
		{"skipped entry", strings.Replace(clean, `"scanned":["selftest_interfile_entry.py",`, `"scanned":[`, 1), "preflight skipped"},
		{"engine error", strings.Replace(clean, `"errors":[]`, `"errors":[{"type":"Timeout"}]`, 1), "engine error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := analyzer(t)
			a.Interfile = true
			fake(t, `if [ "$target" = "$PWD/fixture" ]; then
`+cleanScan+`
exit 0
fi
[ "$target" = "$PWD/interfile" ]
`+tc.body)
			t.Setenv("EXPECT_INTERFILE", "1")
			_, err := a.Preflight(t.Context())
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			fatal(t, err)
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatal(err)
			}
		})
	}
}

func TestAnalysisCoverage(t *testing.T) {
	for _, code := range []string{"0", "3"} {
		t.Run(code, func(t *testing.T) {
			a := analyzer(t)
			s := snapshot(t, a)
			t.Setenv("SNAPSHOT", s.Dir())
			fake(t, `[ "$target" = "$SNAPSHOT" ]
printf '{"results":[{"check_id":"rules.fs-read","path":"%s/read.py","start":{"line":2,"col":10},"end":{"line":2,"col":20}}],"paths":{"scanned":["read.py","ts_nosem.ts"]},"errors":[{"path":"%s/read.py","type":["PartialParsing",[]]},{"path":"read.py","type":"Timeout"}]}' "$target" "$target"
exit `+code)
			result, err := a.Analyze(t.Context(), s)
			if err != nil {
				t.Fatal(err)
			}
			want := Result{
				Matches:      []SinkMatch{{RuleID: "fs-read", Span: model.Location{Path: "read.py", StartLine: 2, StartColumn: 10, EndLine: 2, EndColumn: 20}}},
				ParseErrors:  []model.ParseError{{Path: "read.py", Engine: "opengrep", Reason: "PartialParsing"}, {Path: "read.py", Engine: "opengrep", Reason: "Timeout"}},
				FilesSkipped: []model.SkippedFile{{Path: "benign.py", Reason: model.EngineSkipped}},
			}
			if !reflect.DeepEqual(result, want) {
				t.Fatalf("got %+v, want %+v", result, want)
			}
		})
	}
}

func TestInterfileEngineWarnings(t *testing.T) {
	a := analyzer(t)
	a.Interfile = true
	s := snapshot(t, a)
	fake(t, `while IFS= read -r line; do printf '%s\n' "$line"; done <<'JSON'
{
  "results": [],
  "paths": {"scanned": ["read.py", "benign.py", "ts_nosem.ts"]},
  "errors": [
    {"type":"SemgrepWarning","level":"warn","message":"SemgrepWarning:\n interfile preprocess: 2 scan target(s) absent from the interfile graph for Typescript under /tmp/snapshot; the taint rules do not run on them"},
    {"type":"SemgrepWarning","level":"warn","path":"/home/fixture/private.ts","message":"SemgrepWarning:\n interfile preprocess: 2 scan target(s) absent from the interfile graph for TypeScript under /home/fixture/private"},
    {"type":"SemgrepWarning","level":"warn","message":"1 Python target absent from the interfile graph"},
    {"type":"SemgrepWarning","level":"warn","message":"SemgrepWarning:\n 4 TypeScript targets under /home/fixture/my repo absent from the interfile graph: src/a.test.ts; their interfile taint rules did not run on them"},
    {"type":"SemgrepWarning","level":"warn","message":"rule rules.python.fs-read: the interfile search stopped at depth 3 with calls beyond it, so a longer chain of calls from a source to a sink is not followed"},
    {"type":["SemgrepWarning",["private source text"]],"level":"warn","message":"SemgrepWarning:\n rule rules.typescript.fs-read: the interfile search stopped at depth 3 with calls beyond it"},
    {"type":"SemgrepWarning","level":"warn","message":"rule rules.private-secret: the interfile search stopped at depth 4"},
    {"type":"SemgrepWarning","level":"warn","message":"interfile preprocess: 2 scan target(s) absent from the interfile graph for UnsafeLanguage under /tmp/snapshot"},
    {"type":"SemgrepWarning","level":"warn","message":"rule rules.fs-read: the interfile search stopped at depth 12345678901"},
    {"type":"SemgrepWarning","level":"warn","message":"another warning with private source text and /tmp/snapshot"},
    {"type":"SemgrepWarning","level":"error","message":"rule rules.fs-read: the interfile search stopped at depth 3"},
    {"type":"Timeout","level":"warn","path":"read.py","message":"rule rules.fs-read: the interfile search stopped at depth 3"},
    {"type":"Timeout","level":"warn","path":"read.py","message":"duplicate timeout"},
    {"type":["PartialParsing",["private source text"]],"level":"error","path":"benign.py"},
    {"type":"OutOfMemory","level":"error"}
  ],
  "skipped_rules":[{}]
}
JSON
exit 3`)
	t.Setenv("EXPECT_INTERFILE", "1")
	got, err := a.Analyze(t.Context(), s)
	want := Result{
		EngineWarnings: []model.EngineWarning{
			{Engine: "opengrep", Kind: "interfile_depth_limit", Detail: "interfile search stopped at depth 4"},
			{Engine: "opengrep", Kind: "interfile_depth_limit", RuleID: "fs-read", Detail: "interfile search stopped at depth 3"},
			{Engine: "opengrep", Kind: "interfile_graph_excluded", Detail: "1 Python target(s) absent from interfile graph"},
			{Engine: "opengrep", Kind: "interfile_graph_excluded", Detail: "2 TypeScript target(s) absent from interfile graph"},
			{Engine: "opengrep", Kind: "interfile_graph_excluded", Detail: "4 TypeScript target(s) absent from interfile graph"},
			{Engine: "opengrep", Kind: "semgrep_warning", Detail: "engine warning"},
		},
		ParseErrors: []model.ParseError{
			{Engine: "opengrep", Reason: "OutOfMemory"},
			{Engine: "opengrep", Reason: "SemgrepWarning"},
			{Engine: "opengrep", Reason: "skipped_rules"},
			{Path: "benign.py", Engine: "opengrep", Reason: "PartialParsing"},
			{Path: "read.py", Engine: "opengrep", Reason: "Timeout"},
		},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, err %v; want %+v", got, err, want)
	}
}

func TestAnalysisFailures(t *testing.T) {
	for _, tc := range []struct{ name, body, reason string }{
		{"fatal exit", `echo '{}' ; exit 5`, "exit status 5"},
		{"stdout limit", `exec /usr/bin/head -c 67108865 /dev/zero`, "stdout exceeds"},
		{"invalid JSON", `echo '{'`, "decode scan output"},
		{"missing coverage", `echo '{"results":[],"errors":[]}'`, "paths.scanned"},
		{"foreign path", `echo '{"results":[],"errors":[],"paths":{"scanned":["../read.py"]}}'`, "manifest"},
		{"unexpected check_id", `echo '{"results":[{"check_id":"tmp.real.rules.fs-read","path":"read.py","start":{"line":1,"col":1},"end":{"line":1,"col":2}}],"paths":{"scanned":["read.py"]},"errors":[]}'`, "unexpected rule ID"},
		{"unknown sink", `echo '{"results":[{"check_id":"rules.python.unknown","path":"read.py","start":{"line":1,"col":1},"end":{"line":1,"col":2}}],"paths":{"scanned":["read.py"]},"errors":[]}'`, "unexpected rule ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := analyzer(t)
			s := snapshot(t, a)
			fake(t, tc.body)
			_, err := a.Analyze(t.Context(), s)
			fatal(t, err)
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatal(err)
			}
		})
	}
}

func TestCheckIDNormalization(t *testing.T) {
	for _, prefix := range []string{"", "rules.", "rules.python.", "rules.typescript."} {
		for id, tainted := range map[string]bool{
			"fs-write": false, "fs-delete": false, "fs-overwrite": false, "exec": false, "network": false,
			"network-mutating": false, "db-mutating": false,
			"fs-read": true, "cmd-exec": true, "cmd-arg-exec": true, "cmd-powershell-exec": true, "cmd-eval": true, "fs-write-taint": true,
			"fs-delete-taint": true, "fs-weak-guard": true, "ssrf-url": true, "ssrf-redirect-bypass": true, "sql-query": true,
			"oauth-open-redirect": true, "oauth-token-passthrough": true,
			"env-dynamic-lookup": true, "env-exposure": true, "secret-return-leak": true,
		} {
			checkID := prefix + id
			t.Run(checkID, func(t *testing.T) {
				const scan = `{"results":[{"check_id":%q,"path":"source","start":{"line":1,"col":1},"end":{"line":1,"col":2},"extra":{"metadata":{"guard_reason":%q}}}],"paths":{"scanned":["source"]},"errors":[]}`
				reason := ""
				if id == "fs-weak-guard" {
					reason = "lexical_only_no_realpath"
				}
				out, err := decodeScan([]byte(fmt.Sprintf(scan, checkID, reason)))
				if err != nil {
					t.Fatal(err)
				}
				result, err := out.result([]string{"source"}, func(path string) (string, bool) {
					return path, path == "source"
				})
				if err != nil || len(result.Matches) != 1 || result.Matches[0].RuleID != id || result.Matches[0].IsTaintRule() != tainted {
					t.Fatalf("parse %q: matches %+v, err %v", checkID, result.Matches, err)
				}
			})
		}
	}
	t.Run("sub-rule-aliases", func(t *testing.T) {
		for _, tc := range []struct{ raw, canonical string }{
			{"ssrf-redirect-bypass-clients", "ssrf-redirect-bypass"},
			{"ssrf-url-sinks-extra", "ssrf-url"},
			{"ssrf-url-sinks-aiohttp", "ssrf-url"},
			{"ssrf-url-sinks-sessions", "ssrf-url"},
			{"ssrf-url-sinks-urllib", "ssrf-url"},
			{"ssrf-url-sinks-media", "ssrf-url"},
			{"fs-read-sinks-extra", "fs-read"},
			{"fs-write-sinks-extra", "fs-write-taint"},
			{"fs-delete-sinks-extra", "fs-delete-taint"},
			{"cmd-exec-sinks-extra", "cmd-exec"},
			{"cmd-arg-sinks-extra", "cmd-arg-exec"},
			{"code-eval-bridge", "cmd-eval"},
		} {
			for _, prefix := range []string{"", "rules.", "rules.python.", "rules.typescript."} {
				checkID := prefix + tc.raw
				const scan = `{"results":[{"check_id":%q,"path":"source","start":{"line":1,"col":1},"end":{"line":1,"col":2}}],"paths":{"scanned":["source"]},"errors":[]}`
				out, err := decodeScan([]byte(fmt.Sprintf(scan, checkID)))
				if err != nil {
					t.Fatal(err)
				}
				result, err := out.result([]string{"source"}, func(path string) (string, bool) {
					return path, path == "source"
				})
				if err != nil || len(result.Matches) != 1 || result.Matches[0].RuleID != tc.canonical || !result.Matches[0].IsTaintRule() {
					t.Fatalf("parse %q: matches %+v, err %v", checkID, result.Matches, err)
				}
			}
		}
	})
}

func TestDiagnosticTail(t *testing.T) {
	var tail diagnosticTail
	input := ""
	for _, n := range []int{1, 4095, 2, 5000, 7} {
		s := strings.Repeat(string(rune('a'+len(input)%24)), n)
		input += s
		_, _ = tail.Write([]byte(s))
		if tail.String() != input[max(0, len(input)-4096):] {
			t.Fatal("wrong stderr tail")
		}
	}
}

func TestParseTaintSource(t *testing.T) {
	a := analyzer(t)
	s := snapshot(t, a)
	fake(t, `echo '{"results":[{"check_id":"rules.fs-read","path":"read.py","start":{"line":14,"col":15},"end":{"line":14,"col":19},"extra":{"metavars":{"$PARAM":{"abstract_content":"source_name"},"$PATH":{"abstract_content":"alias"}},"dataflow_trace":[{"kind":"source","location":{"path":"read.py","start":{"line":13,"col":15},"end":{"line":13,"col":19}},"children":[{"kind":"through","location":{"path":"read.py","start":{"line":13,"col":15},"end":{"line":13,"col":19}}},{"kind":"through","location":{"path":"other.py","start":{"line":1,"col":1},"end":{"line":1,"col":5}}},{"kind":"through","location":{"path":"read.py","start":{"line":13,"col":21},"end":{"line":13,"col":28}}}]},{"kind":"sink","location":{"path":"read.py","start":{"line":14,"col":15},"end":{"line":14,"col":19}}}]}}],"paths":{"scanned":["read.py","benign.py","ts_nosem.ts"]},"errors":[]}'`)
	result, err := a.Analyze(t.Context(), s)
	wantTrace := []model.Location{
		{Path: "read.py", StartLine: 13, StartColumn: 15, EndLine: 13, EndColumn: 19},
		{Path: "read.py", StartLine: 13, StartColumn: 21, EndLine: 13, EndColumn: 28},
	}
	if err != nil || len(result.Matches) != 1 || result.Matches[0].TaintedParameter != "source_name" || !reflect.DeepEqual(result.Matches[0].TaintTrace, wantTrace) {
		t.Fatalf("taint binding: %+v, %v", result, err)
	}

	t.Run("null trace and node cap", func(t *testing.T) {
		const nullScan = `{"results":[{"check_id":"rules.typescript.fs-read","path":"source","start":{"line":2,"col":10},"end":{"line":2,"col":14},"extra":{"metavars":{"$PARAM":{"abstract_content":"args"}},"dataflow_trace":null}}],"paths":{"scanned":["source"]},"errors":[]}`
		out, err := decodeScan([]byte(nullScan))
		if err != nil {
			t.Fatal(err)
		}
		res, err := out.result([]string{"source"}, func(path string) (string, bool) { return path, path == "source" })
		if err != nil || len(res.Matches) != 1 || res.Matches[0].TaintTrace != nil {
			t.Fatalf("null trace: %+v, %v", res, err)
		}

		// Exceeding maxTraceSpans (64) at a single trace level must fail decoding.
		nodes := strings.Repeat(`{"kind":"through"},`, maxTraceSpans) + `{"kind":"through"}`
		overCap := fmt.Sprintf(`{"results":[{"check_id":"rules.typescript.fs-read","path":"source","start":{"line":2,"col":10},"end":{"line":2,"col":14},"extra":{"dataflow_trace":[%s]}}],"paths":{"scanned":["source"]},"errors":[]}`, nodes)
		if _, err := decodeScan([]byte(overCap)); err == nil || !strings.Contains(err.Error(), "trace node limit exceeded") {
			t.Fatalf("expected trace node limit error, got %v", err)
		}
	})

	t.Run("deterministic sort tie-breaking", func(t *testing.T) {
		const tiedScan = `{"results":[
			{"check_id":"rules.typescript.fs-read","path":"source","start":{"line":4,"col":10},"end":{"line":4,"col":14},"extra":{"metavars":{"$PARAM":{"abstract_content":"z_param"}},"dataflow_trace":[{"kind":"source","location":{"path":"source","start":{"line":2,"col":1},"end":{"line":2,"col":5}}}]}},
			{"check_id":"rules.typescript.fs-read","path":"source","start":{"line":4,"col":10},"end":{"line":4,"col":14},"extra":{"metavars":{"$PARAM":{"abstract_content":"a_param"}},"dataflow_trace":[{"kind":"source","location":{"path":"source","start":{"line":3,"col":1},"end":{"line":3,"col":5}}}]}},
			{"check_id":"rules.typescript.fs-read","path":"source","start":{"line":4,"col":10},"end":{"line":4,"col":14},"extra":{"metavars":{"$PARAM":{"abstract_content":"a_param"}},"dataflow_trace":[{"kind":"source","location":{"path":"source","start":{"line":1,"col":1},"end":{"line":1,"col":5}}}]}}
		],"paths":{"scanned":["source"]},"errors":[]}`
		out, err := decodeScan([]byte(tiedScan))
		if err != nil {
			t.Fatal(err)
		}
		res, err := out.result([]string{"source"}, func(path string) (string, bool) { return path, path == "source" })
		if err != nil || len(res.Matches) != 3 {
			t.Fatalf("tied scan: %+v, %v", res, err)
		}
		if res.Matches[0].TaintedParameter != "a_param" || res.Matches[0].TaintTrace[0].StartLine != 1 ||
			res.Matches[1].TaintedParameter != "a_param" || res.Matches[1].TaintTrace[0].StartLine != 3 ||
			res.Matches[2].TaintedParameter != "z_param" {
			t.Fatalf("unexpected sort order: %+v", res.Matches)
		}
	})

	t.Run("weak guard reason validation and normalization", func(t *testing.T) {
		for _, tc := range []struct {
			checkID string
			reason  string
			wantErr bool
		}{
			{"rules.typescript.fs-weak-guard-lexical-only", "lexical_only_no_realpath", false},
			{"rules.python.fs-weak-guard-prefix-collision", "prefix_collision_no_sep", false},
			{"rules.python.fs-weak-guard-uncanonicalized-join", "uncanonicalized_join", false},
			{"rules.typescript.fs-weak-guard-naive-dotdot", "naive_dotdot_strip", false},
			{"rules.typescript.fs-weak-guard-lexical-only", "", true},
			{"rules.typescript.fs-weak-guard-lexical-only", "unknown_reason", true},
			{"rules.typescript.fs-read", "lexical_only_no_realpath", true},
		} {
			scan := fmt.Sprintf(`{"results":[{"check_id":%q,"path":"source","start":{"line":1,"col":1},"end":{"line":1,"col":2},"extra":{"metadata":{"guard_reason":%q}}}],"paths":{"scanned":["source"]},"errors":[]}`, tc.checkID, tc.reason)
			out, err := decodeScan([]byte(scan))
			if err != nil {
				t.Fatal(err)
			}
			res, err := out.result([]string{"source"}, func(path string) (string, bool) { return path, path == "source" })
			if tc.wantErr {
				if err == nil {
					t.Fatalf("%s (%q): expected error, got %+v", tc.checkID, tc.reason, res.Matches)
				}
				continue
			}
			if err != nil || len(res.Matches) != 1 || res.Matches[0].RuleID != "fs-weak-guard" || res.Matches[0].GuardReason != tc.reason {
				t.Fatalf("%s (%q): got %+v, err %v", tc.checkID, tc.reason, res.Matches, err)
			}
		}
	})
}

func TestSymlinkedRunDir(t *testing.T) {
	realDir := t.TempDir()
	linkDir := filepath.Join(t.TempDir(), "run-link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	a := SinkAnalyzer{RunDir: linkDir}
	t.Setenv("RUN_DIR", realDir)
	t.Cleanup(func() {
		entries, err := os.ReadDir(realDir)
		if err != nil || len(entries) != 0 {
			t.Errorf("stage cleanup: %v, %v", entries, err)
		}
	})
	s, err := ingest.CreateSnapshot(t.Context(), "../../testdata/fixtures/opengrep", linkDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	fake(t, `if [ "$target" = "$PWD/fixture" ]; then
    `+cleanScan+`
    exit 0
fi
printf '{"results":[{"check_id":"rules.fs-read","path":"%s/read.py","start":{"line":14,"col":10},"end":{"line":14,"col":14}}],"paths":{"scanned":["read.py","benign.py","ts_nosem.ts"]},"errors":[]}' "$target"`)
	version, err := a.Preflight(t.Context())
	if err != nil || version != "2.0.0" {
		t.Fatalf("preflight = %q, %v", version, err)
	}
	result, err := a.Analyze(t.Context(), s)
	if err != nil || len(result.Matches) != 1 || result.Matches[0].RuleID != "fs-read" {
		t.Fatalf("analyze = %+v, %v", result, err)
	}
}

func TestResourceLimits(t *testing.T) {
	a := analyzer(t)
	a.Jobs = 1
	fake(t, cleanScan)
	t.Setenv("EXPECT_JOBS", "1")
	if _, err := a.Preflight(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.Interfile = true
	if a.commandTimeout() != 2*time.Minute {
		t.Fatal(a.commandTimeout())
	}
	s := snapshot(t, a)
	fake(t, "exec /usr/bin/sleep 10")
	t.Setenv("EXPECT_INTERFILE", "1")
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	_, err := a.Analyze(ctx, s)
	fatal(t, err)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "timeout") {
		t.Fatal(err)
	}
	fake(t, "kill -9 $$")
	t.Setenv("EXPECT_INTERFILE", "1")
	_, err = a.Analyze(t.Context(), s)
	fatal(t, err)
	if !strings.Contains(err.Error(), "possible out of memory") {
		t.Fatal(err)
	}
}

func TestRuleShardGroupsPartition(t *testing.T) {
	rulesFS, err := fs.Sub(assets, "rules")
	if err != nil {
		t.Fatal(err)
	}
	want := make(map[string]int64)
	var totalBytes int64
	if err := fs.WalkDir(rulesFS, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(rel, ".yaml") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want[rel] = info.Size()
		totalBytes += info.Size()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, shards := range []int{2, 3, 4} {
		groups, err := ruleShardGroups(shards)
		if err != nil {
			t.Fatalf("shards=%d: %v", shards, err)
		}
		groupsAgain, err := ruleShardGroups(shards)
		if err != nil {
			t.Fatalf("shards=%d repeat: %v", shards, err)
		}
		if !reflect.DeepEqual(groups, groupsAgain) {
			t.Fatalf("shards=%d: partition is not deterministic:\nfirst=%v\nagain=%v", shards, groups, groupsAgain)
		}
		if len(groups) != shards {
			t.Fatalf("shards=%d: got %d groups", shards, len(groups))
		}
		seen := make(map[string]int, len(want))
		var maxLoad int64
		for gi, g := range groups {
			if len(g) == 0 {
				t.Fatalf("shards=%d: group %d is empty", shards, gi)
			}
			if !slices.IsSorted(g) {
				t.Fatalf("shards=%d: group %d is not sorted: %v", shards, gi, g)
			}
			var load int64
			for _, f := range g {
				seen[f]++
				load += want[f]
			}
			if load > maxLoad {
				maxLoad = load
			}
		}
		if len(seen) != len(want) {
			t.Fatalf("shards=%d: covered %d files, want %d", shards, len(seen), len(want))
		}
		for f := range want {
			if seen[f] != 1 {
				t.Fatalf("shards=%d: file %q appeared %d times", shards, f, seen[f])
			}
		}
		if maxLoad*int64(shards)*10 > totalBytes*11 {
			t.Fatalf("shards=%d: heaviest shard %d bytes exceeds 110%% of average %.1f", shards, maxLoad, float64(totalBytes)/float64(shards))
		}
	}
}

func TestMergeResultsDeterministic(t *testing.T) {
	a := Result{
		Matches: []SinkMatch{
			{RuleID: "ssrf-url", Span: model.Location{Path: "b.ts", StartLine: 10, StartColumn: 1, EndLine: 10, EndColumn: 5}},
			{RuleID: "fs-read", Span: model.Location{Path: "a.ts", StartLine: 2, StartColumn: 1, EndLine: 2, EndColumn: 5}},
		},
		FilesSkipped:   []model.SkippedFile{{Path: "b.ts", Reason: model.EngineSkipped}, {Path: "a.ts", Reason: model.EngineSkipped}},
		ParseErrors:    []model.ParseError{{Path: "b.ts", Engine: "opengrep", Reason: "Timeout"}},
		EngineWarnings: []model.EngineWarning{{Engine: "opengrep", Kind: "semgrep_warning", Detail: "engine warning"}},
	}
	b := Result{
		Matches:        []SinkMatch{{RuleID: "cmd-exec", Span: model.Location{Path: "a.ts", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 5}}},
		FilesSkipped:   []model.SkippedFile{{Path: "a.ts", Reason: model.EngineSkipped}},
		ParseErrors:    []model.ParseError{{Path: "b.ts", Engine: "opengrep", Reason: "Timeout"}, {Path: "a.ts", Engine: "opengrep", Reason: "SyntaxError"}},
		EngineWarnings: []model.EngineWarning{{Engine: "opengrep", Kind: "semgrep_warning", Detail: "engine warning"}},
	}
	ab := mergeResults([]Result{a, b})
	ba := mergeResults([]Result{b, a})
	if !reflect.DeepEqual(ab, ba) {
		t.Fatalf("merge not order-independent:\nab=%+v\nba=%+v", ab, ba)
	}
	if len(ab.Matches) != 3 || ab.Matches[0].RuleID != "cmd-exec" || ab.Matches[1].RuleID != "fs-read" || ab.Matches[2].RuleID != "ssrf-url" {
		t.Fatalf("unexpected match order: %+v", ab.Matches)
	}
	if len(ab.FilesSkipped) != 2 || ab.FilesSkipped[0].Path != "a.ts" || ab.FilesSkipped[1].Path != "b.ts" {
		t.Fatalf("unexpected skipped dedup: %+v", ab.FilesSkipped)
	}
	if len(ab.ParseErrors) != 2 || len(ab.EngineWarnings) != 1 {
		t.Fatalf("unexpected errors/warnings dedup: errs=%+v warns=%+v", ab.ParseErrors, ab.EngineWarnings)
	}
}

func TestAnalyzeShardedLargeFile(t *testing.T) {
	a := analyzer(t)
	a.Jobs = 4
	repo := t.TempDir()
	// Create one >= 64 KiB file and one small file with realistic sink tokens so
	// the prefilter stages a multi-rule pack and exercises both sharded and batched paths.
	sinkHeader := "import * as fs from \"node:fs\";\nimport * as cp from \"node:child_process\";\nimport * as path from \"node:path\";\nconst r = fs.realpathSync(\"/w\");\nfs.readFileSync(r); fs.writeFileSync(r, \"a\"); fs.unlinkSync(r); cp.exec(r); fetch(r); path.resolve(\"/w\", r); r.startsWith(\"/w\");\n"
	large := sinkHeader + strings.Repeat("export const v = 1;\n", (largeFileShardBytes/20)+10)
	if err := os.WriteFile(filepath.Join(repo, "big.ts"), []byte(large), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "small.ts"), []byte("import * as cp from \"node:child_process\";\nexport function run(x: string) { cp.exec(x); }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})

	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
[ "$1" = scan ]
[ "$2" = --config ]
[ "$3" = "$PWD/rules" ]
[ "$4 $5 $6 $7 $8 $9 ${10}" = "--json --quiet --disable-nosem --max-target-bytes 1048576 --timeout 15" ]
[ "${11}" = "--taint-intrafile" ]
[ "${12}" = "-j" ]
[ "${13}" = "1" ]
[ "${14}" = "--project-root" ]
target="${16}"
case "$target" in
  */big.ts)
    case "${PWD##*/}" in
      shard-0)
        printf '{"results":[{"check_id":"rules.typescript.fs-read","path":"%s","start":{"line":1,"col":1},"end":{"line":1,"col":5}}],"paths":{"scanned":["%s"]},"errors":[]}' "$target" "$target"
        ;;
      shard-1)
        printf '{"results":[{"check_id":"rules.typescript.ssrf-url","path":"%s","start":{"line":2,"col":1},"end":{"line":2,"col":5}}],"paths":{"scanned":["%s"]},"errors":[]}' "$target" "$target"
        ;;
      *)
        printf '{"results":[],"paths":{"scanned":["%s"]},"errors":[]}' "$target"
        ;;
    esac
    ;;
  */small.ts)
    printf '{"results":[{"check_id":"rules.typescript.cmd-exec","path":"%s","start":{"line":1,"col":1},"end":{"line":1,"col":5}}],"paths":{"scanned":["%s"]},"errors":[]}' "$target" "$target"
    ;;
  *)
    exit 9
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "opengrep"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: private synthetic executable in t.TempDir().
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	res, err := a.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatalf("Analyze sharded: %v", err)
	}
	if len(res.FilesSkipped) != 0 || len(res.ParseErrors) != 0 {
		t.Fatalf("unexpected skipped=%+v errs=%+v", res.FilesSkipped, res.ParseErrors)
	}
	if len(res.Matches) != 3 {
		t.Fatalf("got %d matches, want 3: %+v", len(res.Matches), res.Matches)
	}
	if res.Matches[0].Span.Path != "big.ts" || res.Matches[0].RuleID != "fs-read" ||
		res.Matches[1].Span.Path != "big.ts" || res.Matches[1].RuleID != "ssrf-url" ||
		res.Matches[2].Span.Path != "small.ts" || res.Matches[2].RuleID != "cmd-exec" {
		t.Fatalf("unexpected merged matches: %+v", res.Matches)
	}
}

func TestDuplicateFilesRunOnceAndFanOutSharded(t *testing.T) {
	a := analyzer(t)
	a.Jobs = 2
	repo := t.TempDir()
	sinkHeader := "import * as fs from \"node:fs\";\nimport * as cp from \"node:child_process\";\nimport * as path from \"node:path\";\nconst r = fs.realpathSync(\"/w\");\nfs.readFileSync(r); fs.writeFileSync(r, \"a\"); fs.unlinkSync(r); cp.exec(r); fetch(r); path.resolve(\"/w\", r); r.startsWith(\"/w\");\n"
	large := sinkHeader + strings.Repeat("export const v = 1;\n", (largeFileShardBytes/20)+10)
	for _, rel := range []string{"a/dup.ts", "z/dup.ts"} {
		path := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(large), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})

	logDir := t.TempDir()
	logFile := filepath.Join(logDir, "calls.log")
	t.Setenv("CALL_LOG", logFile)
	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
printf '%s|%s\n' "${PWD##*/}" "${16}" >> "$CALL_LOG"
target="${16}"
case "$target" in
  */a/dup.ts)
    printf '{"results":[{"check_id":"rules.typescript.fs-read","path":"%s","start":{"line":1,"col":1},"end":{"line":1,"col":5}}],"paths":{"scanned":["%s"]},"errors":[{"path":"%s","type":"PartialParsing"}]}' "$target" "$target" "$target"
    ;;
  */z/dup.ts)
    printf '{"results":[],"paths":{"scanned":["%s"]},"errors":[]}' "$target"
    ;;
  *) exit 9 ;;
esac
`
	writeFakeOpengrep(t, dir, script)
	t.Setenv("PATH", dir)

	first, err := a.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatalf("Analyze sharded duplicates: %v", err)
	}
	if len(first.Matches) != 2 {
		t.Fatalf("got %d matches, want 2: %+v", len(first.Matches), first.Matches)
	}
	if first.Matches[0].Span.Path != "a/dup.ts" || first.Matches[1].Span.Path != "z/dup.ts" {
		t.Fatalf("unexpected match fan-out: %+v", first.Matches)
	}
	if len(first.ParseErrors) != 2 ||
		first.ParseErrors[0].Path != "a/dup.ts" || first.ParseErrors[0].Reason != "PartialParsing" ||
		first.ParseErrors[1].Path != "z/dup.ts" || first.ParseErrors[1].Reason != "PartialParsing" {
		t.Fatalf("unexpected parse-error fan-out: %+v", first.ParseErrors)
	}
	if len(first.FilesSkipped) != 0 {
		t.Fatalf("unexpected skipped files: %+v", first.FilesSkipped)
	}

	logData := readCallsLog(t, logDir)
	lines := strings.Split(strings.TrimSpace(string(logData)), "\n")
	perShard := make(map[string]int)
	for _, line := range lines {
		shard, target, ok := strings.Cut(line, "|")
		if !ok {
			t.Fatalf("malformed call log line %q", line)
		}
		if strings.HasSuffix(target, "/z/dup.ts") {
			t.Fatalf("duplicate path executed Opengrep directly: %s", line)
		}
		if !strings.HasSuffix(target, "/a/dup.ts") {
			t.Fatalf("unexpected target %q", target)
		}
		perShard[shard]++
	}
	if len(perShard) == 0 {
		t.Fatal("no Opengrep invocations logged")
	}
	for shard, count := range perShard {
		if count != 1 {
			t.Fatalf("shard %s ran canonical target %d times, want 1 (log=%q)", shard, count, string(logData))
		}
	}

	if err := os.Truncate(logFile, 0); err != nil {
		t.Fatal(err)
	}
	second, err := a.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatalf("second Analyze sharded duplicates: %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("fan-out is not deterministic:\nfirst=%+v\nsecond=%+v", first, second)
	}
}

func TestDuplicateFilesFanOutUnsharded(t *testing.T) {
	a := analyzer(t)
	repo := t.TempDir()
	for _, rel := range []string{"a.py", "z.py"} {
		if err := os.WriteFile(filepath.Join(repo, rel), []byte("print(1)\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})

	logDir := t.TempDir()
	logFile := filepath.Join(logDir, "calls.log")
	t.Setenv("CALL_LOG", logFile)
	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
printf '%s\n' "${16}" >> "$CALL_LOG"
target="${16}"
printf '{"results":[{"check_id":"rules.python.fs-read","path":"%s/z.py","start":{"line":1,"col":1},"end":{"line":1,"col":5}}],"paths":{"scanned":["%s/a.py"]},"errors":[{"path":"%s/z.py","type":"PartialParsing"}]}' "$target" "$target" "$target"
`
	writeFakeOpengrep(t, dir, script)
	t.Setenv("PATH", dir)

	res, err := a.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatalf("Analyze unsharded duplicates: %v", err)
	}
	if len(res.Matches) != 2 || res.Matches[0].Span.Path != "a.py" || res.Matches[1].Span.Path != "z.py" {
		t.Fatalf("unexpected unsharded match fan-out: %+v", res.Matches)
	}
	if len(res.ParseErrors) != 2 ||
		res.ParseErrors[0].Path != "a.py" || res.ParseErrors[0].Reason != "PartialParsing" ||
		res.ParseErrors[1].Path != "z.py" || res.ParseErrors[1].Reason != "PartialParsing" {
		t.Fatalf("unexpected unsharded parse-error fan-out: %+v", res.ParseErrors)
	}
	logData := readCallsLog(t, logDir)
	if calls := strings.Count(string(logData), "\n"); calls != 1 {
		t.Fatalf("unsharded scan invoked Opengrep %d times, want 1: %q", calls, string(logData))
	}
}

func TestAnalyzeShardedTimeoutShortCircuitsRemainingShards(t *testing.T) {
	a := analyzer(t)
	a.Jobs = 2
	repo := t.TempDir()
	sinkHeader := "import * as fs from \"node:fs\";\nimport * as cp from \"node:child_process\";\nimport * as path from \"node:path\";\nconst r = fs.realpathSync(\"/w\");\nfs.readFileSync(r); fs.writeFileSync(r, \"a\"); fs.unlinkSync(r); cp.exec(r); fetch(r); path.resolve(\"/w\", r); r.startsWith(\"/w\");\n"
	timed := sinkHeader + strings.Repeat("export const v = 1;\n", (largeFileShardBytes/20)+10)
	other := sinkHeader + strings.Repeat("export const w = 2;\n", (largeFileShardBytes/20)+10)
	for name, content := range map[string]string{"a.ts": timed, "z.ts": timed, "m.ts": other} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})

	logDir := t.TempDir()
	logFile := filepath.Join(logDir, "calls.log")
	t.Setenv("CALL_LOG", logFile)
	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
printf '%s|%s\n' "${PWD##*/}" "${16}" >> "$CALL_LOG"
target="${16}"
case "$target" in
  */a.ts)
    case "${PWD##*/}" in
      shard-0)
        printf '{"results":[],"paths":{"scanned":["%s"]},"errors":[{"path":"%s","type":"Timeout"}]}' "$target" "$target"
        ;;
      *)
        printf '{"results":[],"paths":{"scanned":["%s"]},"errors":[]}' "$target"
        ;;
    esac
    ;;
  */m.ts)
    sleep 0.3
    printf '{"results":[],"paths":{"scanned":["%s"]},"errors":[]}' "$target"
    ;;
  *) exit 9 ;;
esac
`
	writeFakeOpengrep(t, dir, script)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	res, err := a.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatalf("Analyze sharded timeout: %v", err)
	}
	wantErrors := []model.ParseError{
		{Path: "a.ts", Engine: "opengrep", Reason: "Timeout"},
		{Path: "z.ts", Engine: "opengrep", Reason: "Timeout"},
	}
	if !reflect.DeepEqual(res.ParseErrors, wantErrors) {
		t.Fatalf("got parse errors %+v, want %+v", res.ParseErrors, wantErrors)
	}
	logData := readCallsLog(t, logDir)
	for _, line := range strings.Split(strings.TrimSpace(string(logData)), "\n") {
		shard, target, ok := strings.Cut(line, "|")
		if !ok {
			t.Fatalf("malformed call log line %q", line)
		}
		if strings.HasSuffix(target, "/a.ts") && shard != "shard-0" {
			t.Fatalf("timed-out file invoked remaining shard %s: %s", shard, line)
		}
		if strings.HasSuffix(target, "/z.ts") {
			t.Fatalf("duplicate of timed-out file executed directly: %s", line)
		}
	}
}

func TestMergeResultsDeduplicatesMatches(t *testing.T) {
	span := model.Location{Path: "app.ts", StartLine: 10, StartColumn: 1, EndLine: 10, EndColumn: 20}
	pathA := model.Location{Path: "app.ts", StartLine: 10, StartColumn: 8, EndLine: 10, EndColumn: 12}
	pathB := model.Location{Path: "app.ts", StartLine: 10, StartColumn: 13, EndLine: 10, EndColumn: 18}
	trace := []model.Location{{Path: "app.ts", StartLine: 2, StartColumn: 1, EndLine: 2, EndColumn: 5}}

	dup := SinkMatch{RuleID: "fs-read", Span: span, TaintedParameter: "p", PathValueSpan: pathA, TaintTrace: trace}
	distinct := SinkMatch{RuleID: "fs-read", Span: span, TaintedParameter: "p", PathValueSpan: pathB, TaintTrace: trace}

	merged := mergeResults([]Result{
		{Matches: []SinkMatch{distinct, dup}},
		{Matches: []SinkMatch{dup}},
	})
	if len(merged.Matches) != 2 {
		t.Fatalf("got %d matches, want 2: %+v", len(merged.Matches), merged.Matches)
	}
	if !equalSinkMatch(merged.Matches[0], dup) || !equalSinkMatch(merged.Matches[1], distinct) {
		t.Fatalf("unexpected merged matches order/content: %+v", merged.Matches)
	}
}

func TestAnalyzeShardedOverallTimeout(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("sharding requires at least 2 CPUs")
	}
	repo := t.TempDir()
	sinkHeader := "import * as fs from \"node:fs\";\nimport * as cp from \"node:child_process\";\nimport * as path from \"node:path\";\nconst r = fs.realpathSync(\"/w\");\nfs.readFileSync(r); fs.writeFileSync(r, \"a\"); fs.unlinkSync(r); cp.exec(r); fetch(r); path.resolve(\"/w\", r); r.startsWith(\"/w\");\n"
	for i, name := range []string{"big1.ts", "big2.ts", "big3.ts"} {
		big := sinkHeader + strings.Repeat("// pad\n", 10000) + fmt.Sprintf("// %d\n", i) // > 64 KiB, distinct content
		if err := os.WriteFile(filepath.Join(repo, name), []byte(big), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := analyzer(t)
	a.Jobs = 2
	a.timeout = 300 * time.Millisecond
	snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})

	dir := t.TempDir()
	// Each task sleeps 150ms (< 300ms per-command timeout), so only the overall
	// sharded deadline across the 6 tasks (2 workers * 3 rounds = 450ms+) triggers.
	script := `#!/bin/sh
sleep 0.15
printf '{"results":[],"paths":{"scanned":["%s"]},"errors":[]}' "${16}"
`
	if err := os.WriteFile(filepath.Join(dir, "opengrep"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: private synthetic executable in t.TempDir().
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, err = a.Analyze(t.Context(), snap)
	fatal(t, err)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got err = %v, want context.DeadlineExceeded", err)
	}
}

func TestOpengrepArgsIncludeTaintIntrafile(t *testing.T) {
	for _, interfile := range []bool{false, true} {
		name := "intrafile"
		if interfile {
			name = "interfile"
		}
		t.Run(name, func(t *testing.T) {
			argsDir := t.TempDir()
			argsFile := filepath.Join(argsDir, "args.txt")
			a := analyzer(t)
			a.Interfile = interfile
			s := snapshot(t, a)
			fake(t, `printf '%s\n' "$@" > "$ARGS_FILE"`+"\n"+`echo '{"results":[],"errors":[],"paths":{"scanned":["read.py","benign.py"]}}'`)
			t.Setenv("ARGS_FILE", argsFile)
			if interfile {
				t.Setenv("EXPECT_INTERFILE", "1")
			}

			if _, err := a.Analyze(t.Context(), s); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(argsDir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			data, err := root.ReadFile("args.txt")
			if err != nil {
				t.Fatal(err)
			}
			args := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			if count := countArg(args, "--taint-intrafile"); count != 1 {
				t.Fatalf("opengrep args contain --taint-intrafile %d times: %v", count, args)
			}
			if got := slices.Contains(args, "--enable-interfile"); got != interfile {
				t.Fatalf("interfile=%v, --enable-interfile present=%v in args %v", interfile, got, args)
			}
			if len(args) == 0 || args[len(args)-1] != s.Dir() {
				t.Fatalf("target %q is not the final opengrep argument: %v", s.Dir(), args)
			}
		})
	}
}

func countArg(args []string, want string) int {
	count := 0
	for _, arg := range args {
		if arg == want {
			count++
		}
	}
	return count
}

func TestEmbeddedRulesMetadata(t *testing.T) {
	t.Parallel()
	rulesFS, err := fs.Sub(assets, "rules")
	if err != nil {
		t.Fatalf("open embedded rules: %v", err)
	}
	var pyCount, tsCount, ruleCount int
	err = fs.WalkDir(rulesFS, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		if !strings.HasSuffix(rel, ".yaml") {
			t.Errorf("non-YAML file leaked into embedded rules: %s", rel)
			return nil
		}
		if strings.HasPrefix(rel, "python/") {
			pyCount++
		}
		if strings.HasPrefix(rel, "typescript/") {
			tsCount++
		}
		data, err := fs.ReadFile(rulesFS, rel)
		if err != nil {
			return err
		}
		var fileRules int
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "- id:") {
				continue
			}
			rawID := strings.TrimSpace(strings.TrimPrefix(trimmed, "- id:"))
			rawID = strings.Trim(rawID, `"'`)
			fileRules++
			ruleCount++
			canonical, ok := normalizeRuleID(rawID)
			if !ok {
				t.Errorf("%s: embedded rule id %q is not recognized by normalizeRuleID", rel, rawID)
			}
			if canonical == "fs-weak-guard" {
				if _, hasSub := weakGuardSubRuleIDs[rawID]; !hasSub && !strings.Contains(string(data), "guard_reason:") {
					t.Errorf("%s: weak guard rule %q lacks guard_reason metadata", rel, rawID)
				}
			}
		}
		if fileRules == 0 {
			t.Errorf("%s: embedded YAML defines 0 rules", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded rules: %v", err)
	}
	if pyCount == 0 || tsCount == 0 || ruleCount == 0 {
		t.Fatalf("unexpected embedded rule counts: py=%d ts=%d rules=%d", pyCount, tsCount, ruleCount)
	}
}

func TestParserHelpers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		rule     string
		category string
		oauth    bool
		env      bool
		envExp   bool
	}{
		{"fs-write", "fs_write", false, false, false},
		{"fs-delete", "fs_delete", false, false, false},
		{"fs-overwrite", "fs_overwrite", false, false, false},
		{"exec", "exec", false, false, false},
		{"network", "network", false, false, false},
		{"network-mutating", "network_mutating", false, false, false},
		{"db-mutating", "db_mutating", false, false, false},
		{"oauth-open-redirect", "oauth_open_redirect", true, false, false},
		{"oauth-token-passthrough", "oauth_token_passthrough", true, false, false},
		{"env-dynamic-lookup", "env_dynamic_lookup", false, true, false},
		{"env-exposure", "env_exposure", false, true, true},
		{"secret-return-leak", "secret_return_leak", false, false, false},
	} {
		m := SinkMatch{RuleID: tc.rule}
		if got := m.Category(); got != tc.category {
			t.Errorf("%s Category() = %q, want %q", tc.rule, got, tc.category)
		}
		if got := m.IsOAuthRule(); got != tc.oauth {
			t.Errorf("%s IsOAuthRule() = %v, want %v", tc.rule, got, tc.oauth)
		}
		if got := m.IsEnvRule(); got != tc.env {
			t.Errorf("%s IsEnvRule() = %v, want %v", tc.rule, got, tc.env)
		}
		if got := m.IsEnvExposureRule(); got != tc.envExp {
			t.Errorf("%s IsEnvExposureRule() = %v, want %v", tc.rule, got, tc.envExp)
		}
	}

	for _, tc := range []struct{ exe, want string }{
		{"git", "git"},
		{"/usr/bin/git", "git"},
		{`C:\Tools\curl`, "curl"},
		{"ssh", "ssh"},
		{"scp", "scp"},
		{"sftp", "sftp"},
		{"rsync", "rsync"},
		{"wget", "wget"},
		{"tar", "tar"},
		{"find", "find"},
		{"rg", "rg"},
		{"grep", "grep"},
		{"docker", "docker"},
		{"/usr/bin/docker", "docker"},
		{"podman", "podman"},
		{`C:\Tools\podman`, "podman"},
		{"kubectl", "kubectl"},
		{"/usr/local/bin/kubectl", "kubectl"},
		{"chrome", "chrome"},
		{"chromium", "chromium"},
		{"google-chrome", "google-chrome"},
		{"google-chrome-stable", "google-chrome-stable"},
		{"chromium-browser", "chromium-browser"},
		{"python3", ""},
		{"", ""},
	} {
		if got := ArgBinaryHint(tc.exe); got != tc.want {
			t.Errorf("ArgBinaryHint(%q) = %q, want %q", tc.exe, got, tc.want)
		}
	}

	// EnvExposure rule without metavariable source falls back to EnvSourceLabel.
	const envScan = `{"results":[{"check_id":"rules.python.env-exposure","path":"srv.py","start":{"line":1,"col":1},"end":{"line":1,"col":12}}],"paths":{"scanned":["srv.py"]},"errors":[]}`
	out, err := decodeScan([]byte(envScan))
	if err != nil {
		t.Fatal(err)
	}
	res, err := out.result([]string{"srv.py"}, func(p string) (string, bool) { return p, p == "srv.py" })
	if err != nil || len(res.Matches) != 1 || res.Matches[0].TaintedParameter != EnvSourceLabel {
		t.Fatalf("env-exposure fallback: matches=%+v err=%v", res.Matches, err)
	}
}

func TestShardingHelpersAndBounds(t *testing.T) {
	t.Parallel()
	if got := (SinkAnalyzer{Jobs: 4, Interfile: true}).effectiveJobs(); got != 1 {
		t.Fatalf("interfile effectiveJobs = %d, want 1", got)
	}
	if got := (SinkAnalyzer{Jobs: 99}).effectiveJobs(); got > 4 || got < 1 {
		t.Fatalf("capped effectiveJobs = %d, want [1,4]", got)
	}
	if small, large := partitionSnapshotFiles(nil); len(small) != 0 || len(large) != 0 {
		t.Fatalf("nil snapshot partitioned into small=%v large=%v", small, large)
	}
	for _, invalid := range []int{0, 1, 5, -1} {
		if _, err := ruleShardGroups(invalid); err == nil {
			t.Fatalf("ruleShardGroups(%d) succeeded, want error", invalid)
		}
	}
}

func TestStructuredStackOverflowDiagnosticPreservesCoverageAndWarnings(t *testing.T) {
	for _, code := range []string{"0", "3"} {
		t.Run("exit "+code, func(t *testing.T) {
			a := analyzer(t)
			s := snapshot(t, a)
			t.Setenv("SNAPSHOT", s.Dir())
			fake(t, `[ "$target" = "$SNAPSHOT" ]
printf '{"results":[],"paths":{"scanned":["%s/read.py","%s/benign.py","%s/ts_nosem.ts"]},"errors":[{"path":"%s/read.py","type":"Stack overflow","level":"error","message":"synthetic recursion"},{"type":"SemgrepWarning","level":"warn","message":"SemgrepWarning: interfile preprocess: 2 scan target(s) absent from the interfile graph for Python under /tmp/snapshot"}],"skipped_rules":[{}]}' "$target" "$target" "$target" "$target"
exit `+code)
			result, err := a.Analyze(t.Context(), s)
			want := Result{
				ParseErrors: []model.ParseError{
					{Engine: "opengrep", Reason: "skipped_rules"},
					{Path: "read.py", Engine: "opengrep", Reason: "Stack overflow"},
				},
				EngineWarnings: []model.EngineWarning{{
					Engine: "opengrep",
					Kind:   "interfile_graph_excluded",
					Detail: "2 Python target(s) absent from interfile graph",
				}},
			}
			if err != nil || !reflect.DeepEqual(result, want) {
				t.Fatalf("analyze = %+v, %v; want %+v", result, err, want)
			}
		})
	}
}

func TestMalformedEngineOutputRejectedOnAcceptedExits(t *testing.T) {
	cases := []struct{ name, output, reason string }{
		{"malformed JSON", `printf '{'`, "decode scan output"},
		{"trailing data", `printf '{"results":[],"errors":[],"paths":{"scanned":[]}} trailing'`, "decode scan output"},
		{"missing results", `printf '{"errors":[],"paths":{"scanned":[]}}'`, "missing results, errors or paths.scanned"},
		{"missing errors", `printf '{"results":[],"paths":{"scanned":[]}}'`, "missing results, errors or paths.scanned"},
		{"missing paths.scanned", `printf '{"results":[],"errors":[]}'`, "missing results, errors or paths.scanned"},
		{"null results", `printf '{"results":null,"errors":[],"paths":{"scanned":[]}}'`, "expected an engine record array"},
		{"wrong results shape", `printf '{"results":{},"errors":[],"paths":{"scanned":[]}}'`, "expected an engine record array"},
	}
	for _, code := range []string{"0", "3"} {
		for _, tc := range cases {
			t.Run("exit "+code+"/"+tc.name, func(t *testing.T) {
				a := analyzer(t)
				s := snapshot(t, a)
				t.Setenv("SNAPSHOT", s.Dir())
				fake(t, `[ "$target" = "$SNAPSHOT" ]
`+tc.output+`
exit `+code)
				_, err := a.Analyze(t.Context(), s)
				fatal(t, err)
				if !strings.Contains(err.Error(), tc.reason) {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestProcessFailuresRejectValidStructuredDiagnosticOutput(t *testing.T) {
	const structured = `[ "$target" = "$SNAPSHOT" ]
printf '{"results":[],"paths":{"scanned":["%s/read.py","%s/benign.py","%s/ts_nosem.ts"]},"errors":[{"path":"%s/read.py","type":"Stack overflow"}]}' "$target" "$target" "$target" "$target"
`
	for _, tc := range []struct{ name, trailer, reason string }{
		{"fatal exit", "exit 5", "exit status 5"},
		{"killed process", "kill -9 $$", "possible out of memory"},
		{"terminated process", "kill -TERM $$", "run scan:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := analyzer(t)
			s := snapshot(t, a)
			t.Setenv("SNAPSHOT", s.Dir())
			fake(t, structured+tc.trailer)
			_, err := a.Analyze(t.Context(), s)
			fatal(t, err)
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatal(err)
			}
		})
	}
	t.Run("deadline after valid output", func(t *testing.T) {
		a := analyzer(t)
		s := snapshot(t, a)
		t.Setenv("SNAPSHOT", s.Dir())
		fake(t, structured+"exec /usr/bin/sleep 10")
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		_, err := a.Analyze(ctx, s)
		fatal(t, err)
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "timeout") {
			t.Fatal(err)
		}
	})
}

func TestDecodeScanLeavesMissingErrorTypeUnknown(t *testing.T) {
	const raw = `{"results":[],"errors":[
		{"path":"read.py","type":"Stack overflow"},
		{"path":"read.py","type":["Stack overflow",["detail"]]},
		{"path":"read.py","type":null,"message":"missing type"},
		{"path":"read.py","type":123,"message":"non-string type"},
		{"path":"read.py","message":"missing type"},
		{"path":"read.py","type":"SemgrepWarning","level":"warn","message":"SemgrepWarning: rule rules.python.fs-read: the interfile search stopped at depth 3"},
		{"path":"read.py","type":"SemgrepWarning","level":"error","message":"ignored"}
	],"paths":{"scanned":["read.py"]},"skipped_rules":[{}]}`
	out, err := decodeScan([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	result, err := out.result([]string{"read.py"}, func(path string) (string, bool) {
		return path, path == "read.py"
	})
	want := Result{
		ParseErrors: []model.ParseError{
			{Engine: "opengrep", Reason: "skipped_rules"},
			{Path: "read.py", Engine: "opengrep", Reason: "SemgrepWarning"},
			{Path: "read.py", Engine: "opengrep", Reason: "Stack overflow"},
			{Path: "read.py", Engine: "opengrep", Reason: "engine diagnostic"},
		},
		EngineWarnings: []model.EngineWarning{{
			Engine: "opengrep",
			Kind:   "interfile_depth_limit",
			RuleID: "fs-read",
			Detail: "interfile search stopped at depth 3",
		}},
	}
	if err != nil || !reflect.DeepEqual(result, want) {
		t.Fatalf("result = %+v, %v; want %+v", result, err, want)
	}
}

func TestInterfileDuplicateEntriesNotCollapsedAndIntrafileDeduped(t *testing.T) {
	entrySrc := "import { run } from \"./helper.js\";\nexport function call(x: string) { return run(x); }\n"
	writeRepo := func(t *testing.T, files map[string]string) string {
		t.Helper()
		repo := t.TempDir()
		for rel, content := range files {
			full := filepath.Join(repo, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return repo
	}

	t.Run("interfile retains identical directory entries", func(t *testing.T) {
		a := analyzer(t)
		a.Interfile = true
		repo := writeRepo(t, map[string]string{
			"a/entry.ts":  entrySrc,
			"a/helper.ts": "export function run(p: string) { return p; }\n",
			"b/entry.ts":  entrySrc,
			"b/helper.ts": "import * as fs from \"node:fs\";\nexport function run(p: string) { return fs.readFileSync(p, \"utf8\"); }\n",
		})
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})

		dir := t.TempDir()
		rulesCheckFile := filepath.Join(t.TempDir(), "fs_read.yaml")
		t.Setenv("FS_READ_COPY", rulesCheckFile)
		script := `#!/bin/sh
set -eu
while IFS= read -r line || [ -n "$line" ]; do
  printf '%s\n' "$line"
done < "$3/typescript/fs_read.yaml" > "$FS_READ_COPY"
target="${22}"
printf '{"results":[{"check_id":"rules.typescript.fs-read","path":"%s/b/helper.ts","start":{"line":2,"col":41},"end":{"line":2,"col":63},"extra":{"metavars":{"$PARAM":{"abstract_content":"x"}},"dataflow_trace":[{"kind":"source","location":{"path":"%s/b/entry.ts","start":{"line":2,"col":22},"end":{"line":2,"col":23}}}]}}],"paths":{"scanned":["%s/a/entry.ts","%s/a/helper.ts","%s/b/entry.ts","%s/b/helper.ts"]},"errors":[]}' "$target" "$target" "$target" "$target" "$target" "$target"
`
		writeFakeOpengrep(t, dir, script)
		t.Setenv("PATH", dir)

		res, err := a.Analyze(t.Context(), snap)
		if err != nil {
			t.Fatalf("Analyze interfile: %v", err)
		}
		if len(res.FilesSkipped) != 0 {
			t.Fatalf("unexpected skipped files: %+v", res.FilesSkipped)
		}
		if len(res.Matches) != 1 || res.Matches[0].Span.Path != "b/helper.ts" {
			t.Fatalf("expected 1 match on b/helper.ts, got %+v", res.Matches)
		}
		if len(res.Matches[0].TaintTrace) != 1 || res.Matches[0].TaintTrace[0].Path != "b/entry.ts" {
			t.Fatalf("expected trace on b/entry.ts (must not collapse onto a/entry.ts), got %+v", res.Matches[0].TaintTrace)
		}
		root, err := os.OpenRoot(filepath.Dir(rulesCheckFile))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		stagedYAML, err := root.ReadFile(filepath.Base(rulesCheckFile))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(stagedYAML), `"b/entry.ts"`) || !strings.Contains(string(stagedYAML), `"b/helper.ts"`) || strings.Contains(string(stagedYAML), `"a/entry.ts"`) {
			t.Fatalf("unexpected fs_read paths.include:\n%s", string(stagedYAML))
		}
	})

	t.Run("intrafile deduplicates same-dialect TS duplicates and fans out", func(t *testing.T) {
		a := analyzer(t)
		tsSrc := "import * as fs from \"node:fs\";\nexport function run(p: string) { return fs.readFileSync(p, \"utf8\"); }\n"
		repo := writeRepo(t, map[string]string{
			"a/dup.ts": tsSrc,
			"b/dup.ts": tsSrc,
		})
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})

		dir := t.TempDir()
		rulesCheckFile := filepath.Join(t.TempDir(), "fs_read.yaml")
		t.Setenv("FS_READ_COPY", rulesCheckFile)
		script := `#!/bin/sh
set -eu
while IFS= read -r line || [ -n "$line" ]; do
  printf '%s\n' "$line"
done < "$3/typescript/fs_read.yaml" > "$FS_READ_COPY"
target="${16}"
printf '{"results":[{"check_id":"rules.typescript.fs-read","path":"%s/a/dup.ts","start":{"line":2,"col":41},"end":{"line":2,"col":63},"extra":{"metavars":{"$PARAM":{"abstract_content":"p"}}}}],"paths":{"scanned":["%s/a/dup.ts"]},"errors":[]}' "$target" "$target"
`
		writeFakeOpengrep(t, dir, script)
		t.Setenv("PATH", dir)

		res, err := a.Analyze(t.Context(), snap)
		if err != nil {
			t.Fatalf("Analyze intrafile duplicates: %v", err)
		}
		if len(res.FilesSkipped) != 0 {
			t.Fatalf("unexpected skipped files: %+v", res.FilesSkipped)
		}
		if len(res.Matches) != 2 || res.Matches[0].Span.Path != "a/dup.ts" || res.Matches[1].Span.Path != "b/dup.ts" {
			t.Fatalf("expected fan-out to a/dup.ts and b/dup.ts, got %+v", res.Matches)
		}
		root, err := os.OpenRoot(filepath.Dir(rulesCheckFile))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		stagedYAML, err := root.ReadFile(filepath.Base(rulesCheckFile))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(stagedYAML), `"a/dup.ts"`) || strings.Contains(string(stagedYAML), `"b/dup.ts"`) {
			t.Fatalf("expected intrafile paths.include to list only canonical a/dup.ts, got:\n%s", string(stagedYAML))
		}
	})
}

func TestRefineInterfilePlanRetainsCrossFilePowerShellRule(t *testing.T) {
	a := analyzer(t)
	a.Interfile = true
	repo := t.TempDir()
	files := map[string]string{
		"src/const.ts": "export const PS = \"pwsh\";\n",
		"src/exec.ts":  "import { PS } from \"./const.js\";\nimport { spawnSync } from \"node:child_process\";\nexport function run(user: string) { return spawnSync(PS, [\"-c\", user]); }\n",
		"src/fs.ts":    "import * as fs from \"node:fs\";\nexport const read = (p: string) => fs.readFileSync(p, \"utf8\");\n",
		"src/write.ts": "import * as fs from \"node:fs\";\nexport const write = (p: string, d: string) => fs.writeFileSync(p, d);\n",
		"src/ssrf.ts":  "export const get = (u: string) => fetch(u);\n",
		"src/sql.ts":   "export const q = (db: any, s: string) => db.query(\"SELECT * FROM t WHERE id=\" + s);\n",
	}
	for rel, content := range files {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})

	dir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "stages.log")
	t.Setenv("STAGES_LOG", logFile)
	script := `#!/bin/sh
set -eu
interfile=0
for arg in "$@"; do
  if [ "$arg" = "--enable-interfile" ]; then
    interfile=1
  fi
done
if [ "$interfile" = 0 ]; then
  printf 'probe\n' >> "$STAGES_LOG"
  printf '{"results":[],"errors":[],"paths":{"scanned":["src/const.ts","src/exec.ts","src/fs.ts","src/write.ts","src/ssrf.ts","src/sql.ts"]}}'
  exit 0
fi
if [ -f "$3/typescript/cmd_powershell_taint.yaml" ]; then
  printf 'interfile:has_powershell\n' >> "$STAGES_LOG"
else
  printf 'interfile:missing_powershell\n' >> "$STAGES_LOG"
fi
printf '{"results":[],"errors":[],"paths":{"scanned":["src/const.ts","src/exec.ts","src/fs.ts","src/write.ts","src/ssrf.ts","src/sql.ts"]}}'
`
	writeFakeOpengrep(t, dir, script)
	t.Setenv("PATH", dir)

	if _, err := a.Analyze(t.Context(), snap); err != nil {
		t.Fatalf("Analyze interfile powershell: %v", err)
	}
	root, err := os.OpenRoot(filepath.Dir(logFile))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	stageData, err := root.ReadFile(filepath.Base(logFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stageData), "probe\n") || !strings.Contains(string(stageData), "interfile:has_powershell\n") {
		t.Fatalf("expected refineInterfilePlan probe to retain cmd_powershell_taint.yaml, got:\n%s", string(stageData))
	}
}
