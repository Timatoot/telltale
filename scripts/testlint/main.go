// Command testlint enforces deterministic test-integrity invariants across
// every *_test.go file, including staticacceptance and integration build-tagged
// files.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// AllowEntry identifies one explicitly reviewed file+function exception.
type AllowEntry struct {
	File   string
	Func   string
	Reason string
}

// Allowlist contains the reviewed skip and sleep exceptions.
type Allowlist struct {
	Skip  []AllowEntry
	Sleep []AllowEntry
}

// Stats summarizes one lint run for deterministic audit output.
type Stats struct {
	Files             int
	TestFuncs         int
	TestMains         int
	SkipAllowEntries  int
	SkipAllowSites    int
	SleepAllowEntries int
	SleepAllowSites   int
}

// Violation is one deterministic test-integrity finding.
type Violation struct {
	File   string
	Line   int
	Kind   string
	Detail string
}

// Report is the complete result of a lint run.
type Report struct {
	Violations []Violation
	Stats      Stats
}

// DefaultAllowlist is the reviewed Stage 4 exception set. Entries are
// file+func+reason so they can be audited and shrunk over time.
func DefaultAllowlist() Allowlist {
	return Allowlist{
		Skip: []AllowEntry{
			{
				File:   "cmd/telltale/main_test.go",
				Func:   "TestRunJSONUnwritableDirLeavesNoTempFiles",
				Reason: "root bypasses directory write/read permission bits",
			},
			{
				File:   "internal/opengrep/runner_test.go",
				Func:   "TestAnalyzeShardedOverallTimeout",
				Reason: "sharding requires at least 2 CPUs",
			},
		},
		Sleep: []AllowEntry{
			{File: "cmd/telltale/cleanup_guard_test.go", Func: "TestMain", Reason: "re-exec guard helpers delay marker creation and keep owner process alive"},
			{File: "cmd/telltale/cleanup_guard_test.go", Func: "testGuardOwnerDeath", Reason: "poll for orphan cleanup after guard owner death"},
			{File: "cmd/telltale/main_test.go", Func: "TestPublishWaitsForDirectoryLock", Reason: "hold flock while concurrent publication waits"},
			{File: "internal/h2stdio/h2stdio_test.go", Func: "TestPipeConnSettingsACKAndConcurrentDeadlines", Reason: "stagger read deadlines in concurrency check"},
			{File: "internal/mcpclient/client_test.go", Func: "TestCrashDrainsStderr", Reason: "stagger fake peer stdout/stderr close to mirror process exit"},
			{File: "internal/opengrep/runner_semaphore_test.go", Func: "TestSinkAnalyzerCommandReleasesWeightOnFailureAndCancel", Reason: "poll for slow analyzer command startup"},
			{File: "internal/opengrep/semaphore_test.go", Func: "waitForSemaphoreWaiters", Reason: "poll weighted semaphore waiter count"},
			{File: "internal/opengrep/semaphore_test.go", Func: "TestWeightedSemaphoreConcurrentWorkersRespectCapacity", Reason: "simulate work holding weighted semaphore"},
			{File: "internal/probe/events_test.go", Func: "TestEventsHarnessTimeoutAwaitsUnsubscribeAndPreservesSecrets", Reason: "server-side delay in events/unsubscribe handler"},
			{File: "internal/probe/http_transport_test.go", Func: "TestHTTPConcurrentIsolationDetectsCrossClientLeak", Reason: "widen concurrent request overlap window"},
			{File: "internal/probe/runner_test.go", Func: "TestRunProbeTimeoutPreservesGraceFindings", Reason: "delay check completion after timeout cancellation"},
			{File: "internal/rawprobe/client_test.go", Func: "TestClientDoParallelBoundedConcurrencyAndDeterministicOrder", Reason: "delay test server handler to force concurrent overlap"},
			{File: "internal/sandbox/cleanup_integration_test.go", Func: "until", Reason: "integration poll loop for cleanup condition"},
			{File: "internal/sandbox/inotify_test.go", Func: "waitFSEvent", Reason: "poll for inotify filesystem event"},
			{File: "internal/sandbox/inotify_test.go", Func: "TestFSWatcherWaitSettle", Reason: "delay write before fs watcher settle check"},
			{File: "internal/sandbox/integration_test.go", Func: "TestRootlessIsolation", Reason: "poll for Podman container socket readiness"},
			{File: "internal/sandbox/runtime_telemetry_test.go", Func: "TestBeginCallWindowClearsStaleSettleEvents", Reason: "poll for stale inotify modify event"},
			{File: "internal/sandbox/runtime_test.go", Func: "fakeSessionCLI", Reason: "synthetic podman CLI process delays and wait hold"},
			{File: "internal/sandbox/runtime_test.go", Func: "fakeLockedStart", Reason: "hold fake podman lock until termination"},
			{File: "internal/sandbox/seccomp/supervisor_test.go", Func: "TestSupervisorEndWindowWaitsForInFlightDispatch", Reason: "simulate scheduler delay before event record"},
			{File: "internal/sandbox/watchdog_test.go", Func: "awaitFile", Reason: "poll for watchdog marker file"},
		},
	}
}

type parsedTestFile struct {
	rel  string
	file *ast.File
}

type funcInfo struct {
	file         string
	pkgDir       string
	pkgName      string
	name         string
	line         int
	acceptsTB    bool
	directAssert bool
	callees      map[string]bool
	isTopTest    bool
	isTestMain   bool
}

type packageKey struct {
	dir  string
	name string
}

type packageFuncs struct {
	funcs map[string][]*funcInfo
}

func assertionMethod(name string) bool {
	switch name {
	case "Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow":
		return true
	default:
		return false
	}
}

func skipMethod(name string) bool {
	switch name {
	case "Skip", "Skipf", "SkipNow":
		return true
	default:
		return false
	}
}

func typeIsTestingTB(expr ast.Expr) bool {
	switch typed := expr.(type) {
	case *ast.StarExpr:
		return typeIsTestingT(typed.X)
	case *ast.SelectorExpr:
		pkg, ok := typed.X.(*ast.Ident)
		if !ok {
			return false
		}
		return pkg.Name == "testing" && (typed.Sel.Name == "T" || typed.Sel.Name == "TB")
	default:
		return false
	}
}

func typeIsTestingT(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "testing" && sel.Sel.Name == "T"
}

func typeIsTestingM(expr ast.Expr) bool {
	ptr, ok := expr.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := ptr.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "testing" && sel.Sel.Name == "M"
}

func fieldListHasTB(list *ast.FieldList) bool {
	if list == nil {
		return false
	}
	for _, field := range list.List {
		if typeIsTestingTB(field.Type) {
			return true
		}
	}
	return false
}

func fieldListHasTestingM(list *ast.FieldList) bool {
	if list == nil {
		return false
	}
	for _, field := range list.List {
		if typeIsTestingM(field.Type) {
			return true
		}
	}
	return false
}

func isTestFuncName(name string) bool {
	return strings.HasPrefix(name, "Test") && name != "TestMain"
}

func calleeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.IndexExpr:
		return calleeName(e.X)
	case *ast.IndexListExpr:
		return calleeName(e.X)
	case *ast.ParenExpr:
		return calleeName(e.X)
	default:
		return ""
	}
}

// analyzeFunc collects direct assertions, local helper calls, skip/sleep call
// sites, and TB-typed parameter names for one top-level function declaration.
func analyzeFunc(fset *token.FileSet, fd *ast.FuncDecl, rel, pkgDir, pkgName string, timeImports map[string]bool) (
	info *funcInfo,
	skipSites []int,
	sleepSites []int,
) {
	info = &funcInfo{
		file:      rel,
		pkgDir:    pkgDir,
		pkgName:   pkgName,
		name:      fd.Name.Name,
		line:      fset.Position(fd.Pos()).Line,
		acceptsTB: fieldListHasTB(fd.Type.Params),
		callees:   make(map[string]bool),
		isTopTest: fd.Recv == nil && isTestFuncName(fd.Name.Name),
	}
	if fd.Recv == nil && fd.Name.Name == "TestMain" && fieldListHasTestingM(fd.Type.Params) {
		info.isTestMain = true
	}

	tbVars := make(map[string]bool)
	addFieldTBVars := func(list *ast.FieldList) {
		if list == nil {
			return
		}
		for _, field := range list.List {
			if typeIsTestingTB(field.Type) {
				for _, name := range field.Names {
					if name.Name != "_" {
						tbVars[name.Name] = true
					}
				}
			}
		}
	}
	addFieldTBVars(fd.Type.Params)

	if fd.Body != nil {
		ast.Inspect(fd.Body, func(node ast.Node) bool {
			if node == nil {
				return false
			}
			if lit, ok := node.(*ast.FuncLit); ok {
				addFieldTBVars(lit.Type.Params)
				return true
			}
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if recv, ok := sel.X.(*ast.Ident); ok && tbVars[recv.Name] {
					if assertionMethod(sel.Sel.Name) {
						info.directAssert = true
					}
					if skipMethod(sel.Sel.Name) {
						skipSites = append(skipSites, fset.Position(call.Pos()).Line)
					}
				}
				if recv, ok := sel.X.(*ast.Ident); ok && timeImports[recv.Name] && sel.Sel.Name == "Sleep" {
					sleepSites = append(sleepSites, fset.Position(call.Pos()).Line)
				}
			}
			if name := calleeName(call.Fun); name != "" {
				info.callees[name] = true
			}
			return true
		})
	}
	return info, skipSites, sleepSites
}

func sortedAllowlist(entries []AllowEntry) []AllowEntry {
	copied := append([]AllowEntry(nil), entries...)
	sort.SliceStable(copied, func(i, j int) bool {
		if copied[i].File != copied[j].File {
			return copied[i].File < copied[j].File
		}
		if copied[i].Func != copied[j].Func {
			return copied[i].Func < copied[j].Func
		}
		return copied[i].Reason < copied[j].Reason
	})
	return copied
}

func allowSet(entries []AllowEntry) map[string]bool {
	set := make(map[string]bool, len(entries))
	for _, entry := range entries {
		set[entry.File+"\x00"+entry.Func] = true
	}
	return set
}

// Lint scans every *_test.go file under root and returns violations and stats.
func Lint(root string, allow Allowlist) (Report, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return Report{}, err
	}
	allow.Skip = sortedAllowlist(allow.Skip)
	allow.Sleep = sortedAllowlist(allow.Sleep)
	skipAllowed := allowSet(allow.Skip)
	sleepAllowed := allowSet(allow.Sleep)

	var testFiles []parsedTestFile
	fset := token.NewFileSet()
	err = filepath.WalkDir(absRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == absRoot {
				return nil
			}
			switch entry.Name() {
			case ".git", "tmp", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			return relErr
		}
		testFiles = append(testFiles, parsedTestFile{rel: filepath.ToSlash(rel), file: file})
		return nil
	})
	if err != nil {
		return Report{}, err
	}

	report := Report{
		Stats: Stats{
			SkipAllowEntries:  len(allow.Skip),
			SleepAllowEntries: len(allow.Sleep),
		},
	}

	packages := make(map[packageKey]*packageFuncs)
	var allInfos []*funcInfo
	for _, tf := range testFiles {
		report.Stats.Files++
		timeImports := timeImportAliases(tf.file)
		pkgDir := filepath.Dir(tf.rel)
		if pkgDir == "." {
			pkgDir = ""
		}
		pkgName := tf.file.Name.Name
		for _, decl := range tf.file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			info, skipSites, sleepSites := analyzeFunc(fset, fd, tf.rel, pkgDir, pkgName, timeImports)
			if info.isTopTest {
				report.Stats.TestFuncs++
			}
			if info.isTestMain {
				report.Stats.TestMains++
			}
			allInfos = append(allInfos, info)
			key := packageKey{dir: pkgDir, name: pkgName}
			pkg := packages[key]
			if pkg == nil {
				pkg = &packageFuncs{funcs: make(map[string][]*funcInfo)}
				packages[key] = pkg
			}
			pkg.funcs[info.name] = append(pkg.funcs[info.name], info)

			if len(skipSites) > 0 {
				allowKey := tf.rel + "\x00" + info.name
				if skipAllowed[allowKey] {
					report.Stats.SkipAllowSites += len(skipSites)
				} else {
					for _, line := range skipSites {
						report.Violations = append(report.Violations, Violation{
							File:   tf.rel,
							Line:   line,
							Kind:   "skip",
							Detail: "unauthorized t.Skip/t.Skipf/t.SkipNow in " + info.name,
						})
					}
				}
			}
			if len(sleepSites) > 0 {
				allowKey := tf.rel + "\x00" + info.name
				if sleepAllowed[allowKey] {
					report.Stats.SleepAllowSites += len(sleepSites)
				} else {
					for _, line := range sleepSites {
						report.Violations = append(report.Violations, Violation{
							File:   tf.rel,
							Line:   line,
							Kind:   "sleep",
							Detail: "unauthorized time.Sleep in " + info.name,
						})
					}
				}
			}
		}
	}

	// Resolve reachable assertions per package, following the local helper
	// call graph only through helpers that accept *testing.T or testing.TB.
	reachMemo := make(map[*funcInfo]bool)
	visiting := make(map[*funcInfo]bool)
	var reachesAssertion func(pkg *packageFuncs, info *funcInfo) bool
	reachesAssertion = func(pkg *packageFuncs, info *funcInfo) bool {
		if val, ok := reachMemo[info]; ok {
			return val
		}
		if visiting[info] {
			return false
		}
		visiting[info] = true
		defer delete(visiting, info)
		if info.directAssert {
			reachMemo[info] = true
			return true
		}
		for callee := range info.callees {
			for _, target := range pkg.funcs[callee] {
				if !target.acceptsTB {
					continue
				}
				if reachesAssertion(pkg, target) {
					reachMemo[info] = true
					return true
				}
			}
		}
		reachMemo[info] = false
		return false
	}

	for _, info := range allInfos {
		if !info.isTopTest {
			continue
		}
		pkg := packages[packageKey{dir: info.pkgDir, name: info.pkgName}]
		if pkg == nil || !reachesAssertion(pkg, info) {
			report.Violations = append(report.Violations, Violation{
				File:   info.file,
				Line:   info.line,
				Kind:   "assertion",
				Detail: "test function has no reachable t.Error*/t.Fatal*/t.Fail* assertion: " + info.name,
			})
		}
	}

	sort.SliceStable(report.Violations, func(i, j int) bool {
		a, b := report.Violations[i], report.Violations[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Detail < b.Detail
	})
	return report, nil
}

func timeImportAliases(file *ast.File) map[string]bool {
	aliases := make(map[string]bool)
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != "time" {
			continue
		}
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			aliases[imp.Name.Name] = true
			continue
		}
		aliases["time"] = true
	}
	return aliases
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above %s", dir)
		}
		dir = parent
	}
}

func main() {
	root, err := findRepoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "testlint:", err)
		os.Exit(2)
	}
	report, err := Lint(root, DefaultAllowlist())
	if err != nil {
		fmt.Fprintln(os.Stderr, "testlint:", err)
		os.Exit(2)
	}
	fmt.Printf("testlint: scanned %d files (%d Test* functions, %d TestMain); allowlist: %d skip entries (%d sites), %d sleep entries (%d sites)\n",
		report.Stats.Files, report.Stats.TestFuncs, report.Stats.TestMains,
		report.Stats.SkipAllowEntries, report.Stats.SkipAllowSites,
		report.Stats.SleepAllowEntries, report.Stats.SleepAllowSites)
	if len(report.Violations) > 0 {
		for _, v := range report.Violations {
			fmt.Fprintf(os.Stderr, "%s:%d: [%s] %s\n", v.File, v.Line, v.Kind, v.Detail)
		}
		fmt.Fprintf(os.Stderr, "testlint: FAIL: %d violation(s)\n", len(report.Violations))
		os.Exit(1)
	}
	fmt.Println("testlint: PASS")
}
