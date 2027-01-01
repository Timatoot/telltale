package eval

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestOfflinePackagesDoNotImportEval(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repository root: %v", err)
	}
	const (
		modulePrefix = "github.com/Timatoot/telltale/"
		evalPkg      = modulePrefix + "internal/eval"
	)
	offlineDirs := []string{
		"internal/audit",
		"internal/ingest",
		"internal/extract",
		"internal/opengrep",
		"internal/rules",
		"internal/model",
		"internal/report",
		"internal/sandbox",
		"internal/verify",
		"internal/config",
		"internal/canary",
		"internal/mcpclient",
		"internal/version",
		"internal/wif",
		"cmd/telltale-sweep",
		"pkg",
	}

	// Build direct import graph for every internal/cmd/pkg package in the repo
	// so both direct and transitive imports of internal/eval are caught.
	pkgImports := make(map[string]map[string]string) // pkg -> importedPkg -> example file
	scanPackageDir := func(dir string) int {
		scanned := 0
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			scanned++
			relDir, relErr := filepath.Rel(root, filepath.Dir(path))
			if relErr != nil {
				return relErr
			}
			pkgPath := modulePrefix + filepath.ToSlash(relDir)
			file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			if pkgImports[pkgPath] == nil {
				pkgImports[pkgPath] = make(map[string]string)
			}
			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil {
					return unquoteErr
				}
				if _, exists := pkgImports[pkgPath][importPath]; !exists {
					pkgImports[pkgPath][importPath] = path
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
		return scanned
	}

	var seedPkgs []string
	for _, dir := range offlineDirs {
		if scanned := scanPackageDir(dir); scanned == 0 {
			t.Fatalf("no Go files scanned in %s", dir)
		}
		prefix := modulePrefix + dir
		for pkg := range pkgImports {
			if pkg == prefix || strings.HasPrefix(pkg, prefix+"/") {
				seedPkgs = append(seedPkgs, pkg)
			}
		}
	}

	// Traverse transitive local imports from every offline package.
	for _, seed := range seedPkgs {
		visited := map[string]bool{seed: true}
		queue := []string{seed}
		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]
			for imported, srcFile := range pkgImports[curr] {
				if imported == evalPkg || strings.HasPrefix(imported, evalPkg+"/") {
					t.Errorf("offline package %s reaches forbidden evaluation package %s (via %s)", seed, imported, srcFile)
					continue
				}
				if !strings.HasPrefix(imported, modulePrefix) || visited[imported] {
					continue
				}
				visited[imported] = true
				rel := strings.TrimPrefix(imported, modulePrefix)
				if _, known := pkgImports[imported]; !known {
					scanPackageDir(rel)
				}
				queue = append(queue, imported)
			}
		}
	}
}

func guardrailRepoRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repository root: %v", err)
	}
	return root
}

func TestGoModDependencyAllowlist(t *testing.T) {
	guardrailRepoRoot(t)
	data, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	approved := map[string]bool{
		"github.com/tree-sitter/go-tree-sitter":         true,
		"github.com/tree-sitter/tree-sitter-javascript": true,
		"github.com/tree-sitter/tree-sitter-python":     true,
		"github.com/tree-sitter/tree-sitter-typescript": true,
		"golang.org/x/net":                              true,
		"golang.org/x/sys":                              true,
	}
	var direct []string
	inRequireBlock := false
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		raw := scanner.Text()
		line := raw
		comment := ""
		if idx := strings.Index(line, "//"); idx >= 0 {
			comment = strings.TrimSpace(line[idx+2:])
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inRequireBlock {
			if line == ")" {
				inRequireBlock = false
				continue
			}
			if strings.Contains(comment, "indirect") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				t.Fatalf("malformed require block entry in go.mod: %q", raw)
			}
			direct = append(direct, fields[0])
			continue
		}
		if line == "require (" {
			inRequireBlock = true
			continue
		}
		if strings.HasPrefix(line, "require ") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require "))
			if rest == "(" {
				inRequireBlock = true
				continue
			}
			if strings.Contains(comment, "indirect") {
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) < 2 {
				t.Fatalf("malformed require entry in go.mod: %q", raw)
			}
			direct = append(direct, fields[0])
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan go.mod: %v", err)
	}
	if inRequireBlock {
		t.Fatal("unterminated require block in go.mod")
	}
	if len(direct) == 0 {
		t.Fatal("no direct require modules parsed from go.mod")
	}
	for _, mod := range direct {
		if !approved[mod] {
			t.Errorf("direct dependency %q is not in the approved allowlist; new third-party dependencies require explicit approval (docs/SPEC.md §4)", mod)
		}
	}
}

func TestPublicPkgPurity(t *testing.T) {
	root := guardrailRepoRoot(t)
	const (
		modulePrefix = "github.com/Timatoot/telltale/"
		lintTypesPkg = modulePrefix + "pkg/linttypes"
	)
	allowedThirdParty := map[string]map[string]bool{
		"pkg/linttypes":  {},
		"pkg/schemalint": {lintTypesPkg: true},
		"pkg/skillaudit": {lintTypesPkg: true},
		"pkg/appaudit": {
			lintTypesPkg:            true,
			"golang.org/x/net/html": true,
		},
	}
	scanned := 0
	err := filepath.WalkDir(filepath.Join(root, "pkg"), func(filePath string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(filePath, ".go") || strings.HasSuffix(filePath, "_test.go") {
			return nil
		}
		scanned++
		rel, relErr := filepath.Rel(root, filePath)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)
		pkgDir := filepath.ToSlash(filepath.Dir(rel))
		file, parseErr := parser.ParseFile(token.NewFileSet(), filePath, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		allowed := allowedThirdParty[pkgDir]
		for _, spec := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				return unquoteErr
			}
			if importPath == "github.com/Timatoot/telltale/internal" || strings.HasPrefix(importPath, "github.com/Timatoot/telltale/internal/") {
				t.Errorf("%s imports forbidden internal package %q; public pkg packages must remain independent", relSlash, importPath)
				continue
			}
			if importPath == "net" || strings.HasPrefix(importPath, "net/") {
				t.Errorf("%s imports forbidden network package %q; public pkg packages must not access the network", relSlash, importPath)
				continue
			}
			if importPath == "os/exec" || importPath == "syscall" || importPath == "plugin" ||
				importPath == "golang.org/x/sys" || strings.HasPrefix(importPath, "golang.org/x/sys/") {
				t.Errorf("%s imports forbidden subprocess/system package %q; public pkg packages must remain pure Go", relSlash, importPath)
				continue
			}
			if guardrailIsStdlib(importPath) {
				continue
			}
			if allowed != nil && allowed[importPath] {
				continue
			}
			if allowed == nil {
				t.Errorf("%s imports third-party package %q but package directory %q has no purity allowlist", relSlash, importPath, pkgDir)
				continue
			}
			t.Errorf("%s imports disallowed non-stdlib package %q for %s", relSlash, importPath, pkgDir)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk pkg tree: %v", err)
	}
	if scanned == 0 {
		t.Fatal("no non-test Go files scanned under pkg/")
	}
}

func guardrailIsStdlib(importPath string) bool {
	first := strings.SplitN(importPath, "/", 2)[0]
	return first != "" && !strings.Contains(first, ".")
}

func TestOfflinePackagesDoNotImportNetworkedPackages(t *testing.T) {
	root := guardrailRepoRoot(t)
	const modulePrefix = "github.com/Timatoot/telltale/"
	networked := []string{
		modulePrefix + "internal/rawprobe",
		modulePrefix + "internal/probe",
		modulePrefix + "internal/eval",
	}
	isNetworked := func(importPath string) bool {
		for _, prefix := range networked {
			if importPath == prefix || strings.HasPrefix(importPath, prefix+"/") {
				return true
			}
		}
		return false
	}
	// internal/sandbox/seccomp serves an in-process loopback HTTP responder for
	// synthetic RFC 5737 seccomp FD grafting; it never opens outbound sockets.
	netHTTPAllowed := map[string]bool{
		modulePrefix + "internal/sandbox/seccomp": true,
	}
	offlineDirs := []string{
		"cmd/telltale-sweep",
		"internal/audit",
		"internal/ingest",
		"internal/extract",
		"internal/opengrep",
		"internal/rules",
		"internal/model",
		"internal/report",
		"internal/sandbox",
		"internal/verify",
		"pkg",
	}
	pkgImports := make(map[string]map[string]string)
	pkgProdImports := make(map[string]map[string]string)
	scanDir := func(dir string) int {
		scanned := 0
		err := filepath.WalkDir(filepath.Join(root, dir), func(filePath string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(filePath, ".go") {
				return nil
			}
			scanned++
			relDir, relErr := filepath.Rel(root, filepath.Dir(filePath))
			if relErr != nil {
				return relErr
			}
			pkgPath := modulePrefix + filepath.ToSlash(relDir)
			file, parseErr := parser.ParseFile(token.NewFileSet(), filePath, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			if pkgImports[pkgPath] == nil {
				pkgImports[pkgPath] = make(map[string]string)
			}
			isTest := strings.HasSuffix(filePath, "_test.go")
			if !isTest && pkgProdImports[pkgPath] == nil {
				pkgProdImports[pkgPath] = make(map[string]string)
			}
			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil {
					return unquoteErr
				}
				if _, exists := pkgImports[pkgPath][importPath]; !exists {
					pkgImports[pkgPath][importPath] = filePath
				}
				if !isTest {
					if _, exists := pkgProdImports[pkgPath][importPath]; !exists {
						pkgProdImports[pkgPath][importPath] = filePath
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
		return scanned
	}
	for _, dir := range offlineDirs {
		if scanned := scanDir(dir); scanned == 0 {
			t.Fatalf("no Go files scanned in %s", dir)
		}
	}
	var seeds []string
	for _, dir := range offlineDirs {
		prefix := modulePrefix + dir
		for pkg := range pkgImports {
			if pkg == prefix || strings.HasPrefix(pkg, prefix+"/") {
				seeds = append(seeds, pkg)
			}
		}
	}
	if len(seeds) == 0 {
		t.Fatal("no offline packages discovered")
	}
	sort.Strings(seeds)
	reportedNetHTTP := make(map[string]bool)
	for _, seed := range seeds {
		visited := map[string]bool{seed: true}
		queue := []string{seed}
		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]
			if srcFile, ok := pkgProdImports[curr]["net/http"]; ok && !netHTTPAllowed[curr] && !reportedNetHTTP[curr] {
				reportedNetHTTP[curr] = true
				t.Errorf("offline package %s imports net/http directly (%s)", curr, srcFile)
			}
			for _, imported := range guardrailSortedKeys(pkgImports[curr]) {
				srcFile := pkgImports[curr][imported]
				if isNetworked(imported) {
					t.Errorf("offline package %s reaches forbidden networked package %s (via %s)", seed, imported, srcFile)
					continue
				}
				if !strings.HasPrefix(imported, modulePrefix) || visited[imported] {
					continue
				}
				visited[imported] = true
				rel := strings.TrimPrefix(imported, modulePrefix)
				if _, known := pkgImports[imported]; !known {
					scanDir(rel)
				}
				queue = append(queue, imported)
			}
		}
	}
}

func guardrailSortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func TestNoShellSubprocessExecution(t *testing.T) {
	root := guardrailRepoRoot(t)
	shellBinaries := map[string]bool{
		"sh":         true,
		"/bin/sh":    true,
		"bash":       true,
		"/bin/bash":  true,
		"zsh":        true,
		"dash":       true,
		"cmd":        true,
		"cmd.exe":    true,
		"powershell": true,
		"pwsh":       true,
	}
	scanned := 0
	for _, top := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(filePath string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(filePath, ".go") || strings.HasSuffix(filePath, "_test.go") {
				return nil
			}
			scanned++
			rel, relErr := filepath.Rel(root, filePath)
			if relErr != nil {
				return relErr
			}
			relSlash := filepath.ToSlash(rel)
			fset := token.NewFileSet()
			file, parseErr := parser.ParseFile(fset, filePath, nil, 0)
			if parseErr != nil {
				return parseErr
			}
			execNames := map[string]bool{}
			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil {
					return unquoteErr
				}
				if importPath != "os/exec" {
					continue
				}
				switch {
				case spec.Name == nil:
					execNames["exec"] = true
				case spec.Name.Name == ".":
					execNames["."] = true
				case spec.Name.Name != "_":
					execNames[spec.Name.Name] = true
				}
			}
			if len(execNames) == 0 {
				return nil
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				funcName := ""
				switch fun := call.Fun.(type) {
				case *ast.SelectorExpr:
					ident, identOK := fun.X.(*ast.Ident)
					if !identOK || !execNames[ident.Name] {
						return true
					}
					funcName = fun.Sel.Name
				case *ast.Ident:
					if !execNames["."] {
						return true
					}
					funcName = fun.Name
				default:
					return true
				}
				if funcName != "Command" && funcName != "CommandContext" {
					return true
				}
				argIndex := 0
				if funcName == "CommandContext" {
					argIndex = 1
				}
				if len(call.Args) <= argIndex {
					return true
				}
				name, ok := guardrailStringLiteral(call.Args[argIndex])
				if !ok || !guardrailIsShell(name, shellBinaries) {
					return true
				}
				line := fset.Position(call.Pos()).Line
				t.Errorf("%s:%d: %s invokes shell binary %q", relSlash, line, funcName, name)
				for i := argIndex + 1; i < len(call.Args); i++ {
					arg, ok := guardrailStringLiteral(call.Args[i])
					if !ok {
						continue
					}
					if arg == "-c" || strings.EqualFold(arg, "/c") {
						t.Errorf("%s:%d: %s passes shell execution flag %q to %q", relSlash, line, funcName, arg, name)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", top, err)
		}
	}
	if scanned == 0 {
		t.Fatal("no non-test Go files scanned under cmd/, internal/, pkg/")
	}
}

func guardrailStringLiteral(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return value, true
}

func guardrailIsShell(name string, shells map[string]bool) bool {
	if shells[strings.ToLower(name)] {
		return true
	}
	normalized := strings.ReplaceAll(name, "\\", "/")
	return shells[strings.ToLower(path.Base(normalized))]
}
