package eval

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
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
