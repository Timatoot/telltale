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
	const evalPkg = "github.com/Timatoot/telltale/internal/eval"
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
		"cmd/telltale-sweep",
		"pkg",
	}
	for _, dir := range offlineDirs {
		scanned := 0
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			scanned++
			file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil {
					return unquoteErr
				}
				if importPath == evalPkg || strings.HasPrefix(importPath, evalPkg+"/") {
					t.Errorf("%s imports forbidden evaluation package %s", path, importPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
		if scanned == 0 {
			t.Fatalf("no Go files scanned in %s", dir)
		}
	}
}
