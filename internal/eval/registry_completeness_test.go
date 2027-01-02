package eval

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/rules"
)

var (
	evalFindingIDPattern = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$`)
	evalCheckIDPattern   = regexp.MustCompile(`^[A-Z]+-[0-9]{2}$`)
)

// TestEvalFindingIDsRegistered guards the Stage 2 eval boundary: eval has no
// separate finding catalog and must only emit or route finding IDs registered
// in the authoritative static rule registry.
func TestEvalFindingIDsRegistered(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repository root: %v", err)
	}
	familyPrefixes := []string{
		"APP-", "AUTH-", "CHAIN-", "CMD-", "CONTRACT-", "ENV-", "FS-", "POISON-",
		"SAMPLING-", "SCHEMA-", "SECRET-RETURN-LEAK", "SKILL-", "SQL-", "SSRF-", "TRANSPORT-",
	}
	matchesFamily := func(value string) bool {
		for _, prefix := range familyPrefixes {
			if strings.HasPrefix(value, prefix) {
				return true
			}
		}
		return false
	}
	literals := make(map[string]bool)
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(root, "internal", "eval"), func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(file, func(node ast.Node) bool {
			lit, ok := node.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			if evalFindingIDPattern.MatchString(value) && matchesFamily(value) && !strings.HasSuffix(value, "-") && !evalCheckIDPattern.MatchString(value) {
				literals[value] = true
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("scan internal/eval sources: %v", err)
	}
	var sorted []string
	for value := range literals {
		sorted = append(sorted, value)
	}
	sort.Strings(sorted)
	if len(sorted) == 0 {
		t.Fatal("no eval finding ID literals found to validate")
	}
	for _, id := range sorted {
		if _, ok := rules.FindingMetadata(id); !ok {
			t.Errorf("internal/eval references unregistered finding ID %q", id)
		}
	}
	for _, id := range []string{rules.StatefulRugPull, rules.BehavioralExfil} {
		meta, ok := rules.FindingMetadata(id)
		if !ok || (meta.Mappings.CheckID != "DYN-01" && meta.Mappings.CheckID != "EVAL-01") {
			t.Errorf("eval runtime finding %s missing DYN-01/EVAL-01 metadata: %+v (ok=%v)", id, meta, ok)
		}
	}
}
