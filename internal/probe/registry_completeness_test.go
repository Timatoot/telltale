package probe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

var (
	probeFindingIDPattern = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$`)
	probeCWEPattern       = regexp.MustCompile(`^CWE-[0-9]+$`)
	probeOWASPPattern     = regexp.MustCompile(`^(?:MCP|AST)[0-9]{2}$`)
	probeCheckIDPattern   = regexp.MustCompile(`^[A-Z][A-Z0-9]*-[0-9]{2}$`)
)

func probeRepoRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repository root: %v", err)
	}
	return root
}

func probeValidSeverity(severity model.Severity) bool {
	switch severity {
	case model.Critical, model.High, model.Medium, model.Low, model.Info:
		return true
	default:
		return false
	}
}

func probeValidFamily(family model.Family) bool {
	switch family {
	case model.FamilyPoisoning, model.FamilyContractMismatch, model.FamilyFilesystemEscape,
		model.FamilyCommandInjection, model.FamilySSRF, model.FamilySQLInjection,
		model.FamilyTransportSecurity, model.FamilyEnvLeak, model.FamilyHTTPConformance,
		model.FamilyAuthSecurity, model.FamilySchemaHygiene, model.FamilySkillSecurity,
		model.FamilyAppSecurity, model.FamilyExtensionSec, model.FamilyToolChain,
		model.FamilySamplingSecurity:
		return true
	default:
		return false
	}
}

func probeValidNormative(level model.NormativeLevel) bool {
	switch level {
	case model.NormativeMUST, model.NormativeSHOULD, model.NormativeDeprecated:
		return true
	default:
		return false
	}
}

func probeValidEra(era model.ProtocolEra) bool {
	switch era {
	case model.Era20251125, model.Era20260728, model.Era2027Draft:
		return true
	default:
		return false
	}
}

func probeLivingDocs(t *testing.T, root string) []string {
	t.Helper()
	files := []string{
		"AGENTS.md",
		"README.md",
		"docs/SPEC.md",
		"docs/ARCHITECTURE.md",
		"testdata/fixtures/README.md",
	}
	spokes, err := filepath.Glob(filepath.Join(root, "docs", "architecture", "*.md"))
	if err != nil {
		t.Fatalf("glob architecture docs: %v", err)
	}
	sort.Strings(spokes)
	for _, path := range spokes {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			t.Fatalf("rel %s: %v", path, err)
		}
		files = append(files, filepath.ToSlash(rel))
	}
	texts := make([]string, 0, len(files))
	rootFS := os.DirFS(root)
	for _, rel := range files {
		data, err := fs.ReadFile(rootFS, rel)
		if err != nil {
			t.Fatalf("read living doc %s: %v", rel, err)
		}
		texts = append(texts, string(data))
	}
	return texts
}

func probeDocHasEntry(docs []string, id string) bool {
	entry := "| `" + id + "` |"
	for _, doc := range docs {
		if strings.Contains(doc, entry) {
			return true
		}
	}
	return false
}

func probeConstNames(t *testing.T, root string, ids map[string]bool) map[string][]string {
	t.Helper()
	byName := make(map[string][]string)
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == root {
				return nil
			}
			switch entry.Name() {
			case ".git", "tmp", "vendor", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					value, err := strconv.Unquote(lit.Value)
					if err != nil || !ids[value] {
						continue
					}
					byName[name.Name] = append(byName[name.Name], value)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("index probe rule constants: %v", err)
	}
	return byName
}

func probeTestReferences(t *testing.T, root string, ids map[string]bool) map[string][]string {
	t.Helper()
	constNames := probeConstNames(t, root, ids)
	refs := make(map[string][]string)
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == root {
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
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		seen := make(map[string]bool)
		add := func(id string) {
			if seen[id] {
				return
			}
			seen[id] = true
			refs[id] = append(refs[id], rel)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch typed := node.(type) {
			case *ast.BasicLit:
				if typed.Kind != token.STRING {
					return true
				}
				value, err := strconv.Unquote(typed.Value)
				if err != nil {
					return true
				}
				for _, part := range strings.FieldsFunc(value, func(r rune) bool {
					return !probeIsRuleIDRune(r)
				}) {
					if ids[part] {
						add(part)
					}
				}
			case *ast.Ident:
				for _, id := range constNames[typed.Name] {
					add(id)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("scan probe test references: %v", err)
	}
	return refs
}

func probeFixtureReferences(t *testing.T, root string, ids map[string]bool) map[string][]string {
	t.Helper()
	refs := make(map[string][]string)
	rootFS := os.DirFS(root)
	err := filepath.WalkDir(filepath.Join(root, "testdata", "fixtures"), func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		data, readErr := fs.ReadFile(rootFS, rel)
		if readErr != nil {
			return readErr
		}
		content := string(data)
		for id := range ids {
			if probeFixtureContainsID(content, id) {
				refs[id] = append(refs[id], rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan probe fixture references: %v", err)
	}
	return refs
}

func probeFixtureContainsID(content, id string) bool {
	offset := 0
	for {
		idx := strings.Index(content[offset:], id)
		if idx < 0 {
			return false
		}
		idx += offset
		startOK := idx == 0 || !probeIsRuleIDChar(content[idx-1])
		end := idx + len(id)
		endOK := end == len(content) || !probeIsRuleIDChar(content[end])
		if startOK && endOK {
			return true
		}
		offset = idx + 1
	}
}

func probeIsRuleIDChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}

func probeIsRuleIDRune(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-'
}

func TestProbeRuleRegistryCompleteness(t *testing.T) {
	root := probeRepoRoot(t)
	docs := probeLivingDocs(t, root)
	ids := make(map[string]bool, len(findingCatalog))
	sortedIDs := make([]string, 0, len(findingCatalog))
	for id := range findingCatalog {
		ids[id] = true
		sortedIDs = append(sortedIDs, id)
	}
	if len(ids) == 0 {
		t.Fatal("probe finding catalog is empty")
	}
	sort.Strings(sortedIDs)
	testRefs := probeTestReferences(t, root, ids)
	fixtureRefs := probeFixtureReferences(t, root, ids)

	for _, id := range sortedIDs {
		if !probeFindingIDPattern.MatchString(id) {
			t.Errorf("probe finding id %q does not match ID format", id)
		}
		entry := findingCatalog[id]
		if strings.TrimSpace(entry.CheckID) == "" || !probeCheckIDPattern.MatchString(entry.CheckID) {
			t.Errorf("probe finding %s has invalid CheckID %q", id, entry.CheckID)
		}
		if !probeValidSeverity(entry.Severity) {
			t.Errorf("probe finding %s has invalid severity %q", id, entry.Severity)
		}
		if !probeValidFamily(entry.Family) {
			t.Errorf("probe finding %s has invalid family %q", id, entry.Family)
		}
		if len(entry.CWE) == 0 {
			t.Errorf("probe finding %s has no CWE mappings", id)
		}
		for _, cwe := range entry.CWE {
			if !probeCWEPattern.MatchString(cwe) {
				t.Errorf("probe finding %s has invalid CWE %q", id, cwe)
			}
		}
		if len(entry.OWASP) == 0 {
			t.Errorf("probe finding %s has no OWASP mappings", id)
		}
		for _, owasp := range entry.OWASP {
			if !probeOWASPPattern.MatchString(owasp) {
				t.Errorf("probe finding %s has invalid OWASP mapping %q", id, owasp)
			}
		}
		for _, ref := range entry.SpecRefs {
			if strings.TrimSpace(ref) == "" {
				t.Errorf("probe finding %s has empty spec ref", id)
			}
		}
		if !probeValidNormative(entry.NormativeLevel) {
			t.Errorf("probe finding %s has invalid normative level %q", id, entry.NormativeLevel)
		}
		if entry.Era != "" && !probeValidEra(entry.Era) {
			t.Errorf("probe finding %s has invalid era %q", id, entry.Era)
		}
		if strings.TrimSpace(entry.Title) == "" || strings.TrimSpace(entry.Summary) == "" || strings.TrimSpace(entry.Remediation) == "" {
			t.Errorf("probe finding %s has empty title/summary/remediation", id)
		}
		if !probeDocHasEntry(docs, id) {
			t.Errorf("probe finding %s has no table entry in living rule documentation", id)
		}
		if len(testRefs[id]) == 0 && len(fixtureRefs[id]) == 0 {
			t.Errorf("probe finding %s has no active *_test.go or testdata/fixtures/ reference", id)
		}
	}
}
