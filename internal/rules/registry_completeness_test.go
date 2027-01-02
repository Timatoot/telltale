package rules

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
	ruleIDPattern  = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$`)
	cwePattern     = regexp.MustCompile(`^CWE-[0-9]+$`)
	owaspPattern   = regexp.MustCompile(`^(?:MCP|AST)[0-9]{2}$`)
	checkIDPattern = regexp.MustCompile(`^[A-Z][A-Z0-9]*-[0-9]{2}$`)
)

func registryRepoRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repository root: %v", err)
	}
	return root
}

func validSeverity(severity model.Severity) bool {
	switch severity {
	case model.Critical, model.High, model.Medium, model.Low, model.Info:
		return true
	default:
		return false
	}
}

func validFamily(family model.Family) bool {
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

func validNormative(level model.NormativeLevel) bool {
	switch level {
	case model.NormativeMUST, model.NormativeSHOULD, model.NormativeDeprecated:
		return true
	default:
		return false
	}
}

func registryLivingDocs(t *testing.T, root string) []string {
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

func docHasRuleEntry(docs []string, id string) bool {
	entry := "| `" + id + "` |"
	for _, doc := range docs {
		if strings.Contains(doc, entry) {
			return true
		}
	}
	return false
}

func registryConstNames(t *testing.T, root string, ids map[string]bool) map[string][]string {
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
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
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
					val, err := strconv.Unquote(lit.Value)
					if err != nil || !ids[val] {
						continue
					}
					byName[name.Name] = append(byName[name.Name], val)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("index rule constants: %v", err)
	}
	return byName
}

func registryTestReferences(t *testing.T, root string, ids map[string]bool) map[string][]string {
	t.Helper()
	constNames := registryConstNames(t, root, ids)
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
					return !isRuleIDRune(r)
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
		t.Fatalf("scan test references: %v", err)
	}
	return refs
}

func registryFixtureReferences(t *testing.T, root string, ids map[string]bool) map[string][]string {
	t.Helper()
	refs := make(map[string][]string)
	rootFS := os.DirFS(root)
	fixtureRoot := filepath.Join(root, "testdata", "fixtures")
	err := filepath.WalkDir(fixtureRoot, func(path string, entry os.DirEntry, walkErr error) error {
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
			if fixtureContainsID(content, id) {
				refs[id] = append(refs[id], rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan fixture references: %v", err)
	}
	return refs
}

func fixtureContainsID(content, id string) bool {
	offset := 0
	for {
		idx := strings.Index(content[offset:], id)
		if idx < 0 {
			return false
		}
		idx += offset
		startOK := idx == 0 || !isRuleIDChar(content[idx-1])
		end := idx + len(id)
		endOK := end == len(content) || !isRuleIDChar(content[end])
		if startOK && endOK {
			return true
		}
		offset = idx + 1
	}
}

func isRuleIDChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}

func isRuleIDRune(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-'
}

func pkgRuleConstantIDs(t *testing.T, root string) map[string]string {
	t.Helper()
	found := make(map[string]string)
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(root, "pkg"), func(path string, entry os.DirEntry, walkErr error) error {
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
					if !strings.HasPrefix(name.Name, "Rule") || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					value, err := strconv.Unquote(lit.Value)
					if err != nil {
						continue
					}
					rel, _ := filepath.Rel(root, path)
					found[value] = filepath.ToSlash(rel) + ":" + name.Name
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan pkg rule constants: %v", err)
	}
	return found
}

func TestStaticRuleRegistryCompleteness(t *testing.T) {
	root := registryRepoRoot(t)
	docs := registryLivingDocs(t, root)

	registries := []struct {
		name string
		ids  []string
	}{}
	collect := func(name string, m map[string]rule) {
		ids := make([]string, 0, len(m))
		for id := range m {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		registries = append(registries, struct {
			name string
			ids  []string
		}{name: name, ids: ids})
	}
	collect("catalog", catalog)
	collect("skillCatalog", skillCatalog)
	collect("appCatalog", appCatalog)
	collect("poisonSurfaceCatalog", poisonSurfaceCatalog)
	collect("chainCatalog", chainCatalog)
	collect("wifCatalog", wifCatalog)

	ids := make(map[string]bool)
	owners := make(map[string][]string)
	for _, registry := range registries {
		for _, id := range registry.ids {
			ids[id] = true
			owners[id] = append(owners[id], registry.name)
		}
	}
	if len(ids) == 0 {
		t.Fatal("static rule registry is empty")
	}

	testRefs := registryTestReferences(t, root, ids)
	fixtureRefs := registryFixtureReferences(t, root, ids)

	var sortedIDs []string
	for id := range ids {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)
	for _, id := range sortedIDs {
		if !ruleIDPattern.MatchString(id) {
			t.Errorf("registry id %q does not match rule ID format", id)
		}
		if len(owners[id]) > 1 {
			t.Errorf("rule %s registered in multiple static catalogs: %v", id, owners[id])
		}
		finding, ok := FindingMetadata(id)
		if !ok {
			t.Errorf("FindingMetadata(%q) returned ok=false for registered rule", id)
			continue
		}
		if finding.ID != id {
			t.Errorf("FindingMetadata(%q).ID = %q", id, finding.ID)
		}
		if !validSeverity(finding.Severity) {
			t.Errorf("rule %s has invalid severity %q", id, finding.Severity)
		}
		if !validFamily(finding.Family) {
			t.Errorf("rule %s has invalid family %q", id, finding.Family)
		}
		if strings.TrimSpace(finding.Title) == "" || strings.TrimSpace(finding.Summary) == "" || strings.TrimSpace(finding.Remediation) == "" {
			t.Errorf("rule %s has empty title/summary/remediation", id)
		}
		if len(finding.Mappings.CWE) == 0 {
			t.Errorf("rule %s has no CWE mappings", id)
		}
		for _, cwe := range finding.Mappings.CWE {
			if !cwePattern.MatchString(cwe) {
				t.Errorf("rule %s has invalid CWE %q", id, cwe)
			}
		}
		if !docHasRuleEntry(docs, id) {
			t.Errorf("rule %s has no table entry in living rule documentation", id)
		}
		if len(testRefs[id]) == 0 && len(fixtureRefs[id]) == 0 {
			t.Errorf("rule %s has no active *_test.go or testdata/fixtures/ reference", id)
		}
	}

	for id, extra := range staticRuleV13Metadata {
		if !ids[id] {
			t.Errorf("staticRuleV13Metadata key %q is not in a static rule catalog", id)
		}
		if !validNormative(extra.normativeLevel) {
			t.Errorf("staticRuleV13Metadata[%s] has invalid normative level %q", id, extra.normativeLevel)
		}
		if len(extra.owasp) == 0 {
			t.Errorf("staticRuleV13Metadata[%s] has no OWASP mappings", id)
		}
		for _, owasp := range extra.owasp {
			if !owaspPattern.MatchString(owasp) {
				t.Errorf("staticRuleV13Metadata[%s] has invalid OWASP mapping %q", id, owasp)
			}
		}
		for _, ref := range extra.specRefs {
			if strings.TrimSpace(ref) == "" {
				t.Errorf("staticRuleV13Metadata[%s] has empty spec ref", id)
			}
		}
		if extra.checkID != "" && !checkIDPattern.MatchString(extra.checkID) {
			t.Errorf("staticRuleV13Metadata[%s] has invalid check ID %q", id, extra.checkID)
		}
	}

	for id, origin := range pkgRuleConstantIDs(t, root) {
		if !ids[id] {
			t.Errorf("pkg rule constant %s (%s) is not registered in a static rule catalog", id, origin)
		}
	}
}
