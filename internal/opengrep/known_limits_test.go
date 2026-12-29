package opengrep

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
)

// Minimal synthetic PEP 695 examples matching the documented upstream limit.
const pep695SyntheticSource = `def identity[T](value: T) -> T:
    return value

def translated[**P, R](func, /, *args, **kwargs):
    return func
`

func TestDocumentedPEP695PartialParsingRemainsCoverageGap(t *testing.T) {
	repo := t.TempDir()
	if err := os.CopyFS(repo, os.DirFS("../../testdata/fixtures/opengrep")); err != nil {
		t.Fatal(err)
	}
	const file = "python312_pep695.py"
	if err := os.WriteFile(filepath.Join(repo, file), []byte(pep695SyntheticSource), 0o600); err != nil {
		t.Fatal(err)
	}
	a := analyzer(t)
	s, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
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
[ "$target" = "$SNAPSHOT" ]
printf '{"results":[],"paths":{"scanned":["python312_pep695.py","read.py","benign.py","ts_nosem.ts"]},"errors":[{"path":"%s/python312_pep695.py","type":["PartialParsing",["synthetic PEP 695 type parameters"]],"level":"error"}]}' "$target"
exit 3`)
	t.Setenv("SNAPSHOT", s.Dir())
	t.Setenv("VERSION", "2.1.0")

	version, err := a.Preflight(t.Context())
	if err != nil || version != "2.1.0" {
		t.Fatalf("preflight = %q, %v", version, err)
	}
	result, err := a.Analyze(t.Context(), s)
	want := Result{
		ParseErrors: []model.ParseError{{
			Path:   file,
			Engine: "opengrep",
			Reason: "PartialParsing",
		}},
	}
	if err != nil || !reflect.DeepEqual(result, want) {
		t.Fatalf("analyze = %+v, %v; want %+v", result, err, want)
	}
}
