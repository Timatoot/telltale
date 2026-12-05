package ingest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestTSConfigJSONC(t *testing.T) {
	const data = "\xef\xbb\xbf" + `{ // workspace config
		"extends": "@tsconfig/node22/tsconfig.json",
		"references": [{"path": "../../outside"}],
		"compilerOptions": {
			"plugins": [{"name": "ignored"}],
			"baseUrl": ".", /* between fields */
			"paths": {
				"@/*": ["src/*", "../shared/*", /* fallback */],
				"~/*": ["./lib/*"],
				"quote\"///*": ["kept,}/file"],
			},
		},
	} // eof`
	c, ok, err := readTSConfig(strings.NewReader(data), "packages/a")
	if err != nil || !ok || c.Dir != "packages/a" || c.BaseURL != "packages/a" || len(c.Paths) != 3 {
		t.Fatalf("parsed config = %+v, ok %v, err %v", c, ok, err)
	}
	for pattern, want := range map[string][]string{
		"@/*":        {"packages/a/src/*", "packages/shared/*"},
		"~/*":        {"packages/a/lib/*"},
		`quote"///*`: {"packages/a/kept,}/file"},
	} {
		if got := c.Targets(pattern); !slices.Equal(got, want) {
			t.Errorf("targets for %q = %v, want %v", pattern, got, want)
		}
	}
}

func TestTSConfigMalformed(t *testing.T) {
	for _, data := range []string{
		`{,}`, `{"ignored":[,]}`, `{"ignored":[1,,]}`, `{"ignored":1/*c*/2}`,
		`{"ignored":true,/*`, `{"ignored":"unfinished}`, `{} {}`, `null`,
		`{"compilerOptions":{"paths":{"@":"src"}}}`, `{"compilerOptions":{"paths":{"@/*":null}}}`,
		`{"compilerOptions":{"paths":{"@/*":["src/*",null]}}}`,
		`{"compilerOptions":{"baseUrl":17}}`, `{"compilerOptions":{"baseUrl":"src/*"}}`,
		`{"compilerOptions":{"baseUrl":"../../../outside"}}`, `{"compilerOptions":{"baseUrl":"/root"}}`,
		"{\"compilerOptions\":{\"baseUrl\":\"\xff\"}}",
		`{"ignored":` + strings.Repeat("[", maxTSConfigDepth) + "0" + strings.Repeat("]", maxTSConfigDepth) + "}",
	} {
		if c, ok, err := readTSConfig(strings.NewReader(data), "packages/a"); ok || err != nil {
			t.Errorf("accepted malformed or unsafe config: %+v, ok %v, err %v (input %.48q)", c, ok, err, data)
		}
	}
}

func TestTSConfigTargetContainment(t *testing.T) {
	const data = `{"compilerOptions":{"paths":{"x":["/etc/*","../../outside/*","C:/../outside","\\\\server\\share","safe/./folder/../*","../shared/*","*/../removed","src/*/dir/../keep"],"y":["../.."]}}}`
	c, ok, err := readTSConfig(strings.NewReader(data), "pkg")
	if err != nil || !ok || c.BaseURL != "" || len(c.Paths) != 1 || !slices.Equal(c.Targets("x"), []string{"pkg/safe/*", "shared/*", "pkg/src/*/keep"}) {
		t.Fatalf("config = %+v, ok %v, err %v", c, ok, err)
	}
	c, ok, err = readTSConfig(strings.NewReader(`{"compilerOptions":{"baseUrl":"../lib","paths":{"x":["src/*"]}}}`), "pkg")
	if err != nil || !ok || c.BaseURL != "lib" || !slices.Equal(c.Targets("x"), []string{"lib/src/*"}) {
		t.Fatalf("config with explicit baseUrl = %+v, ok %v, err %v", c, ok, err)
	}
}

func TestTSConfigByteLimit(t *testing.T) {
	for _, n := range []int{256 << 10, (256 << 10) + 1, 512 << 10} {
		r := strings.NewReader("{}" + strings.Repeat(" ", n-2))
		_, ok, err := readTSConfig(r, ".")
		if err != nil || ok != (n == 256<<10) || n-r.Len() != min(n, (256<<10)+1) {
			t.Fatalf("size %d: accepted %v, bytes read %d, err %v", n, ok, n-r.Len(), err)
		}
	}
}

func TestTSConfigMappingLimits(t *testing.T) {
	for _, tc := range []struct {
		patterns, targets int
		want              bool
	}{{256, 8, true}, {257, 1, false}, {1, 9, false}} {
		paths := make(map[string][]string)
		for i := range tc.patterns {
			paths[fmt.Sprint(i)] = slices.Repeat([]string{"src/*"}, tc.targets)
		}
		data, err := json.Marshal(map[string]any{"compilerOptions": map[string]any{"paths": paths}})
		if err != nil {
			t.Fatal(err)
		}
		c, ok, err := readTSConfig(bytes.NewReader(data), ".")
		if err != nil || ok != tc.want || (ok && (len(c.Paths) != tc.patterns || len(c.Targets("0")) != tc.targets)) {
			t.Fatalf("%d patterns, %d targets: accepted %v, err %v", tc.patterns, tc.targets, ok, err)
		}
	}
}
