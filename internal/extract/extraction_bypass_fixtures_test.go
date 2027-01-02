package extract_test

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
)

func TestExtractionBypassAndBenignFixtures(t *testing.T) {
	const fixturesRoot = "../../testdata/fixtures"

	t.Run("bypasses_extractor", func(t *testing.T) {
		snap, err := ingest.CreateSnapshot(t.Context(), filepath.Join(fixturesRoot, "bypasses_extractor"), t.TempDir())
		if err != nil {
			t.Fatalf("create snapshot: %v", err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})

		res, err := extract.ExtractWithMatches(t.Context(), snap, nil)
		if err != nil {
			t.Fatalf("extract: %v", err)
		}
		if len(res.ParseErrors) != 0 || len(res.UnresolvedRegistrations) != 0 || len(res.UnresolvedDescriptions) != 0 {
			t.Fatalf("unexpected extraction gaps: parse_errors=%+v unresolved_reg=%+v unresolved_desc=%+v",
				res.ParseErrors, res.UnresolvedRegistrations, res.UnresolvedDescriptions)
		}

		wantTools := []string{
			"py:py_class_method_register.py:health_check",
			"py:py_class_method_register.py:run_query",
			"py:py_decorator_alias.py:get_document",
			"py:py_decorator_alias.py:search",
			"py:py_factory_wrapper.py:read_file",
			"py:py_lowlevel_server_split.py:read_file",
			"ts:src/server.ts:get_time",
			"ts:src/server.ts:get_weather",
			"ts:tools/fetch.ts:fetch_url",
			"ts:ts_class_wrapper.ts:get_weather",
			"ts:ts_class_wrapper.ts:search_docs",
			"ts:ts_register_tool_method.ts:get_weather",
			"ts:ts_split_request_handler.ts:get_weather",
		}
		gotTools := make([]string, 0, len(res.Tools))
		for _, tool := range res.Tools {
			gotTools = append(gotTools, tool.ToolID)
		}
		slices.Sort(gotTools)
		if !slices.Equal(gotTools, wantTools) {
			t.Fatalf("tools = %v, want %v", gotTools, wantTools)
		}
	})

	for _, tc := range []struct {
		dir        string
		tools      int
		transports int
	}{
		{"bypasses_cmd", 11, 10},
		{"bypasses_eval_fs", 19, 13},
		{"bypasses_sql_ssrf", 7, 7},
		{"false_positive_benign", 41, 35},
		{"false_positive_transport_benign", 4, 4},
		{"false_positive_transport_scoped", 13, 13},
		{"false_negative_vuln", 53, 9},
		{"false_negative_benign", 43, 9},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			snap, err := ingest.CreateSnapshot(t.Context(), filepath.Join(fixturesRoot, tc.dir), t.TempDir())
			if err != nil {
				t.Fatalf("create snapshot %s: %v", tc.dir, err)
			}
			t.Cleanup(func() {
				if err := snap.Close(); err != nil {
					t.Error(err)
				}
			})

			res, err := extract.ExtractWithMatches(t.Context(), snap, nil)
			if err != nil {
				t.Fatalf("extract %s: %v", tc.dir, err)
			}
			if len(res.ParseErrors) != 0 || len(res.UnresolvedRegistrations) != 0 || len(res.UnresolvedDescriptions) != 0 {
				t.Fatalf("%s extraction gaps: parse_errors=%+v unresolved_reg=%+v unresolved_desc=%+v",
					tc.dir, res.ParseErrors, res.UnresolvedRegistrations, res.UnresolvedDescriptions)
			}
			if len(res.Tools) != tc.tools || len(res.Transports) != tc.transports {
				t.Fatalf("%s extracted tools=%d transports=%d, want tools=%d transports=%d",
					tc.dir, len(res.Tools), len(res.Transports), tc.tools, tc.transports)
			}
		})
	}
}
