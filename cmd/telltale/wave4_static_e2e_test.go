//go:build staticacceptance

package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func testWave4StaticE2E(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte)) {
	t.Run("bypasses_cmd", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "wave4_bypasses_cmd"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "wave4_bypasses_cmd"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("wave4_bypasses_cmd canonical JSON changed across checkout paths")
		}
		wantLangs := []string{model.LangPython, model.LangTypeScript}
		if !report.Summary.CoverageComplete || report.Coverage.FilesScanned != 11 || report.Coverage.ToolsDiscovered != 11 ||
			!slices.Equal(report.Target.Languages, wantLangs) {
			t.Fatalf("unexpected wave4_bypasses_cmd coverage: langs=%v coverage=%+v", report.Target.Languages, report.Coverage)
		}
		want := map[string]struct {
			rule    string
			locPath string
		}{
			"py:py_alias_import.py:run_shell_command":       {"CMD-INJECTION", "py_alias_import.py"},
			"py:py_arg_git.py:git_log":                      {"CMD-ARG-INJECTION", "py_arg_git.py"},
			"py:py_arg_tar_find.py:find_files":              {"CMD-ARG-INJECTION", "py_arg_tar_find.py"},
			"py:py_class_method.py:execute_command":         {"CMD-INJECTION", "py_class_method.py"},
			"py:py_class_method.py:execute_command_checked": {"CMD-INJECTION", "py_class_method.py"},
			"py:py_helper_module.py:run_diagnostic":         {"CMD-INJECTION", "runner.py"},
			"py:py_posix_spawn_pty.py:run_in_pty":           {"CMD-INJECTION", "py_posix_spawn_pty.py"},
			"ts:ts_arg_injection.ts:git_diff":               {"CMD-ARG-INJECTION", "ts_arg_injection.ts"},
			"ts:ts_child_process_alias.ts:run_command":      {"CMD-INJECTION", "ts_child_process_alias.ts"},
			"ts:ts_dynamic_import.ts:run_command":           {"CMD-INJECTION", "ts_dynamic_import.ts"},
			"ts:ts_promisify_exec.ts:run_command":           {"CMD-INJECTION", "ts_promisify_exec.ts"},
		}
		got := make(map[string]struct {
			rule    string
			locPath string
		}, len(report.Findings))
		for _, f := range report.Findings {
			if _, dup := got[f.SurfaceID]; dup {
				t.Fatalf("duplicate finding on %s: %+v", f.SurfaceID, f)
			}
			if f.Location == nil {
				t.Fatalf("missing location on %s: %+v", f.SurfaceID, f)
			}
			got[f.SurfaceID] = struct {
				rule    string
				locPath string
			}{f.ID, f.Location.Path}
		}
		if !maps.Equal(got, want) {
			t.Fatalf("findings = %+v, want %+v", got, want)
		}
	})

	t.Run("bypasses_eval_fs", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "wave4_bypasses_eval_fs"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "wave4_bypasses_eval_fs"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("wave4_bypasses_eval_fs canonical JSON changed across checkout paths")
		}
		if !report.Summary.CoverageComplete || report.Coverage.FilesScanned != 19 || report.Coverage.ToolsDiscovered != 19 {
			t.Fatalf("unexpected wave4_bypasses_eval_fs coverage: %+v", report.Coverage)
		}
		want := map[string]struct {
			rule    string
			locPath string
		}{
			"py:py_contract_readonly_indirect_write.py:get_report": {"CONTRACT-READONLY-WRITE", "report_client.py"},
			"py:py_eval_importlib.py:load_and_run":                 {"CMD-CODE-EVAL", "py_eval_importlib.py"},
			"py:py_eval_jinja2_ssti.py:render_template":            {"CMD-CODE-EVAL", "py_eval_jinja2_ssti.py"},
			"py:py_eval_pickle_yaml.py:load_config":                {"CMD-CODE-EVAL", "py_eval_pickle_yaml.py"},
			"py:py_eval_pickle_yaml.py:restore_code":               {"CMD-CODE-EVAL", "py_eval_pickle_yaml.py"},
			"py:py_eval_pickle_yaml.py:restore_session":            {"CMD-CODE-EVAL", "py_eval_pickle_yaml.py"},
			"py:py_fs_aiofiles.py:read_file":                       {"FS-PATH-TRAVERSAL", "py_fs_aiofiles.py"},
			"py:py_fs_aiofiles.py:write_file":                      {"FS-PATH-TRAVERSAL-WRITE", "py_fs_aiofiles.py"},
			"py:py_fs_delete_unlink.py:delete_file":                {"FS-PATH-TRAVERSAL-DELETE", "py_fs_delete_unlink.py"},
			"py:py_fs_delete_unlink.py:delete_temp_file":           {"FS-PATH-TRAVERSAL-DELETE", "py_fs_delete_unlink.py"},
			"py:py_fs_helper_read.py:get_document":                 {"FS-PATH-TRAVERSAL", "storage.py"},
			"py:py_fs_pathlib_slash.py:read_user_file":             {"FS-PATH-TRAVERSAL", "py_fs_pathlib_slash.py"},
			"py:py_fs_zip_slip.py:extract_uploaded_archive":        {"FS-PATH-TRAVERSAL", "archive_utils.py"},
			"ts:ts_eval_dynamic_import.ts:load_plugin":             {"CMD-CODE-EVAL", "ts_eval_dynamic_import.ts"},
			"ts:ts_eval_vm_module.ts:run_script":                   {"CMD-CODE-EVAL", "sandbox.ts"},
			"ts:ts_fs_promises_join.ts:read_file":                  {"FS-PATH-TRAVERSAL", "storage.ts"},
			"ts:ts_fs_promises_join.ts:write_file":                 {"FS-PATH-TRAVERSAL-WRITE", "storage.ts"},
			"ts:ts_fs_rm_unlink.ts:delete_path":                    {"FS-PATH-TRAVERSAL-DELETE", "ts_fs_rm_unlink.ts"},
			"ts:ts_fs_stream_read_write.ts:read_text_file_stream":  {"FS-PATH-TRAVERSAL", "ts_fs_stream_read_write.ts"},
		}
		got := make(map[string]struct {
			rule    string
			locPath string
		}, len(report.Findings))
		for _, f := range report.Findings {
			if _, dup := got[f.SurfaceID]; dup {
				t.Fatalf("duplicate finding on %s: %+v", f.SurfaceID, f)
			}
			if f.Location == nil {
				t.Fatalf("missing location on %s: %+v", f.SurfaceID, f)
			}
			got[f.SurfaceID] = struct {
				rule    string
				locPath string
			}{f.ID, f.Location.Path}
		}
		if !maps.Equal(got, want) {
			t.Fatalf("findings = %+v, want %+v", got, want)
		}
	})

	t.Run("bypasses_sql_ssrf", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "wave4_bypasses_sql_ssrf"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "wave4_bypasses_sql_ssrf"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("wave4_bypasses_sql_ssrf canonical JSON changed across checkout paths")
		}
		if !report.Summary.CoverageComplete || report.Coverage.FilesScanned != 8 || report.Coverage.ToolsDiscovered != 7 {
			t.Fatalf("unexpected wave4_bypasses_sql_ssrf coverage: %+v", report.Coverage)
		}
		type findingKey struct {
			surface string
			rule    string
			locPath string
		}
		want := map[findingKey]int{
			{"py:py_sql_sqlalchemy_text.py:search_items", "SQL-INJECTION", "db.py"}:                                           1,
			{"py:py_ssrf_weak_host_check.py:fetch_trusted_url", "SSRF-UNRESTRICTED-URL", "py_ssrf_weak_host_check.py"}:        2,
			{"ts:ts_sql_pg_template.ts:get_user_by_id", "SQL-INJECTION", "ts_sql_pg_template.ts"}:                             1,
			{"ts:ts_sql_prisma_raw.ts:search_users", "SQL-INJECTION", "ts_sql_prisma_raw.ts"}:                                 1,
			{"ts:ts_ssrf_axios_instance.ts:fetch_endpoint", "SSRF-UNRESTRICTED-URL", "ts_ssrf_axios_instance.ts"}:             1,
			{"ts:ts_ssrf_fetch_template_host.ts:get_tenant_items", "SSRF-UNRESTRICTED-URL", "ts_ssrf_fetch_template_host.ts"}: 1,
			{"ts:ts_ssrf_undici_got.ts:fetch_url", "SSRF-UNRESTRICTED-URL", "ts_ssrf_undici_got.ts"}:                          1,
		}
		if len(report.Findings) != 8 {
			t.Fatalf("wave4_bypasses_sql_ssrf findings count = %d, want 8: %+v", len(report.Findings), report.Findings)
		}
		got := make(map[findingKey]int, len(want))
		for _, f := range report.Findings {
			if f.Location == nil {
				t.Fatalf("missing location on %s: %+v", f.SurfaceID, f)
			}
			got[findingKey{f.SurfaceID, f.ID, f.Location.Path}]++
		}
		if !maps.Equal(got, want) {
			t.Fatalf("findings = %+v, want %+v", got, want)
		}
	})

	t.Run("bypasses_extractor", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "wave4_bypasses_extractor"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "wave4_bypasses_extractor"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("wave4_bypasses_extractor canonical JSON changed across checkout paths")
		}
		if !report.Summary.CoverageComplete || report.Coverage.FilesScanned != 15 || report.Coverage.ToolsDiscovered != 13 {
			t.Fatalf("unexpected wave4_bypasses_extractor coverage: %+v", report.Coverage)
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
		gotTools := make([]string, 0, len(report.Inventory))
		for _, tool := range report.Inventory {
			gotTools = append(gotTools, tool.ToolID)
		}
		slices.Sort(gotTools)
		if !slices.Equal(gotTools, wantTools) {
			t.Fatalf("tools = %v, want %v", gotTools, wantTools)
		}
		wantFindings := map[string]struct {
			rule    string
			locPath string
		}{
			"py:py_factory_wrapper.py:read_file":       {"FS-PATH-TRAVERSAL", "py_factory_wrapper.py"},
			"py:py_lowlevel_server_split.py:read_file": {"FS-PATH-TRAVERSAL", "handlers.py"},
			"ts:tools/fetch.ts:fetch_url":              {"SSRF-UNRESTRICTED-URL", "tools/fetch.ts"},
		}
		if len(report.Findings) != len(wantFindings) {
			t.Fatalf("wave4_bypasses_extractor findings count = %d, want %d: %+v", len(report.Findings), len(wantFindings), report.Findings)
		}
		gotFindings := make(map[string]struct {
			rule    string
			locPath string
		}, len(report.Findings))
		for _, f := range report.Findings {
			if _, dup := gotFindings[f.SurfaceID]; dup {
				t.Fatalf("duplicate finding on %s: %+v", f.SurfaceID, f)
			}
			if f.Location == nil {
				t.Fatalf("missing location on %s: %+v", f.SurfaceID, f)
			}
			gotFindings[f.SurfaceID] = struct {
				rule    string
				locPath string
			}{f.ID, f.Location.Path}
		}
		if !maps.Equal(gotFindings, wantFindings) {
			t.Fatalf("findings = %+v, want %+v", gotFindings, wantFindings)
		}
	})

	t.Run("fp_benign", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "wave4_fp_benign"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "wave4_fp_benign"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("wave4_fp_benign canonical JSON changed across checkout paths")
		}
		if !report.Summary.CoverageComplete || report.Coverage.FilesScanned != 35 || report.Coverage.ToolsDiscovered != 41 {
			t.Fatalf("unexpected wave4_fp_benign report: coverage=%+v findings=%+v", report.Coverage, report.Findings)
		}
		// Existing CMD/CONTRACT/FS/POISON/SQL/SSRF precision controls stay clean;
		// cross-tool chain rules now find workspace write-to-exec and shared-state
		// joins across otherwise benign tools.
		gotFindings := make(map[string]int)
		for _, finding := range report.Findings {
			if !strings.HasPrefix(finding.ID, "CHAIN-") || finding.Family != model.FamilyToolChain ||
				finding.Severity != model.High || !finding.Gating {
				t.Fatalf("unexpected non-chain or malformed wave4_fp_benign finding: %+v", finding)
			}
			gotFindings[finding.ID]++
		}
		wantFindings := map[string]int{"CHAIN-SHARED-STATE-SINK": 2, "CHAIN-WRITE-EXEC": 25}
		if !maps.Equal(gotFindings, wantFindings) {
			t.Fatalf("wave4_fp_benign chain findings = %v, want %v", gotFindings, wantFindings)
		}
		gotCandidates := make(map[string]int)
		for _, candidate := range report.ChainCandidates {
			gotCandidates[candidate.Kind]++
		}
		wantCandidates := map[string]int{"lethal_trifecta": 1, "shared_state_sink": 2, "write_exec": 25}
		if !maps.Equal(gotCandidates, wantCandidates) {
			t.Fatalf("wave4_fp_benign chain candidates = %v, want %v", gotCandidates, wantCandidates)
		}
	})

	t.Run("fp_transport_benign", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "wave4_fp_transport_benign"), 0, "--strict")
		_, second := audit(t, copyStaticFixture(t, "wave4_fp_transport_benign"), 0, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("wave4_fp_transport_benign canonical JSON changed across checkout paths")
		}
		if !report.Summary.CoverageComplete || report.Coverage.FilesScanned != 5 || report.Coverage.ToolsDiscovered != 4 ||
			report.Coverage.TransportsDiscovered != 4 || len(report.Findings) != 0 {
			t.Fatalf("unexpected wave4_fp_transport_benign report: coverage=%+v findings=%+v", report.Coverage, report.Findings)
		}
	})

	t.Run("fp_transport_scoped", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "wave4_fp_transport_scoped"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "wave4_fp_transport_scoped"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("wave4_fp_transport_scoped canonical JSON changed across checkout paths")
		}
		if !report.Summary.CoverageComplete || report.Coverage.FilesScanned != 13 || report.Coverage.ToolsDiscovered != 13 ||
			report.Coverage.TransportsDiscovered != 13 {
			t.Fatalf("unexpected wave4_fp_transport_scoped coverage: %+v", report.Coverage)
		}
		// Each file isolates a specific suppressed FP target rule while still emitting
		// unrelated findings for unconfigured controls (e.g. missing auth on an OAuth redirect fixture).
		want := map[string]bool{
			"transport:ts:ts_cors_wildcard_creds_false.ts:streamable_http#1|TRANSPORT-UNAUTH-EXPOSED":          true,
			"transport:ts:ts_cors_wildcard_creds_false.ts:streamable_http#1|TRANSPORT-WILDCARD-CORS":           true,
			"transport:ts:ts_cors_wildcard_creds_false.ts:streamable_http#1|TRANSPORT-SHARED-SERVER-INSTANCE":  true,
			"transport:ts:ts_cors_health_only.ts:streamable_http#1|TRANSPORT-UNAUTH-EXPOSED":                   true,
			"transport:ts:ts_cors_dns_rebinding_loopback.ts:streamable_http#1|TRANSPORT-DNS-REBINDING":         true,
			"transport:ts:ts_cors_dns_rebinding_loopback.ts:streamable_http#1|TRANSPORT-MISSING-AUTH":          true,
			"transport:py:py_dns_fastmcp_default_loopback.py:streamable_http#1|TRANSPORT-MISSING-AUTH":         true,
			"transport:py:py_dns_host_origin_helper.py:streamable_http#1|TRANSPORT-MISSING-AUTH":               true,
			"transport:ts:ts_dns_create_mcp_express_app.ts:streamable_http#1|TRANSPORT-MISSING-AUTH":           true,
			"transport:ts:ts_dns_create_mcp_express_app.ts:streamable_http#1|TRANSPORT-SHARED-SERVER-INSTANCE": true,
			"transport:ts:ts_auth_inline_401_guard.ts:streamable_http#1|TRANSPORT-DNS-REBINDING":               true,
			"transport:ts:ts_auth_inline_401_guard.ts:streamable_http#1|TRANSPORT-SHARED-SERVER-INSTANCE":      true,
			"transport:ts:ts_auth_route_middleware.ts:streamable_http#1|TRANSPORT-DNS-REBINDING":               true,
			"transport:ts:ts_auth_route_middleware.ts:streamable_http#1|TRANSPORT-SHARED-SERVER-INSTANCE":      true,
			"transport:py:py_oauth_exact_allowlist.py:streamable_http#1|TRANSPORT-MISSING-AUTH":                true,
			"transport:py:py_oauth_fixed_idp_query.py:streamable_http#1|TRANSPORT-MISSING-AUTH":                true,
			"transport:py:py_oauth_signed_pending_txn.py:streamable_http#1|TRANSPORT-MISSING-AUTH":             true,
			"transport:ts:ts_oauth_upstream_validated.ts:streamable_http#1|TRANSPORT-DNS-REBINDING":            true,
			"transport:ts:ts_oauth_upstream_validated.ts:streamable_http#1|TRANSPORT-MISSING-AUTH":             true,
			"transport:ts:ts_oauth_upstream_validated.ts:streamable_http#1|TRANSPORT-SHARED-SERVER-INSTANCE":   true,
			"transport:ts:ts_oauth_validated_redirect.ts:streamable_http#1|TRANSPORT-DNS-REBINDING":            true,
			"transport:ts:ts_oauth_validated_redirect.ts:streamable_http#1|TRANSPORT-MISSING-AUTH":             true,
			"transport:ts:ts_oauth_validated_redirect.ts:streamable_http#1|TRANSPORT-SHARED-SERVER-INSTANCE":   true,
		}
		got := make(map[string]bool, len(report.Findings))
		for _, f := range report.Findings {
			if f.ID == "TRANSPORT-CORS-CREDENTIALS" || f.ID == "TRANSPORT-OAUTH-OPEN-REDIRECT" {
				t.Fatalf("suppressed FP rule reappeared: %+v", f)
			}
			key := f.SurfaceID + "|" + f.ID
			if got[key] {
				t.Fatalf("duplicate transport finding %s: %+v", key, f)
			}
			got[key] = true
		}
		if !maps.Equal(got, want) {
			t.Fatalf("findings = %v, want %v", got, want)
		}
	})

	t.Run("fn_twins", func(t *testing.T) {
		dir := t.TempDir()
		sarifPath := filepath.Join(dir, "wave4_fn_vuln.sarif")
		vuln, first := audit(t, copyStaticFixture(t, "wave4_fn_vuln"), 1, "--sarif", sarifPath)
		_, second := audit(t, copyStaticFixture(t, "wave4_fn_vuln"), 1)
		if !bytes.Equal(first, second) {
			t.Fatal("wave4_fn_vuln canonical JSON changed across checkout paths")
		}
		// wave4_fn_vuln retains two known unresolved_taint_parameter entries (ts_applescript_jxa.ts,
		// ts_execasync_alias.ts), so CoverageComplete is false; pin the exact coverage gaps so any
		// new parse error, skipped file, or unresolved registration/description fails the test.
		wantParseErrors := []model.ParseError{
			{Path: "ts_applescript_jxa.ts", Engine: "opengrep", Reason: "unresolved_taint_parameter"},
			{Path: "ts_execasync_alias.ts", Engine: "opengrep", Reason: "unresolved_taint_parameter"},
		}
		if vuln.Summary.CoverageComplete ||
			vuln.Coverage.FilesScanned != 16 ||
			vuln.Coverage.ToolsDiscovered != 53 ||
			len(vuln.Coverage.FilesSkipped) != 0 ||
			len(vuln.Coverage.UnresolvedRegistrations) != 0 ||
			len(vuln.Coverage.UnresolvedDescriptions) != 0 ||
			!slices.Equal(vuln.Coverage.ParseErrors, wantParseErrors) {
			t.Fatalf("unexpected wave4_fn_vuln coverage: complete=%v coverage=%+v", vuln.Summary.CoverageComplete, vuln.Coverage)
		}
		wantPairs := map[string]int{
			"py:py_browser_cdp_eval.py:execute_js|CMD-CODE-EVAL":                         1,
			"py:py_browser_cdp_eval.py:run_js_tool|CMD-CODE-EVAL":                        1,
			"py:py_domain_model_b64.py:load_domain_model|CMD-CODE-EVAL":                  1,
			"py:py_env_copy_log.py:run_skill|CHAIN-WRITE-EXEC":                           4,
			"py:py_env_copy_log.py:run_skill|ENV-VARIABLE-EXPOSURE":                      2,
			"py:py_env_dynamic_lookup.py:debug_env|ENV-DYNAMIC-LOOKUP":                   2,
			"py:py_env_dynamic_lookup.py:get_config_env|ENV-DYNAMIC-LOOKUP":              1,
			"py:py_env_dynamic_lookup.py:get_env_setting|ENV-DYNAMIC-LOOKUP":             1,
			"py:py_env_dynamic_lookup.py:list_env_keys|ENV-VARIABLE-EXPOSURE":            1,
			"py:py_env_dynamic_lookup.py:run_with_env|ENV-DYNAMIC-LOOKUP":                1,
			"py:py_osascript_file.py:run_applescript|CMD-CODE-EVAL":                      1,
			"py:py_pickle_b64_helper.py:load_model|CMD-CODE-EVAL":                        1,
			"py:py_scripting_bridges.py:run_photoshop_script|CMD-CODE-EVAL":              1,
			"py:py_tempfile_exec.py:run_existing_script|CMD-CODE-EVAL":                   1,
			"py:py_tempfile_exec.py:run_script|CMD-CODE-EVAL":                            1,
			"py:py_tempfile_exec.py:run_tempfile|CMD-CODE-EVAL":                          1,
			"py:py_ytdlp_media_ssrf.py:extract_with_kwarg|SSRF-UNRESTRICTED-URL":         1,
			"py:py_ytdlp_media_ssrf.py:get_video_info|SSRF-UNRESTRICTED-URL":             1,
			"py:py_ytdlp_media_ssrf.py:get_video_info_direct|SSRF-UNRESTRICTED-URL":      1,
			"py:py_ytdlp_media_ssrf.py:get_video_info_via_ctx|SSRF-UNRESTRICTED-URL":     1,
			"ts:ts_applescript_jxa.ts:create_from_url|CMD-CODE-EVAL":                     1,
			"ts:ts_applescript_jxa.ts:open_url|CMD-CODE-EVAL":                            1,
			"ts:ts_applescript_jxa.ts:osascript_direct|CMD-CODE-EVAL":                    2,
			"ts:ts_applescript_jxa.ts:run_applescript|CMD-CODE-EVAL":                     2,
			"ts:ts_applescript_jxa.ts:system_events|CMD-CODE-EVAL":                       2,
			"ts:ts_browser_cdp_eval.ts:run_browser_script|CMD-CODE-EVAL":                 3,
			"ts:ts_env_return_leak.ts:env-diagnostics|ENV-VARIABLE-EXPOSURE":             1,
			"ts:ts_env_return_leak.ts:env-diagnostics|SECRET-RETURN-LEAK":                1,
			"ts:ts_execasync_alias.ts:cat_file|CMD-INJECTION":                            1,
			"ts:ts_execasync_alias.ts:list_dir|CMD-INJECTION":                            1,
			"ts:ts_execasync_alias.ts:run_container|CMD-INJECTION":                       1,
			"ts:ts_tmux_ssh_wrappers.ts:run_command|CMD-CODE-EVAL":                       2,
			"ts:ts_vscode_workspace_fs.ts:create_workspace_file|FS-PATH-TRAVERSAL-WRITE": 1,
			"ts:ts_vscode_workspace_fs.ts:inspect_workspace_path|FS-PATH-TRAVERSAL":      1,
			"ts:ts_vscode_workspace_fs.ts:open_workspace_file|FS-PATH-TRAVERSAL":         1,
			"ts:ts_vscode_workspace_fs.ts:read_workspace_file|FS-PATH-TRAVERSAL":         1,
			"ts:ts_vscode_workspace_fs.ts:rename_workspace_file|FS-PATH-TRAVERSAL-WRITE": 2,
			"ts:ts_vscode_workspace_fs.ts:write_workspace_file|FS-PATH-TRAVERSAL-WRITE":  1,
		}
		if len(vuln.Findings) != 50 {
			t.Fatalf("wave4_fn_vuln findings count = %d, want 50", len(vuln.Findings))
		}
		if len(vuln.ChainCandidates) != 5 {
			t.Fatalf("wave4_fn_vuln chain candidates = %d, want 5", len(vuln.ChainCandidates))
		}
		gotPairs := make(map[string]int, len(wantPairs))
		for _, f := range vuln.Findings {
			gotPairs[f.SurfaceID+"|"+f.ID]++
		}
		if !maps.Equal(gotPairs, wantPairs) {
			t.Fatalf("wave4_fn_vuln finding pair counts = %v, want %v", gotPairs, wantPairs)
		}
		// Ensure SARIF output includes every emitted finding including Wave 4 ENV-* and SECRET-RETURN-LEAK rules.
		var sarif struct {
			Version string `json:"version"`
			Runs    []struct {
				Tool struct {
					Driver struct {
						Rules []struct {
							ID string `json:"id"`
						} `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
				Results []struct {
					RuleID string `json:"ruleId"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(readStaticFile(t, dir, "wave4_fn_vuln.sarif"), &sarif); err != nil {
			t.Fatal(err)
		}
		if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 {
			t.Fatalf("unexpected SARIF envelope: version=%q runs=%d", sarif.Version, len(sarif.Runs))
		}
		if len(sarif.Runs[0].Results) != 50 || len(sarif.Runs[0].Results) != len(vuln.Findings) {
			t.Fatalf("unexpected SARIF result count: results=%d want=50 (json findings=%d)",
				len(sarif.Runs[0].Results), len(vuln.Findings))
		}
		wantSarifRules := map[string]int{
			"CHAIN-WRITE-EXEC":        4,
			"CMD-CODE-EVAL":           22,
			"CMD-INJECTION":           3,
			"ENV-DYNAMIC-LOOKUP":      5,
			"ENV-VARIABLE-EXPOSURE":   4,
			"FS-PATH-TRAVERSAL":       3,
			"FS-PATH-TRAVERSAL-WRITE": 4,
			"SECRET-RETURN-LEAK":      1,
			"SSRF-UNRESTRICTED-URL":   4,
		}
		gotSarifRules := make(map[string]int, len(wantSarifRules))
		for _, res := range sarif.Runs[0].Results {
			gotSarifRules[res.RuleID]++
		}
		if !maps.Equal(gotSarifRules, wantSarifRules) {
			t.Fatalf("SARIF rule counts = %v, want %v", gotSarifRules, wantSarifRules)
		}
		wantDriverRules := []string{
			"CHAIN-WRITE-EXEC",
			"CMD-CODE-EVAL",
			"CMD-INJECTION",
			"ENV-DYNAMIC-LOOKUP",
			"ENV-VARIABLE-EXPOSURE",
			"FS-PATH-TRAVERSAL",
			"FS-PATH-TRAVERSAL-WRITE",
			"SECRET-RETURN-LEAK",
			"SSRF-UNRESTRICTED-URL",
		}
		gotDriverRules := make([]string, 0, len(sarif.Runs[0].Tool.Driver.Rules))
		for _, rule := range sarif.Runs[0].Tool.Driver.Rules {
			gotDriverRules = append(gotDriverRules, rule.ID)
		}
		if !slices.Equal(gotDriverRules, wantDriverRules) {
			t.Fatalf("SARIF driver rules = %v, want %v", gotDriverRules, wantDriverRules)
		}

		benign, bFirst := audit(t, copyStaticFixture(t, "wave4_fn_benign"), 1, "--strict")
		_, bSecond := audit(t, copyStaticFixture(t, "wave4_fn_benign"), 1, "--strict")
		if !bytes.Equal(bFirst, bSecond) {
			t.Fatal("wave4_fn_benign canonical JSON changed across checkout paths")
		}
		if !benign.Summary.CoverageComplete || benign.Coverage.FilesScanned != 16 ||
			benign.Coverage.ToolsDiscovered != 43 || len(benign.Findings) != 1 ||
			benign.Findings[0].ID != "CHAIN-WRITE-EXEC" ||
			benign.Findings[0].Family != model.FamilyToolChain ||
			!benign.Findings[0].Gating || len(benign.ChainCandidates) != 2 {
			t.Fatalf("unexpected wave4_fn_benign report: coverage=%+v findings=%+v candidates=%+v",
				benign.Coverage, benign.Findings, benign.ChainCandidates)
		}
	})
}
