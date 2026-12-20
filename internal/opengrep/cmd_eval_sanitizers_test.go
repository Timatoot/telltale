package opengrep

import "testing"

// scanFixtureRuleHits returns path -> rule ID -> match count for one fixture set.
func scanFixtureRuleHits(t *testing.T, files map[string]string) map[string]map[string]int {
	t.Helper()
	hits := make(map[string]map[string]int)
	for _, match := range scanSinkFixtures(t, files) {
		if match.RuleID == "" {
			t.Fatalf("blank rule ID in match: %+v", match)
		}
		if hits[match.Span.Path] == nil {
			hits[match.Span.Path] = make(map[string]int)
		}
		hits[match.Span.Path][match.RuleID]++
	}
	return hits
}

func assertFixtureRuleHit(t *testing.T, hits map[string]map[string]int, path, ruleID string, want bool) {
	t.Helper()
	got := hits[path][ruleID] > 0
	if got != want {
		t.Fatalf("%s: %s match=%v, want %v (all hits=%v)", path, ruleID, got, want, hits[path])
	}
}

func TestCodeEvalBridgeSanitizerHygienePython(t *testing.T) {
	files := map[string]string{
		"pos_sanitize_name.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("eval-name")

@mcp.tool()
def run(user: str) -> None:
    safe = sanitize_code(user)
    eval(safe)
`,
		"pos_validate_name.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("eval-name")

@mcp.tool()
def run(user: str) -> None:
    safe = validate_script(user)
    exec(safe)
`,
		"pos_page_evaluate.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("eval-page")

@mcp.tool()
def run(user: str) -> None:
    page.evaluate(validate_script(user))
`,
		"pos_map_tainted_default.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("eval-map")
SCRIPTS = {"a": "print(1)", "b": "print(2)"}


@mcp.tool()
def run(user: str, user_default: str) -> None:
    script = SCRIPTS.get(user, user_default)
    exec(script)
`,
		"safe_literal_map.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("eval-map")
SCRIPTS = {"a": "print(1)", "b": "print(2)"}


@mcp.tool()
def by_subscript(key: str) -> None:
    exec(SCRIPTS[key])


@mcp.tool()
def by_get(key: str) -> None:
    exec(SCRIPTS.get(key, "default"))
`,
	}
	hits := scanFixtureRuleHits(t, files)
	for _, name := range []string{"pos_sanitize_name.py", "pos_validate_name.py", "pos_page_evaluate.py", "pos_map_tainted_default.py"} {
		assertFixtureRuleHit(t, hits, name, "code-eval-bridge", true)
	}
	assertFixtureRuleHit(t, hits, "safe_literal_map.py", "code-eval-bridge", false)
}

func TestCodeEvalBridgeSanitizerHygieneTypeScript(t *testing.T) {
	files := map[string]string{
		"pos_sanitize_name.ts": `function handler(user: string) {
  const safe = sanitize_code(user);
  import(safe);
}
`,
		"pos_validate_name.ts": `function handler(user: string) {
  const safe = validate_script(user);
  page.executeScript(safe);
}
`,
		"pos_page_evaluate.ts": `function handler(user: string) {
  page.evaluate(validate_script(user));
}
`,
		"pos_new_function.ts": `function handler(user: string) {
  new Function(validate_script(user));
}
`,
		"pos_map_tainted_default.ts": `const SCRIPTS = new Map([["a", "safe()"]]);

function handler(user: string, userDefault: string) {
  const script = SCRIPTS.get(user, userDefault);
  import(script);
}
`,
		"safe_literal_map.ts": `const SCRIPTS = { a: "console.log(1)", b: "console.log(2)" };

function bySubscript(key: string) {
  import(SCRIPTS[key]);
}

function byGet(key: string) {
  import(SCRIPTS.get(key, "default"));
}
`,
	}
	hits := scanFixtureRuleHits(t, files)
	for _, name := range []string{"pos_sanitize_name.ts", "pos_validate_name.ts", "pos_page_evaluate.ts", "pos_map_tainted_default.ts"} {
		assertFixtureRuleHit(t, hits, name, "code-eval-bridge", true)
	}
	assertFixtureRuleHit(t, hits, "pos_new_function.ts", "cmd-eval", true)
	assertFixtureRuleHit(t, hits, "safe_literal_map.ts", "code-eval-bridge", false)
}

func TestCompileOnlyNotCodeEvalSinkPython(t *testing.T) {
	files := map[string]string{
		"safe_discarded.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("syntax-check")

@mcp.tool()
def check_syntax(code: str) -> str:
    compile(code, "<string>", "exec")
    return "ok"
`,
		"pos_compile_then_exec.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("syntax-check")

@mcp.tool()
def run(code: str) -> None:
    compiled = compile(code, "<string>", "exec")
    exec(compiled)
`,
		"pos_compile_then_eval.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("syntax-check")

@mcp.tool()
def run(code: str) -> None:
    compiled = compile(code, "<string>", "eval")
    eval(compiled)
`,
		"pos_exec_compile.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("syntax-check")

@mcp.tool()
def run(code: str) -> None:
    exec(compile(code, "<string>", "exec"))
`,
		"pos_eval_compile.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("syntax-check")

@mcp.tool()
def run(code: str) -> None:
    eval(compile(code, "<string>", "eval"))
`,
	}
	hits := scanFixtureRuleHits(t, files)
	assertFixtureRuleHit(t, hits, "safe_discarded.py", "cmd-eval", false)
	assertFixtureRuleHit(t, hits, "safe_discarded.py", "code-eval-bridge", false)
	for _, name := range []string{"pos_compile_then_exec.py", "pos_compile_then_eval.py", "pos_exec_compile.py", "pos_eval_compile.py"} {
		assertFixtureRuleHit(t, hits, name, "cmd-eval", true)
	}
}

func TestCMDArgInjectionStructuralSanitizersPython(t *testing.T) {
	files := map[string]string{
		"pos_sibling_arg.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg")


@mcp.tool()
def git_status(safe_dir: str, user_arg: str) -> str:
    return subprocess.run(["git", "-C", safe_dir, user_arg], capture_output=True).stdout.decode()
`,
		"pos_dash_c_flag.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg")


@mcp.tool()
def git_c(user_arg: str) -> str:
    return subprocess.run(["git", "-c", user_arg, "status"], capture_output=True).stdout.decode()
`,
		"pos_upload_pack.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg")


@mcp.tool()
def upload_pack(user_arg: str, url: str) -> str:
    return subprocess.run(["git", "--upload-pack", user_arg, url], capture_output=True).stdout.decode()
`,
		"pos_option_prefix.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg")


@mcp.tool()
def git_log(user: str) -> str:
    return subprocess.run(["git", "log", f"--option={user}"], capture_output=True).stdout.decode()
`,
		"pos_unsafe_join.py": `import os
import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg")


@mcp.tool()
def git_log(user_first: str) -> str:
    return subprocess.run(["git", "log", os.path.join(user_first, "file")], capture_output=True).stdout.decode()
`,
		"safe_git_options.py": `import os
import subprocess
import tempfile
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg")


@mcp.tool()
def dash_c(user_dir: str) -> str:
    return subprocess.run(["git", "-C", user_dir, "status"], capture_output=True).stdout.decode()


@mcp.tool()
def dash_m(user_msg: str) -> str:
    return subprocess.run(["git", "commit", "-m", user_msg], capture_output=True).stdout.decode()


@mcp.tool()
def long_message(user_msg: str) -> str:
    return subprocess.run(["git", "commit", "--message", user_msg], capture_output=True).stdout.decode()


@mcp.tool()
def prefixed(user: str) -> str:
    return subprocess.run(["git", "log", f"tag_{user}"], capture_output=True).stdout.decode()


@mcp.tool()
def trusted_join(folder: str) -> str:
    work_dir = os.path.join(tempfile.mkdtemp(prefix="work-"), folder.lstrip("/"))
    return subprocess.run(["git", "-C", work_dir, "status"], capture_output=True).stdout.decode()


@mcp.tool()
def literal_join(name: str) -> str:
    return subprocess.run(["git", "log", os.path.join("/srv/data", name)], capture_output=True).stdout.decode()


@mcp.tool()
def coerced(user: str) -> str:
    return subprocess.run(["git", "log", str(int(user)), str(float(user))], capture_output=True).stdout.decode()


@mcp.tool()
def allowlisted(user: str) -> str:
    if user not in {"main", "stable"}:
        raise ValueError("unsupported ref")
    return subprocess.run(["git", "log", user], capture_output=True).stdout.decode()
`,
	}
	hits := scanFixtureRuleHits(t, files)
	for _, name := range []string{"pos_sibling_arg.py", "pos_dash_c_flag.py", "pos_upload_pack.py", "pos_option_prefix.py", "pos_unsafe_join.py"} {
		assertFixtureRuleHit(t, hits, name, "cmd-arg-exec", true)
	}
	assertFixtureRuleHit(t, hits, "safe_git_options.py", "cmd-arg-exec", false)
}

func TestCMDArgInjectionStructuralSanitizersTypeScript(t *testing.T) {
	bt := "`"
	files := map[string]string{
		"pos_sibling_arg.ts": `import { execFileSync } from "node:child_process";

export function gitStatus(safeDir: string, userArg: string) {
  return execFileSync("git", ["-C", safeDir, userArg], { encoding: "utf8" });
}
`,
		"pos_dash_c_flag.ts": `import { execFileSync } from "node:child_process";

export function gitC(userArg: string) {
  return execFileSync("git", ["-c", userArg, "status"], { encoding: "utf8" });
}
`,
		"pos_upload_pack.ts": `import { execFileSync } from "node:child_process";

export function uploadPack(userArg: string, url: string) {
  return execFileSync("git", ["--upload-pack", userArg, url], { encoding: "utf8" });
}
`,
		"pos_option_prefix.ts": `import { execFileSync } from "node:child_process";

export function gitLog(user: string) {
  return execFileSync("git", ["log", ` + bt + `--option=${user}` + bt + `], { encoding: "utf8" });
}
`,
		"safe_git_options.ts": `import { execFileSync } from "node:child_process";

export function dashC(userDir: string) {
  return execFileSync("git", ["-C", userDir, "status"], { encoding: "utf8" });
}

export function dashM(userMsg: string) {
  return execFileSync("git", ["commit", "-m", userMsg], { encoding: "utf8" });
}

export function longMessage(userMsg: string) {
  return execFileSync("git", ["commit", "--message", userMsg], { encoding: "utf8" });
}

export function prefixed(user: string) {
  return execFileSync("git", ["log", ` + bt + `tag_${user}` + bt + `], { encoding: "utf8" });
}

export function numeric(user: string) {
  return execFileSync("git", ["log", String(Number(user)), String(parseInt(user)), String(parseFloat(user))], { encoding: "utf8" });
}

export function allowlisted(user: string) {
  const allowed = new Set(["main", "stable"]);
  if (!allowed.has(user)) {
    throw new Error("unsupported ref");
  }
  return execFileSync("git", ["log", user], { encoding: "utf8" });
}
`,
		"pos_substring_allowlist.ts": `import { execFileSync } from "node:child_process";

export function substringAllowlist(user: string) {
  if (!"main,stable".includes(user)) {
    throw new Error("unsupported ref");
  }
  return execFileSync("git", ["log", user], { encoding: "utf8" });
}
`,
	}
	hits := scanFixtureRuleHits(t, files)
	for _, name := range []string{"pos_sibling_arg.ts", "pos_dash_c_flag.ts", "pos_upload_pack.ts", "pos_option_prefix.ts", "pos_substring_allowlist.ts"} {
		assertFixtureRuleHit(t, hits, name, "cmd-arg-exec", true)
	}
	assertFixtureRuleHit(t, hits, "safe_git_options.ts", "cmd-arg-exec", false)
}
