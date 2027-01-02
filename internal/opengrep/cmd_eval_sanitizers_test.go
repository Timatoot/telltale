//go:build staticacceptance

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
		"pos_page_execute_script.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("eval-page")

@mcp.tool()
def run(user: str) -> None:
    page.execute_script(validate_script(user))
`,
		"safe_model_evaluate.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("eval-model")

@mcp.tool()
def score(user: str) -> None:
    model.evaluate(user)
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
	for _, name := range []string{"pos_sanitize_name.py", "pos_validate_name.py", "pos_page_execute_script.py", "pos_map_tainted_default.py"} {
		assertFixtureRuleHit(t, hits, name, "cmd-eval", true)
	}
	if hits["pos_sanitize_name.py"]["cmd-eval"] != 1 || hits["pos_validate_name.py"]["cmd-eval"] != 1 {
		t.Fatalf("expected single deduplicated cmd-eval match for eval/exec, got %v / %v", hits["pos_sanitize_name.py"], hits["pos_validate_name.py"])
	}
	assertFixtureRuleHit(t, hits, "safe_literal_map.py", "cmd-eval", false)
	assertFixtureRuleHit(t, hits, "safe_model_evaluate.py", "cmd-eval", false)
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
		"pos_vm_run_in_new_context.ts": `function handler(user: string) {
  vm.runInNewContext(validate_script(user));
}
`,
		"safe_model_evaluate.ts": `function handler(user: string) {
  model.evaluate(user);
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
	for _, name := range []string{"pos_sanitize_name.ts", "pos_validate_name.ts", "pos_vm_run_in_new_context.ts", "pos_map_tainted_default.ts", "pos_new_function.ts"} {
		assertFixtureRuleHit(t, hits, name, "cmd-eval", true)
	}
	assertFixtureRuleHit(t, hits, "safe_literal_map.ts", "cmd-eval", false)
	assertFixtureRuleHit(t, hits, "safe_model_evaluate.ts", "cmd-eval", false)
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
	for _, name := range []string{"pos_compile_then_exec.py", "pos_compile_then_eval.py", "pos_exec_compile.py", "pos_eval_compile.py"} {
		assertFixtureRuleHit(t, hits, name, "cmd-eval", true)
	}
}

func TestCompileOnlyNotCodeEvalSinkTypeScript(t *testing.T) {
	files := map[string]string{
		"safe_compiled.ts": `import * as vm from "node:vm";
function handler(user: string) {
  const script = new vm.Script(user);
  return script;
}
`,
		"safe_compiled_bare.ts": `import { Script } from "node:vm";
function handler(user: string) {
  return new Script(user);
}
`,
		"safe_compiled_aliased.ts": `import { Script as S } from "node:vm";
function handler(user: string) {
  return new S(user);
}
`,
		"safe_literal_executed.ts": `import * as vm from "node:vm";
function handler(user: string) {
  const script = new vm.Script("1 + 1");
  return script.runInNewContext({}, { data: user });
}
`,
		"safe_literal_user_sandbox_inline.ts": `import * as vm from "node:vm";
function handler(userSandbox: Record<string, unknown>) {
  return new vm.Script("1 + 1").runInNewContext(userSandbox);
}
`,
		"safe_literal_user_sandbox_assigned.ts": `import * as vm from "node:vm";
function handler(userSandbox: Record<string, unknown>) {
  const script = new vm.Script("1 + 1");
  return script.runInContext(userSandbox);
}
`,
		"pos_executed_inline.ts": `import * as vm from "node:vm";
function handler(user: string) {
  return new vm.Script(user).runInNewContext({});
}
`,
		"pos_executed_assigned.ts": `import * as vm from "node:vm";
function handler(user: string) {
  const script = new vm.Script(user);
  return script.runInContext({});
}
`,
		"pos_executed_bare.ts": `import { Script } from "node:vm";
function handler(user: string) {
  const script = new Script(user);
  return script.runInThisContext();
}
`,
		"pos_executed_aliased.ts": `import { Script as S } from "node:vm";
function handler(user: string) {
  const script = new S(user);
  return script.runInThisContext();
}
`,
		"pos_cross_function_script.ts": `import * as vm from "node:vm";
function compile(c: string) {
  return new vm.Script(c);
}
function handler(user: string) {
  return compile(user).runInNewContext({});
}
`,
	}
	hits := scanFixtureRuleHits(t, files)
	for _, name := range []string{"safe_compiled.ts", "safe_compiled_bare.ts", "safe_compiled_aliased.ts", "safe_literal_executed.ts", "safe_literal_user_sandbox_inline.ts", "safe_literal_user_sandbox_assigned.ts"} {
		assertFixtureRuleHit(t, hits, name, "cmd-eval", false)
	}
	for _, name := range []string{"pos_executed_inline.ts", "pos_executed_assigned.ts", "pos_executed_bare.ts", "pos_executed_aliased.ts", "pos_cross_function_script.ts"} {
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

func TestCMDArgInjectionBypassRegressionsPython(t *testing.T) {
	positive := map[string]string{
		"pos_bool_and.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_log(user: str) -> str:
    return subprocess.run(["git", "log", "x" and user], capture_output=True).stdout.decode()
`,
		"pos_ifexp.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_log(user: str) -> str:
    return subprocess.run(["git", "log", "x" if False else user], capture_output=True).stdout.decode()
`,
		"pos_replace.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_log(user: str) -> str:
    return subprocess.run(["git", "log", "x".replace("x", user)], capture_output=True).stdout.decode()
`,
		"pos_git_diff_dash_c.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_diff(user: str) -> str:
    return subprocess.run(["git", "diff", "-C", user], capture_output=True).stdout.decode()
`,
		"pos_git_log_dash_m.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_log(user: str) -> str:
    return subprocess.run(["git", "log", "-m", user], capture_output=True).stdout.decode()
`,
		"pos_mkdtemp_three_args.py": `import os
import subprocess
import tempfile
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_log(user_dir: str) -> str:
    return subprocess.run(["git", "log", os.path.join(tempfile.mkdtemp("", "", user_dir), "f")], capture_output=True).stdout.decode()
`,
		"pos_str_membership.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_log(user: str) -> str:
    if user in ("status-ok"):
        return subprocess.run(["git", "log", user], capture_output=True).stdout.decode()
    return ""
`,
	}
	hits := scanFixtureRuleHits(t, positive)
	for name := range positive {
		assertFixtureRuleHit(t, hits, name, "cmd-arg-exec", true)
	}

	safe := map[string]string{
		"safe_git_dash_c.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_status(user_dir: str) -> str:
    return subprocess.run(["git", "-C", user_dir, "status"], capture_output=True).stdout.decode()
`,
		"safe_git_commit_m.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_commit(user_msg: str) -> str:
    return subprocess.run(["git", "commit", "-m", user_msg], capture_output=True).stdout.decode()
`,
		"safe_git_tag_message.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_tag(user_msg: str) -> str:
    return subprocess.run(["git", "tag", "--message", user_msg], capture_output=True).stdout.decode()
`,
		"safe_fstring_prefix.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_log(user: str) -> str:
    return subprocess.run(["git", "log", f"tag_{user}"], capture_output=True).stdout.decode()
`,
		"safe_concat_prefix.py": `import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_log(user: str) -> str:
    return subprocess.run(["git", "log", "snapshot: " + user], capture_output=True).stdout.decode()
`,
		"safe_mkdtemp_join.py": `import os
import subprocess
import tempfile
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("arg-bypass")


@mcp.tool()
def git_log(user: str) -> str:
    return subprocess.run(["git", "log", os.path.join(tempfile.mkdtemp(prefix="mcp_"), user)], capture_output=True).stdout.decode()
`,
	}
	safeHits := scanFixtureRuleHits(t, safe)
	for name := range safe {
		assertFixtureRuleHit(t, safeHits, name, "cmd-arg-exec", false)
	}
}

func TestCMDArgInjectionBypassRegressionsTypeScript(t *testing.T) {
	bt := "`"
	positive := map[string]string{
		"pos_bool_and.ts": `import { execFileSync } from "node:child_process";

export function gitLog(user: string) {
  return execFileSync("git", ["log", "x" && user], { encoding: "utf8" });
}
`,
		"pos_replace.ts": `import { execFileSync } from "node:child_process";

export function gitLog(user: string) {
  return execFileSync("git", ["log", "x".replace("x", user)], { encoding: "utf8" });
}
`,
		"pos_git_diff_dash_c.ts": `import { execFileSync } from "node:child_process";

export function gitDiff(user: string) {
  return execFileSync("git", ["diff", "-C", user], { encoding: "utf8" });
}
`,
		"pos_git_log_dash_m.ts": `import { execFileSync } from "node:child_process";

export function gitLog(user: string) {
  return execFileSync("git", ["log", "-m", user], { encoding: "utf8" });
}
`,
	}
	hits := scanFixtureRuleHits(t, positive)
	for name := range positive {
		assertFixtureRuleHit(t, hits, name, "cmd-arg-exec", true)
	}

	safe := map[string]string{
		"safe_git_dash_c.ts": `import { execFileSync } from "node:child_process";

export function gitStatus(userDir: string) {
  return execFileSync("git", ["-C", userDir, "status"], { encoding: "utf8" });
}
`,
		"safe_git_commit_m.ts": `import { execFileSync } from "node:child_process";

export function gitCommit(userMsg: string) {
  return execFileSync("git", ["commit", "-m", userMsg], { encoding: "utf8" });
}
`,
		"safe_git_tag_message.ts": `import { execFileSync } from "node:child_process";

export function gitTag(userMsg: string) {
  return execFileSync("git", ["tag", "--message", userMsg], { encoding: "utf8" });
}
`,
		"safe_template_prefix.ts": `import { execFileSync } from "node:child_process";

export function gitLog(user: string) {
  return execFileSync("git", ["log", ` + bt + `tag_${user}` + bt + `], { encoding: "utf8" });
}
`,
		"safe_concat_prefix.ts": `import { execFileSync } from "node:child_process";

export function gitLog(user: string) {
  return execFileSync("git", ["log", "snapshot: " + user], { encoding: "utf8" });
}
`,
	}
	safeHits := scanFixtureRuleHits(t, safe)
	for name := range safe {
		assertFixtureRuleHit(t, safeHits, name, "cmd-arg-exec", false)
	}
}

func TestCMDArgInjectionGitClientSanitizersPython(t *testing.T) {
	files := map[string]string{
		"pos_gitpython_startswith.py": `import git

def git_show(repo, revision: str):
    return repo.git.show(revision)
`,
		"neg_gitpython_startswith.py": `import git

def git_show(repo, revision: str):
    if revision.startswith("-"):
        raise ValueError("invalid revision")
    return repo.git.show(revision)
`,
		"pos_gitpython_execute.py": `from git import Git

def git_show(repo, revision: str):
    return repo.git.execute(["git", "show", revision])
`,
		"neg_gitpython_execute.py": `from git import Git

def git_show(repo, revision: str):
    if revision and revision.startswith("-"):
        raise ValueError("invalid revision")
    return repo.git.execute(["git", "show", revision])
`,
		"pos_gitpython_regex.py": `def git_show(repo, revision: str):
    return repo.git.show(revision)
`,
		"neg_gitpython_regex.py": `import re

def git_show(repo, revision: str):
    if not re.fullmatch(r"^[A-Za-z0-9_./][A-Za-z0-9_./-]*$", revision):
        raise ValueError("invalid revision")
    return repo.git.show(revision)
`,
		"neg_gitpython_message.py": `def git_commit(repo, message: str):
    repo.git.commit("-m", message)
    return repo.git.commit("--message", message)
`,
		"pos_gitpython_non_message.py": `def git_log(repo, message: str):
    return repo.git.log("-m", message)
`,
		"neg_gitpython_hexsha.py": `def git_show(repo, rev):
    commit = repo.commit(rev)
    repo.git.show(repo.head.commit.hexsha)
    return repo.git.show(commit.hexsha)
`,
		"pos_gitpython_arbitrary_hexsha.py": `def git_show(repo, req):
    return repo.git.show(req.hexsha)
`,
		"pos_gitpython_stash_list_message.py": `def git_stash(repo, message: str):
    return repo.git.stash("list", "-m", message)
`,
		"pos_gitpython_commit_obj.py": `def git_show(repo, commit):
    return repo.git.show(commit)
`,
		"neg_gitpython_cross_function.py": `def _resolve_show_revision(repo, revision: str):
    return repo.git.rev_parse(revision)

def git_show(repo, revision: str):
    if revision.startswith("-"):
        raise ValueError("invalid revision")
    return _resolve_show_revision(repo, revision)
`,
		"pos_gitpython_cross_function.py": `def _resolve_show_revision(repo, revision: str):
    return repo.git.rev_parse(revision)

def git_show(repo, revision: str):
    return _resolve_show_revision(repo, revision)
`,
		"neg_gitpython_mutated_list.py": `def git_show(repo, revision: str):
    if revision.startswith("-"):
        raise ValueError("invalid revision")
    args = ["git", "show"]
    args += [revision]
    args.append(revision)
    return repo.git.show(*args)
`,
		"pos_gitpython_mutated_list.py": `def git_show(repo, revision: str):
    args = ["git", "show"]
    args += [revision]
    return repo.git.show(*args)
`,
		"neg_fstring_prefixes.py": `import subprocess

def git_log(ref: str):
    prefix = "tag_"
    subprocess.run(["git", "log", f"""tag_{ref}"""])
    subprocess.run(["git", "log", f'tag_{ref} it\'s'])
    subprocess.run(["git", "log", prefix + ref])
    subprocess.run(["git", "log", f'{prefix}_{ref}'])
    return subprocess.run(["git", "log", f"{prefix}_{ref}"])
`,
		"pos_fstring_prefix_reassigned.py": `import subprocess

def git_log(ref: str):
    prefix = "tag_"
    prefix = "-" + ref
    return subprocess.run(["git", "log", f"{prefix}_{ref}"])
`,
		"pos_guarded_alongside_tainted.py": `import subprocess

def _join_pair(a: str, b: str) -> str:
    return a + ":" + b

def git_log(checked_ref: str, evil_ref: str):
    if checked_ref.startswith("-"):
        raise ValueError("invalid")
    out = _join_pair(checked_ref, evil_ref)
    return subprocess.run(["git", out])
`,
		"pos_guarded_return_attached_flag.py": `import subprocess

def git_log(ref: str):
    if ref.startswith("-"):
        return None
    return subprocess.run(["git", f"--upload-pack={ref}"])
`,
	}
	hits := scanFixtureRuleHits(t, files)
	for name := range files {
		want := len(name) >= 4 && name[:4] == "pos_"
		assertFixtureRuleHit(t, hits, name, "cmd-arg-exec", want)
	}
}

func TestCMDArgInjectionGitClientSanitizersTypeScript(t *testing.T) {
	bt := "`"
	files := map[string]string{
		"pos_simplegit_startswith.ts": `import simpleGit from "simple-git";

export function gitShow(ref: string) {
  const git = simpleGit();
  return git.raw(["show", ref]);
}
`,
		"neg_simplegit_startswith.ts": `import simpleGit from "simple-git";

export function gitShow(ref: string) {
  const git = simpleGit();
  if (ref.startsWith("-")) {
    throw new Error("invalid revision");
  }
  return git.raw(["show", ref]);
}

export function gitClone(ref: string) {
  const git = simpleGit();
  if (ref && ref.startsWith("-")) {
    return;
  }
  return git.clone(ref, "workspace");
}

export function gitRegex(ref: string) {
  const git = simpleGit();
  if (!/^[A-Za-z0-9_./][A-Za-z0-9_./-]*$/.test(ref)) {
    throw new Error("invalid revision");
  }
  return git.raw(["show", ref]);
}
`,
		"neg_simplegit_message.ts": `import simpleGit from "simple-git";

export function gitCommit(ref: string) {
  const git = simpleGit();
  git.raw(["commit", "-m", ref]);
  return git.raw(["commit", "--message", ref]);
}
`,
		"pos_simplegit_non_message.ts": `import simpleGit from "simple-git";

export function gitLog(ref: string) {
  const git = simpleGit();
  return git.raw(["log", "-m", ref]);
}
`,
		"neg_simplegit_cross_function.ts": `import simpleGit from "simple-git";

function _resolveSafeRevision(ref: string): string {
  return ref;
}

export function gitShow(ref: string) {
  const git = simpleGit();
  if (ref.startsWith("-")) {
    throw new Error("invalid revision");
  }
  const resolved = _resolveSafeRevision(ref);
  return git.raw(["show", resolved]);
}
`,
		"pos_simplegit_cross_function.ts": `import simpleGit from "simple-git";

function _resolveSafeRevision(ref: string): string {
  return ref;
}

export function gitShow(ref: string) {
  const git = simpleGit();
  const resolved = _resolveSafeRevision(ref);
  return git.raw(["show", resolved]);
}
`,
		"neg_simplegit_template_prefix.ts": `import simpleGit from "simple-git";

export function gitLog(ref: string) {
  const git = simpleGit();
  return git.raw(["log", ` + bt + `tag_${ref}` + bt + `]);
}
`,
		"pos_simplegit_variadic_flag.ts": `import simpleGit from "simple-git";

export function gitClone(ref: string) {
  const git = simpleGit();
  if (ref.startsWith("-")) return;
  return git.clone("--upload-pack", ref, "workspace");
}
`,
		"pos_simplegit_log_commit_message.ts": `import simpleGit from "simple-git";

export function gitLog(ref: string) {
  const git = simpleGit();
  return git.log(["commit", "-m", ref]);
}
`,
		"pos_execfile_return_attached_flag.ts": `import { execFileSync } from "node:child_process";

export function gitRun(ref: string) {
  if (ref.startsWith("-")) return;
  return execFileSync("git", [` + bt + `--upload-pack=${ref}` + bt + `]);
}
`,
		"neg_execfile_braceless_guard.ts": `import { execFileSync } from "node:child_process";

export function gitRun(ref: string) {
  if (ref.startsWith("-")) return;
  return execFileSync("git", ["diff", ref]);
}
`,
	}
	hits := scanFixtureRuleHits(t, files)
	for name := range files {
		want := len(name) >= 4 && name[:4] == "pos_"
		assertFixtureRuleHit(t, hits, name, "cmd-arg-exec", want)
	}
}
