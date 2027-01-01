import asyncio
import re
import subprocess as proc
import uuid
from git import Git
from playwright.sync_api import sync_playwright
import mcp
from mcp import StdioServerParameters
from mcp import StdioServerParameters as StdioParams


def argv(ref, other):
    # ruleid: cmd-arg-exec
    proc.run(["/usr/bin/git", "diff", ref])
    # ruleid: cmd-arg-exec
    proc.check_output(args=["git", "show", f"{ref}:README.md"])
    # ruleid: cmd-arg-exec
    proc.Popen(("git", "show", ref + ":README.md"))
    # ruleid: cmd-arg-exec
    proc.call(["git", f"--upload-pack={ref}"])
    # ruleid: cmd-arg-exec
    proc.check_call(["git", "-c", ref], shell=False)
    # ruleid: cmd-arg-exec
    proc.run(["find", "--", ref])
    # ruleid: cmd-arg-exec
    proc.run(["git", ref, "--", other])
    # ok: cmd-arg-exec
    proc.run(["git", "--", ref])
    # ok: cmd-arg-exec
    proc.run(["git", "log", f"--author={ref}", "--format=" + ref])
    # ok: cmd-arg-exec
    proc.run(["echo", ref])
    # ok: cmd-arg-exec
    proc.run(["git", ref], shell=True)
    # ok: cmd-arg-exec
    proc.run(["sh", "-c", ref])
    # ok: cmd-arg-exec
    proc.run(["git", str(int(ref)), str(uuid.UUID(ref))])


async def asynchronous(ref):
    # ruleid: cmd-arg-exec
    await asyncio.create_subprocess_exec("/usr/bin/rg", ref)
    # ok: cmd-arg-exec
    await asyncio.create_subprocess_exec("rg", "--", ref)


def guards(ref, other):
    if ref.startswith("-"):
        raise ValueError("Invalid argument")
    # ok: cmd-arg-exec
    proc.run(["git", ref])
    # ruleid: cmd-arg-exec
    proc.run(["git", other])


def invalid_guard(ref):
    if ref.startswith("-"):
        print("Invalid argument")
    # ruleid: cmd-arg-exec
    proc.run(["git", ref])


def allowed(ref):
    if ref not in ("main", "stable"):
        return None
    # ok: cmd-arg-exec
    proc.run(["git", ref])


def wrappers(repo, ref):
    # ruleid: cmd-arg-exec
    repo.git.show(ref)
    # ruleid: cmd-arg-exec
    repo.git.execute(["git", "show", ref])
    # ruleid: cmd-arg-exec
    Git().execute(["git", "show", ref])
    # ok: cmd-arg-exec
    repo.git.show("--", ref)
    with sync_playwright() as pw:
        # ruleid: cmd-arg-exec
        pw.chromium.launch(args=["--", ref])
        # ruleid: cmd-arg-exec
        pw.chromium.launch_persistent_context("profile", args=[ref])


def regex_guard(ref):
    import re
    if not re.fullmatch(r"^[A-Za-z0-9_./][A-Za-z0-9_./-]*$", ref):
        return None
    # ok: cmd-arg-exec
    proc.run(["git", ref])


def flag_value(ref):
    if ref.startswith("-"):
        return None
    # ruleid: cmd-arg-exec
    proc.run(["git", "-c", ref])


def reassigned(ref, other):
    if ref.startswith("-"):
        return None
    ref = other
    # ruleid: cmd-arg-exec
    proc.run(["git", ref])


def path_allowlist(ref):
    if ref not in ("feature/x", "release+1", "user@host", "main~1"):
        return None
    # ok: cmd-arg-exec
    proc.run(["git", ref])


def sensitive_prefixes(ref):
    # ruleid: cmd-arg-exec
    proc.run(["curl", f"-K{ref}"])
    # ruleid: cmd-arg-exec
    proc.run(["git", "--upload-pac=" + ref])
    # ruleid: cmd-arg-exec
    proc.run(["tar", f"--checkpoint-a={ref}"])
    # ok: cmd-arg-exec
    proc.run(["git", "--format=" + ref])


def guard_copy(ref):
    if ref.startswith("-"):
        return None
    copied = ref
    # ruleid: cmd-arg-exec
    proc.run(["git", "-c", copied])


def unrelated_flag(ref):
    if ref.startswith("-"):
        return None
    # ok: cmd-arg-exec
    proc.run(["git", "-c", "fixture=value", ref])


def guarded_combined(ref):
    if ref.startswith("-"):
        return None
    # ruleid: cmd-arg-exec
    proc.run(["git", f"--upload-pack={ref}"])


def guarded_result(ref):
    if ref.startswith("-"):
        raise ValueError("invalid argument")
    # ok: cmd-arg-exec
    output = proc.run(["git", "diff", ref], capture_output=True)
    return output.stdout


def guarded_sensitive_abbreviation(ref):
    if ref.startswith("-"):
        return None
    # ruleid: cmd-arg-exec
    proc.run(["git", "--upload-pac", ref])


async def guarded_async(ref):
    if ref.startswith("-"):
        return None
    # ok: cmd-arg-exec
    return await asyncio.create_subprocess_exec("git", "diff", ref)


def gitpython_guards(repo, ref):
    # ruleid: cmd-arg-exec
    repo.git.show(ref)
    # ruleid: cmd-arg-exec
    repo.git.execute(["git", "show", ref])
    # ruleid: cmd-arg-exec
    Git().execute(["git", "show", ref])
    if ref.startswith("-"):
        raise ValueError("Invalid argument")
    # ok: cmd-arg-exec
    repo.git.show(ref)
    # ok: cmd-arg-exec
    repo.git.execute(["git", "show", ref])
    # ok: cmd-arg-exec
    Git().execute(["git", "show", ref])


def gitpython_compound_guard(repo, ref):
    if ref and ref.startswith("-"):
        raise ValueError("Invalid argument")
    # ok: cmd-arg-exec
    repo.git.show(ref)


def gitpython_regex_guard(repo, ref):
    if not re.fullmatch(r"^[A-Za-z0-9_./][A-Za-z0-9_./-]*$", ref):
        return None
    # ok: cmd-arg-exec
    repo.git.show(ref)


def gitpython_message_values(repo, message):
    # ok: cmd-arg-exec
    repo.git.commit("-m", message)
    # ok: cmd-arg-exec
    repo.git.commit("--message", message)
    # ruleid: cmd-arg-exec
    repo.git.log("-m", message)


def gitpython_hexsha_value(repo, rev):
    commit = repo.commit(rev)
    # ok: cmd-arg-exec
    repo.git.show(commit.hexsha)
    # ok: cmd-arg-exec
    repo.git.show(repo.head.commit.hexsha)
    for c in repo.iter_commits(rev):
        # ok: cmd-arg-exec
        repo.git.show(c.hexsha)


def gitpython_arbitrary_hexsha(repo, req):
    # ruleid: cmd-arg-exec
    repo.git.show(req.hexsha)


def gitpython_helper_between(repo, ref):
    if ref.startswith("-"):
        raise ValueError("Invalid argument")
    helper(ref)
    # ok: cmd-arg-exec
    repo.git.show(ref)


def _resolve_show_revision(repo, revision):
    return revision


def gitpython_cross_function_guarded(repo, revision):
    if revision.startswith("-"):
        raise ValueError("Invalid argument")
    resolved = _resolve_show_revision(repo, revision)
    # ok: cmd-arg-exec
    return repo.git.rev_parse(resolved)


def gitpython_cross_function_unguarded(repo, revision):
    resolved = _resolve_show_revision(repo, revision)
    # ruleid: cmd-arg-exec
    return repo.git.rev_parse(resolved)


def _resolve_show_revision_sink(repo, revision):
    return repo.git.rev_parse(revision)


def gitpython_cross_function_sink_guard(repo, revision):
    if revision.startswith("-"):
        raise ValueError("Invalid argument")
    # ok: cmd-arg-exec
    return _resolve_show_revision_sink(repo, revision)


def gitpython_list_args(repo, ref):
    if ref.startswith("-"):
        raise ValueError("Invalid argument")
    args = ["git", "show"]
    args += [ref]
    # ok: cmd-arg-exec
    return repo.git.show(*args)


def gitpython_append_args(repo, ref):
    if ref.startswith("-"):
        raise ValueError("Invalid argument")
    args = []
    args.append(ref)
    # ok: cmd-arg-exec
    return repo.git.show(*args)


def gitpython_list_args_unguarded(repo, ref):
    args = ["git", "show"]
    args += [ref]
    # ruleid: cmd-arg-exec
    return repo.git.show(*args)


def fstring_multiline(ref):
    # ok: cmd-arg-exec
    proc.run(["git", "log", f"""tag_{ref}"""])
    # ok: cmd-arg-exec
    proc.run(["git", "log", f'tag_{ref} it\'s'])


def concat_prefix_variable(ref):
    prefix = "tag_"
    # ok: cmd-arg-exec
    proc.run(["git", "log", prefix + ref])


def fstring_prefix_variable(ref):
    prefix = "tag_"
    # ok: cmd-arg-exec
    proc.run(["git", "log", f"{prefix}_{ref}"])


def fstring_prefix_reassigned(ref):
    prefix = "tag_"
    prefix = "-" + ref
    # ruleid: cmd-arg-exec
    proc.run(["git", "log", f"{prefix}_{ref}"])


def fstring_single_quote_prefix(ref):
    prefix = "tag_"
    # ok: cmd-arg-exec
    proc.run(["git", "log", f'{prefix}_{ref}'])


def _join_pair(a, b):
    return a + ":" + b


def guarded_alongside_tainted(checked_ref, evil_ref):
    if checked_ref.startswith("-"):
        raise ValueError("Invalid argument")
    out = _join_pair(checked_ref, evil_ref)
    # ruleid: cmd-arg-exec
    proc.run(["git", out])


def guarded_alongside_literal(checked_ref):
    if checked_ref.startswith("-"):
        raise ValueError("Invalid argument")
    out = _join_pair(checked_ref, "safe")
    # ok: cmd-arg-exec
    proc.run(["git", out])


def guarded_return_attached_flag(ref):
    if ref.startswith("-"):
        return None
    # ruleid: cmd-arg-exec
    return proc.run(["git", f"--upload-pack={ref}"])


def guarded_return_receive_pack(ref):
    if ref.startswith("-"):
        return None
    # ruleid: cmd-arg-exec
    return proc.run(["git", "--receive-pack", ref])


def git_message_positional_checks(repo, message):
    # ok: cmd-arg-exec
    proc.run(["git", "-C", "/srv/repo", "commit", "-m", message])
    # ok: cmd-arg-exec
    proc.run(["git", "--git-dir=/srv/repo/.git", "commit", "--message", message])
    # ruleid: cmd-arg-exec
    proc.run(["git", "diff", "commit", "-m", message])
    # ruleid: cmd-arg-exec
    proc.run(["git", "stash", "list", "-m", message])
    # ruleid: cmd-arg-exec
    repo.git.stash("list", "-m", message)


def stdio_server_args(ref):
    # ruleid: cmd-arg-exec
    StdioServerParameters(command="git", args=["show", ref])
    # ruleid: cmd-arg-exec
    StdioServerParameters(command="/usr/bin/curl", args=[f"--upload-file={ref}"])
    args = ["show", ref]
    # ruleid: cmd-arg-exec
    StdioServerParameters(command="git", args=args)
    # ok: cmd-arg-exec
    StdioServerParameters(command="node", args=["server.js", ref])
    # ok: cmd-arg-exec
    StdioServerParameters(command="/usr/bin/python3", args=["server.py", ref])
    # ok: cmd-arg-exec
    StdioServerParameters(command="git", args=["show", "--", ref])
    # ok: cmd-arg-exec
    StdioServerParameters(command="git", args=["show", "main"])
    # ok: cmd-arg-exec
    StdioServerParameters(command=ref, args=["--stdio"])


def stdio_server_variants(ref, binary):
    command = "git"
    # ruleid: cmd-arg-exec
    StdioServerParameters(command=command, args=["show", ref])
    # ruleid: cmd-arg-exec
    mcp.StdioServerParameters(command=command, args=["show", ref])
    # ruleid: cmd-arg-exec
    StdioParams(command=command, args=["show", ref])
    # ruleid: cmd-arg-exec
    mcp.StdioServerParameters(command="git", args=["show", ref])
    # ruleid: cmd-arg-exec
    StdioParams(command="git", args=["show", ref])
    # ok: cmd-arg-exec
    StdioServerParameters(command="bash", args=["-c", ref])
    # ok: cmd-arg-exec
    StdioServerParameters(command=r"C:\Tools\powershell.exe", args=["-c", ref])
    # ok: cmd-arg-exec
    StdioServerParameters(command=binary, args=["show", ref])


def container_cli_args(ref, other):
    # ruleid: cmd-arg-exec
    proc.run(["docker", "logs", ref])
    # ruleid: cmd-arg-exec
    proc.run(["docker", "run", "--privileged", ref])
    # ruleid: cmd-arg-exec
    proc.check_output(args=["podman", "inspect", ref])
    # ruleid: cmd-arg-exec
    proc.Popen(("kubectl", "get", "pod", ref))
    # ruleid: cmd-arg-exec
    proc.run(["docker", ref, "--", other])
    # ok: cmd-arg-exec
    proc.run(["docker", "logs", "--", ref])
    # ok: cmd-arg-exec
    proc.run(["podman", "inspect", "--", ref])
    # ok: cmd-arg-exec
    proc.run(["kubectl", "get", "pod", "--", ref])


async def container_cli_async(ref):
    # ruleid: cmd-arg-exec
    await asyncio.create_subprocess_exec("/usr/bin/docker", "logs", ref)
    # ruleid: cmd-arg-exec
    await asyncio.create_subprocess_exec("kubectl", "get", "pod", ref)
    # ok: cmd-arg-exec
    await asyncio.create_subprocess_exec("docker", "logs", "--", ref)


def container_cli_guards(ref):
    if ref.startswith("-"):
        raise ValueError("invalid argument")
    # ok: cmd-arg-exec
    proc.run(["docker", "logs", ref])
    # ok: cmd-arg-exec
    proc.run(["podman", "inspect", ref])


def container_hex_guard(ref):
    if not re.fullmatch(r"^[0-9a-f]{12,64}$", ref):
        raise ValueError("invalid argument")
    # ok: cmd-arg-exec
    proc.run(["docker", "logs", ref])
    # ok: cmd-arg-exec
    proc.run(["podman", "inspect", ref])


def container_name_guard(ref):
    if not re.fullmatch(r"^[a-z0-9][a-z0-9-]*$", ref):
        raise ValueError("invalid argument")
    # ok: cmd-arg-exec
    proc.run(["kubectl", "get", "pod", ref])


def container_combined_guard(ref):
    if ref.startswith("-") or not re.fullmatch(r"^[a-z0-9-]+$", ref):
        raise ValueError("invalid argument")
    # ok: cmd-arg-exec
    proc.run(["docker", "logs", ref])


def container_combined_guard_reversed(ref):
    if not re.fullmatch(r"^[a-z0-9-]+$", ref) or ref.startswith("-"):
        return None
    # ok: cmd-arg-exec
    proc.run(["kubectl", "get", "pod", ref])


def container_bare_hyphen_regex_not_sanitized(ref):
    if not re.fullmatch(r"^[a-z0-9-]+$", ref):
        raise ValueError("invalid argument")
    # ruleid: cmd-arg-exec
    proc.run(["docker", "logs", ref])


def container_stdio_args(ref):
    # ruleid: cmd-arg-exec
    StdioServerParameters(command="docker", args=["logs", ref])
    # ok: cmd-arg-exec
    StdioServerParameters(command="docker", args=["logs", "--", ref])
