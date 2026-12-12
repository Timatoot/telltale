import asyncio
import subprocess as proc
import uuid
from git import Git
from playwright.sync_api import sync_playwright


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
