import asyncio
import pty
import re
import subprocess


def run_pty(cmd: str) -> None:
    # ruleid: cmd-exec-sinks-extra
    pty.spawn(cmd)


async def run_loop_shell(cmd: str) -> None:
    loop = asyncio.get_running_loop()
    # ruleid: cmd-exec-sinks-extra
    await loop.subprocess_shell(asyncio.SubprocessProtocol, cmd)


def run_aliased_shell(cmd: str) -> str:
    runner = subprocess.run
    # ruleid: cmd-exec-sinks-extra
    return runner(cmd, shell=True, capture_output=True, text=True).stdout


def run_git_var_argv(ref: str) -> str:
    argv = ["git", "log", ref]
    # ruleid: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def safe_allowlisted_shell(cmd: str) -> str:
    runner = subprocess.run
    if cmd not in ("status", "version"):
        raise ValueError("denied")
    # ok: cmd-exec-sinks-extra
    return runner(cmd, shell=True, capture_output=True, text=True).stdout


def safe_git_double_dash(ref: str) -> str:
    # ok: cmd-arg-sinks-extra
    return subprocess.run(["git", "log", "--", ref], shell=False, capture_output=True, text=True).stdout


def safe_git_var_argv_guard(ref: str) -> str:
    if ref.startswith("-"):
        return ""
    argv = ["git", "log", ref]
    # ok: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def safe_git_var_argv_compound_guard(ref: str) -> str:
    if ref and ref.startswith("-"):
        return ""
    argv = ["git", "log"]
    argv.append(ref)
    # ok: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def unsafe_git_var_argv_append(ref: str) -> str:
    argv = ["git", "log"]
    argv += [ref]
    # ruleid: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def unsafe_git_var_argv_receive_pack(ref: str) -> str:
    if ref.startswith("-"):
        raise ValueError("Invalid argument")
    argv = ["git", "--receive-pack", ref]
    # ruleid: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def unsafe_git_var_argv_seq_dash_c(ref: str) -> str:
    if ref.startswith("-"):
        raise ValueError("Invalid argument")
    argv = ["git", "-c"]
    argv.append(ref)
    # ruleid: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def safe_git_var_argv_commit_message(msg: str) -> str:
    argv = ["git", "-C", "/srv/repo", "commit", "-m", msg]
    # ok: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def unsafe_git_var_argv_stash_list(msg: str) -> str:
    argv = ["git", "stash", "list", "-m", msg]
    # ruleid: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def container_var_argv(ref: str) -> str:
    argv = ["docker", "logs", ref]
    # ruleid: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def container_podman_var_argv(ref: str) -> str:
    argv = ["podman", "inspect", ref]
    # ruleid: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def safe_container_var_argv_double_dash(ref: str) -> str:
    argv = ["kubectl", "get", "pod", "--", ref]
    # ok: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def safe_container_var_argv_leading_dash_guard(ref: str) -> str:
    if ref.startswith("-"):
        return ""
    argv = ["docker", "logs", ref]
    # ok: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def safe_container_var_argv_hex_guard(ref: str) -> str:
    if not re.fullmatch(r"^[0-9a-f]{12,64}$", ref):
        return ""
    argv = ["podman", "inspect", ref]
    # ok: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def safe_container_var_argv_combined_guard(ref: str) -> str:
    if ref.startswith("-") or not re.fullmatch(r"^[a-z0-9-]+$", ref):
        return ""
    argv = ["docker", "logs", ref]
    # ok: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def safe_container_var_argv_combined_guard_reversed(ref: str) -> str:
    if not re.fullmatch(r"^[a-z0-9-]+$", ref) or ref.startswith("-"):
        return ""
    argv = ["kubectl", "get", "pod", ref]
    # ok: cmd-arg-sinks-extra
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout
