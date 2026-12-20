import os
import re
from pathlib import Path

ROOT = "/workspace"
ROOT_PATH = Path("/workspace").resolve()

def prefix_collision_resolve(name: str):
    target = (ROOT_PATH / name).resolve()
    # ruleid: fs-weak-guard-prefix-collision
    if str(target).startswith(str(ROOT_PATH)):
        return target.read_text()
    raise ValueError("outside root")

def prefix_collision_realpath(name: str):
    resolved = os.path.realpath(os.path.join(ROOT, name))
    # ruleid: fs-weak-guard-prefix-collision
    if not resolved.startswith(ROOT):
        raise ValueError("outside root")
    return open(resolved).read()

def safe_path_resolve(name: str):
    target = (ROOT_PATH / name).resolve()
    # ok: fs-weak-guard-prefix-collision
    if not target.is_relative_to(ROOT_PATH):
        raise ValueError("outside root")
    return target.read_text()

def safe_realpath_commonpath(name: str):
    resolved = os.path.realpath(os.path.join(ROOT, name))
    # ok: fs-weak-guard-prefix-collision
    if os.path.commonpath([resolved, ROOT]) != ROOT:
        raise ValueError("outside root")
    return open(resolved).read()

def safe_realpath_with_sep(name: str):
    resolved = os.path.realpath(os.path.join(ROOT, name))
    # ok: fs-weak-guard-prefix-collision
    if resolved == ROOT or resolved.startswith(ROOT + os.sep):
        return open(resolved).read()
    raise ValueError("outside root")

def safe_non_path_startswith(url: str, prefix: str):
    # ok: fs-weak-guard-prefix-collision
    if url.startswith(prefix):
        return url
    return ""

def unused_relative_check(name):
    real = (ROOT_PATH / name).resolve()
    if real.is_relative_to(ROOT_PATH):
        print("checked")
    # ruleid: fs-weak-guard-prefix-collision
    if not str(real).startswith(str(ROOT_PATH)):
        raise ValueError()
    return real.read_text()

def rejecting_relative_check(name):
    real = (ROOT_PATH / name).resolve()
    # ok: fs-weak-guard-prefix-collision
    if not str(real).startswith(str(ROOT_PATH)):
        raise ValueError()
    if not real.is_relative_to(ROOT_PATH):
        raise ValueError()
    return real.read_text()

def logging_commonpath_only(name):
    resolved = os.path.realpath(os.path.join(ROOT, name))
    if os.path.commonpath([resolved, ROOT]) != ROOT:
        print("outside")
    # ruleid: fs-weak-guard-prefix-collision
    if not resolved.startswith(ROOT):
        raise ValueError()
    return open(resolved).read()
