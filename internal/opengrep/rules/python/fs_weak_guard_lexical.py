import os
import re
from pathlib import Path

ROOT = "/workspace"
ROOT_PATH = Path("/workspace").resolve()

def lexical_abspath_commonpath(name: str):
    resolved = os.path.abspath(os.path.join(ROOT, name))
    # ruleid: fs-weak-guard-lexical-only
    if os.path.commonpath([resolved, ROOT]) != ROOT:
        raise ValueError("outside root")
    return open(resolved).read()

def lexical_normpath_startswith_sep(name: str):
    resolved = os.path.normpath(os.path.join(ROOT, name))
    # ruleid: fs-weak-guard-lexical-only
    if not resolved.startswith(ROOT + os.sep):
        raise ValueError("outside root")
    return resolved

def safe_path_resolve(name: str):
    target = (ROOT_PATH / name).resolve()
    # ok: fs-weak-guard-lexical-only
    if not target.is_relative_to(ROOT_PATH):
        raise ValueError("outside root")
    return target.read_text()

def safe_realpath_commonpath(name: str):
    resolved = os.path.realpath(os.path.join(ROOT, name))
    # ok: fs-weak-guard-lexical-only
    if os.path.commonpath([resolved, ROOT]) != ROOT:
        raise ValueError("outside root")
    return open(resolved).read()

def safe_realpath_with_sep(name: str):
    resolved = os.path.realpath(os.path.join(ROOT, name))
    # ok: fs-weak-guard-lexical-only
    if resolved == ROOT or resolved.startswith(ROOT + os.sep):
        return open(resolved).read()
    raise ValueError("outside root")

def named_path_after_lexical(name):
    resolved = os.path.abspath(os.path.join(ROOT, name))
    # ok: fs-weak-guard-lexical-only
    if not resolved.startswith(ROOT + os.sep):
        raise ValueError()
    real = Path(resolved).resolve()
    if not real.is_relative_to(ROOT_PATH):
        raise ValueError()
    return real.read_text()

def assigned_path_after_lexical(name):
    resolved = os.path.abspath(os.path.join(ROOT, name))
    # ok: fs-weak-guard-lexical-only
    if not resolved.startswith(ROOT + os.sep):
        raise ValueError()
    candidate = Path(resolved)
    real = candidate.resolve()
    if not real.is_relative_to(ROOT_PATH):
        raise ValueError()
    return real.read_text()
