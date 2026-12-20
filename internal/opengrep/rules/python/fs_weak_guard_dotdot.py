import os
import re
from pathlib import Path

ROOT = "/workspace"
ROOT_PATH = Path("/workspace").resolve()

def naive_dotdot_replace(name: str):
    # ruleid: fs-weak-guard-naive-dotdot
    cleaned = name.replace("..", "")
    return cleaned

def naive_dotdot_regex(name: str):
    # ruleid: fs-weak-guard-naive-dotdot
    cleaned = re.sub(r"\.\.", "", name)
    return cleaned

def safe_allowlist_filename(name: str):
    safe = re.sub(r"[^A-Za-z0-9_-]+", "", name)
    # ok: fs-weak-guard-naive-dotdot
    return open(os.path.join(ROOT, safe)).read()

def safe_dotdot_followed_by_resolve(name: str):
    # ok: fs-weak-guard-naive-dotdot
    cleaned = name.replace("..", "")
    target = (ROOT_PATH / cleaned).resolve()
    if not target.is_relative_to(ROOT_PATH):
        raise ValueError("outside root")
    return target.read_text()

def root_only_realpath_naive_dotdot(name: str):
    real_root = os.path.realpath(ROOT)
    # ruleid: fs-weak-guard-naive-dotdot
    cleaned = name.replace("..", "")
    return os.path.join(real_root, cleaned)

def additional_file_operations(name):
    import shutil
    import aiofiles
    os.open(os.path.join(ROOT, name), os.O_RDONLY)
    Path(os.path.join(ROOT, name)).read_text()
    Path(os.path.join(ROOT, name)).write_text("fixture")
    os.rename("fixed", os.path.join(ROOT, name))
    shutil.copy(os.path.join(ROOT, name), "fixed")
    aiofiles.open(os.path.join(ROOT, name))
    # ruleid: fs-weak-guard-naive-dotdot
    return re.compile(r"\.\.").sub("", name)
