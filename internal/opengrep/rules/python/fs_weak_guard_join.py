import os
import re
from pathlib import Path

ROOT = "/workspace"
ROOT_PATH = Path("/workspace").resolve()

def uncanonicalized_join_guard(name: str):
    joined = os.path.join(ROOT, name)
    # ruleid: fs-weak-guard-uncanonicalized-join
    if not joined.startswith(ROOT + os.sep):
        raise ValueError("outside root")
    return joined

def uncanonicalized_join_direct(name: str):
    # ruleid: fs-weak-guard-uncanonicalized-join
    return open(os.path.join(ROOT, name)).read()

def uncanonicalized_join_dotdot_check(name: str):
    # ruleid: fs-weak-guard-uncanonicalized-join
    joined = os.path.join(ROOT, name)
    if ".." in joined:
        raise ValueError("denied")
    return joined

def safe_realpath_commonpath(name: str):
    resolved = os.path.realpath(os.path.join(ROOT, name))
    # ok: fs-weak-guard-uncanonicalized-join
    if os.path.commonpath([resolved, ROOT]) != ROOT:
        raise ValueError("outside root")
    return open(resolved).read()

def safe_non_fs_join(name: str):
    # ok: fs-weak-guard-uncanonicalized-join
    return os.path.join("cache-key", name)

def safe_allowlist_filename(name: str):
    safe = re.sub(r"[^A-Za-z0-9_-]+", "", name)
    # ok: fs-weak-guard-uncanonicalized-join
    return open(os.path.join(ROOT, safe)).read()

def root_only_realpath_uncanon_join(name: str):
    real_root = os.path.realpath(ROOT)
    joined = os.path.join(real_root, name)
    # ruleid: fs-weak-guard-uncanonicalized-join
    if not joined.startswith(real_root + os.sep):
        raise ValueError("outside root")
    return joined

def additional_file_operations(name):
    import shutil
    import aiofiles
    # ruleid: fs-weak-guard-uncanonicalized-join
    os.open(os.path.join(ROOT, name), os.O_RDONLY)
    # ruleid: fs-weak-guard-uncanonicalized-join
    Path(os.path.join(ROOT, name)).read_text()
    # ruleid: fs-weak-guard-uncanonicalized-join
    Path(os.path.join(ROOT, name)).write_text("fixture")
    # ruleid: fs-weak-guard-uncanonicalized-join
    os.rename("fixed", os.path.join(ROOT, name))
    # ruleid: fs-weak-guard-uncanonicalized-join
    shutil.copy(os.path.join(ROOT, name), "fixed")
    # ruleid: fs-weak-guard-uncanonicalized-join
    aiofiles.open(os.path.join(ROOT, name))
    return re.compile(r"\.\.").sub("", name)
