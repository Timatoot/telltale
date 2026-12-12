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


def naive_dotdot_replace(name: str):
    # ruleid: fs-weak-guard-naive-dotdot
    cleaned = name.replace("..", "")
    return cleaned


def naive_dotdot_regex(name: str):
    # ruleid: fs-weak-guard-naive-dotdot
    cleaned = re.sub(r"\.\.", "", name)
    return cleaned


def safe_path_resolve(name: str):
    target = (ROOT_PATH / name).resolve()
    # ok: fs-weak-guard-lexical-only
    # ok: fs-weak-guard-prefix-collision
    if not target.is_relative_to(ROOT_PATH):
        raise ValueError("outside root")
    return target.read_text()


def safe_realpath_commonpath(name: str):
    resolved = os.path.realpath(os.path.join(ROOT, name))
    # ok: fs-weak-guard-lexical-only
    # ok: fs-weak-guard-prefix-collision
    # ok: fs-weak-guard-uncanonicalized-join
    if os.path.commonpath([resolved, ROOT]) != ROOT:
        raise ValueError("outside root")
    return open(resolved).read()


def safe_realpath_with_sep(name: str):
    resolved = os.path.realpath(os.path.join(ROOT, name))
    # ok: fs-weak-guard-prefix-collision
    # ok: fs-weak-guard-lexical-only
    if resolved == ROOT or resolved.startswith(ROOT + os.sep):
        return open(resolved).read()
    raise ValueError("outside root")


def safe_non_path_startswith(url: str, prefix: str):
    # ok: fs-weak-guard-prefix-collision
    if url.startswith(prefix):
        return url
    return ""


def safe_non_fs_join(name: str):
    # ok: fs-weak-guard-uncanonicalized-join
    return os.path.join("cache-key", name)


def safe_allowlist_filename(name: str):
    safe = re.sub(r"[^A-Za-z0-9_-]+", "", name)
    # ok: fs-weak-guard-uncanonicalized-join
    # ok: fs-weak-guard-naive-dotdot
    return open(os.path.join(ROOT, safe)).read()


def safe_dotdot_followed_by_resolve(name: str):
    # ok: fs-weak-guard-naive-dotdot
    cleaned = name.replace("..", "")
    target = (ROOT_PATH / cleaned).resolve()
    if not target.is_relative_to(ROOT_PATH):
        raise ValueError("outside root")
    return target.read_text()


def root_only_realpath_uncanon_join(name: str):
    real_root = os.path.realpath(ROOT)
    joined = os.path.join(real_root, name)
    # ruleid: fs-weak-guard-uncanonicalized-join
    if not joined.startswith(real_root + os.sep):
        raise ValueError("outside root")
    return joined


def root_only_realpath_naive_dotdot(name: str):
    real_root = os.path.realpath(ROOT)
    # ruleid: fs-weak-guard-naive-dotdot
    cleaned = name.replace("..", "")
    return os.path.join(real_root, cleaned)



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
    # ruleid: fs-weak-guard-naive-dotdot
    return re.compile(r"\.\.").sub("", name)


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
