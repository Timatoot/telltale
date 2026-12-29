import hashlib
import os
import re
import shutil
from pathlib import Path

from fixtures import FIXED_REPORTS, REPORTS_DIR


class Cleanup:
    def discard(self, entry: Path):
        # ruleid: fs-delete-taint
        entry.unlink()
        # ruleid: fs-delete-taint
        entry.rmdir()
        # ok: fs-delete-taint
        Path("fixture").unlink(missing_ok=entry)


def remove(name):
    # ruleid: fs-delete-taint
    os.remove(name)
    # ruleid: fs-delete-taint
    os.unlink(path=name)
    # ruleid: fs-delete-taint
    os.rmdir(name)
    # ruleid: fs-delete-taint
    os.removedirs(name)
    # ruleid: fs-delete-taint
    shutil.rmtree(name)


def common(name):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if os.path.commonpath([path, root]) == str(root):
        # ok: fs-delete-taint
        path.unlink()
    else:
        # ruleid: fs-delete-taint
        path.unlink()


def checked(name):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        return
    # ok: fs-delete-taint
    os.remove(path)


def prefix(name):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if str(path).startswith(str(root)):
        # ruleid: fs-delete-taint
        path.unlink()


def supplied_root(name, base):
    root = Path(base).resolve()
    path = (root / name).resolve()
    if path.is_relative_to(root):
        # ruleid: fs-delete-taint
        path.rmdir()


def rebound(name, other):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        return
    path = Path(other)
    # ruleid: fs-delete-taint
    path.unlink()


def writable_root(name, other):
    root = Path("/fixture").resolve()
    root = Path(other).resolve()
    path = (root / name).resolve()
    if path.is_relative_to(root):
        # ruleid: fs-delete-taint
        os.remove(path)


ROOT = Path("/fixture").resolve()


def module_root(name):
    path = (ROOT / name).resolve()
    if path.is_relative_to(ROOT):
        # ok: fs-delete-taint
        path.unlink()


def shadowed_root(name, other):
    ROOT = Path(other).resolve()
    path = (ROOT / name).resolve()
    if path.is_relative_to(ROOT):
        # ruleid: fs-delete-taint
        path.unlink()


def use_in_rejected_branch(name):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        # ruleid: fs-delete-taint
        return os.remove(path)


WORKSPACE = Path("/workspace")


def joined_without_resolve(name):
    target = WORKSPACE / name
    # ruleid: fs-delete-taint
    target.unlink()
    # ruleid: fs-delete-taint
    (WORKSPACE / name).rmdir()


def realpath_commonpath(name):
    root = os.path.realpath("workspace")
    path = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, path]) != root:
        raise ValueError()
    # ok: fs-delete-taint
    os.remove(path)



def constant_lookup(key):
    query = "SELECT value FROM records WHERE id = ?"
    row = db.execute(query, (key,)).fetchone()
    # ok: fs-delete-taint
    os.remove(row["value"])
    # ruleid: fs-delete-taint
    os.remove(key)


def nested_containment(name):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        raise ValueError("outside")
    note("checked")
    try:
        with transaction():
            if ready():
                # ok: fs-delete-taint
                os.remove(path)
    except OSError:
        pass


def nested_commonpath(name):
    path = os.path.realpath(os.path.join(FIXED_REPORTS, name))
    if os.path.commonpath([FIXED_REPORTS, path]) != FIXED_REPORTS:
        return
    note("checked")
    with transaction():
        # ok: fs-delete-taint
        os.remove(path)


def untrusted_containment(name, root):
    path = Path(name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("outside")
    # ruleid: fs-delete-taint
    os.remove(path)


def unchecked_containment(name, other, replace):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    if replace:
        path = Path(other)
    # ruleid: fs-delete-taint
    os.remove(path)


def root_and_unresolved_paths(name):
    path = Path(name).resolve()
    if not path.is_relative_to(Path("/")):
        return
    # ruleid: fs-delete-taint
    os.remove(path)

    path = Path(name)
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ruleid: fs-delete-taint
    os.remove(path)


def strict_filenames(name):
    # ok: fs-delete-taint
    os.remove(re.sub(r"[^A-Za-z0-9.-]+", "-", name).strip("-."))
    # ok: fs-delete-taint
    os.remove(re.compile(r"[^A-Za-z0-9_]+").sub("_", name))
    # ruleid: fs-delete-taint
    os.remove(re.sub(r"[^A-Za-z0-9.-]+", "-", name))
    # ruleid: fs-delete-taint
    os.remove(re.sub(r"[^A-Za-z0-9/-]+", "-", name))
    # ruleid: fs-delete-taint
    os.remove(re.sub(r"[^A-Za-z0-9-]+", "/", name))
    # ruleid: fs-delete-taint
    os.remove(re.sub(r"[^A-Za-z0-9-]+", "-", name, count=1))


HOME_REPORTS = Path.home() / ".librecrawl" / "reports"
BAD_ENV_ROOT = Path(os.environ.get("REPORTS_DIR", "/"))


def param_reuse_and_module_root(path):
    path = (HOME_REPORTS / path).resolve()
    if not path.is_relative_to(HOME_REPORTS.resolve()):
        log("blocked")
        return "denied"
    helper(path=path)
    # ok: fs-delete-taint
    path.unlink()


def two_step_resolve_delete(name):
    p = REPORTS_DIR / name
    p = p.resolve()
    if not p.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ok: fs-delete-taint
    os.remove(p)


def conditional_exit_and_unsafe_root(name, strict):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        if strict:
            return
    # ruleid: fs-delete-taint
    os.remove(path)

    bad = (BAD_ENV_ROOT / name).resolve()
    if not bad.is_relative_to(BAD_ENV_ROOT.resolve()):
        return
    # ruleid: fs-delete-taint
    os.remove(bad)


def hash_digest_delete(data):
    digest = hashlib.sha256(data.encode()).hexdigest()
    # ok: fs-delete-taint
    os.remove(digest)


def hash_variable_delete(data):
    hasher = hashlib.sha256(data.encode())
    digest = hasher.hexdigest()
    # ok: fs-delete-taint
    os.remove(digest)


def raw_digest_delete(data):
    digest = hashlib.sha256(data.encode()).digest()
    # ruleid: fs-delete-taint
    os.remove(digest)
def safe_confined_variants(repo_name, subpath, base):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve().relative_to(root)
    git_dir = git.Repo(resolved).git_dir
    # ok: fs-delete-taint
    os.remove(git_dir / "MERGE_HEAD")
    # ok: fs-delete-taint
    os.remove(resolved / "MERGE_HEAD")
    # ruleid: fs-delete-taint
    os.remove(resolved / subpath)
    bad_root = Path(base).resolve()
    bad = (bad_root / repo_name).resolve().relative_to(bad_root)
    # ruleid: fs-delete-taint
    os.remove(bad)


def safe_confined_two_step(repo_name):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve()
    confined = resolved.relative_to(root)
    # ok: fs-delete-taint
    os.remove(confined / "MERGE_HEAD")


def safe_confined_direct_return(repo_name):
    root = Path("/fixture/repos").resolve()
    # ok: fs-delete-taint
    os.remove((root / repo_name).resolve().relative_to(root) / "MERGE_HEAD")
