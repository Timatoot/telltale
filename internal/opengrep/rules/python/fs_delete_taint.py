import os
import shutil
from pathlib import Path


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
