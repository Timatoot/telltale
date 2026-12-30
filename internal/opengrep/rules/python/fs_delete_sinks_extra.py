import os
from pathlib import Path

UNTRUSTED_VAR = os.environ.get("REPORTS_DIR", "/var/lib/reports")
BAD_VAR_ROOT = Path(UNTRUSTED_VAR).resolve()
FILE_PARENT_ROOT = Path(__file__).resolve().parent


def delete_joinpath_expanduser(name: str) -> None:
    target = Path("/srv/data").joinpath(name).expanduser()
    # ruleid: fs-delete-sinks-extra
    target.unlink()


def delete_absolute_rmdir(subdir: str) -> None:
    target = Path("/srv/data", subdir).absolute()
    # ruleid: fs-delete-sinks-extra
    target.rmdir()


def safe_delete_resolved(name: str) -> None:
    base = Path("/srv/data").resolve()
    target = (base / name).resolve()
    if not target.is_relative_to(base):
        raise ValueError("outside base")
    # ok: fs-delete-sinks-extra
    target.unlink()


def safe_delete_fixed() -> None:
    target = Path("/srv/data").joinpath("stale.tmp").expanduser()
    # ok: fs-delete-sinks-extra
    target.unlink()
def safe_confined_variants(repo_name, subpath, base):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve().relative_to(root)
    git_dir = git.Repo(resolved).git_dir
    git_target = Path(git_dir).joinpath("MERGE_HEAD")
    # ok: fs-delete-sinks-extra
    git_target.unlink()
    literal_target = Path("/fixture/repos").joinpath(resolved)
    # ok: fs-delete-sinks-extra
    literal_target.unlink()
    sub_target = resolved.joinpath(subpath)
    # ruleid: fs-delete-sinks-extra
    sub_target.unlink()
    bad_root = Path(base).resolve()
    bad = (bad_root / repo_name).resolve().relative_to(bad_root)
    bad_target = Path("/fixture/repos").joinpath(bad)
    # ruleid: fs-delete-sinks-extra
    bad_target.unlink()


def safe_confined_two_step(repo_name):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve()
    confined = resolved.relative_to(root)
    target = Path("/fixture/repos").joinpath(confined)
    # ok: fs-delete-sinks-extra
    target.unlink()


def resolve_strict_reassigned_delete_extra(user_path, other):
    root = Path("/fixture/repos").resolve()
    resolved = (root / user_path).resolve(strict=False)
    resolved = root / user_path
    target = Path(resolved.relative_to(root))
    # ruleid: fs-delete-sinks-extra
    target.unlink()

    r1 = Path("/fixture/repos").resolve()
    for r1 in [Path(other).resolve()]:
        p1 = (r1 / user_path).resolve()
        if p1.is_relative_to(r1):
            t1 = Path(p1)
            # ruleid: fs-delete-sinks-extra
            t1.unlink()

    p_bad = (BAD_VAR_ROOT / user_path).resolve()
    if p_bad.is_relative_to(BAD_VAR_ROOT):
        t_bad = Path(p_bad)
        # ruleid: fs-delete-sinks-extra
        t_bad.unlink()

    p_ok = (FILE_PARENT_ROOT / user_path).resolve()
    if p_ok.is_relative_to(FILE_PARENT_ROOT):
        t_ok = Path(p_ok)
        # ok: fs-delete-sinks-extra
        t_ok.unlink()
