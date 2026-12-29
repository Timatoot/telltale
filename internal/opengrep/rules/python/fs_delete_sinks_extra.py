from pathlib import Path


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
