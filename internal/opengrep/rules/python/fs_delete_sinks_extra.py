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
