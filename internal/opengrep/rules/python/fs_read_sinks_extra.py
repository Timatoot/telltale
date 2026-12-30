import asyncio
import codecs
import os
from pathlib import Path
import aiofiles

UNTRUSTED_VAR = os.environ.get("REPORTS_DIR", "/var/lib/reports")
BAD_VAR_ROOT = Path(UNTRUSTED_VAR).resolve()
FILE_PARENT_ROOT = Path(__file__).resolve().parent


async def read_via_aiofiles_alias(filename: str) -> str:
    opener = aiofiles.open
    # ruleid: fs-read-sinks-extra
    async with opener(os.path.join("/srv/data", filename), "r") as handle:
        return await handle.read()


async def read_via_to_thread(filename: str) -> str:
    target = Path("/srv/data") / filename
    # ruleid: fs-read-sinks-extra
    return await asyncio.to_thread(target.read_text)


def read_via_codecs(filename: str) -> str:
    # ruleid: fs-read-sinks-extra
    with codecs.open(os.path.join("/srv/data", filename), "r", "utf-8") as handle:
        return handle.read()


async def safe_read_resolved(filename: str) -> str:
    base = Path("/srv/data").resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise ValueError("outside base")
    # ok: fs-read-sinks-extra
    return await asyncio.to_thread(target.read_text)


async def safe_read_fixed() -> str:
    opener = aiofiles.open
    # ok: fs-read-sinks-extra
    async with opener("/srv/data/readme.txt", "r") as handle:
        return await handle.read()
async def safe_confined_variants(repo_name, subpath, base):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve().relative_to(root)
    git_dir = git.Repo(resolved).git_dir
    # ok: fs-read-sinks-extra
    await asyncio.to_thread((git_dir / "MERGE_HEAD").read_text)
    # ok: fs-read-sinks-extra
    await asyncio.to_thread((resolved / "MERGE_HEAD").read_text)
    # ruleid: fs-read-sinks-extra
    await asyncio.to_thread((resolved / subpath).read_text)
    bad_root = Path(base).resolve()
    bad = (bad_root / repo_name).resolve().relative_to(bad_root)
    # ruleid: fs-read-sinks-extra
    await asyncio.to_thread(bad.read_text)


async def safe_confined_two_step(repo_name):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve()
    confined = resolved.relative_to(root)
    # ok: fs-read-sinks-extra
    return await asyncio.to_thread((confined / "MERGE_HEAD").read_text)


async def safe_confined_direct_return(repo_name):
    root = Path("/fixture/repos").resolve()
    # ok: fs-read-sinks-extra
    return await asyncio.to_thread(((root / repo_name).resolve().relative_to(root) / "MERGE_HEAD").read_text)


async def resolve_strict_reassigned_extra(user_path, other):
    root = Path("/fixture/repos").resolve()
    resolved = (root / user_path).resolve(strict=False)
    resolved = root / user_path
    target = resolved.relative_to(root)
    # ruleid: fs-read-sinks-extra
    await asyncio.to_thread(target.read_text)

    r1 = Path("/fixture/repos").resolve()
    _, r1 = None, Path(other).resolve()
    p1 = (r1 / user_path).resolve()
    if p1.is_relative_to(r1):
        # ruleid: fs-read-sinks-extra
        await asyncio.to_thread(p1.read_text)

    p_bad = (BAD_VAR_ROOT / user_path).resolve()
    if not p_bad.is_relative_to(BAD_VAR_ROOT):
        return
    # ruleid: fs-read-sinks-extra
    await asyncio.to_thread(p_bad.read_text)

    p_ok = (FILE_PARENT_ROOT / user_path).resolve()
    if not p_ok.is_relative_to(FILE_PARENT_ROOT):
        return
    # ok: fs-read-sinks-extra
    await asyncio.to_thread(p_ok.read_text)
