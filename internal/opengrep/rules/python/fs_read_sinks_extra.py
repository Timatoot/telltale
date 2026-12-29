import asyncio
import codecs
import os
from pathlib import Path
import aiofiles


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
