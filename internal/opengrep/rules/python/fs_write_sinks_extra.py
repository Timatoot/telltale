import asyncio
import os
from pathlib import Path
import aiofiles
from shutil import copyfile as copy_entry


async def write_via_thread(name: str, body: str) -> None:
    target = Path("/srv/data") / name
    # ruleid: fs-write-sinks-extra
    await asyncio.to_thread(target.write_text, body)


async def write_via_aiofiles_alias(name: str, body: str) -> None:
    opener = aiofiles.open
    # ruleid: fs-write-sinks-extra
    async with opener(os.path.join("/srv/data", name), "w") as handle:
        await handle.write(body)


def copy_via_shutil_alias(dst_name: str) -> None:
    # ruleid: fs-write-sinks-extra
    copy_entry("/srv/template.txt", os.path.join("/srv/data", dst_name))


async def safe_write_resolved(name: str, body: str) -> None:
    base = Path("/srv/data").resolve()
    target = (base / name).resolve()
    if not target.is_relative_to(base):
        raise ValueError("outside base")
    # ok: fs-write-sinks-extra
    await asyncio.to_thread(target.write_text, body)


async def safe_aiofiles_readonly(name: str) -> str:
    opener = aiofiles.open
    # ok: fs-write-sinks-extra
    async with opener(os.path.join("/srv/data", name), "r") as handle:
        return await handle.read()
async def safe_confined_variants(repo_name, subpath, base):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve().relative_to(root)
    git_dir = git.Repo(resolved).git_dir
    # ok: fs-write-sinks-extra
    await asyncio.to_thread((git_dir / "MERGE_HEAD").write_text, "fixture")
    # ok: fs-write-sinks-extra
    await asyncio.to_thread((resolved / "MERGE_HEAD").write_text, "fixture")
    # ruleid: fs-write-sinks-extra
    await asyncio.to_thread((resolved / subpath).write_text, "fixture")
    bad_root = Path(base).resolve()
    bad = (bad_root / repo_name).resolve().relative_to(bad_root)
    # ruleid: fs-write-sinks-extra
    await asyncio.to_thread(bad.write_text, "fixture")


async def safe_confined_two_step(repo_name):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve()
    confined = resolved.relative_to(root)
    # ok: fs-write-sinks-extra
    return await asyncio.to_thread((confined / "MERGE_HEAD").write_text, "fixture")


async def safe_confined_direct_return(repo_name):
    root = Path("/fixture/repos").resolve()
    # ok: fs-write-sinks-extra
    return await asyncio.to_thread(((root / repo_name).resolve().relative_to(root) / "MERGE_HEAD").write_text, "fixture")
