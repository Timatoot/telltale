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
