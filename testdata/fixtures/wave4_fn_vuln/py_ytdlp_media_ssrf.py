import os
from yt_dlp import YoutubeDL
from scihub import SciHub
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("media-tools")

class AppContext:
    def __init__(self):
        self.dlp = YoutubeDL({"quiet": True, "no_warnings": True})
        self.sh = SciHub()

ctx = AppContext()

def _download_from_url(url, output_path):
    sh = ctx.sh
    return sh.download(url, output_path)

@mcp.tool()
async def get_video_info(video_url: str) -> dict:
    ydl = ctx.dlp
    info = ydl.extract_info(video_url, download=False)
    return {"title": info.get("title"), "duration": info.get("duration")}

@mcp.tool()
async def get_video_info_via_ctx(video_url: str) -> dict:
    return ctx.dlp.extract_info(video_url, download=False)

@mcp.tool()
async def get_video_info_direct(url: str) -> dict:
    info = YoutubeDL({"quiet": True}).extract_info(url, download=False)
    return {"id": info.get("id")}

@mcp.tool()
async def extract_with_kwarg(video_url: str) -> dict:
    dlp = ctx.dlp
    return dlp.extract_info(url=video_url, download=False)

@mcp.tool()
async def download_paper(pdf_url: str, output_path: str = "/tmp/paper.pdf") -> str:
    result = _download_from_url(pdf_url, output_path)
    return str(result)
