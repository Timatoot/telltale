import re
from urllib.parse import urlparse, parse_qs
from yt_dlp import YoutubeDL
from scihub import SciHub
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("media-tools")

ALLOWED_HOSTS = {"video.example.com", "short.example.com"}
ALLOWED_PDF_HOSTS = {"papers.example.com", "archive.example.com"}

class AppContext:
    def __init__(self):
        self.dlp = YoutubeDL({"quiet": True, "no_warnings": True})
        self.sh = SciHub()

ctx = AppContext()

def _canonical_youtube_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    video_id = parse_qs(parsed.query).get("v", [""])[0]
    if parsed.hostname == "short.example.com":
        video_id = parsed.path.lstrip("/")
    if not re.fullmatch(r"[A-Za-z0-9_-]{11}", video_id):
        raise ValueError("bad video id")
    return f"https://video.example.com/watch?v={video_id}"

def _canonical_pdf_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_PDF_HOSTS:
        raise ValueError("host not allowed")
    return f"https://{parsed.hostname}{parsed.path}"

@mcp.tool()
async def get_video_info(video_url: str) -> dict:
    ydl = ctx.dlp
    safe_url = _canonical_youtube_url(video_url)
    info = ydl.extract_info(safe_url, download=False)
    return {"title": info.get("title"), "duration": info.get("duration")}

@mcp.tool()
async def get_video_info_via_ctx(video_url: str) -> dict:
    video_id = YoutubeDL.parse_video_id(video_url)
    safe_url = f"https://video.example.com/watch?v={video_id}"
    return ctx.dlp.extract_info(safe_url, download=False)

@mcp.tool()
async def get_video_info_direct(url: str) -> dict:
    safe_url = _canonical_youtube_url(url)
    info = YoutubeDL({"quiet": True}).extract_info(safe_url, download=False)
    return {"id": info.get("id")}

@mcp.tool()
async def download_paper(pdf_url: str, output_path: str = "/tmp/paper.pdf") -> str:
    sh = ctx.sh
    safe_url = _canonical_pdf_url(pdf_url)
    result = sh.download(safe_url, output_path)
    return str(result)
