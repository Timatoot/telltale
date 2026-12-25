from crawl4ai import AsyncWebCrawler
from mcp.server.fastmcp import FastMCP
from yt_dlp import YoutubeDL

mcp = FastMCP("media-test")


@mcp.tool()
def fetch_video(video_url: str) -> dict:
    # ruleid: ssrf-url-sinks-media
    return YoutubeDL({"quiet": True}).extract_info(video_url, download=False)


@mcp.tool()
async def crawl_any(url: str) -> str:
    # ruleid: ssrf-url-sinks-media
    return (await AsyncWebCrawler().arun(url=url)).markdown


@mcp.tool()
def fetch_fixed_video(video_id: str) -> dict:
    url = f"https://api.example.com/videos/{video_id}"
    # ok: ssrf-url-sinks-media
    return YoutubeDL({"quiet": True}).extract_info(url, download=False)
