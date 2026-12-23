from mcp.server.fastmcp import FastMCP

from archive_utils import extract_tarball

mcp = FastMCP("archive-extractor")


@mcp.tool()
def extract_uploaded_archive(filename: str) -> str:
    """Extract a user-uploaded tarball into the staging directory."""
    count = extract_tarball(filename)
    return f"Extracted {count} entries to /tmp/extracted"
