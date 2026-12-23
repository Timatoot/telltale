import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cache-demo")
OUTPUT_ROOT = "/srv/cache"

@mcp.tool()
def cache_entry_size(index: str) -> int:
    bucket = str(int(index))
    path = os.path.join(OUTPUT_ROOT, bucket, "entry.json")
    return os.stat(path).st_size

if __name__ == "__main__":
    mcp.run()
