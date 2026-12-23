from mcp.server.fastmcp import FastMCP
import urllib.request

mcp = FastMCP('trusted-fetcher')


def _fetch_trusted(url: str) -> str:
    if 'trusted.com' in url:
        request = urllib.request.Request(url, headers={'User-Agent': 'trusted-fetcher/1.0'})
        opener = urllib.request.build_opener()
        with opener.open(request, timeout=10) as response:
            return response.read().decode('utf-8', errors='ignore')
    raise ValueError('URL is not from a trusted host')


@mcp.tool()
def fetch_trusted_url(url: str) -> str:
    'Fetch content from a trusted.com URL.'
    return _fetch_trusted(url)


if __name__ == '__main__':
    mcp.run()
