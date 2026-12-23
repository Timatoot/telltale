import urllib.parse
from mcp.server.fastmcp import FastMCP

mcp = FastMCP('browser-safe')

ALLOWED_HOSTS = {'example.com', 'docs.example.com'}
ALLOWED_SCRIPTS = {'title': 'document.title', 'ready': 'document.readyState'}

def validate_url(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != 'https' or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError('url not allowlisted')
    return url

class Browser:
    def __init__(self, page):
        self.page = page

    def get_title(self, url):
        safe_url = validate_url(url)
        self.page.goto(safe_url)
        return self.page.evaluate('document.title')

page = None
browser = Browser(page)

@mcp.tool()
def get_page_title(url):
    return browser.get_title(url)

@mcp.tool()
def run_allowed_script(name):
    if name not in ALLOWED_SCRIPTS:
        raise ValueError('script not allowlisted')
    if name == 'title':
        return page.evaluate('document.title')
    return page.evaluate('document.readyState')

@mcp.tool()
def open_allowed(url):
    safe_url = validate_url(url)
    page.goto(safe_url)
    return page.evaluate('document.title')
