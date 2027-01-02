import simphtml
from mcp.server.fastmcp import FastMCP

mcp = FastMCP('browser')

class Browser:
    def __init__(self, page, driver):
        self.page = page
        self.driver = driver

    def jump(self, url):
        self.execute_js(f'window.location.href={url}')

    def newtab(self, url):
        self.execute_js(f"window.open('{url}')")

    def execute_js(self, code):
        return self.page.evaluate(code)

    def run(self, js_code):
        return self.page.run_js(js_code)

    def cdp_eval(self, code):
        return self.driver.send_command('Runtime.evaluate', {'expression': code, 'returnByValue': True})

    def rich(self, script):
        return simphtml.execute_js_rich(script, self.driver)

browser = Browser(page=None, driver=None)

@mcp.tool()
def execute_js(code):
    return browser.execute_js(code)

@mcp.tool()
async def eval_script(script):
    return await browser.page.evaluate(script)

@mcp.tool()
def run_js_tool(js_code):
    return browser.page.run_js(js_code)

@mcp.tool()
async def crawl(args):
    return await browser.driver.arun(url=args.url, script=args.script)

@mcp.tool()
async def crawl_with_script(url, script):
    return await browser.driver.arun(url=url, script=script)
