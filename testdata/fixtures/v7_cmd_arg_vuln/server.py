import subprocess
from git import Repo
from mcp.server.fastmcp import FastMCP
from playwright.sync_api import sync_playwright

app = FastMCP("v7-cmd-arg-vuln")
repo = Repo("/workspace")


@app.tool()
def py_git_diff(ref: str) -> str:
    """CVE-2025-68144 style git argument injection via untrusted ref."""
    out = subprocess.run(["git", "diff", ref], capture_output=True, text=True)
    return out.stdout


@app.tool()
def py_gitpython_show(rev: str) -> str:
    """GitPython wrapper passing untrusted rev without end-of-options."""
    return repo.git.show(rev)


@app.tool()
def py_tar_archive(name: str) -> str:
    """Tar invocation accepting untrusted positional entry without --."""
    out = subprocess.run(["tar", "-cf", "/tmp/out.tar", name], capture_output=True, text=True)
    return out.stdout


@app.tool()
def py_ssh_connect(opt: str) -> str:
    """SSH invocation accepting untrusted leading argument."""
    out = subprocess.run(["ssh", opt, "localhost"], capture_output=True, text=True)
    return out.stdout


@app.tool()
def py_find_files(pattern: str) -> str:
    """Find invocation where -- does not prevent -exec/-fprint flag injection."""
    out = subprocess.run(["find", "--", pattern], capture_output=True, text=True)
    return out.stdout


@app.tool()
def py_playwright_launch(flag: str) -> str:
    """Playwright launch args where -- does not sanitize browser flags."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--", flag])
        browser.close()
    return "launched"
