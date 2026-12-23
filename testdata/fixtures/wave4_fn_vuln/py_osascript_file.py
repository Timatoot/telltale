import asyncio
import subprocess
import tempfile

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("messages")


def execute_applescript(script: str) -> str:
    result = subprocess.run(
        ["osascript", "-e", script], capture_output=True, text=True
    )
    return result.stdout


@mcp.tool()
def send_message(recipient: str, message: str) -> str:
    script = f'tell application "Messages" to send "{message}" to "{recipient}"'
    result = subprocess.run(
        ["osascript", "-e", script], capture_output=True, text=True
    )
    return result.stdout


@mcp.tool()
def forward_message(recipient: str, message: str) -> str:
    return send_message(recipient, message)


@mcp.tool()
def run_applescript(script: str) -> str:
    return execute_applescript(script)


@mcp.tool()
def run_applescript_popen(script: str) -> str:
    proc = subprocess.Popen(
        ["/usr/bin/osascript", "-e", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out, _ = proc.communicate()
    return out


@mcp.tool()
async def run_script_file(script: str) -> str:
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".scpt", delete=False
    ) as tmp:
        tmp.write(script)
        path = tmp.name
    proc = await asyncio.create_subprocess_exec(
        "/usr/bin/osascript", path, stdout=asyncio.subprocess.PIPE
    )
    out, _ = await proc.communicate()
    return out.decode()


@mcp.tool()
def run_script_path(script_path: str) -> str:
    result = subprocess.run(
        ["osascript", script_path], capture_output=True, text=True
    )
    return result.stdout


if __name__ == "__main__":
    mcp.run()
