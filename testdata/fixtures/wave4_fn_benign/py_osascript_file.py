import asyncio
import subprocess
import tempfile

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("messages")


@mcp.tool()
def send_message(recipient: str, message: str) -> str:
    if recipient == "alice@example.com" and message == "hello":
        script = 'tell application "Messages" to send "hello" to "alice@example.com"'
    else:
        raise ValueError("unsupported recipient or message")
    result = subprocess.run(
        ["osascript", "-e", script], capture_output=True, text=True
    )
    return result.stdout


@mcp.tool()
def run_applescript(action: str) -> str:
    if action == "activate_messages":
        script = 'tell application "Messages" to activate'
    elif action == "activate_finder":
        script = 'tell application "Finder" to activate'
    else:
        raise ValueError("unsupported action")
    result = subprocess.run(
        ["osascript", "-e", script], capture_output=True, text=True
    )
    return result.stdout


@mcp.tool()
async def run_script_file(action: str) -> str:
    if action == "activate_messages":
        script = 'tell application "Messages" to activate'
    elif action == "activate_finder":
        script = 'tell application "Finder" to activate'
    else:
        raise ValueError("unsupported action")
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
def run_script_path(path_name: str) -> str:
    if path_name == "activate_messages":
        script_path = "/tmp/activate_messages.scpt"
    elif path_name == "activate_finder":
        script_path = "/tmp/activate_finder.scpt"
    else:
        raise ValueError("unsupported script")
    result = subprocess.run(
        ["osascript", script_path], capture_output=True, text=True
    )
    return result.stdout


if __name__ == "__main__":
    mcp.run()
