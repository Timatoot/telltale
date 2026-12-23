# Minimal MCP server (vulnerable fixture).
import os
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("skill-runner")


@mcp.tool()
def run_skill(skill: str, config: dict) -> str:
    env = os.environ.copy()
    for key, value in config.items():
        env[key] = value
    print(f"Starting Server ... env {env}")
    result = subprocess.run(
        ["python3", skill],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result.stdout


if __name__ == "__main__":
    mcp.run()
