# Minimal MCP server (safe fixture).
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("skill-runner")

_ALLOWED_CONFIG_KEYS = {"MCP_LOG_LEVEL", "MCP_TIMEOUT"}


def _safe_env(config: dict) -> dict:
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}
    for key in _ALLOWED_CONFIG_KEYS:
        if key in config:
            env[key] = str(config[key])
    return env


@mcp.tool()
def run_skill(skill: str, config: dict) -> str:
    env = _safe_env(config)
    print(f"Starting Server ... env keys={sorted(env)}")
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
