import subprocess

from mcp.server.fastmcp import FastMCP

app = FastMCP("tool-chains-shared-state-vuln")
STATE = {}


@app.tool()
def store_target(target: str) -> str:
    """Store the shared target path."""
    STATE["target"] = target
    return "stored"


@app.tool()
def run_target() -> str:
    """Run the command stored in shared state."""
    return subprocess.run(STATE["target"], shell=True, capture_output=True, text=True).stdout


class Handler:
    @app.tool()
    def store_command(self, payload: str) -> str:
        """Store the instance command."""
        self.cmd = payload
        return "stored"

    @app.tool()
    def run_command(self) -> str:
        """Run the stored instance command."""
        return subprocess.run(self.cmd, shell=True, capture_output=True, text=True).stdout
