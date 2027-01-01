import subprocess

from mcp.server.fastmcp import FastMCP

app = FastMCP("tool-chains-shared-state-benign")


class Handler:
    @app.tool()
    def set_verbose(self, flag: bool) -> str:
        """Store the boolean verbose flag."""
        self.verbose = flag
        return "stored"

    @app.tool()
    def run_verbose(self) -> str:
        """Run a fixed command using the stored scalar flag."""
        return subprocess.run(
            ["cat", "notes.txt"],
            check=bool(self.verbose),
            capture_output=True,
            text=True,
        ).stdout
