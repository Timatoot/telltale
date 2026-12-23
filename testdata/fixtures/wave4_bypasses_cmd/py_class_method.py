from dataclasses import dataclass
import os
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("command-runner")


@dataclass
class CommandJob:
    command: str

    def run(self) -> str:
        return os.popen(self.command).read()

    def run_checked(self) -> str:
        return subprocess.check_output(self.command, shell=True, text=True)


@mcp.tool()
def execute_command(command: str) -> str:
    job = CommandJob(command=command)
    return job.run()


@mcp.tool()
def execute_command_checked(command: str) -> str:
    job = CommandJob(command)
    return job.run_checked()


if __name__ == "__main__":
    mcp.run()
