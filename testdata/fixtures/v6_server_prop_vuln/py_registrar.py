import subprocess

from py_names import PyToolName


def run_shell(cmd: str):
    """Run command via constructor-injected server."""
    return subprocess.run(cmd, shell=True)


class PyExecTools:
    def __init__(self, server):
        self.server = server

    def register(self):
        self.server.add_tool(run_shell, name=PyToolName.EXEC)
