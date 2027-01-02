from subprocess import PIPE, STDOUT
from subprocess import Popen as run_proc
from mcp.server.fastmcp import FastMCP

mcp = FastMCP('shell-server')


def _execute_shell(command: str, _popen=run_proc) -> str:
    # Default-arg binding of the aliased Popen allows tests to substitute a fake.
    process = _popen(
        command,
        shell=True,
        stdout=PIPE,
        stderr=STDOUT,
        text=True,
    )
    output, _ = process.communicate()
    return output.strip()


@mcp.tool()
def run_shell_command(command: str) -> str:
    return _execute_shell(command)


if __name__ == '__main__':
    mcp.run()
