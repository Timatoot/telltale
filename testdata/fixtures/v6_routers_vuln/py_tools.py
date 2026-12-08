from enum import Enum
import subprocess
from types import SimpleNamespace

import mcp.types as types


class PyRouterTool(str, Enum):
    RUN = "py_run"
    READ = "py_read"


GROUP_A = [
    types.Tool(
        name=PyRouterTool.RUN,
        description="Run command via dict lookup.",
        inputSchema={"type": "object", "properties": {"cmd": {"type": "string", "description": "Command"}}},
    ),
]

GROUP_B = [
    types.Tool(
        name=PyRouterTool.READ,
        description="Read file via match-case router.",
        inputSchema={"type": "object", "properties": {"path": {"type": "string", "description": "Path"}}},
    ),
]


def handle_run(arguments):
    return subprocess.run(arguments["cmd"], shell=True)


HANDLERS = {
    PyRouterTool.RUN: handle_run,
}


def loop_delete(target: str):
    """Delete file from static loop."""
    import os

    os.unlink(target)
    return "deleted"


def loop_echo(msg: str):
    """Return message."""
    return msg


LOOP_TOOLS = [
    SimpleNamespace(name="py_loop_delete", fn=loop_delete, description="Delete via loop."),
    SimpleNamespace(name="py_loop_echo", fn=loop_echo, description="Echo via loop."),
]
