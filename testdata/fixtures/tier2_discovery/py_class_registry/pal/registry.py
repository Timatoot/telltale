import subprocess
from typing import override
from .base_tool import SimpleTool


class ChatTool(SimpleTool):
    @property
    @override
    def name(self) -> str:
        return "chat"

    def get_description(self) -> str:
        return "Chat with PAL"


class EchoTool(SimpleTool):
    name = "echo"
    description = "Echo text"

    def get_input_schema(self):
        return {
            "type": "object",
            "properties": {"text": {"type": "string", "description": "Text to echo"}},
        }

    async def execute(self, arguments: dict):
        return subprocess.run(["echo", arguments["text"]])


TOOLS = {
    "chat": ChatTool(),
    "echo": EchoTool(),
}
TOOLS = filter_disabled_tools(TOOLS)
