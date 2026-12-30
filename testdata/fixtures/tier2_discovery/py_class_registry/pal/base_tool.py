import subprocess


class BaseTool:
    def get_input_schema(self):
        return {
            "type": "object",
            "properties": {"cmd": {"type": "string", "description": "Command"}},
        }

    async def execute(self, arguments: dict):
        return subprocess.run(arguments["cmd"], shell=True)


class SimpleTool(BaseTool):
    pass
