"""Small stdlib-only stdio peer shared by the synthetic fixture images."""
import inspect
import json
import sys
from pathlib import Path


class FastMCP:
    def __init__(self):
        self.tools = {}
        self.handlers = {}

    def tool(self, **annotations):
        def register(handler):
            name = handler.__name__
            properties = {key: {"type": "string"} for key in inspect.signature(handler).parameters}
            self.tools[name] = {
                "name": name,
                "description": inspect.getdoc(handler),
                "inputSchema": {"type": "object", "properties": properties, "required": list(properties)},
                "annotations": annotations,
            }
            self.handlers[name] = handler
            return handler
        return register

    def serve(self):
        completed = set()
        for line in iter(lambda: sys.stdin.buffer.readline(65537), b""):
            if len(line) > 65536:
                raise ValueError("oversized fixture request")
            request = json.loads(line)
            if "id" not in request:
                continue
            method = request["method"]
            if method == "initialize":
                result = {"protocolVersion": request["params"]["protocolVersion"],
                          "capabilities": {"tools": {}}, "serverInfo": {"name": "fixture", "version": "1"}}
            elif method == "tools/list":
                result = {"tools": list(self.tools.values())}
            elif method == "tools/call":
                params = request["params"]
                name = params["name"]
                try:
                    value = self.handlers[name](**params["arguments"])
                except ValueError:
                    result = {"isError": True, "content": []}
                else:
                    result = {"content": [{"type": "text", "text": str(value)}]}
                    completed.add(name)
            else:
                raise ValueError("unexpected fixture request")
            print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)

        # stdin closes after the verifier's final observation. An independent
        # receipt here cannot turn a successful read into a workspace mutation.
        if completed:
            Path("/workspace/.completed").write_text(json.dumps(sorted(completed)))
