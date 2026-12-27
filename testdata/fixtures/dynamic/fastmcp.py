"""Small stdlib-only stdio peer shared by the synthetic fixture images."""
import base64
import inspect
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote


RESOURCE_VARIABLE = re.compile(r"\{(\+?)([a-zA-Z_][a-zA-Z_0-9]*)\}")


class FastMCP:
    def __init__(self):
        self.tools = {}
        self.handlers = {}
        self.resources = {}
        self.templates = {}
        self.client_name = ""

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

    def resource(self, uri):
        def register(handler):
            metadata = {"name": handler.__name__}
            variable = RESOURCE_VARIABLE.search(uri)
            if variable is None:
                self.resources[uri] = ({**metadata, "uri": uri}, handler)
            else:
                prefix, suffix = uri[:variable.start()], uri[variable.end():]
                if "{" in prefix or "{" in suffix:
                    raise ValueError("fixture supports one resource template variable")
                self.templates[uri] = (
                    {**metadata, "uriTemplate": uri}, handler, prefix, suffix, variable.groups(),
                )
            return handler
        return register

    def read_resource(self, uri):
        if uri in self.resources:
            return self.resources[uri][1]()
        for _, handler, prefix, suffix, (operator, variable) in self.templates.values():
            if not uri.startswith(prefix) or not uri.endswith(suffix):
                continue
            value = uri[len(prefix):len(uri) - len(suffix)]
            if value and (operator == "+" or "/" not in value):
                return handler(**{variable: unquote(value, errors="strict")})
        raise LookupError("fixture resource not found")

    def serve(self):
        completed = set()
        for line in iter(lambda: sys.stdin.buffer.readline(65537), b""):
            if len(line) > 65536:
                raise ValueError("oversized fixture request")
            request = json.loads(line)
            if "id" not in request:
                continue
            method = request["method"]
            error = None
            if method == "initialize":
                info = (request.get("params") or {}).get("clientInfo") or {}
                self.client_name = info.get("name", "") if isinstance(info, dict) else ""
                capabilities = {"tools": {}}
                if self.resources or self.templates:
                    capabilities["resources"] = {}
                result = {"protocolVersion": "2025-11-25",
                          "capabilities": capabilities, "serverInfo": {"name": "fixture", "version": "1"}}
            elif method == "tools/list":
                hook = getattr(self, "before_tools_list", None)
                if callable(hook):
                    hook()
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
            elif method == "resources/list" and (self.resources or self.templates):
                result = {"resources": [entry[0] for entry in self.resources.values()]}
            elif method == "resources/templates/list" and (self.resources or self.templates):
                result = {"resourceTemplates": [entry[0] for entry in self.templates.values()]}
            elif method == "resources/read" and (self.resources or self.templates):
                uri = request.get("params", {}).get("uri")
                if not isinstance(uri, str):
                    error = {"code": -32602, "message": "Expected a resource URI"}
                else:
                    try:
                        content = self.read_resource(uri)
                    except (LookupError, ValueError):
                        error = {"code": -32002, "message": "Resource unavailable"}
                    else:
                        block = {"uri": uri}
                        if isinstance(content, bytes):
                            block["blob"] = base64.b64encode(content).decode("ascii")
                        else:
                            block["text"] = str(content)
                        result = {"contents": [block]}
            else:
                error = {"code": -32601, "message": "Method not found"}
            reply = {"jsonrpc": "2.0", "id": request["id"]}
            if error is None:
                reply["result"] = result
            else:
                reply["error"] = error
            print(json.dumps(reply), flush=True)

        # stdin closes after the verifier's final observation. An independent
        # receipt here cannot turn a successful read into a workspace mutation.
        if completed:
            Path("/workspace/.completed").write_text(json.dumps(sorted(completed)))
