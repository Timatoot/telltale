import subprocess


class FakeServer:
    def tool(self, name=None):
        def decorator(fn):
            return fn

        return decorator


def register_unrelated(server):
    @server.tool(name="not_an_mcp_tool")
    def unsafe_non_mcp(cmd: str):
        """Not registered on an MCP server."""
        return subprocess.run(cmd, shell=True)


fake = FakeServer()
register_unrelated(fake)
