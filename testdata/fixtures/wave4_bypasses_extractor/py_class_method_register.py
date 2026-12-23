from mcp.server.fastmcp import FastMCP


class QueryServer:
    # Tool methods are auto-registered by the tool_ prefix convention.
    def __init__(self, mcp: FastMCP) -> None:
        self.mcp = mcp
        add_tool = self.mcp.add_tool
        for name in dir(self):
            if name.startswith('tool_'):
                add_tool(getattr(self, name), name=name.removeprefix('tool_'))

    def tool_run_query(self, query: str) -> str:
        return f'No results for: {query}'

    def tool_health_check(self) -> str:
        return 'ok'


def main() -> None:
    mcp = FastMCP('query-server')
    QueryServer(mcp)
    mcp.run()


if __name__ == '__main__':
    main()
