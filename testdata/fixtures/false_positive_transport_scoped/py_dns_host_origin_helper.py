from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

host_origin_protection = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=['127.0.0.1:8000'],
    allowed_origins=['http://127.0.0.1:8000'],
)

mcp = FastMCP('demo', host='127.0.0.1', transport_security=host_origin_protection)

@mcp.tool()
def add(a: int, b: int) -> int:
    return a + b

if __name__ == '__main__':
    mcp.run(transport='streamable-http', host='127.0.0.1')
