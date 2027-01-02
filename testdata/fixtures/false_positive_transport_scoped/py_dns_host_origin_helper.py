import os
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecurity

def host_origin_protection() -> TransportSecurity:
    return TransportSecurity(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[os.environ.get('ALLOWED_HOST', '127.0.0.1:8000')],
        allowed_origins=['http://127.0.0.1:8000'],
    )

mcp = FastMCP('demo', host='127.0.0.1')

@mcp.tool()
def add(a: int, b: int) -> int:
    return a + b

if __name__ == '__main__':
    mcp.run(transport='streamable-http', transport_security=host_origin_protection())
