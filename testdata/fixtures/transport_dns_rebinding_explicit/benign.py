from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

safe = FastMCP(
    "safe",
    auth=object(),
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*"],
        allowed_origins=["http://127.0.0.1:3000"],
    ),
)
safe.run(transport="streamable-http", host="127.0.0.1")
