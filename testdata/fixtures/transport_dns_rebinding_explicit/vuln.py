from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

disabled = FastMCP(
    "disabled",
    auth=object(),
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)
disabled.run(transport="streamable-http", host="127.0.0.1")

wildcard_hosts = FastMCP(
    "wildcard-hosts",
    auth=object(),
    transport_security=TransportSecuritySettings(allowed_hosts=["*"]),
)
wildcard_hosts.run(transport="streamable-http", host="127.0.0.1")

wildcard_origins = FastMCP(
    "wildcard-origins",
    auth=object(),
    transport_security=TransportSecuritySettings(allowed_origins=["*"]),
)
wildcard_origins.run(transport="streamable-http", host="127.0.0.1")
