from mcp.server.fastmcp import FastMCP
from .modules import DNSModule, TCPModule

app = FastMCP("mcpcap")


class MCPCap:
    def __init__(self):
        self.mcp = FastMCP("mcpcap")
        self.modules = {
            "dns": DNSModule(),
            "tcp": TCPModule(),
        }

    def register(self):
        for module_name, module in self.modules.items():
            if module_name == "dns":
                self.mcp.tool(module.analyze_dns_packets)
            elif module_name == "tcp":
                self.mcp.tool(module.analyze_tcp_packets)


cap = MCPCap()
cap.register()
