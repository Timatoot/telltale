from mcp.server.fastmcp import FastMCP
from jira import jira_mcp
from confluence import confluence_mcp

main_mcp = FastMCP("main")
main_mcp.mount(jira_mcp, namespace="jira")
main_mcp.mount(confluence_mcp, namespace="confluence")
