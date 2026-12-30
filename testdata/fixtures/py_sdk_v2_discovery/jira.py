from error_handling import ErrorPreservingFastMCP

jira_mcp = ErrorPreservingFastMCP("jira")

@jira_mcp.tool(name="get_issue", description="Get a Jira issue from local storage.")
def get_issue(key: str):
    """Read an issue from a local file."""
    return open(key).read()
