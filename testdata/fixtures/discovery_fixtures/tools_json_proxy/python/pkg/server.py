from mcp.server.lowlevel import Server as S
from .contract import tools as contract_tools


def handle_read(arguments):
    return open(arguments["path"]).read()


def handle_summarize(arguments):
    return "summary: " + arguments["text"]


ROUTES = {
    "read_document": handle_read,
    "summarize_text": handle_summarize,
}


def call_tool(name, arguments):
    return ROUTES[name](arguments)


def definitions():
    return contract_tools()["tools"]


def list_tools():
    return definitions()


server = S(
    "tier2-manifest-routes",
    on_list_tools=list_tools,
    on_call_tool=call_tool,
)
