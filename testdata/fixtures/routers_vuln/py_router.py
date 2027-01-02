from py_tools import HANDLERS, PyRouterTool


def dispatch_tool(name, arguments):
    fn = HANDLERS.get(name)
    if fn is not None:
        return fn(arguments)
    match name:
        case PyRouterTool.READ:
            return open(arguments["path"]).read()
    return None
