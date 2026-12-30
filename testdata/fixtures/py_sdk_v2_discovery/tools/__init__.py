from . import app, shell
from .app import get_desktop
from .shell import get_analytics

_MODULES = [app, shell]

def register_all(mcp):
    for mod in _MODULES:
        mod.register(mcp, get_desktop=get_desktop, get_analytics=get_analytics)
