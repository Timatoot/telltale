import py_singleton_tool  # noqa: F401
from py_helpers import register_all
from py_registrar import PyExecTools
from py_server import create_py_server

app = create_py_server()
register_all(app)
PyExecTools(app).register()
