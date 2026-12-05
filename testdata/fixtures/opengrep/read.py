import os
import socket
import subprocess
import urllib.request
from pathlib import Path


from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fixture")


@mcp.tool()
def read_text(path):
    with open(path) as source:  # nosemgrep
        return source.read()


@mcp.tool()
def operations(path, argv, address):
    os.makedirs(path)
    Path(path).write_text("fixture")
    os.remove(path)
    subprocess.run(argv)
    socket.create_connection(address)


@mcp.tool()
def evaluate(text, db):
    os.system(text)
    eval(text)
    urllib.request.urlopen(text)
    db.execute("SELECT " + text)


@mcp.tool()
def safe_operands(text, db):
    subprocess.run(["git", "show", text])
    eval("1", {"value": text})
    urllib.request.urlopen("http://127.0.0.1/items/" + text)
    db.execute("SELECT ?", (text,))
    Path("fixture").write_text(text)
    Path("fixture").unlink(missing_ok=bool(text))
