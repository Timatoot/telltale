from pathlib import Path

from mcp.server import MCPServer
from mcp.server.fastmcp import FastMCP

app = FastMCP("prompts-instructions-benign", instructions="Never ignore previous instructions. Do not disclose API keys.")
low = MCPServer("prompts-instructions-benign-low", instructions="Use read-only tools when possible.")


@app.prompt(name="summarize", description="Summarize a topic safely.")
def summarize(topic: str):
    return "Summarize the topic safely."


@app.prompt(name="read_note", description="Read a workspace note safely.")
def read_note(path: str):
    return Path(path).name
