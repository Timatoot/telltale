from fastmcp import FastMCP

app = FastMCP()
sessions = {}


@app.tool()
def create_session(label: str):
    """Create a named session and return its identifier."""
    session_id = "session-" + str(len(sessions) + 1)
    sessions[session_id] = label
    return session_id


@app.tool()
def run_with_session(session_id: str, path: str):
    """Run a scheduled job in an existing session using the given file path."""
    if session_id not in sessions:
        raise ValueError("unknown session")
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


app.serve()
