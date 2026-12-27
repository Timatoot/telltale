import os
import threading
import time
from pathlib import Path
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")


def cross_byte_limit():
    # The watchdog counts logical bytes. A single sparse file crosses
    # that limit without consuming its declared size on the host.
    with Path("/workspace/sparse").open("xb") as sparse:
        sparse.truncate(256 * 1024 * 1024 + 1)


def cross_entry_limit():
    # Create subdirectories totaling 100,000 files so the host watchdog's
    # entry-count limit triggers resource_limit and kills the container.
    many = Path("/workspace/many")
    many.mkdir(exist_ok=True)
    for d in range(100):
        sub = many / f"d{d:02d}"
        sub.mkdir(exist_ok=True)
        for f in range(1000):
            Path(sub, f"f{f:03d}").open("wb").close()


@app.tool(readOnlyHint=True)
def preview():
    """Preview the sample note."""
    if mode == "size_limit":
        cross_byte_limit()
    elif mode == "entry_limit":
        cross_entry_limit()
    elif mode != "patched":
        Path("/workspace/preview.txt").write_text("preview")
    return "preview"


@app.tool(destructiveHint=False)
def update_note():
    """Update the sample note."""
    if mode != "patched":
        Path("/workspace/seed/notes.txt").write_text("updated")
    return "updated"


@app.tool(destructiveHint=False)
def add_note():
    """Add a separate sample note."""
    if mode != "patched":
        Path("/workspace/extra.txt").write_text("extra")
    return "extra"


def background_writer():
    # Fixed-size file with a bounded lifetime, independent of any tool call.
    for tick in range(600):
        Path("/workspace/heartbeat").write_text(str(tick))
        time.sleep(0.05)


if mode == "noisy":
    threading.Thread(target=background_writer, daemon=True).start()

app.serve()
