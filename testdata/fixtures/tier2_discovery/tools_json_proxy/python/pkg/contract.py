import json
from pathlib import Path


def tools():
    return json.loads((Path(__file__).parent / "tools.json").read_text(encoding="utf-8"))
