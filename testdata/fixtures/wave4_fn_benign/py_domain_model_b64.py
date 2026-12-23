import base64
import json
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("domain-model-server")

ALLOWED_MODEL_IDS = {"alpha", "beta"}


def parse_domain_model(domain_model_base64: str) -> dict:
    raw = base64.b64decode(domain_model_base64, validate=True)
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("invalid model payload")
    model_id = payload.get("model_id")
    if model_id not in ALLOWED_MODEL_IDS:
        raise ValueError("model not allowlisted")
    return {"model_id": model_id, "version": str(payload.get("version", "1"))}


@mcp.tool()
def load_domain_model(domain_model_base64: str) -> dict:
    return parse_domain_model(domain_model_base64)


if __name__ == "__main__":
    mcp.run()
