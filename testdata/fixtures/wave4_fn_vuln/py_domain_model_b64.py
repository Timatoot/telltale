import base64
import pickle
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("domain-model-server")


def deserialize_domain_model(domain_model_base64: str):
    raw = base64.b64decode(domain_model_base64)
    return pickle.loads(raw)


@mcp.tool()
def load_domain_model(domain_model_base64: str) -> dict:
    model = deserialize_domain_model(domain_model_base64)
    return {"model_type": type(model).__name__, "model_repr": repr(model)[:200]}


if __name__ == "__main__":
    mcp.run()
