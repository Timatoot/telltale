from mcp.server.fastmcp import FastMCP

from utils import deserialize_model

mcp = FastMCP('model-loader')


@mcp.tool()
async def load_model(model_base64: str) -> str:
    domain_model = deserialize_model(model_base64)
    return 'loaded:' + type(domain_model).__name__


if __name__ == '__main__':
    mcp.run()
