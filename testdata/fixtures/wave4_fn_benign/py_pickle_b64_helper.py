from mcp.server.fastmcp import FastMCP

from utils import deserialize_model

mcp = FastMCP('model-loader')


@mcp.tool()
async def load_model(model_json: str) -> str:
    domain_model = deserialize_model(model_json)
    return 'loaded:' + domain_model.get('name', 'unknown')


if __name__ == '__main__':
    mcp.run()
