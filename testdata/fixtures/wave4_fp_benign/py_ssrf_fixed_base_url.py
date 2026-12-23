import httpx
from mcp.server.fastmcp import FastMCP

BASE_URL = "https://api.example.com"
mcp = FastMCP("cards-demo")

@mcp.tool()
async def get_card(card_id: str) -> str:
    url = f"{BASE_URL}/v1/cards/{card_id}"
    async with httpx.AsyncClient() as client:
        resp = await client.get(url)
        resp.raise_for_status()
        return resp.text

if __name__ == "__main__":
    mcp.run()
