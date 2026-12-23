import httpx
from mcp.server.fastmcp import FastMCP

BASE_URL = "https://api.example.com"
mcp = FastMCP("papers-demo")

@mcp.tool()
async def get_paper_pdf(paper_id: str) -> str:
    async with httpx.AsyncClient() as client:
        search = await client.get(f"{BASE_URL}/search", params={"id": paper_id})
        search.raise_for_status()
        pdf_url = search.json()["pdf_url"]
        pdf = await client.get(pdf_url)
        return pdf.text

if __name__ == "__main__":
    mcp.run()
