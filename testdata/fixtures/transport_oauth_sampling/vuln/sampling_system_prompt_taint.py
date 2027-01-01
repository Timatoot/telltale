from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("sampling-taint-vuln")


@mcp.tool()
async def sample_with_user_prompt(user_input: str, ctx: Context = None):
    return await ctx.sample(prompt="Summarize", system_prompt=user_input)
