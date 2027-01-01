from mcp.server.fastmcp import FastMCP

mcp = FastMCP("bounded-sampling", tool_concurrency=4)


async def sample_none(ctx):
    return await ctx.sample(messages=[], include_context="none")


async def sample_constant_prompt(ctx):
    return await ctx.sample(prompt="Summarize", system_prompt="You are a fixed assistant.")


async def sample_bounded_loop(ctx):
    for _ in range(5):
        await ctx.sample(messages=[])


class SessionWrapper:
    async def sample(self, messages, max_tokens=256, system_prompt=None, include_context=None):
        return await self.session.create_message(
            messages=messages,
            max_tokens=max_tokens,
            system_prompt=system_prompt,
            include_context=include_context,
        )
