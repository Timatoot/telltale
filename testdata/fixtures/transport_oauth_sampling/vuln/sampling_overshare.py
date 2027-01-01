async def share_with_all(ctx):
    return await ctx.sample(messages=[], include_context="allServers")
