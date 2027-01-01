async def sample_forever(ctx):
    while True:
        await ctx.sample(messages=[])
