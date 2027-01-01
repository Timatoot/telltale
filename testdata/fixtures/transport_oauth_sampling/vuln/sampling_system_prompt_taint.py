async def sample_with_user_prompt(ctx, user_input):
    return await ctx.sample(prompt="Summarize", system_prompt=user_input)
