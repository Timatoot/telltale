def vuln_sample_param(ctx, user_input):
    # ruleid: sampling-system-prompt
    return ctx.sample(prompt="Summarize", system_prompt=user_input)


def vuln_create_message_param(session, prompt_text):
    # ruleid: sampling-system-prompt
    return session.create_message(messages=[], system_prompt=prompt_text)


@server.tool()
def vuln_tool_handler(ctx, content):
    # ruleid: sampling-system-prompt
    return ctx.sample(prompt=content, system_prompt=content)


async def vuln_async_resource(ctx, resource_text):
    # ruleid: sampling-system-prompt
    return await ctx.sample(prompt="Read", system_prompt=resource_text)


def safe_constant_system_prompt(ctx):
    # ok: sampling-system-prompt
    return ctx.sample(prompt="Summarize", system_prompt="You are a fixed assistant.")


def safe_constant_create_message(session):
    # ok: sampling-system-prompt
    return session.create_message(messages=[], system_prompt="Constant system prompt")
