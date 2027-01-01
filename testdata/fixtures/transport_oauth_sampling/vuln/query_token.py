async def authorized(request):
    if request.query_params.get("access_token") != EXPECTED:
        raise ValueError("unauthorized")
