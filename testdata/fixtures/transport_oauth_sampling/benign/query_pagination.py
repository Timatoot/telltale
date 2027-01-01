async def paginate(request):
    cursor = request.query_params.get("next_token")
    if cursor != EXPECTED:
        return 401
    page = request.query_params.get("cursor")
    return verify_token(page)
