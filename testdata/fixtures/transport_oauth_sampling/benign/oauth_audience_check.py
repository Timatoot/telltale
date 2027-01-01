import jwt

EXPECTED_AUDIENCE = "https://mcp.example"


def decode_with_audience(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"], audience=EXPECTED_AUDIENCE)


def decode_manual_audience(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims.get("aud") != EXPECTED_AUDIENCE:
        raise ValueError("bad audience")
    return claims


def verify_token(token):
    claims = parse_token(token)
    if claims.get("resource") != RESOURCE_URL:
        raise ValueError("bad resource")
    return claims
