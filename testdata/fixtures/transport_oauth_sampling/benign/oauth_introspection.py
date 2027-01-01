import jwt
import requests


def verify_token(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    info = requests.post(INTROSPECTION_URL, data={"token": token}).json()
    if info.get("active") and info.get("aud") == EXPECTED_AUDIENCE:
        return claims
    raise ValueError("invalid token")


def verify_access_token(token):
    info = introspect_token(token)
    if not info.get("active") or info.get("aud") != AUDIENCE:
        raise ValueError("inactive token")
    return info
