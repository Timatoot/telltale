import jwt


def verify_token(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"])
