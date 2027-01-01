import os


def gate(request):
    secret = os.environ.get("TOKEN", "")
    if not secret:
        return True
    return request.headers.get("authorization") == secret
