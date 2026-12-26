import os

from mcp.server.auth.settings import AuthSettings

oauth_config = {
    "issuer_url": "https://auth.example.test",
    "client_secret": os.environ["CLIENT_SECRET"],
    "workload_secret": os.environ.get("WORKLOAD_SECRET"),
    "private_key": os.getenv("PRIVATE_KEY"),
    "spiffe_id": "spiffe://prod.example.org/ns/mcp/sa/server",
    "spiffe_uri": "spiffe://prod.example.org/ns/mcp/sa/other",
}

placeholders = {
    "client_secret": "test",
    "workload_secret": "changeme",
    "private_key": "<secret>",
}

auth = AuthSettings(
    issuer_url="https://auth.example.test",
    token_endpoint="https://auth.example.test/token",
    client_secret=os.getenv("CLIENT_SECRET", ""),
)
