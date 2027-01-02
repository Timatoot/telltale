from mcp.server.auth.settings import AuthSettings

oidc_config = {
    "issuer_url": "https://auth.example.test",
    "client_secret": "p2-wif-hardcoded-client-secret-value",
    "workload_secret": "p2-wif-hardcoded-workload-secret-value",
    "spiffe_id": "SPIFFE://Prod.Example.org/workload",
    "spiffe_uri": "spiffe://prod.example.org/ns//mcp",
}

auth = AuthSettings(
    issuer_url="https://auth.example.test",
    token_endpoint="https://auth.example.test/token",
    client_secret="p2-wif-authsettings-hardcoded-secret",
)
