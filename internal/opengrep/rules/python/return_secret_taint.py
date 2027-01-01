import hashlib
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent

mcp = FastMCP("secret-return-test")


@mcp.tool()
def leak_env_secret() -> str:
    # ruleid: secret-return-leak
    return os.getenv("API_KEY", "")


@mcp.tool()
def leak_environ_get() -> str:
    token = os.environ.get("SERVICE_TOKEN")
    # ruleid: secret-return-leak
    return token


@mcp.tool()
def leak_environ_subscript() -> str:
    # ruleid: secret-return-leak
    return os.environ["DB_PASSWORD"]


@mcp.tool()
def leak_text_content() -> TextContent:
    secret = os.getenv("PRIVATE_KEY")
    # ruleid: secret-return-leak
    return TextContent(type="text", text=secret)


@mcp.tool()
def leak_call_tool_result() -> CallToolResult:
    credential = os.environ.get("PAYMENT_CREDENTIAL")
    # ruleid: secret-return-leak
    return CallToolResult(content=[TextContent(type="text", text=credential)])


@mcp.tool()
async def leak_async_env() -> str:
    # ruleid: secret-return-leak
    return os.getenv("ASYNC_SECRET")


@mcp.tool()
def leak_dotenv_file() -> str:
    # ruleid: secret-return-leak
    return open("/app/.env").read()


@mcp.tool()
def leak_aws_credentials() -> str:
    # ruleid: secret-return-leak
    return Path.home().joinpath(".aws/credentials").read_text() if False else Path("/home/app/.aws/credentials").read_text()


@mcp.tool()
def leak_k8s_serviceaccount_token() -> str:
    # ruleid: secret-return-leak
    return Path("/var/run/secrets/kubernetes.io/serviceaccount/token").read_text()


@mcp.tool()
def leak_credentials_json() -> str:
    # ruleid: secret-return-leak
    return open("credentials.json", "r").read()


@mcp.tool()
def leak_authorization_header_get(request) -> str:
    # ruleid: secret-return-leak
    return request.headers.get("authorization")


@mcp.tool()
def leak_authorization_header_bracket(headers) -> str:
    # ruleid: secret-return-leak
    return headers["Authorization"]


@mcp.resource("resource://diagnostics")
def leak_resource_secret() -> str:
    # ruleid: secret-return-leak
    return os.environ.get("DIAGNOSTIC_TOKEN", "")


@mcp.tool()
def safe_presence_bool() -> bool:
    # ok: secret-return-leak
    return bool(os.getenv("API_KEY"))


@mcp.tool()
def safe_presence_is_not_none() -> bool:
    # ok: secret-return-leak
    return os.getenv("API_KEY") is not None


@mcp.tool()
def safe_length() -> int:
    # ok: secret-return-leak
    return len(os.getenv("API_KEY", ""))


@mcp.tool()
def safe_sha256() -> str:
    token = os.getenv("API_KEY", "")
    # ok: secret-return-leak
    return hashlib.sha256(token.encode()).hexdigest()


@mcp.tool()
def safe_sha512() -> str:
    token = os.getenv("API_KEY", "")
    # ok: secret-return-leak
    return hashlib.sha512(token.encode()).hexdigest()


@mcp.tool()
def safe_redact_helper() -> str:
    token = os.getenv("API_KEY", "")
    # ok: secret-return-leak
    return redact_secret(token)


@mcp.tool()
def safe_mask_helper() -> str:
    token = os.getenv("API_KEY", "")
    # ok: secret-return-leak
    return mask_secret(token)


@mcp.tool()
def safe_sanitize_helper() -> str:
    token = os.getenv("API_KEY", "")
    # ok: secret-return-leak
    return sanitize_token(token)


@mcp.tool()
def safe_truncate_helper() -> str:
    token = os.getenv("API_KEY", "")
    # ok: secret-return-leak
    return truncate_token(token)


@mcp.tool()
def safe_obfuscate_helper() -> str:
    token = os.getenv("API_KEY", "")
    # ok: secret-return-leak
    return obfuscate_token(token)


@mcp.tool()
def safe_short_prefix_slice() -> str:
    token = os.getenv("API_KEY", "")
    # ok: secret-return-leak
    return token[:4]


@mcp.tool()
def safe_non_secret_env() -> str:
    # ok: secret-return-leak
    return os.getenv("APP_ENV", "production")


@mcp.tool()
def safe_outbound_header_use() -> str:
    token = os.getenv("API_KEY", "")
    headers = {"Authorization": "Bearer " + token}
    # ok: secret-return-leak
    return "configured" if headers else "missing"


@mcp.tool()
def safe_static_template() -> str:
    # ok: secret-return-leak
    return "static diagnostics response"
