import json
import logging
import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env-test")
ALLOWED_KEYS = ("APP_MODE", "LOG_LEVEL")
logger = logging.getLogger(__name__)


def lookup_dynamic(key: str) -> str:
    # ruleid: env-dynamic-lookup
    return os.environ.get(key, "")


def lookup_bracket(key: str) -> str:
    # ruleid: env-dynamic-lookup
    return os.environ[key]


def lookup_allowlisted(key: str) -> str:
    if key not in ALLOWED_KEYS:
        raise ValueError("denied")
    # ok: env-dynamic-lookup
    return os.environ.get(key, "")


def lookup_static() -> str:
    # ok: env-dynamic-lookup
    return os.getenv("APP_MODE", "prod")


@mcp.tool()
def expose_dict() -> dict:
    # ruleid: env-exposure
    return dict(os.environ)


def expose_log() -> None:
    snapshot = os.environ.copy()
    # ruleid: env-exposure
    logger.info(json.dumps(snapshot))


def safe_single_var() -> dict:
    # ok: env-exposure
    return {"mode": os.getenv("APP_MODE", "prod")}
