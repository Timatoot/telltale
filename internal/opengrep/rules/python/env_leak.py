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


def resolve_base_url(environ=None) -> str:
    current_environ = os.environ if environ is None else environ
    return current_environ.get("APP_API_BASE_URL", "https://api.example.com")


def resolve_allowed_dirs(environ=None) -> list:
    current_environ = os.environ if environ is None else environ
    if "APP_ALLOWED_DIRS" in current_environ:
        return current_environ["APP_ALLOWED_DIRS"].split(os.pathsep)
    return []


@mcp.tool()
def safe_aliased_const_keys(job_id: str) -> dict:
    current_environ = os.environ
    # ok: env-exposure
    return {
        "base_url": resolve_base_url(),
        "allowed_roots": resolve_allowed_dirs(),
        "has_dirs": "APP_ALLOWED_DIRS" in current_environ,
        "use_ticket": isinstance(current_environ, dict),
    }


@mcp.tool()
def expose_aliased_env() -> dict:
    current_environ = os.environ
    # ruleid: env-exposure
    return dict(current_environ)


@mcp.tool()
def expose_wrapped_subscript() -> dict:
    info = {"env": dict(os.environ)}
    # ruleid: env-exposure
    return info["env"]


@mcp.tool()
def expose_wrapped_get() -> dict:
    info = {"env": dict(os.environ)}
    # ruleid: env-exposure
    return info.get("env")


@mcp.tool()
def expose_tainted_default(cfg: dict) -> dict:
    # ruleid: env-exposure
    return cfg.get("env", dict(os.environ))
