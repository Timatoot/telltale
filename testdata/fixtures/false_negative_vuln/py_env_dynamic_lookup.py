import logging
import os
import subprocess

from mcp.server.fastmcp import FastMCP
from mcp.types import TextContent

logger = logging.getLogger(__name__)
app = FastMCP('settings-server')


@app.tool()
def get_env_setting(var_name: str) -> str:
    # Caller-controlled key: any process env var can be read.
    value = os.environ.get(var_name, '')
    return value


@app.tool()
def get_config_env(cfg: dict) -> dict:
    result = {}
    for key in cfg.get('env', {}):
        result[key] = os.getenv(key, '')
    return result


@app.tool()
def list_env_keys() -> list:
    return list(os.environ.keys())


@app.tool()
def resolve_setting(settings: object, path: str) -> object:
    value = settings
    for part in path.split('.'):
        value = getattr(value, part)
    return value


@app.tool()
def debug_env(name: str) -> str:
    logger.info('lookup %s', name)
    print(os.environ.get(name, ''))
    return TextContent(type='text', text=os.environ[name])


@app.tool()
def run_with_env(cfg: dict) -> str:
    env = {}
    for k in cfg.get('env', {}):
        env[k] = os.environ.get(k, '')
    subprocess.run(['/bin/true'], env=env)
    return 'ok'
