import logging
import os
import subprocess

from mcp.server.fastmcp import FastMCP
from mcp.types import TextContent

logger = logging.getLogger(__name__)
app = FastMCP('settings-server')

ALLOWED_ENV = {'APP_MODE', 'LOG_LEVEL'}


@app.tool()
def get_env_setting(var_name: str) -> str:
    if var_name not in ALLOWED_ENV:
        raise ValueError('unsupported setting')
    if var_name == 'APP_MODE':
        value = os.environ.get('APP_MODE', 'dev')
    elif var_name == 'LOG_LEVEL':
        value = os.environ.get('LOG_LEVEL', 'info')
    else:
        raise ValueError('unsupported setting')
    return value


@app.tool()
def get_config_env(cfg: dict) -> dict:
    result = {}
    for key in cfg.get('env', {}):
        if key == 'APP_MODE':
            result[key] = os.getenv('APP_MODE', '')
        elif key == 'LOG_LEVEL':
            result[key] = os.getenv('LOG_LEVEL', '')
    return result


@app.tool()
def list_env_keys() -> list:
    return ['APP_MODE', 'LOG_LEVEL']


@app.tool()
def resolve_setting(settings: object, path: str) -> object:
    if path == 'mode':
        return getattr(settings, 'mode', 'dev')
    if path == 'log_level':
        return getattr(settings, 'log_level', 'info')
    raise ValueError('unsupported setting')


@app.tool()
def debug_env(name: str) -> str:
    if name == 'APP_MODE':
        value = os.environ.get('APP_MODE', '')
    elif name == 'LOG_LEVEL':
        value = os.environ.get('LOG_LEVEL', '')
    else:
        raise ValueError('unsupported setting')
    logger.info('lookup %s', name)
    print(value)
    return TextContent(type='text', text=value)


@app.tool()
def run_with_env(cfg: dict) -> str:
    env = {}
    for k in cfg.get('env', {}):
        if k == 'APP_MODE':
            env[k] = os.environ.get('APP_MODE', '')
        elif k == 'LOG_LEVEL':
            env[k] = os.environ.get('LOG_LEVEL', '')
    subprocess.run(['/bin/true'], env=env)
    return 'ok'
