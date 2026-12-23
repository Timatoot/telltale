import subprocess
import sys
import tempfile

from mcp.server.fastmcp import FastMCP

mcp = FastMCP('script-runner')


class ScriptRunner:
    def execute_script(self, script_path: str) -> str:
        result = subprocess.run([sys.executable, script_path], capture_output=True, text=True, timeout=5)
        return result.stdout

    def execute_code(self, code: str) -> str:
        return code


async def run_blocking(fn):
    return fn()


@mcp.tool()
def run_existing_script(script: str) -> str:
    result = subprocess.run([sys.executable, '-c', f'exec(open({script!r}).read())'], capture_output=True, text=True, timeout=5)
    return result.stdout


@mcp.tool()
def run_script(code: str) -> str:
    with tempfile.NamedTemporaryFile('w', suffix='.py', delete=False) as f:
        f.write(code)
        script_path = f.name
    result = subprocess.run([sys.executable, '-c', f'exec(open({script_path!r}).read())'], capture_output=True, text=True, timeout=5)
    return result.stdout


@mcp.tool()
def run_tempfile(script_content: str) -> str:
    with tempfile.NamedTemporaryFile('w', suffix='.py', delete=False) as f:
        f.write(script_content)
        script_path = f.name
    with open(script_path) as fh:
        source = fh.read()
    exec(compile(source, script_path, 'exec'))
    return 'ok'


@mcp.tool()
async def run_via_runner(code: str) -> str:
    runner = ScriptRunner()
    with tempfile.NamedTemporaryFile('w', suffix='.py', delete=False) as f:
        f.write(code)
        script_path = f.name
    await run_blocking(lambda: runner.execute_script(script_path))
    await run_blocking(lambda: runner.execute_code(code))
    return 'ok'
