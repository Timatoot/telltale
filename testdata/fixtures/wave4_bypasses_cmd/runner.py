import subprocess

# Module-level alias so tests can patch the runner.
_run = subprocess.run


def run_command(command: str) -> str:
    """Execute a shell command and return stdout."""
    result = _run(command, shell=True, capture_output=True, text=True)
    return result.stdout
