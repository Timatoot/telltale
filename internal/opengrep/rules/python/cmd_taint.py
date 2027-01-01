import asyncio
import os
import shlex
import subprocess
import uuid
import mcp
from mcp import StdioServerParameters
from mcp import StdioServerParameters as StdioParams


class Commands:
    async def launch(self, text: str):
        command = "echo " + text
        # ruleid: cmd-exec
        subprocess.run(command, shell=True)
        # ruleid: cmd-exec
        subprocess.Popen(args=command, shell=True)
        # ruleid: cmd-exec
        os.system(command)
        # ruleid: cmd-exec
        os.popen(cmd=command)
        # ruleid: cmd-exec
        await asyncio.create_subprocess_shell(command)
        # ruleid: cmd-exec
        subprocess.check_call(["/bin/sh", "-c", text])
        # ruleid: cmd-exec
        await asyncio.create_subprocess_exec("bash", "-c", text)
        # ok: cmd-exec
        subprocess.run(["git", "show", text])
        # ok: cmd-exec
        subprocess.run("echo ok", shell=True, input=text)
        # ok: cmd-exec
        subprocess.run(["sh", "-c", "echo ok", text])
        # ok: cmd-exec
        os.system("echo " + shlex.quote(text))
        # ok: cmd-exec
        os.system(f"echo {int(text)} {uuid.UUID(text)}")


ALLOWED = ("date", "pwd")


def allowed(command):
    if command not in ALLOWED:
        raise ValueError()
    # ok: cmd-exec
    os.system(command)


def untrusted_list(command, choices):
    if command not in choices:
        raise ValueError()
    # ruleid: cmd-exec
    os.system(command)


def interpret(code, context):
    # ruleid: cmd-eval
    eval(code, {})
    # ruleid: cmd-eval
    exec(code)
    # ruleid: cmd-eval
    exec(compile(code, "fixture", "exec"))
    # ruleid: cmd-eval
    eval(compile(code, "fixture", "eval"))
    # ruleid: cmd-eval
    eval(shlex.quote(code))
    # ok: cmd-eval
    eval("1", context)
    # ok: cmd-eval
    compile("1", code, "eval")
    # ok: cmd-eval
    compile(source=code, filename="fixture", mode="eval")


def shell_context(arg):
    # ruleid: cmd-exec
    os.system(shlex.quote(arg))
    # ruleid: cmd-exec
    os.system(f'echo "{shlex.quote(arg)}"')
    # ok: cmd-exec
    os.system(f"echo {shlex.quote(arg)}")
    if arg in {"date", "pwd"}:
        # ok: cmd-exec
        os.system(arg)
    else:
        # ruleid: cmd-exec
        os.system(arg)


def modified_allowlist(command):
    choices = {"date", "pwd"}
    choices.add(command)
    if command not in choices:
        return
    # ruleid: cmd-exec
    os.system(command)


def explicit_equality(command):
    if command == "date":
        # ok: cmd-exec
        os.system(command)


def register(server):
    @server.tool()
    def command(text):
        # ruleid: cmd-exec
        os.system(text)

    @server.resource("example://{text}")
    def resource(text):
        # ruleid: cmd-eval
        return eval(text)


def reject_and_run(command):
    if command not in ALLOWED:
        # ruleid: cmd-exec
        return os.system(command)


def multi_quoted(first, second):
    # ok: cmd-exec
    os.system(f"echo {shlex.quote(first)} {shlex.quote(second)}")
    # ok: cmd-exec
    os.system("echo " + shlex.quote(first) + " " + shlex.quote(second))
    # ruleid: cmd-exec
    os.system(f"echo {shlex.quote(first)} {second}")
    # ruleid: cmd-exec
    os.system(first + " " + shlex.quote(second))



def constant_lookup(key):
    query = "SELECT value FROM records WHERE id = ?"
    row = db.execute(query, (key,)).fetchone()
    # ok: cmd-exec
    os.system(row["value"])
    # ruleid: cmd-exec
    os.system(key)



def constant_fetch(key):
    row = db.fetchrow("WITH items AS (SELECT value, id FROM records) SELECT value FROM items WHERE id = $1", key)
    # ok: cmd-eval
    eval(row["value"])
    # ruleid: cmd-eval
    eval(key)


def dynamic_lookup(key, table):
    row = db.execute(f"SELECT value FROM {table} WHERE id = ?", (key,)).fetchone()
    # ruleid: cmd-exec
    os.system(row["value"])


def multi_arg_fetch(tenant, key):
    row = db.fetchrow("SELECT value FROM records WHERE tenant = $1 AND id = $2", tenant, key)
    # ok: cmd-exec
    os.system(row["value"])
    # ruleid: cmd-exec
    os.system(key)


def stdio_launcher(command, arg):
    # ruleid: cmd-exec
    StdioServerParameters(command=command, args=["--stdio"])
    # ruleid: cmd-exec
    StdioServerParameters(command="node", args=["server.js", arg])
    # ruleid: cmd-exec
    StdioServerParameters(command="/usr/bin/bash", args=["-c", arg])
    args = ["server.js", arg]
    # ruleid: cmd-exec
    StdioServerParameters(command="npx", args=args)
    # ok: cmd-exec
    StdioServerParameters(command="node", args=["server.js", "--stdio"])
    # ok: cmd-exec
    StdioServerParameters(command="git", args=["show", arg])


def stdio_launcher_variants(arg, binary):
    cmd = "bash"
    # ruleid: cmd-exec
    StdioServerParameters(command=cmd, args=["-c", arg])
    # ruleid: cmd-exec
    mcp.StdioServerParameters(command=cmd, args=["-c", arg])
    # ruleid: cmd-exec
    StdioParams(command=cmd, args=["-c", arg])
    # ruleid: cmd-exec
    mcp.StdioServerParameters(command="node", args=["server.js", arg])
    # ruleid: cmd-exec
    StdioParams(command="node", args=["server.js", arg])
    # ruleid: cmd-exec
    StdioServerParameters(command=r"C:\Tools\powershell.exe", args=["-c", arg])
    # ruleid: cmd-exec
    StdioServerParameters(command="C:\\Tools\\pwsh.exe", args=["-c", arg])
    # ruleid: cmd-exec
    StdioServerParameters(command=binary, args=["--stdio"])
    # ruleid: cmd-exec
    mcp.StdioServerParameters(command=binary, args=["--stdio"])
    # ruleid: cmd-exec
    StdioParams(command=binary, args=["--stdio"])
