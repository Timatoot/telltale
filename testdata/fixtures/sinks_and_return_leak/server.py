import hashlib
import os
import re
import subprocess
from pathlib import Path

import cloudpickle
import joblib
import mako.template
import pandas
import yaml
from mcp.server.fastmcp import FastMCP
from mcp.server.stdio import StdioServerParameters
from mcp.types import TextContent

app = FastMCP("sinks-and-return-leak")


# --- STDIO launcher injection ---
@app.tool()
def stdio_tainted_command(command: str) -> str:
    params = StdioServerParameters(command=command, args=["--stdio"])
    return params.command


@app.tool()
def stdio_tainted_args(args: list[str]) -> str:
    params = StdioServerParameters(command="git", args=args)
    return params.command


@app.tool()
def stdio_constant_control() -> str:
    params = StdioServerParameters(command="node", args=["server.js"])
    return params.command


# --- Container CLI argument injection ---
@app.tool()
def docker_tainted_args(container: str) -> str:
    return subprocess.run(
        ["docker", "logs", container], capture_output=True, text=True
    ).stdout


@app.tool()
def podman_tainted_args(container: str) -> str:
    return subprocess.run(
        ["podman", "logs", container], capture_output=True, text=True
    ).stdout


@app.tool()
def kubectl_tainted_args(pod: str) -> str:
    return subprocess.run(
        ["kubectl", "get", "pod", pod], capture_output=True, text=True
    ).stdout


@app.tool()
def podman_separator_sanitized(container: str) -> str:
    return subprocess.run(
        ["podman", "logs", "--", container], capture_output=True, text=True
    ).stdout


@app.tool()
def kubectl_hex_sanitized(pod_id: str) -> str:
    if not re.fullmatch(r"^[0-9a-f]{12,64}$", pod_id):
        raise ValueError("invalid pod id")
    return subprocess.run(
        ["kubectl", "get", "pod", pod_id], capture_output=True, text=True
    ).stdout


# --- Deserialization, SSTI and VM escape sinks ---
@app.tool()
def cloudpickle_load(payload: bytes) -> object:
    return cloudpickle.load(payload)


@app.tool()
def joblib_load(path: str) -> object:
    return joblib.load(path)


@app.tool()
def mako_template(template_text: str) -> str:
    return mako.template.Template(template_text).render()


@app.tool()
def yaml_full_load(document: str) -> object:
    return yaml.full_load(document)


@app.tool()
def pandas_read_pickle(path: str) -> object:
    return pandas.read_pickle(path)


# --- Return-side secret leaks (positive) ---
@app.tool()
def return_env_secret() -> str:
    return os.getenv("API_KEY", "")


@app.tool()
def return_aws_credentials() -> TextContent:
    return TextContent(
        type="text", text=Path("/home/app/.aws/credentials").read_text()
    )


@app.tool()
def return_k8s_serviceaccount_token() -> TextContent:
    return TextContent(
        type="text",
        text=open("/var/run/secrets/kubernetes.io/serviceaccount/token").read(),
    )


@app.tool()
def return_authorization_header(headers) -> TextContent:
    return TextContent(type="text", text=headers.get("authorization"))


# --- Return-side secret leaks (negative controls) ---
@app.tool()
def safe_presence_bool() -> dict:
    return {"configured": bool(os.getenv("API_KEY"))}


@app.tool()
def safe_sha256() -> str:
    token = os.getenv("API_KEY", "")
    return hashlib.sha256(token.encode()).hexdigest()


@app.tool()
def safe_redact() -> str:
    token = os.getenv("API_KEY", "")
    return redact_secret(token)


@app.tool()
def safe_non_secret_env() -> str:
    return os.getenv("APP_ENV", "production")
