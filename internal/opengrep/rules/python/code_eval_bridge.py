import importlib
import jinja2
import pickle
import subprocess
import yaml


def unsafe_pickle(payload: bytes):
    # ruleid: code-eval-bridge
    return pickle.loads(payload)


def unsafe_yaml(text: str):
    # ruleid: code-eval-bridge
    return yaml.load(text, Loader=yaml.FullLoader)


def unsafe_jinja(tpl: str) -> str:
    # ruleid: code-eval-bridge
    return jinja2.Template(tpl).render()


def unsafe_import(mod_name: str):
    # ruleid: code-eval-bridge
    return importlib.import_module(mod_name)


def unsafe_python_c(code: str) -> str:
    # ruleid: code-eval-bridge
    return subprocess.run(["python3", "-c", code], capture_output=True, text=True).stdout


def safe_yaml_loader(text: str):
    # ok: code-eval-bridge
    return yaml.load(text, Loader=yaml.SafeLoader)


def safe_allowlisted_import(mod_name: str):
    if mod_name not in ("json", "math"):
        raise ValueError("denied")
    # ok: code-eval-bridge
    return importlib.import_module(mod_name)
