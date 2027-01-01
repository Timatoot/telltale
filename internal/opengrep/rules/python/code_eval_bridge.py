import cloudpickle
import importlib
import jinja2
import joblib
import mako.template
import pandas
import pandas as pd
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


def unsafe_cloudpickle_load(payload: bytes):
    # ruleid: code-eval-bridge
    return cloudpickle.load(payload)


def unsafe_cloudpickle_loads(payload: bytes):
    # ruleid: code-eval-bridge
    return cloudpickle.loads(payload)


def unsafe_joblib_load(path: str):
    # ruleid: code-eval-bridge
    return joblib.load(path)


def unsafe_mako_template(tpl: str):
    # ruleid: code-eval-bridge
    return mako.template.Template(tpl).render()


def unsafe_yaml_unsafe_load_all(text: str):
    # ruleid: code-eval-bridge
    return list(yaml.unsafe_load_all(text))


def unsafe_yaml_full_load(text: str):
    # ruleid: code-eval-bridge
    return yaml.full_load(text)


def unsafe_pandas_read_pickle(path: str):
    # ruleid: code-eval-bridge
    return pandas.read_pickle(path)


def unsafe_pd_read_pickle(path: str):
    # ruleid: code-eval-bridge
    return pd.read_pickle(path)


def safe_static_cloudpickle():
    # ok: code-eval-bridge
    return cloudpickle.loads(b"static")


def safe_static_cloudpickle_load():
    # ok: code-eval-bridge
    return cloudpickle.load(b"static")


def safe_static_joblib():
    # ok: code-eval-bridge
    return joblib.load("/var/lib/models/fixed.joblib")


def safe_static_mako():
    # ok: code-eval-bridge
    return mako.template.Template("hello").render()


def safe_yaml_safe_load(text: str):
    # ok: code-eval-bridge
    return yaml.safe_load(text)


def safe_static_yaml_unsafe_load_all():
    # ok: code-eval-bridge
    return list(yaml.unsafe_load_all("a: 1"))


def safe_static_yaml_full_load():
    # ok: code-eval-bridge
    return yaml.full_load("a: 1")


def safe_static_read_pickle():
    # ok: code-eval-bridge
    return pandas.read_pickle("/var/lib/models/fixed.pkl")


def safe_static_pd_read_pickle():
    # ok: code-eval-bridge
    return pd.read_pickle("/var/lib/models/fixed.pkl")
