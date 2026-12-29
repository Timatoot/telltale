from importlib import resources


def load_unused() -> str:
    return resources.files("app.ui_assets").joinpath("unused.html").read_text(encoding="utf-8")
