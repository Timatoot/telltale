from importlib import resources


def load_viewport() -> str:
    return resources.files("app.ui_assets").joinpath("viewport.html").read_text(encoding="utf-8")
