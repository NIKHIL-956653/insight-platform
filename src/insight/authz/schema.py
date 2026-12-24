"""The ``.zed`` schema as a Python string, read from the package."""

from __future__ import annotations

from importlib import resources


def load_schema() -> str:
    return resources.files("insight.authz").joinpath("schema.zed").read_text(encoding="utf-8")
