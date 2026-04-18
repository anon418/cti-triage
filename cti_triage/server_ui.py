"""Server UI helpers."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from cti_triage.output.registry import select_renderer

WEB_ROOT = Path(__file__).resolve().parent / "web"
TEMPLATE_DIR = WEB_ROOT / "templates"
STATIC_DIR = WEB_ROOT / "static"


def detect_hint(text: str) -> str:
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        return "json"
    lines = text.split("\n", 3)
    if len(lines) >= 2 and "," in lines[0]:
        return "csv"
    return "stdin"


def make_renderer(fmt: str):
    return select_renderer(fmt)


@lru_cache(maxsize=1)
def dashboard_html() -> str:
    return (TEMPLATE_DIR / "dashboard.html").read_text(encoding="utf-8")


def static_dir() -> Path:
    return STATIC_DIR

