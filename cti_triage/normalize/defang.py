"""Defang된 IoC를 원래 형태로 복원 (refang)."""

from __future__ import annotations

import re

_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\[\.?\]"), "."),      # [.] or []
    (re.compile(r"\{\.?\}"), "."),      # {.} or {}
    (re.compile(r"\[:\]"), ":"),        # [:]
    (re.compile(r"\(@\)|\[@\]|\[at\]", re.IGNORECASE), "@"),
    (re.compile(r"hxxps://", re.IGNORECASE), "https://"),
    (re.compile(r"hXXps://", re.IGNORECASE), "https://"),
    (re.compile(r"hxxp://", re.IGNORECASE), "http://"),
    (re.compile(r"hXXp://", re.IGNORECASE), "http://"),
    (re.compile(r"meow://", re.IGNORECASE), "http://"),
    (re.compile(r"h__ps://", re.IGNORECASE), "https://"),
    (re.compile(r"h__p://", re.IGNORECASE), "http://"),
]


def refang(value: str) -> str:
    """Defanged IoC 값을 원래 형태로 복원."""
    result = value
    for pattern, replacement in _REFANG_RULES:
        result = pattern.sub(replacement, result)
    return result
