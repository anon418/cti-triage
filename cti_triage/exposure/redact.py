"""Redaction helpers for exposure reports."""

from __future__ import annotations


def mask_secret(value: str | None) -> str | None:
    if not value:
        return None
    text = str(value)
    if len(text) <= 4:
        return "*" * len(text)
    if len(text) <= 8:
        return text[:1] + "*" * (len(text) - 2) + text[-1:]
    return text[:2] + "*" * (len(text) - 4) + text[-2:]


def mask_identity(value: str | None) -> str:
    if not value:
        return "-"
    text = str(value)
    if "@" not in text:
        return text
    local, domain = text.split("@", 1)
    if len(local) <= 2:
        masked_local = local[:1] + "*"
    else:
        masked_local = local[:2] + "*" * max(1, len(local) - 2)
    return f"{masked_local}@{domain}"

