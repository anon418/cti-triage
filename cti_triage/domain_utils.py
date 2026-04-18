"""Helpers for exact domain and subdomain boundary matching."""

from __future__ import annotations

from urllib.parse import urlparse


def normalize_domain(value: str | None) -> str:
    return str(value or "").strip().lower().rstrip(".")


def extract_hostname(value: str | None) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None

    parsed = urlparse(text if "://" in text else f"//{text}")
    if parsed.hostname:
        return normalize_domain(parsed.hostname)

    candidate = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in candidate:
        candidate = candidate.split(":", 1)[0]
    if not candidate or any(char.isspace() for char in candidate):
        return None
    return normalize_domain(candidate)


def is_domain_or_subdomain(value: str | None, target_domain: str | None) -> bool:
    host = extract_hostname(value)
    domain = normalize_domain(target_domain)
    if not host or not domain:
        return False
    return host == domain or host.endswith(f".{domain}")
