"""Centralized internal access surface taxonomy and signal detection."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

from cti_triage.domain_utils import extract_hostname

SURFACE_TAXONOMY: dict[str, dict[str, object]] = {
    "identity_auth": {
        "label": "identity/auth",
        "terms": ("id", "idp", "iam", "auth", "login", "signin", "account", "accounts", "okta", "adfs", "saml", "oauth"),
    },
    "remote_access": {
        "label": "remote access",
        "terms": ("vpn", "remote", "ras", "sslvpn", "globalprotect", "pulse", "zscaler", "fortinet", "fortigate", "citrix", "netscaler"),
    },
    "mail_collaboration": {
        "label": "mail/collaboration",
        "terms": ("mail", "webmail", "owa", "exchange", "m365", "outlook"),
    },
    "admin_management": {
        "label": "admin/management",
        "terms": ("admin", "manage", "management", "console", "dashboard"),
    },
    "gateway_portal": {
        "label": "gateway/portal",
        "terms": ("portal", "gw", "gateway", "access", "secure", "workspace", "workplace"),
    },
    "vdi_rdp": {
        "label": "VDI/RDP",
        "terms": ("vdi", "rdweb", "rdp", "desktop"),
    },
}

_FIELD_WEIGHTS = {
    "hostname": 3.0,
    "path": 2.0,
    "title": 2.0,
    "redirect": 2.0,
    "github_context": 1.5,
    "provider_metadata": 1.5,
    "tags": 1.0,
}

_SIGNAL_KINDS = {
    "hostname": "matched hostname term",
    "path": "matched path term",
    "title": "matched title term",
    "redirect": "matched redirect term",
    "github_context": "matched GitHub context",
    "provider_metadata": "matched provider metadata",
    "tags": "matched tag term",
}

_PRIORITY = (
    "identity_auth",
    "remote_access",
    "mail_collaboration",
    "admin_management",
    "gateway_portal",
    "vdi_rdp",
)


def all_surface_terms() -> tuple[str, ...]:
    terms: list[str] = []
    seen: set[str] = set()
    for entry in SURFACE_TAXONOMY.values():
        for term in entry["terms"]:  # type: ignore[index]
            text = str(term).strip().lower()
            if not text or text in seen:
                continue
            seen.add(text)
            terms.append(text)
    return tuple(terms)


def surface_label(surface_class: str | None) -> str:
    key = str(surface_class or "").strip().lower()
    entry = SURFACE_TAXONOMY.get(key)
    if entry:
        return str(entry["label"])
    return key.replace("_", " ") if key else "-"


def detect_surface(
    *,
    value: str | None = None,
    title: str | None = None,
    redirect_target: str | None = None,
    github_context: str | None = None,
    provider_metadata: Any = None,
    tags: list[str] | tuple[str, ...] | set[str] | None = None,
) -> tuple[str | None, list[dict[str, str]]]:
    scores: dict[str, float] = {}
    signals: list[dict[str, str]] = []

    host = extract_hostname(value)
    if host:
        _collect_matches(scores, signals, "hostname", host)

    path_text = _path_text(value)
    if path_text:
        _collect_matches(scores, signals, "path", path_text)

    if title:
        _collect_matches(scores, signals, "title", title)

    if redirect_target:
        _collect_matches(scores, signals, "redirect", redirect_target)

    if github_context:
        _collect_matches(scores, signals, "github_context", github_context)

    provider_text = _metadata_text(provider_metadata)
    if provider_text:
        _collect_matches(scores, signals, "provider_metadata", provider_text)

    if tags:
        _collect_matches(scores, signals, "tags", " ".join(str(tag) for tag in tags))

    if not scores:
        return None, []

    best_score = max(scores.values())
    candidates = [key for key, score in scores.items() if score == best_score]
    chosen = next((key for key in _PRIORITY if key in candidates), candidates[0])
    filtered = [signal for signal in signals if signal["surface_class"] == chosen]
    return chosen, filtered


def summarize_surface_signals(signals: list[dict[str, str]] | object, limit: int = 4) -> str:
    if not isinstance(signals, list):
        return "-"
    parts: list[str] = []
    for signal in signals[:limit]:
        if not isinstance(signal, dict):
            continue
        kind = str(signal.get("kind", "") or "").strip()
        term = str(signal.get("term", "") or "").strip()
        excerpt = str(signal.get("excerpt", "") or "").strip()
        if kind and term:
            if excerpt:
                parts.append(f"{kind}: {term} ({excerpt})")
            else:
                parts.append(f"{kind}: {term}")
    return "; ".join(parts) if parts else "-"


def _path_text(value: str | None) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urlparse(text if "://" in text else f"//{text}")
    path_bits = [parsed.path or "", parsed.query or "", parsed.fragment or ""]
    return " ".join(bit for bit in path_bits if bit)


def _metadata_text(value: Any) -> str:
    if value in (None, "", [], {}, ()):
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple, set)):
        return " ".join(_metadata_text(item) for item in value if _metadata_text(item))
    if isinstance(value, dict):
        parts = []
        for key, item in value.items():
            item_text = _metadata_text(item)
            if item_text:
                parts.append(f"{key} {item_text}")
        return " ".join(parts)
    try:
        return json.dumps(value, ensure_ascii=False)
    except Exception:
        return str(value)


def _collect_matches(
    scores: dict[str, float],
    signals: list[dict[str, str]],
    field: str,
    text: str,
) -> None:
    normalized = str(text).strip().lower()
    if not normalized:
        return

    for surface_class, entry in SURFACE_TAXONOMY.items():
        for term in entry["terms"]:  # type: ignore[index]
            term_text = str(term).strip().lower()
            if not term_text or not _term_matches(field, normalized, term_text):
                continue
            scores[surface_class] = scores.get(surface_class, 0.0) + _FIELD_WEIGHTS[field]
            signals.append(
                {
                    "surface_class": surface_class,
                    "field": field,
                    "kind": _SIGNAL_KINDS[field],
                    "term": term_text,
                    "excerpt": _excerpt_for_signal(field, normalized, term_text),
                }
            )


def _term_matches(field: str, text: str, term: str) -> bool:
    if field == "hostname":
        tokens = [part for part in re.split(r"[^a-z0-9]+", text) if part]
        return term in tokens
    if field == "path":
        tokens = [part for part in re.split(r"[^a-z0-9]+", text) if part]
        return term in tokens or f"/{term}" in text
    if field == "tags":
        tokens = [part.strip().lower() for part in str(text).strip().split() if part.strip()]
        return term in tokens
    pattern = re.compile(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])")
    return bool(pattern.search(text))


def _excerpt_for_signal(field: str, text: str, term: str) -> str:
    if field in {"hostname", "path"}:
        return text[:80]
    if field == "tags":
        tokens = [part for part in str(text).strip().split() if part]
        for token in tokens:
            token_text = token.strip()
            if token_text.lower() == term:
                return token_text[:80]
        return term
    match = re.search(rf".{{0,20}}{re.escape(term)}.{{0,20}}", text)
    if match:
        return match.group(0)[:80]
    return text[:80]
