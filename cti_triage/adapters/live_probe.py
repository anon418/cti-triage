"""Optional live probe support for discovered internal access surfaces."""

from __future__ import annotations

import json
import re
import ssl
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPSHandler, HTTPHandler, Request, build_opener

from cti_triage.adapters.base import CollectedInput, CollectionError, CollectionResult
from cti_triage.domain_utils import is_domain_or_subdomain
from cti_triage.pipeline.protocols import BytesInput
from cti_triage.surface_taxonomy import detect_surface, surface_label
from cti_triage.types.ioc import IoCType, ScoredIoC
from cti_triage.types.output import PipelineOutput

_SURFACE_CLASSES = {
    "identity_auth",
    "remote_access",
    "mail_collaboration",
    "admin_management",
    "gateway_portal",
    "vdi_rdp",
}
_LOGIN_KEYWORDS = (
    "login",
    "log in",
    "sign in",
    "signin",
    "auth",
    "authenticate",
    "vpn",
    "sso",
    "owa",
    "webmail",
    "outlook",
    "mail",
    "portal",
    "gateway",
    "admin",
)
_POSITIVE_HTTP_STATUSES = {200, 301, 302, 401, 403}
_SNAPSHOT_PREFIX = "live_probe"


class LiveProbeCollector:
    def __init__(self, snapshot_root: str | Path, timeout: float = 4.0, max_targets: int = 8) -> None:
        self.snapshot_root = Path(snapshot_root)
        self.timeout = timeout
        self.max_targets = max_targets

    def collect(self, domain: str, output: PipelineOutput) -> CollectionResult:
        candidates = _select_candidates(output, domain, self.max_targets)
        if not candidates:
            return CollectionResult()

        snapshot_items = _load_snapshot_items(self.snapshot_root, domain, candidates)
        validated_values = {str(item.get("value", "")).strip().lower() for item in snapshot_items}
        observed_items = list(snapshot_items)
        errors: list[CollectionError] = []

        for candidate in candidates:
            if candidate.ioc.value.lower() in validated_values:
                continue
            record, error_message = _probe_candidate(candidate, self.timeout)
            if record:
                observed_items.append(record)
            elif error_message:
                errors.append(CollectionError(adapter="live-probe", message=error_message))

        if not observed_items:
            return CollectionResult(errors=errors)

        payload = json.dumps({"items": observed_items}, ensure_ascii=False)
        return CollectionResult(
            items=[
                CollectedInput(
                    source_name="live-probe",
                    ingest_input=BytesInput(
                        data=payload.encode("utf-8"),
                        name=f"live-probe:{domain}",
                    ),
                    parser_hint="json",
                    metadata={"target": domain, "target_type": "domain"},
                )
            ],
            errors=errors,
        )


def _select_candidates(output: PipelineOutput, domain: str, limit: int) -> list[ScoredIoC]:
    selected: list[ScoredIoC] = []
    seen: set[str] = set()
    for scored in output.scored:
        ioc = scored.ioc
        if ioc.ioc_type not in {IoCType.DOMAIN, IoCType.URL}:
            continue
        if not is_domain_or_subdomain(ioc.value, domain):
            continue
        if _surface_class(scored) not in _SURFACE_CLASSES:
            continue
        key = ioc.value.lower()
        if key in seen:
            continue
        seen.add(key)
        selected.append(scored)
        if len(selected) >= limit:
            break
    return selected


def _load_snapshot_items(root: Path, domain: str, candidates: list[ScoredIoC]) -> list[dict[str, Any]]:
    if not root.exists():
        return []

    candidate_values = {candidate.ioc.value.lower() for candidate in candidates}
    items: list[dict[str, Any]] = []
    for path in sorted(root.glob(f"{_SNAPSHOT_PREFIX}*.json")):
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
            data = json.loads(text)
        except (OSError, json.JSONDecodeError):
            continue
        raw_items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(raw_items, list):
            continue
        for raw in raw_items:
            if not isinstance(raw, dict):
                continue
            normalized = _normalize_probe_record(raw)
            value = str(normalized.get("value", "")).strip()
            if not value or value.lower() not in candidate_values:
                continue
            tags = [str(tag).strip() for tag in normalized.get("tags", []) if str(tag).strip()]
            if "live_validated" not in {tag.lower() for tag in tags}:
                continue
            items.append(normalized)
    return items


def _normalize_probe_record(raw: dict[str, Any]) -> dict[str, Any]:
    item = dict(raw)
    scheme = str(item.get("scheme", "") or "").strip().lower()
    if not scheme:
        probe_url = str(item.get("probe_url", "") or item.get("redirect_target", "") or "")
        parsed_scheme = urlparse(probe_url).scheme.lower() if probe_url else ""
        scheme = parsed_scheme or "https"
        item["scheme"] = scheme

    tls_mode = str(item.get("tls_verification_mode", "") or "").strip()
    if not tls_mode:
        tls_mode = "unverified_tls" if scheme == "https" else "not_applicable_http"
        item["tls_verification_mode"] = tls_mode
    if "tls_verified" not in item:
        item["tls_verified"] = tls_mode == "verified_tls"

    reason = str(item.get("validation_reason", "") or "").strip()
    tls_phrase = ""
    if tls_mode == "unverified_tls":
        tls_phrase = "TLS not verified"
    elif tls_mode == "verified_tls":
        tls_phrase = "TLS verified"
    elif tls_mode == "not_applicable_http":
        tls_phrase = "HTTP without TLS"
    if tls_phrase and tls_phrase.lower() not in reason.lower():
        item["validation_reason"] = f"{reason}; {tls_phrase}" if reason else tls_phrase
    return item


def _probe_candidate(candidate: ScoredIoC, timeout: float) -> tuple[dict[str, Any] | None, str | None]:
    probe_urls = _probe_urls(candidate)
    if not probe_urls:
        return None, None

    last_error: str | None = None
    for probe_url in probe_urls:
        tls_verified = False
        tls_verification_mode = "not_applicable_http"
        try:
            response, tls_verified, tls_verification_mode = _request_url(probe_url, timeout)
            status = getattr(response, "status", None) or response.getcode()
            final_url = response.geturl()
            body = response.read(8192).decode("utf-8", errors="replace")
        except HTTPError as exc:
            status = exc.code
            final_url = exc.geturl()
            try:
                body = exc.read(8192).decode("utf-8", errors="replace")
            except Exception:
                body = ""
        except URLError as exc:
            last_error = f"{candidate.ioc.value}: live probe failed for {probe_url} ({exc.reason})"
            continue
        except Exception as exc:  # pragma: no cover - defensive path
            last_error = f"{candidate.ioc.value}: live probe failed for {probe_url} ({exc})"
            continue

        record = _build_probe_record(candidate, probe_url, final_url, status, body, tls_verified, tls_verification_mode)
        if record is not None:
            return record, None
        last_error = f"{candidate.ioc.value}: live probe completed for {probe_url} but did not yield validation signals"
    return None, last_error


def _request_url(probe_url: str, timeout: float):
    parsed = urlparse(probe_url)
    if parsed.scheme.lower() == "https":
        context = ssl._create_unverified_context()
        opener = build_opener(HTTPSHandler(context=context), HTTPHandler())
        tls_verified = False
        tls_verification_mode = "unverified_tls"
    else:
        opener = build_opener(HTTPHandler())
        tls_verified = False
        tls_verification_mode = "not_applicable_http"
    request = Request(
        probe_url,
        headers={
            "User-Agent": "cti-triage-live-probe/0.1",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
    )
    response = opener.open(request, timeout=timeout)
    return response, tls_verified, tls_verification_mode


def _build_probe_record(
    candidate: ScoredIoC,
    probe_url: str,
    final_url: str,
    status: int,
    body: str,
    tls_verified: bool,
    tls_verification_mode: str,
) -> dict[str, Any] | None:
    if status not in _POSITIVE_HTTP_STATUSES:
        return None

    title = _extract_title(body)
    keywords = _matched_login_keywords(probe_url, final_url, title, body, candidate)
    redirect_target = final_url if final_url and final_url != probe_url else None
    surface = _surface_class(candidate)
    _, surface_signals = detect_surface(
        value=probe_url,
        title=title,
        redirect_target=redirect_target,
        provider_metadata={"status_code": status},
        tags=list(keywords) + [surface],
    )

    if status not in {401, 403} and not keywords and not redirect_target:
        return None

    tags = ["live_validated", "validated", f"http_status_{status}", surface]
    if keywords:
        tags.append("login_keyword")
    if redirect_target:
        tags.append("redirect_observed")
    if redirect_target and any(word in redirect_target.lower() for word in ("login", "auth", "signin", "sign-in")):
        tags.append("redirect_login")

    confidence = 0.96 if keywords else (0.94 if status in {401, 403} else 0.91)
    reason = _validation_reason(probe_url, status, title, redirect_target, keywords, tls_verified, tls_verification_mode)
    return {
        "value": candidate.ioc.value,
        "type": candidate.ioc.ioc_type.value,
        "confidence": confidence,
        "tags": tags,
        "scheme": urlparse(probe_url).scheme or "https",
        "status_code": status,
        "title": title,
        "redirect_target": redirect_target,
        "login_keywords": keywords,
        "validation_reason": reason,
        "probe_url": probe_url,
        "tls_verified": tls_verified,
        "tls_verification_mode": tls_verification_mode,
        "surface_label": surface_label(surface),
        "surface_detection_signals": surface_signals,
    }


def _probe_urls(candidate: ScoredIoC) -> list[str]:
    value = candidate.ioc.value
    if candidate.ioc.ioc_type == IoCType.URL:
        parsed = urlparse(value)
        if parsed.scheme in {"http", "https"}:
            alternate_scheme = "http" if parsed.scheme == "https" else "https"
            alternate = parsed._replace(scheme=alternate_scheme).geturl()
            return [value, alternate]
        return [f"https://{value}", f"http://{value}"]

    if candidate.ioc.ioc_type == IoCType.DOMAIN:
        path = _surface_path(_surface_class(candidate))
        return [f"https://{value}{path}", f"http://{value}{path}"]
    return []


def _surface_path(surface: str) -> str:
    mapping = {
        "identity_auth": "/auth/login",
        "remote_access": "/login",
        "mail_collaboration": "/owa",
        "admin_management": "/",
        "gateway_portal": "/login",
        "vdi_rdp": "/",
    }
    return mapping.get(surface, "/")


def _surface_class(candidate: ScoredIoC) -> str:
    surface_class, _ = detect_surface(
        value=candidate.ioc.value,
        title=str(candidate.ioc.extra.get("title", "") or "").strip(),
        redirect_target=str(candidate.ioc.extra.get("redirect_target", "") or "").strip(),
        provider_metadata=candidate.ioc.extra,
        tags=candidate.ioc.tags,
    )
    if surface_class:
        return surface_class
    return candidate.ioc.ioc_type.value


def _extract_title(body: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if not match:
        return None
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:120] if title else None


def _matched_login_keywords(
    probe_url: str,
    final_url: str,
    title: str | None,
    body: str,
    candidate: ScoredIoC,
) -> list[str]:
    corpus = " ".join(
        part for part in [
            probe_url.lower(),
            final_url.lower(),
            (title or "").lower(),
            body[:2000].lower(),
            _surface_class(candidate),
        ] if part
    )
    matched = [keyword for keyword in _LOGIN_KEYWORDS if keyword in corpus]
    return sorted(set(matched))


def _validation_reason(
    probe_url: str,
    status: int,
    title: str | None,
    redirect_target: str | None,
    keywords: list[str],
    tls_verified: bool,
    tls_verification_mode: str,
) -> str:
    parts = [f"{urlparse(probe_url).scheme.upper()} {status}"]
    if urlparse(probe_url).scheme.lower() == "https":
        parts.append("TLS verified" if tls_verified else "TLS not verified")
    elif tls_verification_mode == "not_applicable_http":
        parts.append("HTTP without TLS")
    if title:
        parts.append(f"title '{title}'")
    if redirect_target:
        parts.append(f"redirect '{redirect_target}'")
    if keywords:
        parts.append("keywords: " + ", ".join(keywords[:5]))
    return "; ".join(parts)
