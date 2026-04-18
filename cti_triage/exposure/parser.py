"""Parse exposure evidence from JSON and CSV inputs."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from cti_triage.exposure.scoring import score_evidence
from cti_triage.types.exposure import EvidenceType, ExposureEvidence, SourceCategory

_WRAPPER_KEYS = ("evidence", "exposures", "items", "results", "data")
_METADATA_CONTAINER_KEYS = ("metadata", "attributes", "context")


def parse_exposure_files(paths: list[Path], target_domain: str | None = None) -> list[ExposureEvidence]:
    evidence: list[ExposureEvidence] = []
    for path in paths:
        text = path.read_text(encoding="utf-8-sig")
        fmt = "csv" if path.suffix.lower() == ".csv" else "json"
        evidence.extend(parse_exposure_text(text, target_domain, fmt, source_name=str(path)))
    return evidence


def parse_exposure_text(
    text: str,
    target_domain: str | None = None,
    fmt: str | None = None,
    source_name: str = "stdin",
) -> list[ExposureEvidence]:
    fmt = fmt or _detect_format(text)
    if fmt == "csv":
        return _parse_csv(text, target_domain, source_name)
    return _parse_json(text, target_domain, source_name)


def _detect_format(text: str) -> str:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    return "csv"


def _parse_json(text: str, target_domain: str | None, source_name: str) -> list[ExposureEvidence]:
    data = json.loads(text)
    items = _unwrap_json_items(data)
    return [_build_evidence(item, target_domain, source_name) for item in items if isinstance(item, dict)]


def _unwrap_json_items(data: Any) -> list[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in _WRAPPER_KEYS:
            value = data.get(key)
            if isinstance(value, list):
                return value
        return [data]
    return []


def _parse_csv(text: str, target_domain: str | None, source_name: str) -> list[ExposureEvidence]:
    reader = csv.DictReader(io.StringIO(text))
    evidence: list[ExposureEvidence] = []
    for row in reader:
        evidence.append(_build_evidence(_normalize_row(row), target_domain, source_name))
    return evidence


def _normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for key, value in row.items():
        if key is None:
            continue
        normalized[key.strip().lower()] = value.strip() if isinstance(value, str) else value
    return normalized


def _build_evidence(
    item: dict[str, Any],
    default_domain: str | None,
    default_source_name: str,
) -> ExposureEvidence:
    item = _normalize_item(item)
    evidence_type = _enum_value(
        EvidenceType,
        _first(item, "evidence_type", "type", "category"),
        EvidenceType.OTHER,
    )
    source_category = _enum_value(
        SourceCategory,
        _first(item, "source_category", "source_type", "source"),
        SourceCategory.OTHER,
    )
    secret_value = _first(item, "secret_value", "secret", "password", "token", "cookie")
    tags = _parse_tags(_first(item, "tags", "labels"))

    evidence = ExposureEvidence(
        evidence_type=evidence_type,
        target_domain=str(_first(item, "target_domain", "domain") or default_domain or ""),
        affected_asset=_first(item, "affected_asset", "asset", "host", "url", "repository", "phishing_domain"),
        affected_identity=_first(item, "affected_identity", "identity", "account", "username", "email"),
        secret_type=_first(item, "secret_type", "secret_kind"),
        secret_value=secret_value,
        masked_secret=_first(item, "masked_secret"),
        source_category=source_category,
        source_name=str(_first(item, "source_name", "provider") or default_source_name),
        source_url=_first(item, "source_url", "url", "leak_url"),
        observed_at=_parse_datetime(_first(item, "observed_at", "observed", "collected_at")),
        first_seen=_parse_optional_datetime(_first(item, "first_seen")),
        last_seen=_parse_optional_datetime(_first(item, "last_seen")),
        raw_snapshot_ref=_first(item, "raw_snapshot_ref", "snapshot", "evidence_ref"),
        legality_flag=str(_first(item, "legality_flag", "legal_basis") or "review_required"),
        confidence=_parse_float(_first(item, "confidence", "source_confidence", "score"), 0.5),
        tags=tags,
        title=_first(item, "title", "filename", "name"),
        description=_first(item, "description", "summary", "note"),
        metadata=_extra_metadata(item),
    )
    if not evidence.target_domain:
        evidence.target_domain = _infer_domain(evidence) or "unknown"
    return score_evidence(evidence)


def _normalize_item(item: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(item)
    for key in _METADATA_CONTAINER_KEYS:
        value = normalized.get(key)
        if isinstance(value, dict):
            for nested_key, nested_value in value.items():
                nested_name = str(nested_key).strip().lower()
                if nested_name and nested_name not in normalized:
                    normalized[nested_name] = nested_value

    aliases = {
        "identity_email": "affected_identity",
        "employee_email": "affected_identity",
        "company_email": "affected_identity",
        "internal_url": "affected_asset",
        "asset_url": "affected_asset",
        "secret_masked": "masked_secret",
        "secret_excerpt": "masked_secret",
        "provider_url": "source_url",
        "evidence_url": "source_url",
        "observed_url": "source_url",
    }
    for source_key, target_key in aliases.items():
        if source_key in normalized and target_key not in normalized:
            normalized[target_key] = normalized[source_key]
    return normalized


def _extra_metadata(item: dict[str, Any]) -> dict[str, Any]:
    metadata: dict[str, Any] = {}
    for key, value in item.items():
        if key in _KNOWN_KEYS or value in (None, ""):
            continue
        if key in _METADATA_CONTAINER_KEYS and isinstance(value, dict):
            for nested_key, nested_value in value.items():
                nested_name = str(nested_key).strip().lower()
                if nested_name and nested_value not in (None, "") and nested_name not in metadata:
                    metadata[nested_name] = nested_value
            continue
        metadata[key] = value
    return metadata


def _first(item: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in item and item[key] not in (None, ""):
            return item[key]
    return None


def _parse_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [part.strip() for part in str(value).replace(";", ",").split(",") if part.strip()]


def _parse_datetime(value: Any) -> datetime:
    parsed = _parse_optional_datetime(value)
    return parsed or datetime.now().astimezone()


def _parse_optional_datetime(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _parse_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _enum_value(enum_cls, value: Any, default):
    if value in (None, ""):
        return default
    text = str(value).strip().lower().replace("-", "_")
    for member in enum_cls:
        if member.value == text:
            return member
    return default


def _infer_domain(evidence: ExposureEvidence) -> str | None:
    identity = evidence.affected_identity or ""
    if "@" in identity:
        return identity.split("@", 1)[1].lower()
    asset = evidence.affected_asset or ""
    if asset and "://" not in asset and "." in asset:
        return asset.lower().strip(".")
    return None


_KNOWN_KEYS = {
    "evidence_type", "type", "category", "target_domain", "domain",
    "affected_asset", "asset", "host", "url", "repository", "phishing_domain",
    "affected_identity", "identity", "account", "username", "email",
    "secret_type", "secret_kind", "secret_value", "secret", "password", "token", "cookie",
    "masked_secret", "source_category", "source_type", "source", "source_name", "provider",
    "source_url", "leak_url", "observed_at", "observed", "collected_at",
    "first_seen", "last_seen", "raw_snapshot_ref", "snapshot", "evidence_ref",
    "legality_flag", "legal_basis", "confidence", "source_confidence", "score",
    "tags", "labels", "title", "filename", "name", "description", "summary", "note",
}
