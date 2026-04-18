"""Local passive import collector for domain-related subdomains, URLs, and related assets."""

from __future__ import annotations

import csv
import json
from io import StringIO
from pathlib import Path
from typing import Any

from cti_triage.adapters.base import CollectedInput, CollectionRequest, CollectionResult
from cti_triage.domain_utils import is_domain_or_subdomain, normalize_domain
from cti_triage.pipeline.protocols import BytesInput

_WRAPPER_KEYS = ("items", "results", "data", "iocs", "observed")
_VALUE_KEYS = ("value", "indicator", "ioc", "asset", "host", "hostname", "fqdn", "url", "domain", "email", "name", "data")
_LIST_VALUE_KEYS = ("name_value", "dns_names", "names", "san", "subject_alt_names")
_SUPPORTED_SUFFIXES = {".json", ".txt", ".jsonl", ".ndjson", ".csv"}
_SKIP_PREFIXES = ("live_probe", "authorized_domains")
_CT_HINTS = ("ct", "cert", "certificate", "crtsh")
_SPIDERFOOT_HINTS = ("spiderfoot", "spider_foot")
_EMPLOYEE_DIRECTORY_HEADERS = {"email", "name", "department", "role", "status", "criticality"}
_TEXT_ENCODINGS = ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be")


class PassiveImportCollector:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def name(self) -> str:
        return "passive-import"

    def is_available(self) -> bool:
        return self.root.exists()

    def collect(self, request: CollectionRequest) -> CollectionResult:
        if request.target_type != "domain":
            return CollectionResult()
        if not self.root.exists():
            return CollectionResult()

        target = request.target.strip().lower().rstrip(".")
        observed_items: list[dict[str, Any]] = []
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in _SUPPORTED_SUFFIXES:
                continue
            if path.stem.lower().startswith(_SKIP_PREFIXES):
                continue
            observed_items.extend(_extract_passive_items(path, target))

        if not observed_items:
            return CollectionResult()

        payload = json.dumps({"items": observed_items}, ensure_ascii=False)
        return CollectionResult(items=[
            CollectedInput(
                source_name="passive-import",
                ingest_input=BytesInput(
                    data=payload.encode("utf-8"),
                    name=f"passive-import:{target}",
                ),
                parser_hint="json",
                metadata={"target": target, "target_type": request.target_type, "root": str(self.root)},
            )
        ])


def _extract_passive_items(path: Path, target: str) -> list[dict[str, Any]]:
    text = _read_text(path)
    if _looks_like_employee_directory(path, text):
        return []

    source_tag = _source_tag_for_path(path)
    if path.suffix.lower() == ".txt":
        return _extract_from_text(text, target, path, source_tag)
    if path.suffix.lower() == ".csv":
        return _extract_from_csv(text, target, path, source_tag)
    return _extract_from_jsonish(text, target, path, source_tag)


def _extract_from_text(text: str, target: str, path: Path, source_tag: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        for value in _candidate_values_from_text_line(line, target):
            items.append(_make_item(value, source_tag, path))
    return items


def _looks_like_employee_directory(path: Path, text: str) -> bool:
    if "employee_directory" in path.stem.lower():
        return True
    first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
    if not first_line:
        return False
    headers = {part.strip().lower() for part in first_line.split(",") if part.strip()}
    return _EMPLOYEE_DIRECTORY_HEADERS.issubset(headers)


def _extract_from_jsonish(text: str, target: str, path: Path, source_tag: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(text)
        raw_items = _unwrap(data)
    except json.JSONDecodeError:
        raw_items = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                raw_items.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    items: list[dict[str, Any]] = []
    for raw in raw_items:
        if isinstance(raw, str):
            for value in _candidate_values_from_text_line(raw, target):
                items.append(_make_item(value, source_tag, path))
            continue
        if not isinstance(raw, dict):
            continue

        item_source_tag = _source_tag_for_record(raw, source_tag)
        confidence = _default_confidence(item_source_tag)
        tags = _normalize_tags(raw.get("tags") or raw.get("labels"))
        values = _candidate_values_from_mapping(raw, target)
        if not values:
            continue
        source_name = _source_name_for_record(raw, item_source_tag)
        for value in values:
            item = _make_item(
                value,
                item_source_tag,
                path,
                ioc_type=raw.get("type") or raw.get("ioc_type"),
                confidence=raw.get("confidence", confidence),
                extra_tags=tags,
                passive_source_name=source_name,
            )
            items.append(item)
    return items


def _extract_from_csv(text: str, target: str, path: Path, source_tag: str) -> list[dict[str, Any]]:
    reader = csv.DictReader(StringIO(text))
    items: list[dict[str, Any]] = []
    for raw in reader:
        if not isinstance(raw, dict):
            continue
        confidence = _default_confidence(source_tag)
        tags = _normalize_tags(raw.get("tags") or raw.get("labels") or raw.get("module") or raw.get("source"))
        values = _candidate_values_from_mapping(raw, target)
        if not values:
            continue
        for value in values:
            item = _make_item(
                value,
                source_tag,
                path,
                ioc_type=raw.get("type") or raw.get("Type") or raw.get("event_type"),
                confidence=confidence,
                extra_tags=tags,
            )
            items.append(item)
    return items


def _unwrap(data: Any) -> list[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in _WRAPPER_KEYS:
            value = data.get(key)
            if isinstance(value, list):
                return value
        return [data]
    return []


def _candidate_values_from_text_line(line: str, target: str) -> list[str]:
    normalized = line.replace(";", ",").replace("\t", " ")
    candidates: list[str] = []

    if "," in normalized:
        for part in normalized.split(","):
            candidate = _normalize_candidate(part)
            if _candidate_matches_target(candidate, target):
                candidates.append(candidate)

    for token in normalized.split():
        candidate = _normalize_candidate(token)
        if _candidate_matches_target(candidate, target):
            candidates.append(candidate)

    deduped: list[str] = []
    seen = set()
    for candidate in candidates:
        key = candidate.lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(candidate)
    return deduped


def _candidate_values_from_mapping(item: dict[str, Any], target: str) -> list[str]:
    values: list[str] = []
    lookup = {str(key).strip().lower(): value for key, value in item.items()}

    for key in _VALUE_KEYS:
        value = lookup.get(key)
        if isinstance(value, str):
            candidate = _normalize_candidate(value)
            if _candidate_matches_target(candidate, target):
                values.append(candidate)

    for key in _LIST_VALUE_KEYS:
        value = lookup.get(key)
        if isinstance(value, list):
            for part in value:
                candidate = _normalize_candidate(part)
                if _candidate_matches_target(candidate, target):
                    values.append(candidate)
        elif isinstance(value, str):
            for part in value.replace("\n", ",").split(","):
                candidate = _normalize_candidate(part)
                if _candidate_matches_target(candidate, target):
                    values.append(candidate)

    deduped: list[str] = []
    seen = set()
    for value in values:
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(value)
    return deduped


def _make_item(
    value: str,
    source_tag: str,
    path: Path,
    ioc_type: str | None = None,
    confidence: float | None = None,
    extra_tags: list[str] | None = None,
    passive_source_name: str | None = None,
) -> dict[str, Any]:
    tags = list(extra_tags or [])
    tags.extend(["passive_observed", "passive_import", source_tag, path.stem])
    normalized_source_name = str(passive_source_name or source_tag).strip() or source_tag
    return {
        "value": value,
        "type": ioc_type or _guess_type(value),
        "confidence": confidence if confidence is not None else _default_confidence(source_tag),
        "tags": sorted(set(str(tag) for tag in tags if str(tag).strip())),
        "discovery_tier": "passive_observed",
        "passive_source_family": source_tag,
        "passive_source_families": [source_tag],
        "passive_source_name": normalized_source_name,
        "passive_source_names": [normalized_source_name],
        "passive_source_file": path.name,
        "passive_source_files": [path.name],
        "passive_source_summary": f"{source_tag}:{path.name}",
    }


def _normalize_candidate(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().strip("`'\"")
    if not candidate:
        return None
    if candidate.startswith("*."):
        candidate = candidate[2:]
    if candidate.endswith("."):
        candidate = candidate[:-1]
    return candidate.strip() or None


def _candidate_matches_target(candidate: str | None, target: str) -> bool:
    if not candidate:
        return False
    normalized_target = normalize_domain(target)
    if "@" in candidate:
        local_part, _, domain = candidate.lower().strip().partition("@")
        return bool(local_part) and normalize_domain(domain) == normalized_target
    return is_domain_or_subdomain(candidate, normalized_target)


def _normalize_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [part.strip() for part in str(value).replace(";", ",").split(",") if part.strip()]


def _guess_type(value: str) -> str:
    if "://" in value:
        return "url"
    if "@" in value:
        return "email"
    return "domain"


def _source_tag_for_path(path: Path) -> str:
    name = path.name.lower()
    if "amass" in name:
        return "amass"
    if "subfinder" in name:
        return "subfinder"
    if any(hint in name for hint in _SPIDERFOOT_HINTS):
        return "spiderfoot"
    if any(hint in name for hint in _CT_HINTS):
        return "certificate_transparency"
    return "passive_import"


def _source_tag_for_record(item: dict[str, Any], fallback: str) -> str:
    if _looks_like_subfinder_record(item):
        return "subfinder"
    return fallback


def _source_name_for_record(item: dict[str, Any], source_tag: str) -> str:
    if source_tag == "subfinder":
        upstream = str(item.get("source", "") or "").strip().lower()
        if upstream:
            return f"subfinder:{upstream}"
        return "subfinder"
    return source_tag


def _looks_like_subfinder_record(item: dict[str, Any]) -> bool:
    host = item.get("host")
    target = item.get("input")
    source = item.get("source")
    return isinstance(host, str) and isinstance(target, str) and isinstance(source, str)


def _read_text(path: Path) -> str:
    data = path.read_bytes()
    for encoding in _TEXT_ENCODINGS:
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _default_confidence(source_tag: str) -> float:
    if source_tag in {"amass", "subfinder"}:
        return 0.84
    if source_tag == "spiderfoot":
        return 0.83
    if source_tag == "certificate_transparency":
        return 0.8
    return 0.82
