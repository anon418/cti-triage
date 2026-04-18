"""범용 JSON IoC 파서 — 다양한 JSON 구조 지원."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cti_triage.pipeline.protocols import BytesInput, FileInput, IngestInput, StdinInput
from cti_triage.types.error import ItemError, JsonParseError, PartialResult
from cti_triage.types.ioc import IoCType, RawIoC, SourceRef

_WRAPPER_KEYS = {"indicators", "iocs", "data", "results", "objects", "items"}
_VALUE_KEYS = ["indicator", "ioc", "value", "observable", "ioc_value", "pattern"]
_EXTRA_KEYS = {
    "discovery_tier",
    "scheme",
    "status_code",
    "title",
    "redirect_target",
    "login_keywords",
    "validation_reason",
    "probe_url",
    "passive_source_family",
    "passive_source_families",
    "passive_source_name",
    "passive_source_names",
    "passive_source_file",
    "passive_source_files",
    "passive_source_summary",
}


class GenericJsonParser:
    def source_type(self) -> str:
        return "json"

    def parse(self, inp: IngestInput) -> PartialResult[RawIoC]:
        text, source_name = _read_input(inp)
        result: PartialResult[RawIoC] = PartialResult()

        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            result.errors.append(ItemError(
                input_hint=source_name,
                error=JsonParseError(f"JSON 파싱 실패: {e}"),
            ))
            return result

        self._extract(data, source_name, result)
        return result

    def _extract(self, data: Any, source_name: str, result: PartialResult[RawIoC]) -> None:
        if isinstance(data, list):
            for idx, item in enumerate(data):
                self._extract_item(item, source_name, result, idx)
        elif isinstance(data, dict):
            # wrapper 키 탐색
            for key in _WRAPPER_KEYS:
                if key in data and isinstance(data[key], list):
                    for idx, item in enumerate(data[key]):
                        self._extract_item(item, source_name, result, idx)
                    return
            # 단일 객체
            self._extract_item(data, source_name, result, 0)

    def _extract_item(
        self,
        item: Any,
        source_name: str,
        result: PartialResult[RawIoC],
        idx: int,
    ) -> None:
        if isinstance(item, str):
            if item.strip():
                result.items.append(_make_raw(item.strip(), source_name))
            return

        if not isinstance(item, dict):
            return

        # value 필드 탐색
        value: str | None = None
        for key in _VALUE_KEYS:
            if key in item and isinstance(item[key], str) and item[key].strip():
                value = item[key].strip()
                break

        if not value:
            result.errors.append(ItemError(
                input_hint=f"{source_name}:항목{idx}",
                error=JsonParseError("IoC 값 필드를 찾을 수 없습니다"),
            ))
            return

        tags: list[str] = []
        if "tags" in item and isinstance(item["tags"], list):
            tags.extend(str(t) for t in item["tags"])
        elif "labels" in item and isinstance(item["labels"], list):
            tags.extend(str(t) for t in item["labels"])
        elif "tags" in item and isinstance(item["tags"], str):
            tags.extend(t.strip() for t in item["tags"].split(",") if t.strip())
        elif "labels" in item and isinstance(item["labels"], str):
            tags.extend(t.strip() for t in item["labels"].split(",") if t.strip())

        confidence = None
        if "confidence" in item:
            try:
                confidence = float(item["confidence"])
            except (ValueError, TypeError):
                pass
        elif "score" in item:
            try:
                confidence = float(item["score"])
            except (ValueError, TypeError):
                pass

        type_hint = None
        for key in ("type", "ioc_type", "indicator_type"):
            raw_hint = item.get(key)
            if isinstance(raw_hint, str):
                type_hint = _parse_type_hint(raw_hint)
                break

        extra = {key: item[key] for key in _EXTRA_KEYS if key in item}

        result.items.append(RawIoC(
            raw_value=value,
            suggested_type=type_hint,
            source=SourceRef(
                source_type="json",
                source_name=source_name,
                retrieved_at=datetime.now(timezone.utc),
            ),
            tags=tags,
            source_confidence=confidence,
            extra=extra,
        ))


def _make_raw(value: str, source_name: str) -> RawIoC:
    return RawIoC(
        raw_value=value,
        source=SourceRef(
            source_type="json",
            source_name=source_name,
            retrieved_at=datetime.now(timezone.utc),
        ),
        tags=[],
    )


def _parse_type_hint(hint: str) -> IoCType | None:
    value = hint.strip().lower()
    mapping = {
        "ip": IoCType.IPV4,
        "ipv4": IoCType.IPV4,
        "ip-dst": IoCType.IPV4,
        "ip-src": IoCType.IPV4,
        "ipaddr": IoCType.IPV4,
        "ipv6": IoCType.IPV6,
        "domain": IoCType.DOMAIN,
        "hostname": IoCType.DOMAIN,
        "url": IoCType.URL,
        "uri": IoCType.URL,
        "email": IoCType.EMAIL,
        "email-src": IoCType.EMAIL,
        "email-dst": IoCType.EMAIL,
        "md5": IoCType.HASH_MD5,
        "sha1": IoCType.HASH_SHA1,
        "sha256": IoCType.HASH_SHA256,
        "cve": IoCType.CVE_ID,
    }
    return mapping.get(value)


def _read_input(inp: IngestInput) -> tuple[str, str]:
    if isinstance(inp, FileInput):
        return Path(inp.path).read_text(encoding="utf-8-sig"), str(inp.path)
    elif isinstance(inp, BytesInput):
        return inp.data.decode("utf-8-sig"), inp.name
    elif isinstance(inp, StdinInput):
        return inp.text, "stdin"
    raise ValueError(f"지원하지 않는 입력 타입: {type(inp)}")
