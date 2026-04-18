"""STIX 2.1 Bundle 파서."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cti_triage.pipeline.protocols import BytesInput, FileInput, IngestInput, StdinInput
from cti_triage.types.error import ItemError, JsonParseError, PartialResult
from cti_triage.types.ioc import IoCType, RawIoC, SourceRef

_STIX_PATTERN_RE = re.compile(
    r"\[([a-z0-9\-]+):([a-z0-9_.]+)\s*=\s*'([^']+)'\]",
    re.IGNORECASE,
)


def _stix_object_type_to_ioc(obj_type: str, prop: str) -> IoCType | None:
    mapping = {
        "ipv4-addr": IoCType.IPV4,
        "ipv6-addr": IoCType.IPV6,
        "domain-name": IoCType.DOMAIN,
        "url": IoCType.URL,
        "email-addr": IoCType.EMAIL,
    }
    if obj_type in mapping:
        return mapping[obj_type]
    if obj_type == "file" and "hashes" in prop:
        prop_lower = prop.lower()
        if "sha256" in prop_lower or "sha-256" in prop_lower:
            return IoCType.HASH_SHA256
        if "sha1" in prop_lower or "sha-1" in prop_lower:
            return IoCType.HASH_SHA1
        if "md5" in prop_lower:
            return IoCType.HASH_MD5
    return None


def parse_stix_pattern(pattern: str) -> list[tuple[str, IoCType | None]]:
    """STIX 패턴에서 IoC 값과 타입 추출. OR/AND 복합 패턴 지원."""
    results = []
    for m in _STIX_PATTERN_RE.finditer(pattern):
        obj_type, prop, value = m.group(1), m.group(2), m.group(3)
        ioc_type = _stix_object_type_to_ioc(obj_type, prop)
        results.append((value, ioc_type))
    return results


class StixParser:
    def source_type(self) -> str:
        return "stix"

    def parse(self, inp: IngestInput) -> PartialResult[RawIoC]:
        text, source_name = _read_input(inp)
        result: PartialResult[RawIoC] = PartialResult()

        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            result.errors.append(ItemError(
                input_hint=source_name,
                error=JsonParseError(f"STIX JSON 파싱 실패: {e}"),
            ))
            return result

        objects = data.get("objects", []) if isinstance(data, dict) else []
        if isinstance(data, dict) and data.get("type") == "bundle":
            objects = data.get("objects", [])
        elif isinstance(data, list):
            objects = data

        for obj in objects:
            if not isinstance(obj, dict):
                continue
            obj_type = obj.get("type", "")

            if obj_type == "indicator":
                self._parse_indicator(obj, source_name, result)
            elif obj_type == "observed-data":
                self._parse_observed_data(obj, source_name, result)

        return result

    def _parse_indicator(self, obj: dict[str, Any], source_name: str, result: PartialResult[RawIoC]) -> None:
        pattern = obj.get("pattern", "")
        if not pattern:
            return

        tags = ["stix"]
        if "labels" in obj and isinstance(obj["labels"], list):
            tags.extend(str(l) for l in obj["labels"])

        stix_id = obj.get("id")
        confidence_raw = obj.get("confidence")
        confidence = None
        if confidence_raw is not None:
            try:
                confidence = float(confidence_raw) / 100.0
            except (ValueError, TypeError):
                pass

        for value, ioc_type in parse_stix_pattern(pattern):
            result.items.append(RawIoC(
                raw_value=value,
                suggested_type=ioc_type,
                source=SourceRef(
                    source_type="stix",
                    source_name=source_name,
                    source_id=stix_id,
                    retrieved_at=datetime.now(timezone.utc),
                ),
                tags=list(tags),
                source_confidence=confidence,
            ))

    def _parse_observed_data(self, obj: dict[str, Any], source_name: str, result: PartialResult[RawIoC]) -> None:
        objects_map = obj.get("objects", {})
        if not isinstance(objects_map, dict):
            return

        for _, inner in objects_map.items():
            if not isinstance(inner, dict):
                continue
            inner_type = inner.get("type", "")
            value = inner.get("value")
            if not value:
                continue

            ioc_type = _stix_object_type_to_ioc(inner_type, "value")

            # file hash 추출
            if inner_type == "file" and "hashes" in inner:
                hashes = inner["hashes"]
                if isinstance(hashes, dict):
                    for hash_name, hash_val in hashes.items():
                        ht = _stix_object_type_to_ioc("file", f"hashes.{hash_name}")
                        result.items.append(RawIoC(
                            raw_value=str(hash_val),
                            suggested_type=ht,
                            source=SourceRef(
                                source_type="stix",
                                source_name=source_name,
                                retrieved_at=datetime.now(timezone.utc),
                            ),
                            tags=["stix"],
                        ))
                continue

            if value and ioc_type:
                result.items.append(RawIoC(
                    raw_value=str(value),
                    suggested_type=ioc_type,
                    source=SourceRef(
                        source_type="stix",
                        source_name=source_name,
                        retrieved_at=datetime.now(timezone.utc),
                    ),
                    tags=["stix"],
                ))


def _read_input(inp: IngestInput) -> tuple[str, str]:
    if isinstance(inp, FileInput):
        return Path(inp.path).read_text(encoding="utf-8"), str(inp.path)
    elif isinstance(inp, BytesInput):
        return inp.data.decode("utf-8"), inp.name
    elif isinstance(inp, StdinInput):
        return inp.text, "stdin"
    raise ValueError(f"지원하지 않는 입력 타입: {type(inp)}")
