"""MISP 이벤트 JSON 파서."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cti_triage.pipeline.protocols import BytesInput, FileInput, IngestInput, StdinInput
from cti_triage.types.error import ItemError, JsonParseError, PartialResult
from cti_triage.types.ioc import IoCType, RawIoC, SourceRef

_MISP_TYPE_MAP: dict[str, IoCType] = {
    "ip-src": IoCType.IPV4, "ip-dst": IoCType.IPV4,
    "ip-src|port": IoCType.IPV4, "ip-dst|port": IoCType.IPV4,
    "domain": IoCType.DOMAIN, "hostname": IoCType.DOMAIN,
    "url": IoCType.URL, "uri": IoCType.URL, "link": IoCType.URL,
    "email-src": IoCType.EMAIL, "email-dst": IoCType.EMAIL,
    "email": IoCType.EMAIL, "email-addr": IoCType.EMAIL,
    "md5": IoCType.HASH_MD5, "sha1": IoCType.HASH_SHA1,
    "sha256": IoCType.HASH_SHA256, "ssdeep": IoCType.HASH_SHA256,
    "filename|md5": IoCType.HASH_MD5, "filename|sha1": IoCType.HASH_SHA1,
    "filename|sha256": IoCType.HASH_SHA256,
    "vulnerability": IoCType.CVE_ID,
}


class MispParser:
    def source_type(self) -> str:
        return "misp"

    def parse(self, inp: IngestInput) -> PartialResult[RawIoC]:
        text, source_name = _read_input(inp)
        result: PartialResult[RawIoC] = PartialResult()

        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            result.errors.append(ItemError(
                input_hint=source_name,
                error=JsonParseError(f"MISP JSON 파싱 실패: {e}"),
            ))
            return result

        events = self._extract_events(data)
        for event in events:
            self._parse_event(event, source_name, result)
        return result

    def _extract_events(self, data: Any) -> list[dict[str, Any]]:
        """3가지 MISP 형식 지원: 단일 Event, Event 배열, API 응답 래퍼."""
        if isinstance(data, dict):
            if "Event" in data:
                return [data["Event"]]
            if "response" in data and isinstance(data["response"], list):
                return [
                    item["Event"] for item in data["response"]
                    if isinstance(item, dict) and "Event" in item
                ]
            if "Attribute" in data:
                return [data]
        elif isinstance(data, list):
            events = []
            for item in data:
                if isinstance(item, dict):
                    if "Event" in item:
                        events.append(item["Event"])
                    elif "Attribute" in item:
                        events.append(item)
            return events
        return []

    def _parse_event(self, event: dict[str, Any], source_name: str, result: PartialResult[RawIoC]) -> None:
        event_tags = self._extract_tags(event.get("Tag", []))
        event_info = event.get("info", "")
        event_id = event.get("id") or event.get("uuid")

        attributes = event.get("Attribute", [])
        if not isinstance(attributes, list):
            return

        for attr in attributes:
            if not isinstance(attr, dict):
                continue
            self._parse_attribute(attr, event_tags, event_info, event_id, source_name, result)

    def _parse_attribute(
        self,
        attr: dict[str, Any],
        event_tags: list[str],
        event_info: str,
        event_id: Any,
        source_name: str,
        result: PartialResult[RawIoC],
    ) -> None:
        attr_type = attr.get("type", "")
        value = attr.get("value", "").strip()
        if not value:
            return

        # IDS 플래그 체크
        ids_flag = attr.get("to_ids", True)

        # composite attribute (filename|hash)
        values_to_add = []
        if "|" in attr_type and "|" in value:
            parts = value.split("|", 1)
            type_parts = attr_type.split("|", 1)
            # 해시 부분만 추출
            if len(parts) == 2 and len(type_parts) == 2:
                hash_type = _MISP_TYPE_MAP.get(attr_type)
                values_to_add.append((parts[1], hash_type))
            else:
                values_to_add.append((value, _MISP_TYPE_MAP.get(attr_type)))
        else:
            values_to_add.append((value, _MISP_TYPE_MAP.get(attr_type)))

        # 태그 병합 (이벤트 + 속성)
        attr_tags = self._extract_tags(attr.get("Tag", []))
        tags = ["misp"] + event_tags + attr_tags
        if attr.get("category"):
            tags.append(attr["category"])
        if ids_flag:
            tags.append("ids")

        confidence = None
        # MISP confidence: 속성의 comment에서 추출 시도
        comment = attr.get("comment", "")

        for val, ioc_type in values_to_add:
            if not val.strip():
                continue
            result.items.append(RawIoC(
                raw_value=val.strip(),
                suggested_type=ioc_type,
                source=SourceRef(
                    source_type="misp",
                    source_name=source_name,
                    source_id=str(event_id) if event_id else None,
                    retrieved_at=datetime.now(timezone.utc),
                    analyst_note=comment if comment else None,
                ),
                tags=tags,
                source_confidence=confidence,
            ))

    @staticmethod
    def _extract_tags(tag_list: Any) -> list[str]:
        if not isinstance(tag_list, list):
            return []
        tags = []
        for t in tag_list:
            if isinstance(t, dict) and "name" in t:
                tags.append(str(t["name"]))
            elif isinstance(t, str):
                tags.append(t)
        return tags


def _read_input(inp: IngestInput) -> tuple[str, str]:
    if isinstance(inp, FileInput):
        return Path(inp.path).read_text(encoding="utf-8"), str(inp.path)
    elif isinstance(inp, BytesInput):
        return inp.data.decode("utf-8"), inp.name
    elif isinstance(inp, StdinInput):
        return inp.text, "stdin"
    raise ValueError(f"지원하지 않는 입력 타입: {type(inp)}")
