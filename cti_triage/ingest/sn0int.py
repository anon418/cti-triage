"""sn0int export JSON 파서."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cti_triage.pipeline.protocols import BytesInput, FileInput, IngestInput, StdinInput
from cti_triage.types.error import ItemError, JsonParseError, PartialResult
from cti_triage.types.ioc import IoCType, RawIoC, SourceRef

_SN0INT_TYPE_MAP: dict[str, IoCType] = {
    "domain": IoCType.DOMAIN, "subdomain": IoCType.DOMAIN,
    "ipaddr": IoCType.IPV4, "ip": IoCType.IPV4, "ipv4": IoCType.IPV4,
    "ipv6": IoCType.IPV6,
    "url": IoCType.URL,
    "email": IoCType.EMAIL,
    "phonenumber": IoCType.PHONE_NUMBER, "phone": IoCType.PHONE_NUMBER,
}

_DB_KEYS: list[tuple[str, IoCType]] = [
    ("domains", IoCType.DOMAIN),
    ("subdomains", IoCType.SUBDOMAIN),
    ("ipaddrs", IoCType.IPV4),
    ("urls", IoCType.URL),
    ("emails", IoCType.EMAIL),
    ("phonenumbers", IoCType.PHONE_NUMBER),
]


class Sn0intParser:
    def source_type(self) -> str:
        return "sn0int"

    def parse(self, inp: IngestInput) -> PartialResult[RawIoC]:
        text, source_name = _read_input(inp)
        return self._parse_content(text, source_name)

    def _parse_content(self, content: str, source_name: str) -> PartialResult[RawIoC]:
        result: PartialResult[RawIoC] = PartialResult()

        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            result.errors.append(ItemError(
                input_hint=source_name,
                error=JsonParseError(f"sn0int JSON 파싱 실패: {e}"),
            ))
            return result

        if isinstance(data, list):
            for idx, item in enumerate(data):
                self._extract_from_item(item, source_name, idx, result)
        elif isinstance(data, dict):
            # DB export 구조
            found_typed = False
            for key, ioc_type in _DB_KEYS:
                items = data.get(key)
                if isinstance(items, list):
                    found_typed = True
                    for item in items:
                        self._extract_typed_item(item, ioc_type, source_name, result)

            # 타입 키가 없으면 단일 객체로 시도
            if not found_typed:
                self._extract_from_item(data, source_name, 0, result)

        return result

    def _extract_from_item(
        self, item: Any, source_name: str, idx: int, result: PartialResult[RawIoC],
    ) -> None:
        if isinstance(item, str):
            if item.strip():
                result.items.append(_make_raw(item.strip(), None, source_name, None))
            return

        if not isinstance(item, dict):
            return

        # value 필드 탐색
        value_keys = ["value", "indicator", "name", "ip", "domain", "url", "email"]
        raw_value = None
        for k in value_keys:
            v = item.get(k)
            if isinstance(v, str) and v.strip():
                raw_value = v.strip()
                break

        if not raw_value:
            result.errors.append(ItemError(
                input_hint=f"{source_name}:항목{idx}",
                error=JsonParseError("sn0int 항목에서 값 필드를 찾을 수 없습니다"),
            ))
            return

        # unscoped 체크
        if item.get("unscoped", False):
            return

        type_str = item.get("type") or item.get("family")
        ioc_type = _SN0INT_TYPE_MAP.get(str(type_str).lower()) if type_str else None

        source_id = item.get("id")
        if source_id is not None:
            source_id = str(source_id)

        result.items.append(_make_raw(raw_value, ioc_type, source_name, source_id))

    def _extract_typed_item(
        self, item: Any, ioc_type: IoCType, source_name: str, result: PartialResult[RawIoC],
    ) -> None:
        value = None
        if isinstance(item, dict):
            value = item.get("value") or item.get("name") or item.get("ip")
            if isinstance(value, str):
                value = value.strip()
        elif isinstance(item, str):
            value = item.strip()

        if not value:
            return

        source_id = None
        if isinstance(item, dict) and "id" in item:
            source_id = str(item["id"])

        result.items.append(RawIoC(
            raw_value=value,
            suggested_type=ioc_type,
            source=SourceRef(
                source_type="sn0int",
                source_name=source_name,
                source_id=source_id,
                retrieved_at=datetime.now(timezone.utc),
            ),
            tags=["sn0int"],
        ))


def _make_raw(value: str, ioc_type: IoCType | None, source_name: str, source_id: str | None) -> RawIoC:
    return RawIoC(
        raw_value=value,
        suggested_type=ioc_type,
        source=SourceRef(
            source_type="sn0int",
            source_name=source_name,
            source_id=source_id,
            retrieved_at=datetime.now(timezone.utc),
        ),
        tags=["sn0int"],
    )


def _read_input(inp: IngestInput) -> tuple[str, str]:
    if isinstance(inp, FileInput):
        return Path(inp.path).read_text(encoding="utf-8"), str(inp.path)
    elif isinstance(inp, BytesInput):
        return inp.data.decode("utf-8"), inp.name
    elif isinstance(inp, StdinInput):
        return inp.text, "stdin"
    raise ValueError(f"지원하지 않는 입력 타입: {type(inp)}")
