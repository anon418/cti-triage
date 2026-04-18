"""AlienVault OTX Pulse 파서."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cti_triage.pipeline.protocols import BytesInput, FileInput, IngestInput, StdinInput
from cti_triage.types.error import ItemError, JsonParseError, PartialResult
from cti_triage.types.ioc import IoCType, RawIoC, SourceRef

_OTX_TYPE_MAP: dict[str, IoCType] = {
    "IPv4": IoCType.IPV4, "IPv6": IoCType.IPV6,
    "domain": IoCType.DOMAIN, "hostname": IoCType.SUBDOMAIN,
    "URL": IoCType.URL, "url": IoCType.URL, "URI": IoCType.URL,
    "email": IoCType.EMAIL,
    "FileHash-MD5": IoCType.HASH_MD5,
    "FileHash-SHA1": IoCType.HASH_SHA1,
    "FileHash-SHA256": IoCType.HASH_SHA256,
    "CVE": IoCType.CVE_ID,
}


class OtxParser:
    def source_type(self) -> str:
        return "otx"

    def parse(self, inp: IngestInput) -> PartialResult[RawIoC]:
        text, source_name = _read_input(inp)
        result: PartialResult[RawIoC] = PartialResult()

        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            result.errors.append(ItemError(
                input_hint=source_name,
                error=JsonParseError(f"OTX JSON 파싱 실패: {e}"),
            ))
            return result

        pulses = self._extract_pulses(data)
        for pulse in pulses:
            self._parse_pulse(pulse, source_name, result)

        # Raw indicators array fallback
        if not pulses and isinstance(data, list):
            for item in data:
                self._parse_indicator(item, source_name, None, result)

        return result

    def _extract_pulses(self, data: Any) -> list[dict[str, Any]]:
        if isinstance(data, dict):
            if "results" in data and isinstance(data["results"], list):
                return data["results"]
            if "indicators" in data or "name" in data:
                return [data]
        elif isinstance(data, list):
            return [p for p in data if isinstance(p, dict) and ("indicators" in p or "name" in p)]
        return []

    def _parse_pulse(self, pulse: dict[str, Any], source_name: str, result: PartialResult[RawIoC]) -> None:
        pulse_name = pulse.get("name", "")
        pulse_id = pulse.get("id")
        pulse_tags = pulse.get("tags", []) if isinstance(pulse.get("tags"), list) else []

        indicators = pulse.get("indicators", [])
        if not isinstance(indicators, list):
            return

        for ind in indicators:
            self._parse_indicator(ind, source_name, pulse_id, result, pulse_tags, pulse_name)

    def _parse_indicator(
        self,
        ind: Any,
        source_name: str,
        pulse_id: Any,
        result: PartialResult[RawIoC],
        pulse_tags: list[str] | None = None,
        pulse_name: str = "",
    ) -> None:
        if not isinstance(ind, dict):
            return

        value = ind.get("indicator", "") or ind.get("value", "")
        if not isinstance(value, str) or not value.strip():
            return

        ind_type = ind.get("type", "")
        ioc_type = _OTX_TYPE_MAP.get(ind_type)

        tags = ["otx"]
        if pulse_tags:
            tags.extend(str(t) for t in pulse_tags)

        result.items.append(RawIoC(
            raw_value=value.strip(),
            suggested_type=ioc_type,
            source=SourceRef(
                source_type="otx",
                source_name=source_name,
                source_id=str(pulse_id) if pulse_id else None,
                retrieved_at=datetime.now(timezone.utc),
                analyst_note=pulse_name if pulse_name else None,
            ),
            tags=tags,
        ))


def _read_input(inp: IngestInput) -> tuple[str, str]:
    if isinstance(inp, FileInput):
        return Path(inp.path).read_text(encoding="utf-8"), str(inp.path)
    elif isinstance(inp, BytesInput):
        return inp.data.decode("utf-8"), inp.name
    elif isinstance(inp, StdinInput):
        return inp.text, "stdin"
    raise ValueError(f"지원하지 않는 입력 타입: {type(inp)}")
