"""CSV 기반 IoC 파서 - 컬럼 자동 감지와 셀 스캔 지원."""

from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from pathlib import Path

from cti_triage.normalize.defang import refang
from cti_triage.normalize.ioc_detect import detect_ioc_type
from cti_triage.pipeline.protocols import BytesInput, FileInput, IngestInput, StdinInput
from cti_triage.types.error import CsvParseError, ItemError, PartialResult
from cti_triage.types.ioc import IoCType, RawIoC, SourceRef

_VALUE_COLS = {"value", "indicator", "ioc", "observable", "ioc_value", "pattern", "ip", "domain", "url", "hash", "email"}
_TYPE_COLS = {"type", "ioc_type", "indicator_type"}
_CONFIDENCE_COLS = {"confidence", "score", "rating"}
_TAG_COLS = {"tags", "labels", "categories"}
_SOURCE_COLS = {"source", "feed", "provider"}
_SPLIT_RE = re.compile(r"[;\s]+")
_TOKEN_RE = re.compile(r"[^\s,;]+")


def _parse_type_hint(val: str) -> IoCType | None:
    mapping = {
        "ipv4": IoCType.IPV4,
        "ip": IoCType.IPV4,
        "ipv4-addr": IoCType.IPV4,
        "ipv6": IoCType.IPV6,
        "ipv6-addr": IoCType.IPV6,
        "domain": IoCType.DOMAIN,
        "domain-name": IoCType.DOMAIN,
        "hostname": IoCType.DOMAIN,
        "url": IoCType.URL,
        "uri": IoCType.URL,
        "email": IoCType.EMAIL,
        "email-addr": IoCType.EMAIL,
        "md5": IoCType.HASH_MD5,
        "hash-md5": IoCType.HASH_MD5,
        "sha1": IoCType.HASH_SHA1,
        "hash-sha1": IoCType.HASH_SHA1,
        "sha256": IoCType.HASH_SHA256,
        "hash-sha256": IoCType.HASH_SHA256,
        "cve": IoCType.CVE_ID,
    }
    return mapping.get(val.lower().strip())


def _find_col(headers: list[str], candidates: set[str]) -> int | None:
    for i, h in enumerate(headers):
        if h.lower().strip() in candidates:
            return i
    return None


def _split_cell(cell: str) -> list[str]:
    cell = cell.strip()
    if not cell:
        return []

    candidates: list[str] = []
    seen: set[str] = set()

    def add(token: str) -> None:
        token = token.strip().strip("\"'()<>")
        token = token.rstrip('.,;:')
        if token and token not in seen:
            seen.add(token)
            candidates.append(token)

    add(cell)

    for part in _SPLIT_RE.split(cell):
        add(part)

    for part in _TOKEN_RE.findall(cell):
        add(part)

    return candidates


def _header_type_hint(header: str) -> IoCType | None:
    key = header.lower().strip()
    if key in {"ip", "ip_address", "src_ip", "dst_ip"}:
        return IoCType.IPV4
    if key in {"domain", "hostname", "fqdn"}:
        return IoCType.DOMAIN
    if key in {"url", "uri", "link"}:
        return IoCType.URL
    if key in {"email", "mail", "email_address"}:
        return IoCType.EMAIL
    if key == "md5":
        return IoCType.HASH_MD5
    if key == "sha1":
        return IoCType.HASH_SHA1
    if key == "sha256":
        return IoCType.HASH_SHA256
    if key in {"cve", "cve_id"}:
        return IoCType.CVE_ID
    return None


class CsvParser:
    def source_type(self) -> str:
        return "csv"

    def parse(self, inp: IngestInput) -> PartialResult[RawIoC]:
        text, source_name = _read_input(inp)
        result: PartialResult[RawIoC] = PartialResult()

        reader = csv.reader(io.StringIO(text))
        rows = list(reader)
        if not rows:
            return result

        headers = rows[0]
        value_col = _find_col(headers, _VALUE_COLS)
        type_col = _find_col(headers, _TYPE_COLS)
        conf_col = _find_col(headers, _CONFIDENCE_COLS)
        tag_col = _find_col(headers, _TAG_COLS)
        source_col = _find_col(headers, _SOURCE_COLS)

        for row_idx, row in enumerate(rows[1:], start=2):
            try:
                if not row:
                    continue

                suggested_type = None
                if type_col is not None and type_col < len(row):
                    suggested_type = _parse_type_hint(row[type_col])

                confidence = None
                if conf_col is not None and conf_col < len(row):
                    try:
                        confidence = float(row[conf_col])
                    except ValueError:
                        pass

                tags: list[str] = ["csv"]
                if tag_col is not None and tag_col < len(row) and row[tag_col].strip():
                    tags.extend(t.strip() for t in row[tag_col].split(",") if t.strip())

                src_name = source_name
                if source_col is not None and source_col < len(row) and row[source_col].strip():
                    src_name = row[source_col].strip()

                candidates = self._extract_candidates(row, headers, value_col, suggested_type)
                if not candidates:
                    continue

                for raw_value, detected_type in candidates:
                    result.items.append(RawIoC(
                        raw_value=raw_value,
                        suggested_type=detected_type or suggested_type,
                        source=SourceRef(
                            source_type="csv",
                            source_name=src_name,
                            retrieved_at=datetime.now(timezone.utc),
                        ),
                        tags=list(tags),
                        source_confidence=confidence,
                    ))
            except Exception as e:
                result.errors.append(ItemError(
                    input_hint=f"{source_name}:행{row_idx}",
                    error=CsvParseError(row=row_idx, detail=str(e)),
                ))
        return result

    def _extract_candidates(
        self,
        row: list[str],
        headers: list[str],
        value_col: int | None,
        suggested_type: IoCType | None,
    ) -> list[tuple[str, IoCType | None]]:
        seen: set[str] = set()
        matches: list[tuple[str, IoCType | None]] = []

        if value_col is not None and value_col < len(row):
            primary = row[value_col].strip()
            if primary:
                normalized = refang(primary)
                primary_type = suggested_type or detect_ioc_type(normalized)
                if primary_type != IoCType.UNKNOWN:
                    seen.add(primary)
                    matches.append((primary, primary_type))

        for idx, cell in enumerate(row):
            header = headers[idx] if idx < len(headers) else ""
            header_hint = _header_type_hint(header)
            for token in _split_cell(cell):
                if not token or token in seen:
                    continue
                normalized = refang(token)
                token_type = header_hint or detect_ioc_type(normalized)
                if token_type == IoCType.UNKNOWN and suggested_type is not None:
                    token_type = suggested_type
                if token_type == IoCType.UNKNOWN:
                    continue
                seen.add(token)
                matches.append((token, token_type))

        return matches


def _read_input(inp: IngestInput) -> tuple[str, str]:
    if isinstance(inp, FileInput):
        return Path(inp.path).read_text(encoding="utf-8-sig"), str(inp.path)
    if isinstance(inp, BytesInput):
        return inp.data.decode("utf-8-sig"), inp.name
    if isinstance(inp, StdinInput):
        return inp.text, "stdin"
    raise ValueError(f"지원하지 않는 입력 타입: {type(inp)}")
